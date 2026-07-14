import { randomUUID } from "node:crypto";
import { AuthRuntimeError } from "../errors";
import { assertPublicEndpoint } from "../network-policy";
import type { ProviderRegistry } from "../providers";
import { startOAuthCallback } from "./callback";
import { postForm } from "./http";
import { createOAuthEntropy } from "./pkce";
import type {
  BrowserDriver,
  OAuthAuthRequest,
  OAuthProviderConfig,
  OAuthSessionArtifact,
  OAuthValidationOptions,
  RefreshOptions,
  RevokeOptions,
  RuntimeLimits,
  SafeLogger,
  ValidationResult
} from "../types";

const reservedAuthorizationParams = new Set([
  "client_id",
  "redirect_uri",
  "response_type",
  "scope",
  "state",
  "code_challenge",
  "code_challenge_method",
  "nonce"
]);

function requireString(value: unknown, name: string): string {
  if (typeof value !== "string" || value.length === 0 || value.length > 64 * 1024) {
    throw new AuthRuntimeError("OAUTH_TOKEN_EXCHANGE_FAILED", `OAuth ${name} is missing or invalid.`);
  }
  return value;
}

function parseScopes(value: unknown, fallback: readonly string[]): readonly string[] {
  if (typeof value !== "string") return Object.freeze([...fallback]);
  return Object.freeze([...new Set(value.split(/\s+/).filter(Boolean))]);
}

function expiresAt(now: Date, expiresIn: unknown): string | undefined {
  if (typeof expiresIn !== "number" || !Number.isFinite(expiresIn) || expiresIn <= 0) return undefined;
  return new Date(now.getTime() + Math.min(expiresIn, 365 * 24 * 60 * 60) * 1000).toISOString();
}

function assertRequiredScopes(actual: readonly string[], required: readonly string[]): void {
  const missing = required.filter((scope) => !actual.includes(scope));
  if (missing.length > 0) throw new AuthRuntimeError("INSUFFICIENT_SCOPE", "OAuth consent lacks required scopes.");
}

export class OAuthManager {
  constructor(
    private readonly providers: ProviderRegistry,
    private readonly browserDriver: BrowserDriver,
    private readonly fetcher: typeof globalThis.fetch,
    private readonly limits: RuntimeLimits,
    private readonly logger: SafeLogger,
    private readonly now: () => Date
  ) {}

  async authenticate(request: OAuthAuthRequest): Promise<OAuthSessionArtifact> {
    const provider = this.providers.get(request.providerId);
    const config = provider.oauth;
    if (!config) throw new AuthRuntimeError("METHOD_NOT_SUPPORTED", "Provider does not support OAuth.");
    const timeoutMs = Math.max(1_000, Math.min(10 * 60_000, request.timeoutMs ?? this.limits.oauthCallbackTimeoutMs));
    const authorizationEndpoint = await assertPublicEndpoint(
      config.authorizationUrl,
      config.allowInsecureLoopbackForTesting
    );
    const tokenEndpoint = await assertPublicEndpoint(config.tokenUrl, config.allowInsecureLoopbackForTesting);
    const callback = await startOAuthCallback(request.redirectUri, timeoutMs, request.signal);
    const entropy = createOAuthEntropy();
    const scopes = Object.freeze([...(request.scopes ?? config.defaultScopes ?? [])]);
    if (scopes.length === 0) {
      await callback.close();
      throw new AuthRuntimeError("INVALID_CONFIG", "At least one OAuth scope is required.");
    }
    const openid = scopes.includes("openid");
    if (openid && (!config.issuer || !config.jwksUrl)) {
      await callback.close();
      throw new AuthRuntimeError("INVALID_CONFIG", "OIDC requires pinned issuer and JWKS endpoints.");
    }
    const authorizationUrl = new URL(authorizationEndpoint);
    const params: Record<string, string> = {
      client_id: request.clientId,
      redirect_uri: callback.redirectUri,
      response_type: "code",
      scope: scopes.join(" "),
      state: entropy.state,
      code_challenge: entropy.codeChallenge,
      code_challenge_method: "S256",
      ...(openid ? { nonce: entropy.nonce } : {})
    };
    for (const [key, value] of Object.entries(request.extraAuthorizationParams ?? {})) {
      if (reservedAuthorizationParams.has(key)) {
        await callback.close();
        throw new AuthRuntimeError("INVALID_CONFIG", `OAuth parameter '${key}' cannot be overridden.`);
      }
      params[key] = value;
    }
    for (const [key, value] of Object.entries(params)) authorizationUrl.searchParams.set(key, value);

    let browserRuntime: Awaited<ReturnType<BrowserDriver["launch"]>> | undefined;
    try {
      if (request.openAuthorizationUrl) await request.openAuthorizationUrl(authorizationUrl);
      else {
        browserRuntime = await this.browserDriver.launch({
          engine: "chromium",
          headless: false,
          timeoutMs
        });
        await browserRuntime.page.goto(authorizationUrl.href, { waitUntil: "domcontentloaded", timeout: timeoutMs });
      }
      const returned = await callback.wait();
      if (returned.state !== entropy.state) {
        throw new AuthRuntimeError("OAUTH_STATE_MISMATCH", "OAuth callback state did not match.");
      }
      const clientSecret = await request.getClientSecret?.();
      const form = new URLSearchParams({
        grant_type: "authorization_code",
        code: returned.code,
        client_id: request.clientId,
        redirect_uri: callback.redirectUri,
        code_verifier: entropy.codeVerifier,
        ...(clientSecret ? { client_secret: clientSecret } : {}),
        ...(request.extraTokenParams ?? {})
      });
      const token = await postForm(
        this.fetcher,
        tokenEndpoint,
        form,
        this.limits,
        request.signal,
        "OAUTH_TOKEN_EXCHANGE_FAILED"
      );
      const accessToken = requireString(token.access_token, "access token");
      const actualScopes = parseScopes(token.scope, scopes);
      assertRequiredScopes(actualScopes, scopes);
      const createdAt = this.now();
      const expiration = expiresAt(createdAt, token.expires_in);
      let subject: string | undefined;
      if (openid) {
        subject = await this.verifyIdToken(
          requireString(token.id_token, "ID token"),
          config,
          request.clientId,
          entropy.nonce
        );
      }
      const accountId = request.accountId ?? subject;
      return Object.freeze({
        artifactVersion: 1,
        artifactId: randomUUID(),
        kind: "oauth",
        providerId: provider.id,
        ...(accountId ? { accountId } : {}),
        status: "connected",
        createdAt: createdAt.toISOString(),
        ...(expiration ? { expiresAt: expiration } : {}),
        tokens: Object.freeze({
          accessToken,
          ...(typeof token.refresh_token === "string" && token.refresh_token
            ? { refreshToken: token.refresh_token }
            : {}),
          ...(typeof token.token_type === "string" ? { tokenType: token.token_type } : {}),
          scopes: actualScopes
        }),
        metadata: Object.freeze({
          ...(config.issuer ? { issuer: config.issuer } : {}),
          clientId: request.clientId,
          redirectUri: callback.redirectUri,
          ...(subject ? { subject } : {})
        }),
        warnings: Object.freeze(["SENSITIVE_AUTH_ARTIFACT"])
      });
    } finally {
      await callback.close();
      await browserRuntime?.close();
    }
  }

  async validate(
    artifact: OAuthSessionArtifact,
    options: OAuthValidationOptions = {}
  ): Promise<ValidationResult> {
    const provider = this.providers.get(artifact.providerId);
    const config = provider.oauth;
    const checkedAt = this.now().toISOString();
    if (!config) throw new AuthRuntimeError("METHOD_NOT_SUPPORTED", "Provider does not support OAuth.");
    const requiredScopes = options.requiredScopes ?? [];
    const missing = requiredScopes.filter((scope) => !artifact.tokens.scopes.includes(scope));
    if (missing.length > 0) {
      return Object.freeze({
        status: "insufficient_scope",
        checkedAt,
        providerId: artifact.providerId,
        ...(artifact.accountId ? { accountId: artifact.accountId } : {}),
        reasonCode: "INSUFFICIENT_SCOPE"
      });
    }
    const skewMs = (options.clockSkewSeconds ?? this.limits.clockSkewSeconds) * 1000;
    if (artifact.expiresAt && new Date(artifact.expiresAt).getTime() <= this.now().getTime() + skewMs) {
      return Object.freeze({
        status: artifact.tokens.refreshToken ? "refreshable" : "expired",
        checkedAt,
        providerId: artifact.providerId,
        ...(artifact.accountId ? { accountId: artifact.accountId } : {}),
        reasonCode: "TOKEN_EXPIRED"
      });
    }
    if (!config.introspectionUrl) {
      return Object.freeze({
        status: options.force ? "unknown" : "valid",
        checkedAt,
        providerId: artifact.providerId,
        ...(artifact.accountId ? { accountId: artifact.accountId } : {}),
        reasonCode: options.force ? "ACTIVE_VALIDATION_UNAVAILABLE" : "LOCAL_EXPIRY_VALID"
      });
    }
    try {
      const endpoint = await assertPublicEndpoint(
        config.introspectionUrl,
        config.allowInsecureLoopbackForTesting
      );
      const result = await postForm(
        this.fetcher,
        endpoint,
        new URLSearchParams({ token: artifact.tokens.accessToken, token_type_hint: "access_token" }),
        this.limits,
        options.signal
      );
      return Object.freeze({
        status: result.active === true ? "valid" : "revoked",
        checkedAt,
        providerId: artifact.providerId,
        ...(artifact.accountId ? { accountId: artifact.accountId } : {}),
        reasonCode: result.active === true ? "TOKEN_ACTIVE" : "TOKEN_INACTIVE"
      });
    } catch (error) {
      if (error instanceof AuthRuntimeError && error.code === "OPERATION_ABORTED") throw error;
      return Object.freeze({
        status: "network_error",
        checkedAt,
        providerId: artifact.providerId,
        ...(artifact.accountId ? { accountId: artifact.accountId } : {}),
        reasonCode: "INTROSPECTION_FAILED"
      });
    }
  }

  async refresh(artifact: OAuthSessionArtifact, options: RefreshOptions = {}): Promise<OAuthSessionArtifact> {
    const provider = this.providers.get(artifact.providerId);
    const config = provider.oauth;
    if (!config || !artifact.tokens.refreshToken) {
      throw new AuthRuntimeError("TOKEN_REFRESH_FAILED", "OAuth session cannot be refreshed.");
    }
    const endpoint = await assertPublicEndpoint(config.tokenUrl, config.allowInsecureLoopbackForTesting);
    const clientId = options.clientId ?? artifact.metadata.clientId;
    const clientSecret = await options.getClientSecret?.();
    const response = await postForm(
      this.fetcher,
      endpoint,
      new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: artifact.tokens.refreshToken,
        client_id: clientId,
        ...(clientSecret ? { client_secret: clientSecret } : {})
      }),
      this.limits,
      options.signal,
      "TOKEN_REFRESH_FAILED"
    );
    const refreshedAt = this.now();
    const expiration = expiresAt(refreshedAt, response.expires_in);
    const scopes = parseScopes(response.scope, artifact.tokens.scopes);
    const { expiresAt: _previousExpiry, ...artifactWithoutExpiry } = artifact;
    return Object.freeze({
      ...artifactWithoutExpiry,
      artifactId: randomUUID(),
      createdAt: refreshedAt.toISOString(),
      ...(expiration ? { expiresAt: expiration } : {}),
      lastValidatedAt: refreshedAt.toISOString(),
      tokens: Object.freeze({
        accessToken: requireString(response.access_token, "access token"),
        refreshToken:
          typeof response.refresh_token === "string" && response.refresh_token
            ? response.refresh_token
            : artifact.tokens.refreshToken,
        ...(typeof response.token_type === "string"
          ? { tokenType: response.token_type }
          : artifact.tokens.tokenType
            ? { tokenType: artifact.tokens.tokenType }
            : {}),
        scopes
      })
    });
  }

  async revoke(artifact: OAuthSessionArtifact, options: RevokeOptions = {}): Promise<void> {
    const provider = this.providers.get(artifact.providerId);
    const config = provider.oauth;
    if (!config?.revocationUrl) throw new AuthRuntimeError("TOKEN_REVOKE_FAILED", "Revocation is not supported.");
    const endpoint = await assertPublicEndpoint(config.revocationUrl, config.allowInsecureLoopbackForTesting);
    const secret = await options.getClientSecret?.();
    await postForm(
      this.fetcher,
      endpoint,
      new URLSearchParams({
        token: artifact.tokens.refreshToken ?? artifact.tokens.accessToken,
        token_type_hint: artifact.tokens.refreshToken ? "refresh_token" : "access_token",
        client_id: options.clientId ?? artifact.metadata.clientId,
        ...(secret ? { client_secret: secret } : {})
      }),
      this.limits,
      options.signal,
      "TOKEN_REVOKE_FAILED"
    );
  }

  private async verifyIdToken(
    idToken: string,
    config: OAuthProviderConfig,
    clientId: string,
    nonce: string
  ): Promise<string> {
    try {
      const issuer = config.issuer;
      if (!issuer) throw new Error("OIDC issuer is missing");
      const jwksEndpoint = await assertPublicEndpoint(
        config.jwksUrl as string,
        config.allowInsecureLoopbackForTesting
      );
      const { createRemoteJWKSet, jwtVerify } = await import("jose");
      const result = await jwtVerify(idToken, createRemoteJWKSet(jwksEndpoint), {
        issuer,
        audience: clientId,
        clockTolerance: this.limits.clockSkewSeconds
      });
      if (result.payload.nonce !== nonce || typeof result.payload.sub !== "string") {
        throw new Error("OIDC nonce or subject is invalid");
      }
      return result.payload.sub;
    } catch (cause) {
      this.logger.warn("oauth.oidc_validation_failed", { provider: config.issuer });
      throw new AuthRuntimeError("OIDC_VALIDATION_FAILED", "OIDC identity response was rejected.", false, {
        cause
      });
    }
  }
}
