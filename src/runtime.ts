import { createHash, randomUUID } from "node:crypto";
import { validateArtifact, serializedBytes } from "./artifacts";
import { PlaywrightBrowserDriver } from "./browser/driver";
import { BrowserSessionManager } from "./browser/manager";
import { AuthRuntimeError, operationStatusFor, toSafeError } from "./errors";
import { resolveLimits } from "./limits";
import { OperationCoordinator } from "./locks";
import { silentLogger } from "./logger";
import { OAuthManager } from "./oauth/manager";
import { ProviderRegistry } from "./providers";
import { summarizeArtifact } from "./redaction";
import type {
  ApiTokenArtifact,
  ApiTokenPayload,
  AuthArtifact,
  AuthRequest,
  AuthResult,
  BrowserSessionArtifact,
  ImportedBrowserSession,
  ProviderAdapter,
  RedactedArtifactSummary,
  RefreshOptions,
  RevokeOptions,
  RuntimeLimits,
  UniAuthRuntimeOptions,
  ValidationOptions,
  ValidationResult
} from "./types";

type CachedValidation = Readonly<{ result: ValidationResult; validUntil: number }>;

function abortSignal(signal: AbortSignal | undefined, timeoutMs: number): AbortSignal {
  const timeout = AbortSignal.timeout(timeoutMs);
  return signal ? AbortSignal.any([signal, timeout]) : timeout;
}

function localTokenValidation(artifact: ApiTokenArtifact, now: Date): ValidationResult {
  const expired = artifact.expiresAt && new Date(artifact.expiresAt).getTime() <= now.getTime();
  return Object.freeze({
    status: expired ? (artifact.token.refreshToken ? "refreshable" : "expired") : artifact.expiresAt ? "valid" : "unknown",
    checkedAt: now.toISOString(),
    providerId: artifact.providerId,
    ...(artifact.accountId ? { accountId: artifact.accountId } : {}),
    reasonCode: expired ? "TOKEN_EXPIRED" : artifact.expiresAt ? "LOCAL_EXPIRY_VALID" : "ACTIVE_VALIDATION_UNAVAILABLE"
  });
}

export class UniAuthRuntime {
  readonly limits: RuntimeLimits;
  private readonly providers = new ProviderRegistry();
  private readonly operations = new OperationCoordinator();
  private readonly browser: BrowserSessionManager;
  private readonly oauth: OAuthManager;
  private readonly cache = new Map<string, CachedValidation>();
  private readonly now: () => Date;

  constructor(options: UniAuthRuntimeOptions = {}) {
    this.limits = resolveLimits(options.limits);
    this.now = options.now ?? (() => new Date());
    const logger = options.logger ?? silentLogger;
    const driver = options.browserDriver ?? new PlaywrightBrowserDriver();
    this.browser = new BrowserSessionManager(
      this.providers,
      driver,
      options.customSuccessChecks ?? {},
      this.limits,
      logger,
      this.now
    );
    this.oauth = new OAuthManager(
      this.providers,
      driver,
      options.fetch ?? globalThis.fetch,
      this.limits,
      logger,
      this.now
    );
  }

  registerProvider(adapter: ProviderAdapter): this {
    this.providers.register(adapter);
    return this;
  }

  async authenticate(request: AuthRequest): Promise<AuthResult> {
    const key = `login:${request.providerId}:${request.accountId ?? "default"}`;
    try {
      const artifact = await this.operations.exclusive(key, async () => {
        if (request.method === "browser") return this.browser.authenticate(request);
        if (request.method === "oauth") return this.oauth.authenticate(request);
        return this.authenticateApi(request);
      });
      const checked = validateArtifact(artifact, this.limits);
      return Object.freeze({ status: "connected", artifact: checked, summary: summarizeArtifact(checked) });
    } catch (error) {
      return Object.freeze({ status: operationStatusFor(error), error: toSafeError(error) });
    }
  }

  async validate(artifactInput: AuthArtifact, options: ValidationOptions = {}): Promise<ValidationResult> {
    const artifact = validateArtifact(artifactInput, this.limits);
    const cacheKey = createHash("sha256").update(JSON.stringify(artifact)).digest("hex");
    const cached = this.cache.get(cacheKey);
    if (!options.force && cached && cached.validUntil > this.now().getTime()) return cached.result;

    let result: ValidationResult;
    if (artifact.kind === "browser_session") result = await this.browser.validate(artifact, options);
    else if (artifact.kind === "oauth") result = await this.oauth.validate(artifact, options);
    else {
      const adapter = this.providers.get(artifact.providerId).api;
      result = adapter?.validate
        ? await adapter.validate(artifact, abortSignal(options.signal, this.limits.validationTimeoutMs))
        : localTokenValidation(artifact, this.now());
    }
    if (result.providerId !== artifact.providerId) {
      throw new AuthRuntimeError("ARTIFACT_INVALID", "Validation result provider does not match the artifact.");
    }
    const expiration = artifact.expiresAt ? new Date(artifact.expiresAt).getTime() : Number.POSITIVE_INFINITY;
    this.cache.set(cacheKey, {
      result,
      validUntil: Math.min(this.now().getTime() + this.limits.validationCacheTtlMs, expiration)
    });
    return result;
  }

  async refresh(artifactInput: AuthArtifact, options: RefreshOptions = {}): Promise<AuthArtifact> {
    const artifact = validateArtifact(artifactInput, this.limits);
    const key = `refresh:${artifact.providerId}:${artifact.accountId ?? artifact.artifactId}`;
    return this.operations.exclusive(key, async () => {
      let replacement: AuthArtifact;
      if (artifact.kind === "oauth") replacement = await this.oauth.refresh(artifact, options);
      else if (artifact.kind === "api_token") {
        const adapter = this.providers.get(artifact.providerId).api;
        if (!adapter?.refresh) throw new AuthRuntimeError("TOKEN_REFRESH_FAILED", "API token cannot be refreshed.");
        replacement = this.apiArtifact(
          artifact.providerId,
          await adapter.refresh(artifact, abortSignal(options.signal, this.limits.networkTimeoutMs)),
          artifact.accountId
        );
      } else throw new AuthRuntimeError("METHOD_NOT_SUPPORTED", "Browser sessions must be re-authenticated.");
      this.cache.clear();
      return validateArtifact(replacement, this.limits);
    }, true);
  }

  async revoke(artifactInput: AuthArtifact, options: RevokeOptions = {}): Promise<void> {
    const artifact = validateArtifact(artifactInput, this.limits);
    if (artifact.kind === "oauth") await this.oauth.revoke(artifact, options);
    else if (artifact.kind === "api_token") {
      const adapter = this.providers.get(artifact.providerId).api;
      if (!adapter?.revoke) throw new AuthRuntimeError("TOKEN_REVOKE_FAILED", "API token revocation is not supported.");
      await adapter.revoke(artifact, abortSignal(options.signal, this.limits.networkTimeoutMs));
    } else throw new AuthRuntimeError("METHOD_NOT_SUPPORTED", "Close or clear an imported browser session instead.");
    this.cache.clear();
  }

  importBrowserSession(artifact: BrowserSessionArtifact, options: ValidationOptions = {}): Promise<ImportedBrowserSession> {
    return this.browser.importSession(artifact, options);
  }

  async clearBrowserSession(session: ImportedBrowserSession): Promise<void> {
    await session.clear();
    await session.close();
    this.cache.clear();
  }

  summarize(artifact: AuthArtifact): RedactedArtifactSummary {
    return summarizeArtifact(validateArtifact(artifact, this.limits));
  }

  private async authenticateApi(request: Extract<AuthRequest, { method: "api" }>): Promise<ApiTokenArtifact> {
    const adapter = this.providers.get(request.providerId).api;
    if (!adapter) throw new AuthRuntimeError("METHOD_NOT_SUPPORTED", "Provider does not support API authentication.");
    const signal = abortSignal(request.signal, request.timeoutMs ?? this.limits.networkTimeoutMs);
    let credentials: Readonly<Record<string, string>> | undefined;
    try {
      credentials = await request.getCredentials();
      if (!credentials || Object.values(credentials).some((value) => typeof value !== "string")) {
        throw new AuthRuntimeError("INVALID_CONFIG", "Credential callback returned invalid data.");
      }
      const payload = await adapter.authenticate(credentials, {
        providerId: request.providerId,
        ...(request.accountId ? { accountId: request.accountId } : {}),
        signal
      });
      return this.apiArtifact(request.providerId, payload, request.accountId);
    } finally {
      credentials = undefined;
    }
  }

  private apiArtifact(providerId: string, payload: ApiTokenPayload, fallbackAccountId?: string): ApiTokenArtifact {
    if (!payload.accessToken) throw new AuthRuntimeError("ARTIFACT_INVALID", "API provider returned an empty token.");
    const accountId = payload.accountId ?? fallbackAccountId;
    const artifact: ApiTokenArtifact = Object.freeze({
      artifactVersion: 1,
      artifactId: randomUUID(),
      kind: "api_token",
      providerId,
      ...(accountId ? { accountId } : {}),
      status: "connected",
      createdAt: this.now().toISOString(),
      ...(payload.expiresAt ? { expiresAt: payload.expiresAt } : {}),
      token: Object.freeze({
        accessToken: payload.accessToken,
        ...(payload.refreshToken ? { refreshToken: payload.refreshToken } : {}),
        ...(payload.tokenType ? { tokenType: payload.tokenType } : {}),
        permissions: Object.freeze([...(payload.permissions ?? [])])
      }),
      ...(payload.metadata ? { metadata: Object.freeze({ ...payload.metadata }) } : {}),
      warnings: Object.freeze(["SENSITIVE_AUTH_ARTIFACT"])
    });
    if (serializedBytes(artifact) > this.limits.maxArtifactBytes) {
      throw new AuthRuntimeError("ARTIFACT_TOO_LARGE", "API token artifact exceeds the size limit.");
    }
    return artifact;
  }
}
