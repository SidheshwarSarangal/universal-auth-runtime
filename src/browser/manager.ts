import { randomUUID } from "node:crypto";
import type { Frame, Page, Route } from "playwright";
import { serializedBytes, validateArtifact, validateStorageState } from "../artifacts";
import { AuthRuntimeError } from "../errors";
import { assertAllowedUrl, normalizeOrigin } from "../network-policy";
import type { ProviderRegistry } from "../providers";
import { Semaphore } from "../locks";
import type {
  AuthOperationStatus,
  BrowserAuthRequest,
  BrowserDriver,
  BrowserEngine,
  BrowserProviderConfig,
  BrowserRuntime,
  BrowserSessionArtifact,
  BrowserStorageState,
  BrowserValidationOptions,
  CustomSuccessCheck,
  ImportedBrowserSession,
  LoginSuccessCheck,
  RuntimeLimits,
  SafeLogger,
  ValidationResult
} from "../types";

function clampTimeout(value: number | undefined, fallback: number): number {
  return Math.max(1_000, Math.min(10 * 60_000, value ?? fallback));
}

function cookieAllowed(domainValue: unknown, allowedOrigins: readonly string[]): boolean {
  if (typeof domainValue !== "string") return false;
  const domain = domainValue.replace(/^\./, "").toLowerCase();
  return allowedOrigins.some((origin) => {
    const hostname = new URL(origin).hostname.toLowerCase();
    return hostname === domain || hostname.endsWith(`.${domain}`);
  });
}

function abortError(): AuthRuntimeError {
  return new AuthRuntimeError("OPERATION_ABORTED", "Authentication operation was cancelled.");
}

export class BrowserSessionHandle implements ImportedBrowserSession {
  private isClosed = false;

  constructor(
    readonly providerId: string,
    readonly accountId: string | undefined,
    readonly engine: BrowserEngine,
    readonly context: BrowserRuntime["context"],
    readonly page: BrowserRuntime["page"],
    private readonly runtime: BrowserRuntime,
    private readonly exporter: () => Promise<BrowserSessionArtifact>
  ) {}

  get closed(): boolean {
    return this.isClosed;
  }

  export(): Promise<BrowserSessionArtifact> {
    if (this.isClosed) throw new AuthRuntimeError("IMPORT_FAILED", "Imported session is closed.");
    return this.exporter();
  }

  async clear(): Promise<void> {
    if (this.isClosed) return;
    await this.context.clearCookies();
    await this.context.clearPermissions();
  }

  async close(): Promise<void> {
    if (this.isClosed) return;
    this.isClosed = true;
    await this.runtime.close();
  }
}

export class BrowserSessionManager {
  private readonly semaphore: Semaphore;

  constructor(
    private readonly providers: ProviderRegistry,
    private readonly driver: BrowserDriver,
    private readonly checks: Readonly<Record<string, CustomSuccessCheck>>,
    private readonly limits: RuntimeLimits,
    private readonly logger: SafeLogger,
    private readonly now: () => Date
  ) {
    this.semaphore = new Semaphore(limits.maxConcurrentBrowserOperations);
  }

  async authenticate(request: BrowserAuthRequest): Promise<BrowserSessionArtifact> {
    const provider = this.providers.get(request.providerId);
    if (!provider.browser) throw new AuthRuntimeError("METHOD_NOT_SUPPORTED", "Provider does not support browser login.");
    const config = provider.browser;
    const timeoutMs = clampTimeout(request.timeoutMs, this.limits.loginTimeoutMs);
    return this.semaphore.use(async () => {
      request.onStatus?.("needs_login", "opening_browser");
      const runtime = await this.driver.launch({
        engine: request.engine ?? "chromium",
        headless: false,
        timeoutMs
      });
      try {
        await this.configureNavigationPolicy(runtime, config);
        await this.navigate(runtime.page, config.loginUrl, config.allowedOrigins, timeoutMs);
        const outcome = await this.waitForSuccess(
          runtime.page,
          config,
          config.successCheck,
          timeoutMs,
          request.signal,
          request.manualActionPolicy ?? "wait",
          request.onStatus
        );
        if (!outcome) throw new AuthRuntimeError("SESSION_NOT_DETECTED", "Login session was not detected.", true);
        const accountId =
          request.accountId ?? (config.detectAccountId ? await config.detectAccountId(runtime.page) : undefined);
        return await this.capture(
          runtime,
          provider.id,
          accountId,
          config,
          request.capture?.cookies ?? true,
          request.capture?.origins ?? true
        );
      } finally {
        await runtime.close();
      }
    }, request.signal);
  }

  async importSession(
    artifactInput: BrowserSessionArtifact,
    options: BrowserValidationOptions = {}
  ): Promise<ImportedBrowserSession> {
    const artifact = validateArtifact(artifactInput, this.limits);
    if (artifact.kind !== "browser_session") throw new AuthRuntimeError("ARTIFACT_INVALID", "Browser artifact required.");
    const provider = this.providers.get(artifact.providerId);
    if (!provider.browser) throw new AuthRuntimeError("METHOD_NOT_SUPPORTED", "Provider does not support browser sessions.");
    const timeoutMs = clampTimeout(options.timeoutMs, this.limits.validationTimeoutMs);
    const runtime = await this.driver.launch({
      engine: options.engine ?? artifact.metadata.browser,
      headless: true,
      timeoutMs,
      storageState: artifact.storageState
    });
    try {
      await this.configureNavigationPolicy(runtime, provider.browser);
      return new BrowserSessionHandle(
        artifact.providerId,
        artifact.accountId,
        runtime.engine,
        runtime.context,
        runtime.page,
        runtime,
        () =>
          this.capture(
            runtime,
            artifact.providerId,
            artifact.accountId,
            provider.browser as BrowserProviderConfig,
            true,
            true
          )
      );
    } catch (error) {
      await runtime.close();
      throw error;
    }
  }

  async validate(
    artifact: BrowserSessionArtifact,
    options: BrowserValidationOptions = {}
  ): Promise<ValidationResult> {
    const provider = this.providers.get(artifact.providerId);
    const config = provider.browser;
    const checkedAt = this.now().toISOString();
    if (!config?.validation) {
      return Object.freeze({
        status: "unknown",
        checkedAt,
        providerId: artifact.providerId,
        ...(artifact.accountId ? { accountId: artifact.accountId } : {}),
        reasonCode: "VALIDATION_NOT_CONFIGURED"
      });
    }
    return this.semaphore.use(async () => {
      let handle: ImportedBrowserSession | undefined;
      try {
        handle = await this.importSession(artifact, options);
        await this.navigate(
          handle.page,
          config.validation?.url ?? config.loginUrl,
          config.allowedOrigins,
          clampTimeout(options.timeoutMs, this.limits.validationTimeoutMs)
        );
        const valid = await this.waitForSuccess(
          handle.page,
          config,
          config.validation?.successCheck ?? config.successCheck,
          clampTimeout(options.timeoutMs, this.limits.validationTimeoutMs),
          options.signal,
          "return"
        );
        return Object.freeze({
          status: valid ? "valid" : "needs_login",
          checkedAt,
          providerId: artifact.providerId,
          ...(artifact.accountId ? { accountId: artifact.accountId } : {}),
          reasonCode: valid ? "SESSION_ACCEPTED" : "SESSION_NOT_DETECTED"
        });
      } catch (error) {
        if (
          error instanceof AuthRuntimeError &&
          (error.code === "MANUAL_ACTION_REQUIRED" || error.code === "LOGIN_TIMEOUT")
        ) {
          return Object.freeze({
            status: error.code === "MANUAL_ACTION_REQUIRED" ? "manual_action_required" : "needs_login",
            checkedAt,
            providerId: artifact.providerId,
            ...(artifact.accountId ? { accountId: artifact.accountId } : {}),
            reasonCode: error.code
          });
        }
        if (error instanceof AuthRuntimeError && error.code === "OPERATION_ABORTED") throw error;
        return Object.freeze({
          status: "network_error",
          checkedAt,
          providerId: artifact.providerId,
          ...(artifact.accountId ? { accountId: artifact.accountId } : {}),
          reasonCode: error instanceof AuthRuntimeError ? error.code : "VALIDATION_FAILED"
        });
      } finally {
        await handle?.close();
      }
    }, options.signal);
  }

  private async navigate(page: Page, url: string, allowedOrigins: readonly string[], timeoutMs: number): Promise<void> {
    assertAllowedUrl(url, allowedOrigins);
    try {
      await page.goto(url, { waitUntil: "domcontentloaded", timeout: timeoutMs });
    } catch (cause) {
      throw new AuthRuntimeError("LOGIN_PAGE_NOT_REACHED", "Authentication page could not be reached.", true, {
        cause
      });
    }
  }

  private async configureNavigationPolicy(runtime: BrowserRuntime, config: BrowserProviderConfig): Promise<void> {
    const allowedOrigins = config.allowedOrigins.map(normalizeOrigin);
    if (!allowedOrigins.includes(normalizeOrigin(config.loginUrl))) {
      throw new AuthRuntimeError("INVALID_CONFIG", "Login URL origin must be explicitly allowed.");
    }
    await runtime.context.route("**/*", async (route: Route) => {
      const request = route.request();
      if (!request.isNavigationRequest()) return route.continue();
      const url = request.url();
      if (url === "about:blank") return route.continue();
      try {
        assertAllowedUrl(url, allowedOrigins);
        await route.continue();
      } catch {
        this.logger.warn("browser.navigation_rejected", { providerId: config.loginUrl, origin: safeOrigin(url) });
        await route.abort("blockedbyclient");
      }
    });
    runtime.page.on("framenavigated", (frame: Frame) => {
      if (frame !== runtime.page.mainFrame() || frame.url() === "about:blank") return;
      try {
        assertAllowedUrl(frame.url(), allowedOrigins);
      } catch {
        this.logger.warn("browser.navigation_violation", { origin: safeOrigin(frame.url()) });
        void runtime.close();
      }
    });
  }

  private async waitForSuccess(
    page: Page,
    provider: BrowserProviderConfig,
    check: LoginSuccessCheck,
    timeoutMs: number,
    signal?: AbortSignal,
    manualPolicy: "wait" | "return" = "wait",
    onStatus?: (status: AuthOperationStatus, detail?: string) => void
  ): Promise<boolean> {
    const deadline = Date.now() + timeoutMs;
    const reported = new Set<string>();
    while (Date.now() < deadline) {
      if (signal?.aborted) throw abortError();
      if (await this.checkSuccess(page, check)) return true;
      for (const manual of provider.manualActionChecks ?? []) {
        if (await page.locator(manual.selector).isVisible().catch(() => false)) {
          if (!reported.has(manual.reason)) {
            reported.add(manual.reason);
            onStatus?.("manual_action_required", manual.reason);
          }
          if (manualPolicy === "return") {
            throw new AuthRuntimeError("MANUAL_ACTION_REQUIRED", "User action is required to continue.", true);
          }
        }
      }
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
    if (reported.size > 0) {
      throw new AuthRuntimeError("MANUAL_ACTION_REQUIRED", "User action is required to continue.", true);
    }
    throw new AuthRuntimeError("LOGIN_TIMEOUT", "Authentication did not complete before the timeout.", true);
  }

  private async checkSuccess(page: Page, check: LoginSuccessCheck): Promise<boolean> {
    if (check.type === "url_includes") return page.url().includes(check.value);
    if (check.type === "selector") return page.locator(check.selector).isVisible().catch(() => false);
    const custom = this.checks[check.name];
    if (!custom) throw new AuthRuntimeError("INVALID_CONFIG", `Custom success check '${check.name}' is not registered.`);
    return custom(page);
  }

  private async capture(
    runtime: BrowserRuntime,
    providerId: string,
    accountId: string | undefined,
    config: BrowserProviderConfig,
    includeCookies: boolean,
    includeOrigins: boolean
  ): Promise<BrowserSessionArtifact> {
    try {
      const raw = await runtime.context.storageState();
      const allowedOrigins = config.allowedOrigins.map(normalizeOrigin);
      const state: BrowserStorageState = Object.freeze({
        cookies: Object.freeze(
          includeCookies ? raw.cookies.filter((cookie) => cookieAllowed(cookie.domain, allowedOrigins)) : []
        ),
        origins: Object.freeze(
          includeOrigins
            ? raw.origins
                .filter((origin) => allowedOrigins.includes(normalizeOrigin(origin.origin)))
                .map((origin) =>
                  Object.freeze({
                    origin: normalizeOrigin(origin.origin),
                    localStorage: Object.freeze(
                      origin.localStorage.map((item) => Object.freeze({ name: item.name, value: item.value }))
                    )
                  })
                )
            : []
        )
      });
      validateStorageState(state, this.limits);
      const finalUrl = runtime.page.url();
      assertAllowedUrl(finalUrl, allowedOrigins);
      const userAgent = await runtime.page.evaluate(() => navigator.userAgent).catch(() => undefined);
      const artifact: BrowserSessionArtifact = Object.freeze({
        artifactVersion: 1,
        artifactId: randomUUID(),
        kind: "browser_session",
        providerId,
        ...(accountId ? { accountId } : {}),
        status: "connected",
        createdAt: this.now().toISOString(),
        storageState: state,
        metadata: Object.freeze({
          loginUrl: config.loginUrl,
          finalUrl,
          allowedOrigins: Object.freeze(allowedOrigins),
          browser: runtime.engine,
          ...(userAgent ? { userAgent } : {})
        }),
        warnings: Object.freeze(["SENSITIVE_AUTH_ARTIFACT"])
      });
      if (serializedBytes(artifact) > this.limits.maxArtifactBytes) {
        throw new AuthRuntimeError("ARTIFACT_TOO_LARGE", "Captured browser session exceeds the size limit.");
      }
      return artifact;
    } catch (cause) {
      if (cause instanceof AuthRuntimeError) throw cause;
      throw new AuthRuntimeError("EXPORT_FAILED", "Browser session could not be captured.", false, { cause });
    }
  }
}

function safeOrigin(value: string): string {
  try {
    return new URL(value).origin;
  } catch {
    return "invalid";
  }
}
