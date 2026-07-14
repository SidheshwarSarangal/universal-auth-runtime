import type { BrowserContext, Page } from "playwright";

export type AuthMethod = "browser" | "oauth" | "api";
export type BrowserEngine = "chromium" | "firefox" | "webkit";
export type ConnectedStatus = "connected";
export type AuthOperationStatus =
  | ConnectedStatus
  | "needs_login"
  | "manual_action_required"
  | "timeout"
  | "failed";
export type ValidationStatus =
  | "valid"
  | "expired"
  | "refreshable"
  | "needs_login"
  | "revoked"
  | "insufficient_scope"
  | "manual_action_required"
  | "unknown"
  | "network_error";

export type BrowserStorageState = Readonly<{
  cookies: readonly Record<string, unknown>[];
  origins: readonly Readonly<{
    origin: string;
    localStorage: readonly Readonly<{ name: string; value: string }>[];
  }>[];
}>;

type BaseArtifact = Readonly<{
  artifactVersion: 1;
  artifactId: string;
  providerId: string;
  accountId?: string;
  status: ConnectedStatus;
  createdAt: string;
  expiresAt?: string;
  lastValidatedAt?: string;
  warnings?: readonly string[];
}>;

export type BrowserSessionArtifact = BaseArtifact &
  Readonly<{
    kind: "browser_session";
    storageState: BrowserStorageState;
    metadata: Readonly<{
      loginUrl: string;
      finalUrl: string;
      allowedOrigins: readonly string[];
      browser: BrowserEngine;
      userAgent?: string;
    }>;
  }>;

export type OAuthSessionArtifact = BaseArtifact &
  Readonly<{
    kind: "oauth";
    tokens: Readonly<{
      accessToken: string;
      refreshToken?: string;
      tokenType?: string;
      scopes: readonly string[];
    }>;
    metadata: Readonly<{
      issuer?: string;
      clientId: string;
      redirectUri: string;
      subject?: string;
    }>;
  }>;

export type ApiTokenArtifact = BaseArtifact &
  Readonly<{
    kind: "api_token";
    token: Readonly<{
      accessToken: string;
      refreshToken?: string;
      tokenType?: string;
      permissions: readonly string[];
    }>;
    metadata?: Readonly<Record<string, string | number | boolean>>;
  }>;

export type AuthArtifact = BrowserSessionArtifact | OAuthSessionArtifact | ApiTokenArtifact;

export type RedactedArtifactSummary = Readonly<{
  kind: AuthArtifact["kind"];
  artifactVersion: 1;
  providerId: string;
  accountId?: string;
  status: ConnectedStatus;
  createdAt: string;
  expiresAt?: string;
  lastValidatedAt?: string;
  scopesOrPermissions?: readonly string[];
  hasRefreshCredential?: boolean;
  cookieCount?: number;
  originCount?: number;
  warnings?: readonly string[];
}>;

export type SafeError = Readonly<{
  code: string;
  message: string;
  retryable: boolean;
}>;

export type AuthResult =
  | Readonly<{
      status: "connected";
      artifact: AuthArtifact;
      summary: RedactedArtifactSummary;
    }>
  | Readonly<{
      status: Exclude<AuthOperationStatus, "connected">;
      error: SafeError;
      warnings?: readonly string[];
    }>;

export type ValidationResult = Readonly<{
  status: ValidationStatus;
  checkedAt: string;
  providerId: string;
  accountId?: string;
  reasonCode?: string;
  replacementArtifact?: AuthArtifact;
}>;

export type LoginSuccessCheck =
  | Readonly<{ type: "url_includes"; value: string }>
  | Readonly<{ type: "selector"; selector: string }>
  | Readonly<{ type: "custom"; name: string }>;

export type ManualActionCheck = Readonly<{
  selector: string;
  reason: "captcha" | "otp" | "consent" | "passkey" | "device_approval" | "user_interaction";
}>;

export type BrowserProviderConfig = Readonly<{
  loginUrl: string;
  allowedOrigins: readonly string[];
  successCheck: LoginSuccessCheck;
  validation?: Readonly<{ url: string; successCheck: LoginSuccessCheck }>;
  manualActionChecks?: readonly ManualActionCheck[];
  detectAccountId?: (page: Page) => Promise<string | undefined>;
}>;

export type OAuthProviderConfig = Readonly<{
  issuer?: string;
  authorizationUrl: string;
  tokenUrl: string;
  jwksUrl?: string;
  introspectionUrl?: string;
  revocationUrl?: string;
  defaultScopes?: readonly string[];
  allowInsecureLoopbackForTesting?: boolean;
}>;

export type ApiCredentialContext = Readonly<{
  providerId: string;
  accountId?: string;
  signal: AbortSignal;
}>;

export type ApiTokenPayload = Readonly<{
  accessToken: string;
  refreshToken?: string;
  tokenType?: string;
  expiresAt?: string;
  permissions?: readonly string[];
  accountId?: string;
  metadata?: Readonly<Record<string, string | number | boolean>>;
}>;

export type ApiProviderAdapter = Readonly<{
  authenticate(
    credentials: Readonly<Record<string, string>>,
    context: ApiCredentialContext
  ): Promise<ApiTokenPayload>;
  validate?(artifact: ApiTokenArtifact, signal: AbortSignal): Promise<ValidationResult>;
  refresh?(artifact: ApiTokenArtifact, signal: AbortSignal): Promise<ApiTokenPayload>;
  revoke?(artifact: ApiTokenArtifact, signal: AbortSignal): Promise<void>;
}>;

export type ProviderAdapter = Readonly<{
  id: string;
  browser?: BrowserProviderConfig;
  oauth?: OAuthProviderConfig;
  api?: ApiProviderAdapter;
}>;

export type BrowserAuthRequest = Readonly<{
  method: "browser";
  providerId: string;
  accountId?: string;
  engine?: BrowserEngine;
  timeoutMs?: number;
  manualActionPolicy?: "wait" | "return";
  capture?: Readonly<{ cookies?: boolean; origins?: boolean }>;
  signal?: AbortSignal;
  onStatus?: (status: AuthOperationStatus, detail?: string) => void;
}>;

export type OAuthAuthRequest = Readonly<{
  method: "oauth";
  providerId: string;
  clientId: string;
  accountId?: string;
  scopes?: readonly string[];
  redirectUri: string;
  timeoutMs?: number;
  extraAuthorizationParams?: Readonly<Record<string, string>>;
  extraTokenParams?: Readonly<Record<string, string>>;
  getClientSecret?: () => Promise<string | undefined>;
  openAuthorizationUrl?: (url: URL) => void | Promise<void>;
  signal?: AbortSignal;
}>;

export type ApiAuthRequest = Readonly<{
  method: "api";
  providerId: string;
  accountId?: string;
  getCredentials: () => Promise<Readonly<Record<string, string>>>;
  timeoutMs?: number;
  signal?: AbortSignal;
}>;

export type AuthRequest = BrowserAuthRequest | OAuthAuthRequest | ApiAuthRequest;

export type BrowserValidationOptions = Readonly<{
  engine?: BrowserEngine;
  timeoutMs?: number;
  signal?: AbortSignal;
  force?: boolean;
}>;

export type OAuthValidationOptions = Readonly<{
  requiredScopes?: readonly string[];
  clockSkewSeconds?: number;
  signal?: AbortSignal;
  force?: boolean;
}>;

export type ValidationOptions = BrowserValidationOptions & OAuthValidationOptions;

export type RefreshOptions = Readonly<{
  clientId?: string;
  getClientSecret?: () => Promise<string | undefined>;
  signal?: AbortSignal;
}>;

export type RevokeOptions = Readonly<{
  clientId?: string;
  getClientSecret?: () => Promise<string | undefined>;
  signal?: AbortSignal;
}>;

export interface ImportedBrowserSession {
  readonly providerId: string;
  readonly accountId: string | undefined;
  readonly engine: BrowserEngine;
  readonly context: BrowserContext;
  readonly page: Page;
  readonly closed: boolean;
  export(): Promise<BrowserSessionArtifact>;
  clear(): Promise<void>;
  close(): Promise<void>;
}

export type BrowserRuntime = Readonly<{
  engine: BrowserEngine;
  context: BrowserContext;
  page: Page;
  close(): Promise<void>;
}>;

export interface BrowserDriver {
  launch(options: Readonly<{
    engine: BrowserEngine;
    headless: boolean;
    timeoutMs: number;
    storageState?: BrowserStorageState;
  }>): Promise<BrowserRuntime>;
}

export interface SafeLogger {
  debug(event: string, fields?: Readonly<Record<string, unknown>>): void;
  info(event: string, fields?: Readonly<Record<string, unknown>>): void;
  warn(event: string, fields?: Readonly<Record<string, unknown>>): void;
  error(event: string, fields?: Readonly<Record<string, unknown>>): void;
}

export type CustomSuccessCheck = (page: Page) => Promise<boolean>;

export type RuntimeLimits = Readonly<{
  loginTimeoutMs: number;
  validationTimeoutMs: number;
  oauthCallbackTimeoutMs: number;
  networkTimeoutMs: number;
  shutdownTimeoutMs: number;
  maxRedirects: number;
  maxCookies: number;
  maxOrigins: number;
  maxLocalStorageItemsPerOrigin: number;
  maxLocalStorageValueBytes: number;
  maxArtifactBytes: number;
  maxConcurrentBrowserOperations: number;
  validationCacheTtlMs: number;
  clockSkewSeconds: number;
}>;

export type UniAuthRuntimeOptions = Readonly<{
  logger?: SafeLogger;
  browserDriver?: BrowserDriver;
  customSuccessChecks?: Readonly<Record<string, CustomSuccessCheck>>;
  fetch?: typeof globalThis.fetch;
  limits?: Partial<RuntimeLimits>;
  now?: () => Date;
}>;
