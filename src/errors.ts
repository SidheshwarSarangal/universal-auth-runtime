import type { AuthOperationStatus, SafeError } from "./types";

export type AuthErrorCode =
  | "INVALID_CONFIG"
  | "PROVIDER_NOT_FOUND"
  | "METHOD_NOT_SUPPORTED"
  | "LOGIN_TIMEOUT"
  | "MANUAL_ACTION_REQUIRED"
  | "UNSAFE_URL"
  | "UNSAFE_REDIRECT"
  | "PRIVATE_NETWORK_BLOCKED"
  | "LOGIN_PAGE_NOT_REACHED"
  | "SESSION_NOT_DETECTED"
  | "BROWSER_LAUNCH_FAILED"
  | "EXPORT_FAILED"
  | "IMPORT_FAILED"
  | "ARTIFACT_INVALID"
  | "ARTIFACT_TOO_LARGE"
  | "OAUTH_CALLBACK_FAILED"
  | "OAUTH_STATE_MISMATCH"
  | "OAUTH_TOKEN_EXCHANGE_FAILED"
  | "OIDC_VALIDATION_FAILED"
  | "INSUFFICIENT_SCOPE"
  | "TOKEN_REFRESH_FAILED"
  | "TOKEN_REVOKE_FAILED"
  | "OPERATION_ABORTED"
  | "OPERATION_BUSY"
  | "NETWORK_ERROR"
  | "INTERNAL_ERROR";

export class AuthRuntimeError extends Error {
  constructor(
    readonly code: AuthErrorCode,
    message: string,
    readonly retryable = false,
    options: { cause?: unknown } = {}
  ) {
    super(message, { cause: options.cause });
    this.name = "AuthRuntimeError";
  }

  toSafeError(): SafeError {
    return Object.freeze({ code: this.code, message: this.message, retryable: this.retryable });
  }
}

export function toSafeError(error: unknown): SafeError {
  if (error instanceof AuthRuntimeError) return error.toSafeError();
  return Object.freeze({
    code: "INTERNAL_ERROR",
    message: "The authentication operation could not be completed.",
    retryable: false
  });
}

export function operationStatusFor(error: unknown): Exclude<AuthOperationStatus, "connected"> {
  if (error instanceof AuthRuntimeError) {
    if (error.code === "LOGIN_TIMEOUT") return "timeout";
    if (error.code === "MANUAL_ACTION_REQUIRED") return "manual_action_required";
    if (error.code === "SESSION_NOT_DETECTED") return "needs_login";
  }
  return "failed";
}

