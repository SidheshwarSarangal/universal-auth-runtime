import type { AuthArtifact, RedactedArtifactSummary } from "./types";

const sensitiveKey = /(?:access.?token|refresh.?token|id.?token|token|cookie|password|secret|authorization|session.?id|code|verifier)/i;
const bearer = /\bBearer\s+[A-Za-z0-9._~+\/-]+=*/gi;

export function redact(value: unknown, depth = 0): unknown {
  if (depth > 8) return "[REDACTED_DEPTH]";
  if (typeof value === "string") return value.replace(bearer, "Bearer [REDACTED]");
  if (Array.isArray(value)) return value.slice(0, 100).map((item) => redact(item, depth + 1));
  if (!value || typeof value !== "object") return value;
  const output: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(value)) {
    output[key] = sensitiveKey.test(key) ? "[REDACTED]" : redact(item, depth + 1);
  }
  return output;
}

export function summarizeArtifact(artifact: AuthArtifact): RedactedArtifactSummary {
  const common = {
    kind: artifact.kind,
    artifactVersion: artifact.artifactVersion,
    providerId: artifact.providerId,
    ...(artifact.accountId ? { accountId: artifact.accountId } : {}),
    status: artifact.status,
    createdAt: artifact.createdAt,
    ...(artifact.expiresAt ? { expiresAt: artifact.expiresAt } : {}),
    ...(artifact.lastValidatedAt ? { lastValidatedAt: artifact.lastValidatedAt } : {}),
    ...(artifact.warnings ? { warnings: artifact.warnings } : {})
  } as const;
  if (artifact.kind === "browser_session") {
    return Object.freeze({
      ...common,
      cookieCount: artifact.storageState.cookies.length,
      originCount: artifact.storageState.origins.length
    });
  }
  if (artifact.kind === "oauth") {
    return Object.freeze({
      ...common,
      scopesOrPermissions: artifact.tokens.scopes,
      hasRefreshCredential: Boolean(artifact.tokens.refreshToken)
    });
  }
  return Object.freeze({
    ...common,
    scopesOrPermissions: artifact.token.permissions,
    hasRefreshCredential: Boolean(artifact.token.refreshToken)
  });
}
