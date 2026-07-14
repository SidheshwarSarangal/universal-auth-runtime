import type { RuntimeLimits } from "./types";

export const DEFAULT_LIMITS: RuntimeLimits = Object.freeze({
  loginTimeoutMs: 120_000,
  validationTimeoutMs: 20_000,
  oauthCallbackTimeoutMs: 120_000,
  networkTimeoutMs: 20_000,
  shutdownTimeoutMs: 5_000,
  maxRedirects: 8,
  maxCookies: 300,
  maxOrigins: 20,
  maxLocalStorageItemsPerOrigin: 200,
  maxLocalStorageValueBytes: 64 * 1024,
  maxArtifactBytes: 2 * 1024 * 1024,
  maxConcurrentBrowserOperations: 3,
  validationCacheTtlMs: 30_000,
  clockSkewSeconds: 60
});

export function resolveLimits(overrides: Partial<RuntimeLimits> = {}): RuntimeLimits {
  const merged = { ...DEFAULT_LIMITS, ...overrides };
  for (const [name, value] of Object.entries(merged)) {
    if (!Number.isFinite(value) || value <= 0) throw new TypeError(`${name} must be a positive finite number.`);
  }
  return Object.freeze(merged);
}

