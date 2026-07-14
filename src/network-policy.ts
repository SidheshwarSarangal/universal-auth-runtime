import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import { AuthRuntimeError } from "./errors";

export function isLoopbackHost(hostname: string): boolean {
  const value = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  return value === "localhost" || value === "127.0.0.1" || value === "::1";
}

export function isPrivateAddress(address: string): boolean {
  const normalized = address.toLowerCase();
  if (normalized === "::1" || normalized === "0:0:0:0:0:0:0:1") return true;
  if (normalized.startsWith("fc") || normalized.startsWith("fd") || normalized.startsWith("fe8") || normalized.startsWith("fe9") || normalized.startsWith("fea") || normalized.startsWith("feb")) return true;
  const mapped = normalized.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/)?.[1];
  const ipv4 = mapped ?? (isIP(normalized) === 4 ? normalized : undefined);
  if (!ipv4) return false;
  const parts = ipv4.split(".").map(Number);
  const a = parts[0] ?? -1;
  const b = parts[1] ?? -1;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) ||
    a >= 224
  );
}

export function normalizeOrigin(value: string): string {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new AuthRuntimeError("INVALID_CONFIG", "URL is invalid.");
  }
  if (url.username || url.password) throw new AuthRuntimeError("UNSAFE_URL", "URLs must not contain credentials.");
  return url.origin;
}

export function assertAllowedUrl(
  value: string,
  allowedOrigins: readonly string[],
  options: { allowLoopbackHttp?: boolean } = {}
): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new AuthRuntimeError("UNSAFE_URL", "URL is invalid.");
  }
  if (url.username || url.password) throw new AuthRuntimeError("UNSAFE_URL", "URLs must not contain credentials.");
  const secure = url.protocol === "https:";
  const loopback = options.allowLoopbackHttp && url.protocol === "http:" && isLoopbackHost(url.hostname);
  if (!secure && !loopback) throw new AuthRuntimeError("UNSAFE_URL", "URL must use HTTPS.");
  const normalizedAllowed = allowedOrigins.map(normalizeOrigin);
  if (!normalizedAllowed.includes(url.origin)) {
    throw new AuthRuntimeError("UNSAFE_REDIRECT", "URL origin is not approved.");
  }
  if (isIP(url.hostname) && isPrivateAddress(url.hostname) && !loopback) {
    throw new AuthRuntimeError("PRIVATE_NETWORK_BLOCKED", "Private network destinations are blocked.");
  }
  return url;
}

export async function assertPublicEndpoint(value: string, allowLoopbackForTesting = false): Promise<URL> {
  let origin: string;
  try {
    origin = new URL(value).origin;
  } catch {
    throw new AuthRuntimeError("UNSAFE_URL", "URL is invalid.");
  }
  const url = assertAllowedUrl(value, [origin], { allowLoopbackHttp: allowLoopbackForTesting });
  if (allowLoopbackForTesting && isLoopbackHost(url.hostname)) return url;
  if (url.hostname.endsWith(".local") || url.hostname === "localhost") {
    throw new AuthRuntimeError("PRIVATE_NETWORK_BLOCKED", "Local network destinations are blocked.");
  }
  const results = await lookup(url.hostname, { all: true, verbatim: true });
  if (results.length === 0 || results.some((result) => isPrivateAddress(result.address))) {
    throw new AuthRuntimeError("PRIVATE_NETWORK_BLOCKED", "Endpoint resolves to a blocked network.");
  }
  return url;
}
