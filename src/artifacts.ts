import { Buffer } from "node:buffer";
import { z } from "zod";
import { AuthRuntimeError } from "./errors";
import type { AuthArtifact, BrowserStorageState, RuntimeLimits } from "./types";

const recordSchema = z.record(z.string(), z.unknown());
const localStorageItemSchema = z.object({ name: z.string(), value: z.string() }).strict();
const storageSchema = z
  .object({
    cookies: z.array(recordSchema),
    origins: z.array(
      z.object({ origin: z.string(), localStorage: z.array(localStorageItemSchema) }).strict()
    )
  })
  .strict();

const base = {
  artifactVersion: z.literal(1),
  artifactId: z.string().uuid(),
  providerId: z.string().min(1).max(128),
  accountId: z.string().min(1).max(256).optional(),
  status: z.literal("connected"),
  createdAt: z.string().datetime(),
  expiresAt: z.string().datetime().optional(),
  lastValidatedAt: z.string().datetime().optional(),
  warnings: z.array(z.string().max(256)).max(20).optional()
};

const artifactSchema = z.discriminatedUnion("kind", [
  z.object({
    ...base,
    kind: z.literal("browser_session"),
    storageState: storageSchema,
    metadata: z.object({
      loginUrl: z.string().url(),
      finalUrl: z.string().url(),
      allowedOrigins: z.array(z.string().url()).min(1).max(30),
      browser: z.enum(["chromium", "firefox", "webkit"]),
      userAgent: z.string().max(1024).optional()
    }).strict()
  }).strict(),
  z.object({
    ...base,
    kind: z.literal("oauth"),
    tokens: z.object({
      accessToken: z.string().min(1),
      refreshToken: z.string().min(1).optional(),
      tokenType: z.string().max(64).optional(),
      scopes: z.array(z.string().min(1).max(512)).max(100)
    }).strict(),
    metadata: z.object({
      issuer: z.string().url().optional(),
      clientId: z.string().min(1).max(1024),
      redirectUri: z.string().url(),
      subject: z.string().max(512).optional()
    }).strict()
  }).strict(),
  z.object({
    ...base,
    kind: z.literal("api_token"),
    token: z.object({
      accessToken: z.string().min(1),
      refreshToken: z.string().min(1).optional(),
      tokenType: z.string().max(64).optional(),
      permissions: z.array(z.string().min(1).max(512)).max(100)
    }).strict(),
    metadata: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])).optional()
  }).strict()
]);

export function serializedBytes(value: unknown): number {
  try {
    const serialized = JSON.stringify(value);
    if (serialized === undefined) throw new Error("not serializable");
    return Buffer.byteLength(serialized, "utf8");
  } catch (cause) {
    throw new AuthRuntimeError("ARTIFACT_INVALID", "Value must be JSON serializable.", false, { cause });
  }
}

export function validateArtifact(value: unknown, limits: RuntimeLimits): AuthArtifact {
  if (serializedBytes(value) > limits.maxArtifactBytes) {
    throw new AuthRuntimeError("ARTIFACT_TOO_LARGE", "Authentication artifact exceeds the size limit.");
  }
  const result = artifactSchema.safeParse(value);
  if (!result.success) throw new AuthRuntimeError("ARTIFACT_INVALID", "Authentication artifact is invalid.");
  const artifact = result.data as AuthArtifact;
  if (artifact.kind === "browser_session") validateStorageState(artifact.storageState, limits);
  return artifact;
}

export function validateStorageState(state: BrowserStorageState, limits: RuntimeLimits): void {
  if (state.cookies.length > limits.maxCookies || state.origins.length > limits.maxOrigins) {
    throw new AuthRuntimeError("ARTIFACT_TOO_LARGE", "Browser session contains too many entries.");
  }
  for (const origin of state.origins) {
    if (origin.localStorage.length > limits.maxLocalStorageItemsPerOrigin) {
      throw new AuthRuntimeError("ARTIFACT_TOO_LARGE", "Origin contains too many local-storage items.");
    }
    for (const item of origin.localStorage) {
      if (Buffer.byteLength(item.value, "utf8") > limits.maxLocalStorageValueBytes) {
        throw new AuthRuntimeError("ARTIFACT_TOO_LARGE", "Local-storage value exceeds the size limit.");
      }
    }
  }
}

