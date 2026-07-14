import { describe, expect, it } from "vitest";
import {
  AuthRuntimeError,
  UniAuthRuntime,
  isPrivateAddress,
  redact,
  resolveLimits,
  summarizeArtifact,
  validateArtifact
} from "../src";

function apiArtifact() {
  return {
    artifactVersion: 1 as const,
    artifactId: "7ad4c4e6-3ce4-4f99-a977-d89dc944cd51",
    kind: "api_token" as const,
    providerId: "example",
    status: "connected" as const,
    createdAt: "2026-07-14T00:00:00.000Z",
    expiresAt: "2026-07-14T01:00:00.000Z",
    token: { accessToken: "secret-access", refreshToken: "secret-refresh", permissions: ["read"] }
  };
}

describe("secure core", () => {
  it("redacts secret fields and creates safe summaries", () => {
    expect(redact({ accessToken: "secret", nested: { authorization: "Bearer abc" }, safe: "ok" })).toEqual({
      accessToken: "[REDACTED]",
      nested: { authorization: "[REDACTED]" },
      safe: "ok"
    });
    expect(summarizeArtifact(apiArtifact())).toMatchObject({
      providerId: "example",
      scopesOrPermissions: ["read"],
      hasRefreshCredential: true
    });
    expect(JSON.stringify(summarizeArtifact(apiArtifact()))).not.toContain("secret");
  });

  it("rejects malformed and oversized artifacts", () => {
    expect(() => validateArtifact({ ...apiArtifact(), artifactVersion: 2 }, resolveLimits())).toThrow(
      AuthRuntimeError
    );
    expect(() =>
      validateArtifact(apiArtifact(), resolveLimits({ maxArtifactBytes: 10 }))
    ).toThrowError(/size limit/);
  });

  it("recognizes blocked network ranges", () => {
    expect(isPrivateAddress("127.0.0.1")).toBe(true);
    expect(isPrivateAddress("10.1.2.3")).toBe(true);
    expect(isPrivateAddress("192.168.1.2")).toBe(true);
    expect(isPrivateAddress("::1")).toBe(true);
    expect(isPrivateAddress("8.8.8.8")).toBe(false);
  });
});

describe("API runtime", () => {
  it("authenticates, validates with a bounded cache, refreshes, and revokes", async () => {
    let validations = 0;
    let revoked = false;
    const now = new Date("2026-07-14T00:00:00.000Z");
    const runtime = new UniAuthRuntime({ now: () => now }).registerProvider({
      id: "example",
      api: {
        async authenticate(credentials) {
          expect(credentials).toEqual({ apiKey: "credential" });
          return {
            accessToken: "access",
            refreshToken: "refresh",
            expiresAt: "2026-07-14T01:00:00.000Z",
            permissions: ["read"]
          };
        },
        async validate(artifact) {
          validations += 1;
          return {
            status: "valid",
            checkedAt: now.toISOString(),
            providerId: artifact.providerId
          };
        },
        async refresh() {
          return { accessToken: "rotated", refreshToken: "rotated-refresh" };
        },
        async revoke() {
          revoked = true;
        }
      }
    });

    const result = await runtime.authenticate({
      method: "api",
      providerId: "example",
      getCredentials: async () => ({ apiKey: "credential" })
    });
    expect(result.status).toBe("connected");
    if (result.status !== "connected") throw new Error("authentication failed");
    expect(result.summary).not.toHaveProperty("accessToken");
    await runtime.validate(result.artifact);
    await runtime.validate(result.artifact);
    expect(validations).toBe(1);
    const refreshed = await runtime.refresh(result.artifact);
    expect(refreshed.kind).toBe("api_token");
    if (refreshed.kind === "api_token") expect(refreshed.token.accessToken).toBe("rotated");
    await runtime.revoke(refreshed);
    expect(revoked).toBe(true);
  });

  it("returns sanitized failures instead of leaking provider exceptions", async () => {
    const runtime = new UniAuthRuntime().registerProvider({
      id: "failure",
      api: { authenticate: async () => { throw new Error("password=hunter2"); } }
    });
    const result = await runtime.authenticate({
      method: "api",
      providerId: "failure",
      getCredentials: async () => ({ password: "hunter2" })
    });
    expect(result).toMatchObject({
      status: "failed",
      error: { code: "INTERNAL_ERROR", retryable: false }
    });
    expect(JSON.stringify(result)).not.toContain("hunter2");
  });
});
