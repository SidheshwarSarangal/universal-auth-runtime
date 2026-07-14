import { createServer, type Server } from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import { UniAuthRuntime } from "../src";

const servers: Server[] = [];

async function providerServer() {
  let tokenBody = "";
  let tokenCalls = 0;
  const server = createServer((request, response) => {
    if (request.url === "/token" && request.method === "POST") {
      tokenCalls += 1;
      request.setEncoding("utf8");
      request.on("data", (chunk) => { tokenBody += chunk; });
      request.on("end", () => {
        response.writeHead(200, { "Content-Type": "application/json" });
        response.end(JSON.stringify({
          access_token: "access-secret",
          refresh_token: "refresh-secret",
          token_type: "Bearer",
          expires_in: 3600,
          scope: "profile email"
        }));
      });
      return;
    }
    response.writeHead(404).end();
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("missing address");
  return {
    base: `http://127.0.0.1:${address.port}`,
    tokenBody: () => tokenBody,
    tokenCalls: () => tokenCalls
  };
}

afterEach(async () => {
  await Promise.all(servers.splice(0).map((server) => new Promise<void>((resolve) => server.close(() => resolve()))));
});

describe("OAuth authorization-code flow", () => {
  it("uses state and PKCE before returning a versioned artifact", async () => {
    const provider = await providerServer();
    const runtime = new UniAuthRuntime().registerProvider({
      id: "oauth-test",
      oauth: {
        authorizationUrl: `${provider.base}/authorize`,
        tokenUrl: `${provider.base}/token`,
        defaultScopes: ["profile", "email"],
        allowInsecureLoopbackForTesting: true
      }
    });
    const result = await runtime.authenticate({
      method: "oauth",
      providerId: "oauth-test",
      clientId: "desktop-client",
      redirectUri: "http://127.0.0.1:0/callback",
      openAuthorizationUrl: async (authorizationUrl) => {
        expect(authorizationUrl.searchParams.get("code_challenge_method")).toBe("S256");
        const callback = new URL(authorizationUrl.searchParams.get("redirect_uri") as string);
        callback.searchParams.set("code", "authorization-code");
        callback.searchParams.set("state", authorizationUrl.searchParams.get("state") as string);
        await fetch(callback);
      }
    });
    expect(result.status).toBe("connected");
    expect(provider.tokenCalls()).toBe(1);
    expect(provider.tokenBody()).toContain("code_verifier=");
    expect(provider.tokenBody()).not.toContain("access-secret");
    if (result.status === "connected") {
      expect(result.artifact).toMatchObject({ kind: "oauth", artifactVersion: 1 });
      expect(JSON.stringify(result.summary)).not.toContain("access-secret");
    }
  });

  it("rejects a callback with mismatched state before token exchange", async () => {
    const provider = await providerServer();
    const runtime = new UniAuthRuntime().registerProvider({
      id: "oauth-test",
      oauth: {
        authorizationUrl: `${provider.base}/authorize`,
        tokenUrl: `${provider.base}/token`,
        defaultScopes: ["profile"],
        allowInsecureLoopbackForTesting: true
      }
    });
    const result = await runtime.authenticate({
      method: "oauth",
      providerId: "oauth-test",
      clientId: "desktop-client",
      redirectUri: "http://127.0.0.1:0/callback",
      openAuthorizationUrl: async (authorizationUrl) => {
        const callback = new URL(authorizationUrl.searchParams.get("redirect_uri") as string);
        callback.searchParams.set("code", "authorization-code");
        callback.searchParams.set("state", "wrong-state");
        await fetch(callback);
      }
    });
    expect(result).toMatchObject({ status: "failed", error: { code: "OAUTH_STATE_MISMATCH" } });
    expect(provider.tokenCalls()).toBe(0);
  });
});

