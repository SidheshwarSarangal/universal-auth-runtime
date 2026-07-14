import { describe, expect, it } from "vitest";
import { UniAuthRuntime, type BrowserDriver } from "../src";

describe("controlled browser sessions", () => {
  it("captures only allowlisted storage and always closes the isolated runtime", async () => {
    let currentUrl = "about:blank";
    let closed = false;
    const context = {
      route: async () => undefined,
      storageState: async () => ({
        cookies: [
          { name: "session", value: "secret", domain: "accounts.example.com", path: "/" },
          { name: "foreign", value: "secret", domain: "evil.example", path: "/" }
        ],
        origins: [
          { origin: "https://accounts.example.com", localStorage: [{ name: "session", value: "secret" }] },
          { origin: "https://evil.example", localStorage: [{ name: "foreign", value: "secret" }] }
        ]
      })
    };
    const page = {
      goto: async (url: string) => { currentUrl = `${url}/done`; },
      url: () => currentUrl,
      on: () => undefined,
      mainFrame: () => ({}),
      locator: () => ({ isVisible: async () => false }),
      evaluate: async () => "test-agent"
    };
    const driver: BrowserDriver = {
      launch: async (options) => ({
        engine: options.engine,
        context: context as never,
        page: page as never,
        close: async () => { closed = true; }
      })
    };
    const runtime = new UniAuthRuntime({ browserDriver: driver }).registerProvider({
      id: "browser-test",
      browser: {
        loginUrl: "https://accounts.example.com/login",
        allowedOrigins: ["https://accounts.example.com"],
        successCheck: { type: "url_includes", value: "/done" }
      }
    });
    const result = await runtime.authenticate({ method: "browser", providerId: "browser-test" });
    expect(result.status).toBe("connected");
    expect(closed).toBe(true);
    if (result.status === "connected" && result.artifact.kind === "browser_session") {
      expect(result.artifact.storageState.cookies).toHaveLength(1);
      expect(result.artifact.storageState.origins).toHaveLength(1);
    }
  });
});

