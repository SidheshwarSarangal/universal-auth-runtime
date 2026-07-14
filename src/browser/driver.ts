import { AuthRuntimeError } from "../errors";
import type { BrowserDriver, BrowserRuntime } from "../types";

export class PlaywrightBrowserDriver implements BrowserDriver {
  async launch(options: Parameters<BrowserDriver["launch"]>[0]): Promise<BrowserRuntime> {
    try {
      const playwright = await import("playwright");
      const browserType = playwright[options.engine];
      const browser = await browserType.launch({
        headless: options.headless,
        timeout: options.timeoutMs,
        ...(options.engine === "chromium" ? { chromiumSandbox: true } : {})
      });
      try {
        const context = await browser.newContext({
          acceptDownloads: false,
          ...(options.storageState ? { storageState: options.storageState as never } : {})
        });
        context.setDefaultTimeout(options.timeoutMs);
        context.setDefaultNavigationTimeout(options.timeoutMs);
        const page = await context.newPage();
        let closed = false;
        return Object.freeze({
          engine: options.engine,
          context,
          page,
          async close(): Promise<void> {
            if (closed) return;
            closed = true;
            await context.close().catch(() => undefined);
            await browser.close().catch(() => undefined);
          }
        });
      } catch (error) {
        await browser.close().catch(() => undefined);
        throw error;
      }
    } catch (cause) {
      if (cause instanceof AuthRuntimeError) throw cause;
      throw new AuthRuntimeError("BROWSER_LAUNCH_FAILED", "The controlled browser could not be opened.", true, {
        cause
      });
    }
  }
}
