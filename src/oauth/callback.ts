import { createServer, type Server } from "node:http";
import { AuthRuntimeError } from "../errors";

export type OAuthCallbackResult = Readonly<{ code: string; state: string }>;

export type OAuthCallbackListener = Readonly<{
  redirectUri: string;
  wait(): Promise<OAuthCallbackResult>;
  close(): Promise<void>;
}>;

const successHtml = `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>Authentication complete</title><style>body{font:16px system-ui;padding:3rem;text-align:center}</style></head><body><h1>Authentication complete</h1><p>You can close this window and return to the application.</p></body></html>`;

export async function startOAuthCallback(
  requestedRedirectUri: string,
  timeoutMs: number,
  signal?: AbortSignal
): Promise<OAuthCallbackListener> {
  let redirect: URL;
  try {
    redirect = new URL(requestedRedirectUri);
  } catch {
    throw new AuthRuntimeError("INVALID_CONFIG", "OAuth redirect URI is invalid.");
  }
  const host = redirect.hostname.replace(/^\[|\]$/g, "");
  if (redirect.protocol !== "http:" || (host !== "127.0.0.1" && host !== "::1")) {
    throw new AuthRuntimeError(
      "INVALID_CONFIG",
      "Desktop OAuth redirect must use an explicit loopback IP address."
    );
  }
  if (signal?.aborted) throw new AuthRuntimeError("OPERATION_ABORTED", "OAuth operation was cancelled.");

  let settle: ((result: OAuthCallbackResult) => void) | undefined;
  let fail: ((error: unknown) => void) | undefined;
  let settled = false;
  const callbackPromise = new Promise<OAuthCallbackResult>((resolve, reject) => {
    settle = resolve;
    fail = reject;
  });

  const server: Server = createServer((request, response) => {
    const requestUrl = new URL(request.url ?? "/", `http://${request.headers.host ?? "127.0.0.1"}`);
    if (requestUrl.pathname !== redirect.pathname) {
      response.writeHead(404, { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" });
      response.end("Not found");
      return;
    }
    if (settled) {
      response.writeHead(409, { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" });
      response.end("Callback already received");
      return;
    }
    const error = requestUrl.searchParams.get("error");
    const code = requestUrl.searchParams.get("code");
    const state = requestUrl.searchParams.get("state");
    if (error || !code || !state || code.length > 4096 || state.length > 1024) {
      settled = true;
      response.writeHead(400, { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" });
      response.end("Authentication response was rejected");
      fail?.(new AuthRuntimeError("OAUTH_CALLBACK_FAILED", "OAuth provider returned an invalid callback."));
      return;
    }
    settled = true;
    response.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
      "Cache-Control": "no-store",
      Pragma: "no-cache"
    });
    response.end(successHtml);
    settle?.(Object.freeze({ code, state }));
  });

  await new Promise<void>((resolveListen, rejectListen) => {
    server.once("error", rejectListen);
    server.listen(Number(redirect.port || 0), host, () => {
      server.off("error", rejectListen);
      resolveListen();
    });
  }).catch((cause) => {
    throw new AuthRuntimeError("OAUTH_CALLBACK_FAILED", "OAuth callback listener could not start.", false, {
      cause
    });
  });

  const address = server.address();
  if (!address || typeof address === "string") {
    server.close();
    throw new AuthRuntimeError("OAUTH_CALLBACK_FAILED", "OAuth callback address is unavailable.");
  }
  redirect.port = String(address.port);

  const timeout = setTimeout(() => {
    if (settled) return;
    settled = true;
    fail?.(new AuthRuntimeError("LOGIN_TIMEOUT", "OAuth callback timed out.", true));
  }, timeoutMs);
  timeout.unref();

  const abort = (): void => {
    if (settled) return;
    settled = true;
    fail?.(new AuthRuntimeError("OPERATION_ABORTED", "OAuth operation was cancelled."));
  };
  signal?.addEventListener("abort", abort, { once: true });

  let closed = false;
  return Object.freeze({
    redirectUri: redirect.href,
    wait: () => callbackPromise,
    async close(): Promise<void> {
      if (closed) return;
      closed = true;
      clearTimeout(timeout);
      signal?.removeEventListener("abort", abort);
      await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
    }
  });
}

