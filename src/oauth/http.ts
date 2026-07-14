import { AuthRuntimeError } from "../errors";
import type { RuntimeLimits } from "../types";

export async function postForm(
  fetcher: typeof globalThis.fetch,
  url: URL,
  form: URLSearchParams,
  limits: RuntimeLimits,
  signal?: AbortSignal,
  errorCode: "OAUTH_TOKEN_EXCHANGE_FAILED" | "TOKEN_REFRESH_FAILED" | "TOKEN_REVOKE_FAILED" =
    "OAUTH_TOKEN_EXCHANGE_FAILED"
): Promise<Record<string, unknown>> {
  const timeout = AbortSignal.timeout(limits.networkTimeoutMs);
  const combined = signal ? AbortSignal.any([signal, timeout]) : timeout;
  let response: Response;
  try {
    response = await fetcher(url, {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: form,
      redirect: "error",
      signal: combined
    });
  } catch (cause) {
    if (signal?.aborted) throw new AuthRuntimeError("OPERATION_ABORTED", "OAuth operation was cancelled.");
    throw new AuthRuntimeError(errorCode, "OAuth provider request failed.", true, { cause });
  }
  const text = await response.text();
  if (Buffer.byteLength(text, "utf8") > 1024 * 1024) {
    throw new AuthRuntimeError(errorCode, "OAuth provider response exceeded the size limit.");
  }
  if (!response.ok) throw new AuthRuntimeError(errorCode, "OAuth provider rejected the request.", response.status >= 500);
  try {
    const parsed = JSON.parse(text) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("invalid response");
    return parsed as Record<string, unknown>;
  } catch (cause) {
    throw new AuthRuntimeError(errorCode, "OAuth provider returned an invalid response.", false, { cause });
  }
}

