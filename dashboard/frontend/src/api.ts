export type ApiErrorKind = "http" | "network" | "timeout" | "aborted" | "schema";

export class ApiRequestError extends Error {
  constructor(public readonly kind: ApiErrorKind, detail: string,
    public readonly status?: number, public readonly code?: string) {
    super(detail);
    this.name = "ApiRequestError";
  }
}


export async function requestJson<T>(
  url: string, { readNotFoundCode = false, ...options }: RequestInit & { readNotFoundCode?: boolean } = {},
  timeoutMs = 20000,
): Promise<T> {
  const controller = new AbortController();
  let timedOut = false;
  const externalAbort = () => controller.abort();
  if (options?.signal?.aborted) controller.abort();
  options?.signal?.addEventListener("abort", externalAbort, { once: true });
  const timer = setTimeout(() => { timedOut = true; controller.abort(); }, timeoutMs);
  try {
    const response = await fetch(url, {
      method: "GET", credentials: "include", headers: { Accept: "application/json" }, ...options,
      signal: controller.signal,
    });
    if (!response.ok) {
      let code: string | undefined;
      if (readNotFoundCode && response.status === 404 && response.headers.get("content-type")?.includes("application/json")) {
        const body: { error?: { code?: unknown } } | null = await response.json().catch(() => null);
        if (typeof body?.error?.code === "string") code = body.error.code;
      }
      throw new ApiRequestError("http", "Local API returned HTTP " + response.status, response.status, code);
    }
    let value: unknown;
    try { value = await response.json(); }
    catch { throw new ApiRequestError("schema", "Local API returned invalid JSON"); }
    return value as T;
  } catch (error) {
    if (error instanceof ApiRequestError) throw error;
    if (timedOut) throw new ApiRequestError("timeout", "Local API request timed out");
    if (controller.signal.aborted) throw new ApiRequestError("aborted", "Local API request was cancelled");
    throw new ApiRequestError("network", "Local API is unreachable");
  } finally {
    clearTimeout(timer);
    options?.signal?.removeEventListener("abort", externalAbort);
  }
}
