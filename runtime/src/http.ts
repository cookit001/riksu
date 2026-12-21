import { RiksuError } from "./errors.js";

/** Default maximum allowed HTTP response body size for MCP and LLM provider responses (10 MiB). */
export const MAX_HTTP_RESPONSE_BYTES = 10 * 1024 * 1024;

/** Maximum allowed HTTP response body size for error bodies and approval webhook responses (1 MiB). */
export const MAX_HTTP_ERROR_RESPONSE_BYTES = 1 * 1024 * 1024;

export interface RequestTimeoutHandle {
  controller: AbortController;
  cleanup: () => void;
}

/**
 * Creates an `AbortController` whose timeout remains active across both HTTP headers
 * and full response-body streaming until `cleanup()` is called in a `finally` block.
 * Optionally chains an external `AbortSignal`.
 */
export function createRequestTimeoutController(
  timeoutMs: number,
  externalSignal?: AbortSignal | null,
): RequestTimeoutHandle {
  const controller = new AbortController();
  const effectiveMs = Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : 30_000;

  let onExternalAbort: (() => void) | undefined;
  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort(externalSignal.reason);
    } else {
      onExternalAbort = () => {
        controller.abort(externalSignal.reason);
      };
      externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }
  }

  const timer = setTimeout(() => {
    const timeoutErr = new Error(`Request timed out after ${effectiveMs}ms`);
    timeoutErr.name = "TimeoutError";
    controller.abort(timeoutErr);
  }, effectiveMs);
  if (typeof (timer as { unref?: () => void }).unref === "function") {
    (timer as { unref: () => void }).unref();
  }

  const cleanup = (): void => {
    clearTimeout(timer);
    if (externalSignal && onExternalAbort) {
      externalSignal.removeEventListener("abort", onExternalAbort);
      onExternalAbort = undefined;
    }
  };

  return { controller, cleanup };
}

/**
 * Reads an HTTP response body as UTF-8 text while enforcing a strict upper bound on
 * cumulative decoded bytes:
 *  1. Fast-rejects any `Content-Length` header exceeding `maxBytes`.
 *  2. Streams via `res.body.getReader()`, counting cumulative bytes chunk-by-chunk
 *     (defeating chunked transfer streams and gzip/brotli decompression bombs).
 *  3. On overflow, cancels the reader, aborts `controller`, and throws
 *     `RiksuError("RESPONSE_TOO_LARGE", ...)`.
 */
export async function readBoundedResponseText(
  res: Response,
  maxBytes: number,
  controller?: AbortController,
): Promise<string> {
  const contentLengthHeader = res.headers.get("content-length")?.trim();
  if (contentLengthHeader && /^\d+$/.test(contentLengthHeader)) {
    const declaredLength = Number(contentLengthHeader);
    if (declaredLength > maxBytes) {
      const overflowErr = new RiksuError(
        "RESPONSE_TOO_LARGE",
        `HTTP response Content-Length (${declaredLength} bytes) exceeded maximum allowed size of ${maxBytes} bytes`,
      );
      try {
        await res.body?.cancel(overflowErr);
      } catch {
        // Ignore cancel failures while failing closed
      }
      controller?.abort(overflowErr);
      throw overflowErr;
    }
  }

  if (!res.body) {
    if (res instanceof Response) {
      return "";
    }
    const text = await (res as Response).text();
    const byteLength = Buffer.byteLength(text, "utf8");
    if (byteLength > maxBytes) {
      const overflowErr = new RiksuError(
        "RESPONSE_TOO_LARGE",
        `HTTP response body (${byteLength} bytes) exceeded maximum allowed size of ${maxBytes} bytes`,
      );
      controller?.abort(overflowErr);
      throw overflowErr;
    }
    return text;
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder("utf-8");
  const parts: string[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      if (controller?.signal.aborted) {
        throw controller.signal.reason ?? new Error("Request aborted");
      }
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (value && value.byteLength > 0) {
        if (totalBytes + value.byteLength > maxBytes) {
          const overflowErr = new RiksuError(
            "RESPONSE_TOO_LARGE",
            `HTTP response body exceeded maximum allowed size of ${maxBytes} bytes`,
          );
          try {
            await reader.cancel(overflowErr);
          } catch {
            // Ignore cancel failures while failing closed
          }
          controller?.abort(overflowErr);
          throw overflowErr;
        }
        totalBytes += value.byteLength;
        parts.push(decoder.decode(value, { stream: true }));
      }
    }
    parts.push(decoder.decode());
    return parts.join("");
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // Reader may already be closed/errored
    }
  }
}
