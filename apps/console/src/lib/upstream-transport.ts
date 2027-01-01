/**
 * Hardened direct HTTP/HTTPS upstream transport client targeting the DriftGuard
 * control plane.
 *
 * Security invariants:
 *   - Uses direct `node:http` / `node:https` with `agent: false` so ambient
 *     `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` env vars are ignored.
 *   - Zero redirects (`3xx` -> safe `502 UPSTREAM_ERROR`).
 *   - Zero retries on writes (and zero hidden retries on reads).
 *   - Hard bounded timeout with `AbortController` + `req.destroy()`.
 *   - Strict allowlist outbound headers ONLY (`Authorization`, `Accept`,
 *     `Content-Type` on POST, sanitized `X-Request-Id`).
 *   - Bounded response stream reads (`1 MiB` standard, `16 MiB` for `/traces`);
 *     requires `res.complete === true && !truncated`.
 *   - Upstream error responses are passed through ONLY if they conform to the
 *     strict `SafeErrorEnvelope` contract; all other failures map to generic
 *     safe envelopes without echoing upstream bodies, hostnames, ports, stacks,
 *     or credentials.
 */

import { randomUUID } from "node:crypto";
import http from "node:http";
import https from "node:https";
import type { SafeErrorEnvelope } from "./types";
import {
  buildUpstreamUrl,
  inspectParsedJsonSafety,
  MAX_STANDARD_RESPONSE_BYTES,
  parseUpstreamErrorEnvelope,
  sanitizeRequestId,
  sanitizeRetryAfterHeader,
} from "./validation";

export interface UpstreamRequestOptions {
  readonly method: "GET" | "POST";
  readonly origin: string;
  readonly token: string;
  readonly encodedPath: string;
  readonly query?: URLSearchParams | undefined;
  readonly body?: unknown;
  readonly timeoutMs: number;
  readonly maxResponseBytes?: number | undefined;
  readonly requestId?: string | null | undefined;
  readonly requireAuth?: boolean | undefined;
}

export type UpstreamResult =
  | {
      readonly ok: true;
      readonly status: number;
      readonly data: unknown;
      readonly requestId: string;
    }
  | {
      readonly ok: false;
      readonly status: number;
      readonly error: SafeErrorEnvelope;
      readonly retryAfterSeconds?: string | undefined;
    };

function safeError(
  status: number,
  errorCode: SafeErrorEnvelope["errorCode"],
  message: string,
  requestId: string,
  retryAfterSeconds?: string,
): UpstreamResult {
  return {
    ok: false,
    status,
    error: { errorCode, message, requestId },
    ...(retryAfterSeconds !== undefined ? { retryAfterSeconds } : {}),
  };
}

function decodeUtf8Strict(buffer: Buffer): string | null {
  try {
    const decoder = new TextDecoder("utf-8", { fatal: true });
    return decoder.decode(buffer);
  } catch {
    return null;
  }
}

export async function performUpstreamRequest(
  options: UpstreamRequestOptions,
): Promise<UpstreamResult> {
  const requestId = sanitizeRequestId(options.requestId, randomUUID());
  const urlResult = buildUpstreamUrl(
    options.origin,
    options.encodedPath,
    options.query,
  );
  if (!urlResult.ok) {
    return safeError(400, urlResult.errorCode, urlResult.message, requestId);
  }
  const targetUrl = urlResult.value;
  const transport = targetUrl.protocol === "https:" ? https : http;
  const maxBytes = options.maxResponseBytes ?? MAX_STANDARD_RESPONSE_BYTES;
  const requireAuth = options.requireAuth !== false;

  let bodyBuffer: Buffer | undefined;
  if (options.method === "POST") {
    try {
      bodyBuffer = Buffer.from(JSON.stringify(options.body ?? {}), "utf8");
    } catch {
      return safeError(
        400,
        "INVALID_PAYLOAD",
        "Request body could not be serialized.",
        requestId,
      );
    }
  }

  // Strict allowlist outbound headers ONLY.
  const headers: Record<string, string> = {
    Accept: "application/json",
    "X-Request-Id": requestId,
    Connection: "close",
  };
  if (requireAuth) {
    headers["Authorization"] = `Bearer ${options.token}`;
  }
  if (options.method === "POST" && bodyBuffer !== undefined) {
    headers["Content-Type"] = "application/json";
    headers["Content-Length"] = String(bodyBuffer.byteLength);
  }

  return new Promise<UpstreamResult>((resolve) => {
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let req: http.ClientRequest | undefined;
    const controller = new AbortController();

    const finish = (result: UpstreamResult): void => {
      if (settled) {
        return;
      }
      settled = true;
      if (timer !== undefined) {
        clearTimeout(timer);
        timer = undefined;
      }
      resolve(result);
    };

    timer = setTimeout(() => {
      controller.abort();
      if (req !== undefined && !req.destroyed) {
        req.destroy();
      }
      finish(
        safeError(
          504,
          "UPSTREAM_TIMEOUT",
          "Control-plane request timed out.",
          requestId,
        ),
      );
    }, options.timeoutMs);
    timer.unref();

    try {
      req = transport.request(
        targetUrl,
        {
          method: options.method,
          headers,
          signal: controller.signal,
          agent: false,
        },
        (res) => {
          const statusCode = res.statusCode ?? 0;

          // Reject all redirects strictly.
          if (statusCode >= 300 && statusCode < 400) {
            res.resume();
            if (!res.destroyed) {
              res.destroy();
            }
            finish(
              safeError(
                502,
                "UPSTREAM_ERROR",
                "Control plane returned an unexpected redirect.",
                requestId,
              ),
            );
            return;
          }

          const retryAfter =
            statusCode === 429
              ? sanitizeRetryAfterHeader(res.headers["retry-after"])
              : null;

          const chunks: Buffer[] = [];
          let totalBytes = 0;
          let truncated = false;

          res.on("data", (chunk: Buffer | string) => {
            const buf =
              typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
            totalBytes += buf.byteLength;
            if (totalBytes > maxBytes) {
              truncated = true;
              chunks.length = 0;
              if (!res.destroyed) {
                res.destroy();
              }
              return;
            }
            chunks.push(buf);
          });

          const onComplete = (): void => {
            if (truncated) {
              finish(
                safeError(
                  502,
                  "UPSTREAM_ERROR",
                  "Control-plane response exceeded size limit.",
                  requestId,
                ),
              );
              return;
            }
            if (res.complete !== true) {
              finish(
                safeError(
                  502,
                  "UPSTREAM_ERROR",
                  "Control-plane response terminated prematurely.",
                  requestId,
                ),
              );
              return;
            }

            const rawBuffer = Buffer.concat(chunks);
            const text = decodeUtf8Strict(rawBuffer);
            if (text === null || text.length === 0) {
              finish(
                safeError(
                  502,
                  "UPSTREAM_ERROR",
                  "Control-plane returned an invalid response payload.",
                  requestId,
                ),
              );
              return;
            }

            let parsed: unknown;
            try {
              parsed = JSON.parse(text);
            } catch {
              finish(
                safeError(
                  502,
                  "UPSTREAM_ERROR",
                  "Control-plane returned malformed JSON.",
                  requestId,
                ),
              );
              return;
            }

            const safety = inspectParsedJsonSafety(parsed);
            if (!safety.ok) {
              finish(
                safeError(
                  502,
                  "UPSTREAM_ERROR",
                  "Control-plane response failed safety validation.",
                  requestId,
                ),
              );
              return;
            }

            if (statusCode >= 200 && statusCode < 300) {
              finish({
                ok: true,
                status: statusCode,
                data: parsed,
                requestId,
              });
              return;
            }

            // Pass through upstream error ONLY if conforming to SafeErrorEnvelope.
            const envelope = parseUpstreamErrorEnvelope(parsed, requestId);
            if (envelope !== null && statusCode >= 400 && statusCode < 600) {
              finish(
                safeError(
                  statusCode,
                  envelope.errorCode,
                  envelope.message,
                  envelope.requestId,
                  retryAfter ?? undefined,
                ),
              );
              return;
            }

            // Preserve healthz 503 degraded shape strictly on GET /v1/healthz.
            if (
              statusCode === 503 &&
              options.encodedPath === "/v1/healthz" &&
              typeof parsed === "object" &&
              parsed !== null &&
              (parsed as { status?: unknown }).status === "degraded"
            ) {
              finish({
                ok: true,
                status: 503,
                data: { status: "degraded" },
                requestId,
              });
              return;
            }

            if (statusCode === 429) {
              finish(
                safeError(
                  429,
                  "RATE_LIMITED",
                  "Control-plane rate limit exceeded. Please retry later.",
                  requestId,
                  retryAfter ?? undefined,
                ),
              );
              return;
            }

            finish(
              safeError(
                502,
                "UPSTREAM_ERROR",
                "Control-plane request failed.",
                requestId,
              ),
            );
          };

          res.once("end", onComplete);
          res.once("close", onComplete);
          res.once("error", () => {
            finish(
              safeError(
                502,
                "UPSTREAM_ERROR",
                "Control-plane connection failed.",
                requestId,
              ),
            );
          });
        },
      );

      req.once("error", () => {
        finish(
          safeError(
            502,
            "UPSTREAM_ERROR",
            "Control-plane request could not be completed.",
            requestId,
          ),
        );
      });

      if (bodyBuffer !== undefined) {
        req.end(bodyBuffer);
      } else {
        req.end();
      }
    } catch {
      if (req !== undefined && !req.destroyed) {
        req.destroy();
      }
      finish(
        safeError(
          502,
          "UPSTREAM_ERROR",
          "Control-plane request failed to initialize.",
          requestId,
        ),
      );
    }
  });
}
