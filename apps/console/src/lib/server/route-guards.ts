import "server-only";

import { randomUUID } from "node:crypto";
import { NextResponse, type NextRequest } from "next/server";
import type { SafeErrorCode, SafeErrorEnvelope } from "../types";
import type { UpstreamResult } from "../upstream-transport";
import {
  CONSOLE_ACTION_HEADER,
  inspectParsedJsonSafety,
  MAX_CONSOLE_REQUEST_BYTES,
  sanitizeRequestId,
  verifyMutatingRequestCsrf,
  type ValidationResult,
} from "../validation";
import { loadConsoleServerConfig, type ConsoleServerConfig } from "./config";

const SECURITY_HEADERS: readonly (readonly [string, string])[] = [
  ["X-Frame-Options", "DENY"],
  ["X-Content-Type-Options", "nosniff"],
  ["Referrer-Policy", "no-referrer"],
  ["Permissions-Policy", "camera=(), microphone=(), geolocation=()"],
  ["Cache-Control", "no-store"],
  [
    "Content-Security-Policy",
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
  ],
];

export function applyApiSecurityHeaders(
  res: NextResponse,
  requestId: string,
): NextResponse {
  for (const [key, value] of SECURITY_HEADERS) {
    res.headers.set(key, value);
  }
  res.headers.set("X-Request-Id", requestId);
  return res;
}

export function jsonErrorResponse(
  status: number,
  errorCode: SafeErrorCode,
  message: string,
  requestId: string,
  retryAfterSeconds?: string,
): NextResponse<SafeErrorEnvelope> {
  const res = NextResponse.json<SafeErrorEnvelope>(
    { errorCode, message, requestId },
    { status },
  );
  if (retryAfterSeconds !== undefined) {
    res.headers.set("Retry-After", retryAfterSeconds);
  }
  return applyApiSecurityHeaders(res, requestId) as NextResponse<SafeErrorEnvelope>;
}

export function upstreamToNextResponse(
  result: UpstreamResult,
  fallbackRequestId: string,
): NextResponse {
  if (result.ok) {
    const res = NextResponse.json(result.data, { status: result.status });
    return applyApiSecurityHeaders(res, result.requestId);
  }
  return jsonErrorResponse(
    result.status,
    result.error.errorCode,
    result.error.message,
    result.error.requestId || fallbackRequestId,
    result.retryAfterSeconds,
  );
}

export function getRequestId(req: NextRequest): string {
  return sanitizeRequestId(req.headers.get("x-request-id"), randomUUID());
}

export function requireConfig(
  requestId: string,
):
  | { readonly ok: true; readonly config: ConsoleServerConfig }
  | { readonly ok: false; readonly response: NextResponse<SafeErrorEnvelope> } {
  const loaded = loadConsoleServerConfig();
  if (!loaded.ok) {
    return {
      ok: false,
      response: jsonErrorResponse(
        503,
        "CONFIG_ERROR",
        "Console backend configuration is invalid or incomplete.",
        requestId,
      ),
    };
  }
  return { ok: true, config: loaded.config };
}

export function checkMutatingCsrf(
  req: NextRequest,
  config: ConsoleServerConfig,
): ValidationResult<true> {
  return verifyMutatingRequestCsrf({
    secFetchSite: req.headers.get("sec-fetch-site"),
    origin: req.headers.get("origin"),
    consoleAction: req.headers.get(CONSOLE_ACTION_HEADER),
    contentType: req.headers.get("content-type"),
    contentEncoding: req.headers.get("content-encoding"),
    allowedOrigins: config.allowedOrigins,
  });
}

/**
 * Reads a mutating POST request body strictly bounded to
 * `MAX_CONSOLE_REQUEST_BYTES` (16 KiB), rejects non-JSON/compressed bodies,
 * enforces CSRF checks (Sec-Fetch-Site, Origin, X-Console-Action: 1), decodes
 * UTF-8 fatally, parses JSON, and rejects prototype-pollution keys and
 * NUL/lone-surrogate code points.
 */
export async function guardAndParseMutatingRequest(
  req: NextRequest,
  config: ConsoleServerConfig,
): Promise<ValidationResult<unknown>> {
  const csrf = checkMutatingCsrf(req, config);
  if (!csrf.ok) {
    return csrf;
  }

  const contentLengthHeader = req.headers.get("content-length");
  if (contentLengthHeader !== null) {
    const trimmed = contentLengthHeader.trim();
    if (!/^(?:0|[1-9]\d*)$/.test(trimmed)) {
      return {
        ok: false,
        httpStatus: 400,
        errorCode: "INVALID_PAYLOAD",
        message: "Invalid Content-Length header.",
      };
    }
    if (Number(trimmed) > MAX_CONSOLE_REQUEST_BYTES) {
      return {
        ok: false,
        httpStatus: 413,
        errorCode: "PAYLOAD_TOO_LARGE",
        message: `Request body exceeds ${MAX_CONSOLE_REQUEST_BYTES} bytes.`,
      };
    }
  }

  if (req.body === null) {
    return {
      ok: false,
      httpStatus: 400,
      errorCode: "INVALID_PAYLOAD",
      message: "Request body is required.",
    };
  }

  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const step = await reader.read();
      if (step.done) {
        break;
      }
      totalBytes += step.value.byteLength;
      if (totalBytes > MAX_CONSOLE_REQUEST_BYTES) {
        await reader.cancel().catch(() => undefined);
        return {
          ok: false,
          httpStatus: 413,
          errorCode: "PAYLOAD_TOO_LARGE",
          message: `Request body exceeds ${MAX_CONSOLE_REQUEST_BYTES} bytes.`,
        };
      }
      chunks.push(step.value);
    }
  } catch {
    return {
      ok: false,
      httpStatus: 400,
      errorCode: "INVALID_PAYLOAD",
      message: "Failed to read request body.",
    };
  } finally {
    reader.releaseLock();
  }

  if (totalBytes === 0) {
    return {
      ok: false,
      httpStatus: 400,
      errorCode: "INVALID_PAYLOAD",
      message: "Request body must not be empty.",
    };
  }

  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(merged);
  } catch {
    return {
      ok: false,
      httpStatus: 400,
      errorCode: "INVALID_PAYLOAD",
      message: "Request body must be valid UTF-8.",
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return {
      ok: false,
      httpStatus: 400,
      errorCode: "INVALID_PAYLOAD",
      message: "Request body must be valid JSON.",
    };
  }

  return inspectParsedJsonSafety(parsed);
}
