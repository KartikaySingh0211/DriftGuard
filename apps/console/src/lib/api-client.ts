/**
 * Browser-side fetch wrapper for `/api/**` BFF routes.
 * Sends `X-Console-Action: 1` on mutations, parses `SafeErrorEnvelope`,
 * respects `AbortSignal`, and extracts clamped `Retry-After` seconds on `429`.
 */

import { SAFE_ERROR_CODES, type SafeErrorCode } from "./types";
import {
  CONSOLE_ACTION_HEADER,
  CONSOLE_ACTION_VALUE,
  sanitizeRetryAfterHeader,
} from "./validation";

export interface ApiFailure {
  readonly ok: false;
  readonly status: number;
  readonly errorCode: SafeErrorCode;
  readonly message: string;
  readonly requestId: string | null;
  readonly retryAfterSeconds: number | null;
  readonly aborted: boolean;
}

export interface ApiSuccess<T> {
  readonly ok: true;
  readonly status: number;
  readonly data: T;
}

export type ApiResponse<T> = ApiSuccess<T> | ApiFailure;

const SAFE_ERROR_CODE_SET: ReadonlySet<string> = new Set(SAFE_ERROR_CODES);

function isSafeErrorCode(value: string): value is SafeErrorCode {
  return SAFE_ERROR_CODE_SET.has(value);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseErrorBody(
  body: unknown,
  status: number,
): { errorCode: SafeErrorCode; message: string; requestId: string | null } {
  if (isRecord(body)) {
    const code = body["errorCode"];
    const message = body["message"];
    const requestId = body["requestId"];
    if (
      typeof code === "string" &&
      isSafeErrorCode(code) &&
      typeof message === "string"
    ) {
      return {
        errorCode: code,
        message,
        requestId: typeof requestId === "string" ? requestId : null,
      };
    }
  }
  return {
    errorCode: status === 429 ? "RATE_LIMITED" : "INTERNAL_ERROR",
    message:
      status === 401
        ? "Authentication failed against the control plane."
        : status === 403
          ? "This console token lacks permission for the requested action."
          : status === 404
            ? "Requested resource was not found."
            : status === 429
              ? "Rate limit exceeded. Please wait before retrying."
              : "Request failed. Verify backend connectivity and try again.",
    requestId: null,
  };
}

export async function apiGet<T>(
  path: string,
  signal?: AbortSignal,
): Promise<ApiResponse<T>> {
  try {
    const res = await fetch(path, {
      method: "GET",
      headers: { Accept: "application/json" },
      cache: "no-store",
      credentials: "same-origin",
      signal: signal ?? null,
    });

    const retryHeader =
      res.status === 429
        ? sanitizeRetryAfterHeader(res.headers.get("retry-after"))
        : null;
    const retryAfterSeconds = retryHeader !== null ? Number(retryHeader) : null;

    let parsed: unknown = null;
    let parseFailed = false;
    try {
      parsed = await res.json();
    } catch {
      parsed = null;
      parseFailed = true;
    }

    if (!res.ok) {
      // /api/health returns 503 with { status: "degraded" }
      if (
        res.status === 503 &&
        path === "/api/health" &&
        !parseFailed &&
        isRecord(parsed) &&
        parsed["status"] === "degraded"
      ) {
        return { ok: true, status: 503, data: parsed as T };
      }
      const err = parseErrorBody(parsed, res.status);
      return {
        ok: false,
        status: res.status,
        errorCode: err.errorCode,
        message: err.message,
        requestId: err.requestId,
        retryAfterSeconds,
        aborted: false,
      };
    }

    if (parseFailed) {
      return {
        ok: false,
        status: res.status,
        errorCode: "UPSTREAM_ERROR",
        message: "Received malformed JSON from console backend.",
        requestId: null,
        retryAfterSeconds: null,
        aborted: false,
      };
    }

    return { ok: true, status: res.status, data: parsed as T };
  } catch (err: unknown) {
    const isAbort =
      err instanceof DOMException && err.name === "AbortError";
    return {
      ok: false,
      status: 0,
      errorCode: "UPSTREAM_ERROR",
      message: isAbort
        ? "Request cancelled."
        : "Unable to reach the console backend.",
      requestId: null,
      retryAfterSeconds: null,
      aborted: isAbort,
    };
  }
}

export async function apiPost<T>(
  path: string,
  body: unknown,
  signal?: AbortSignal,
): Promise<ApiResponse<T>> {
  try {
    const res = await fetch(path, {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        [CONSOLE_ACTION_HEADER]: CONSOLE_ACTION_VALUE,
      },
      body: JSON.stringify(body),
      cache: "no-store",
      credentials: "same-origin",
      signal: signal ?? null,
    });

    const retryHeader =
      res.status === 429
        ? sanitizeRetryAfterHeader(res.headers.get("retry-after"))
        : null;
    const retryAfterSeconds = retryHeader !== null ? Number(retryHeader) : null;

    let parsed: unknown = null;
    let parseFailed = false;
    try {
      parsed = await res.json();
    } catch {
      parsed = null;
      parseFailed = true;
    }

    if (!res.ok) {
      const err = parseErrorBody(parsed, res.status);
      return {
        ok: false,
        status: res.status,
        errorCode: err.errorCode,
        message: err.message,
        requestId: err.requestId,
        retryAfterSeconds,
        aborted: false,
      };
    }

    if (parseFailed) {
      return {
        ok: false,
        status: res.status,
        errorCode: "UPSTREAM_ERROR",
        message: "Received malformed JSON from console backend.",
        requestId: null,
        retryAfterSeconds: null,
        aborted: false,
      };
    }

    return { ok: true, status: res.status, data: parsed as T };
  } catch (err: unknown) {
    const isAbort =
      err instanceof DOMException && err.name === "AbortError";
    return {
      ok: false,
      status: 0,
      errorCode: "UPSTREAM_ERROR",
      message: isAbort
        ? "Request cancelled."
        : "Unable to reach the console backend.",
      requestId: null,
      retryAfterSeconds: null,
      aborted: isAbort,
    };
  }
}

export function formatTimestamp(iso: string | null | undefined): string {
  if (!iso) return "—";
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return iso;
  return new Date(ms).toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

export function formatPercent(
  ratio: number | string | null | undefined,
  decimals = 2,
): string {
  if (ratio === null || ratio === undefined) return "—";
  const num = typeof ratio === "string" ? Number(ratio) : ratio;
  if (!Number.isFinite(num)) return "—";
  return `${(num * 100).toFixed(decimals)}%`;
}

export function safeJsonPretty(value: unknown): string {
  if (value === null || value === undefined) return "null";
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return "[Unserializable JSON]";
  }
}
