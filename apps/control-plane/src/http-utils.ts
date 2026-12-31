/**
 * Low-level HTTP parsing, bounding, UTF-8 decoding, and PostgreSQL safety helpers.
 *
 * Security invariants:
 *   - Uses `req.rawHeaders` preserving duplicate headers (never collapsed `req.headers`).
 *   - Rejects prototype-pollution header/query keys (`__proto__`, `constructor`, `prototype`).
 *   - Enforces single `Content-Type: application/json`, rejects non-`identity` / duplicate
 *     `Content-Encoding`, rejects conflicting `Transfer-Encoding` + `Content-Length` and
 *     duplicate `Content-Length` headers prior to reading body bytes.
 *   - Streams raw body bytes with a hard byte cap, discarding chunks and stopping reads
 *     immediately on overflow (`413 PAYLOAD_TOO_LARGE`).
 *   - Decodes UTF-8 fatally (`TextDecoder("utf-8", { fatal: true })`).
 *   - Rejects `\u0000` and lone UTF-16 surrogates prior to PostgreSQL `jsonb`/text writes.
 */

import { randomUUID } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import {
  CONTROL_CHAR_PATTERN,
  MAX_INGEST_PAYLOAD_BYTES,
  MAX_REDACTION_DEPTH,
  MAX_SAFETY_SCAN_NODES,
  PROTOTYPE_POLLUTION_KEYS,
  TRACE_KEY_PATTERN,
  UUID_PATTERN,
  validateContentTypeAndSize,
  type HeaderMap,
} from "@driftguard/contracts";
import { ControlPlaneHttpError } from "./errors.js";

export type RawHeaderMap = Record<string, string[]>;

export const REQUEST_ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;
export const DEFAULT_PAGINATION_LIMIT = 25 as const;
export const MAX_PAGINATION_LIMIT = 100 as const;
export const MAX_PAGINATION_OFFSET = 100_000 as const;

const DIGITS_ONLY_PATTERN = /^\d+$/;
const SAFE_IP_PATTERN = /^[0-9a-fA-F:.]{2,64}$/;
const MAX_SCAN_DEPTH = MAX_REDACTION_DEPTH + 4;
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

/**
 * Parse Node's `req.rawHeaders` into a null-prototype map preserving duplicate
 * occurrences as `string[]`. Rejects malformed odd-length arrays, prototype-pollution
 * header names, and ASCII control characters.
 */
export function buildRawHeaderMap(rawHeaders: readonly string[]): RawHeaderMap {
  if (!Array.isArray(rawHeaders) || rawHeaders.length % 2 !== 0) {
    throw new ControlPlaneHttpError(
      400,
      "INVALID_PAYLOAD",
      "Malformed HTTP header list.",
    );
  }

  const map = Object.create(null) as RawHeaderMap;
  for (let i = 0; i < rawHeaders.length; i += 2) {
    const rawName = rawHeaders[i];
    const rawValue = rawHeaders[i + 1];
    if (typeof rawName !== "string" || typeof rawValue !== "string") {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        "Malformed HTTP header entry.",
      );
    }
    const lowerName = rawName.toLowerCase();
    if (lowerName.length === 0 || CONTROL_CHAR_PATTERN.test(lowerName)) {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        "Invalid HTTP header name.",
      );
    }
    if (PROTOTYPE_POLLUTION_KEYS.has(lowerName)) {
      throw new ControlPlaneHttpError(
        400,
        "PROTOTYPE_POLLUTION_REJECTED",
        "Forbidden header name rejected.",
      );
    }
    if (CONTROL_CHAR_PATTERN.test(rawValue)) {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        "HTTP header contains forbidden control characters.",
      );
    }

    const existing = map[lowerName];
    if (existing !== undefined) {
      existing.push(rawValue);
    } else {
      map[lowerName] = [rawValue];
    }
  }

  return map;
}

/**
 * Convert a `RawHeaderMap` (`string[]` values) to `@driftguard/contracts` `HeaderMap`
 * while preserving duplicates as arrays so `parseAuthMode` detects ambiguity.
 */
export function toContractHeaderMap(rawHeaderMap: RawHeaderMap): HeaderMap {
  const out = Object.create(null) as HeaderMap;
  for (const key of Object.keys(rawHeaderMap)) {
    const values = rawHeaderMap[key];
    if (values === undefined || values.length === 0) {
      continue;
    }
    out[key] = values.length === 1 ? values[0] : [...values];
  }
  return out;
}

/**
 * Validate `Content-Type`, `Content-Encoding`, `Content-Length`, and `Transfer-Encoding`
 * before reading any request body bytes.
 */
export function validatePreParseHeaders(
  rawHeaderMap: RawHeaderMap,
  requestId: string,
  maxBytes: number = MAX_INGEST_PAYLOAD_BYTES,
): void {
  const contentTypeValues = rawHeaderMap["content-type"];
  if (contentTypeValues === undefined || contentTypeValues.length !== 1) {
    throw new ControlPlaneHttpError(
      415,
      "UNSUPPORTED_MEDIA_TYPE",
      "A single Content-Type: application/json header is required.",
    );
  }
  const ctCheck = validateContentTypeAndSize(contentTypeValues[0], 0, requestId);
  if (!ctCheck.ok) {
    throw new ControlPlaneHttpError(
      ctCheck.httpStatus,
      ctCheck.error.errorCode,
      ctCheck.error.message,
    );
  }

  const contentEncodingValues = rawHeaderMap["content-encoding"];
  if (contentEncodingValues !== undefined) {
    if (contentEncodingValues.length !== 1) {
      throw new ControlPlaneHttpError(
        415,
        "UNSUPPORTED_MEDIA_TYPE",
        "Duplicate Content-Encoding headers are not supported.",
      );
    }
    const encoding = contentEncodingValues[0]?.trim().toLowerCase();
    if (encoding !== "identity") {
      throw new ControlPlaneHttpError(
        415,
        "UNSUPPORTED_MEDIA_TYPE",
        "Only identity Content-Encoding is supported.",
      );
    }
  }

  const contentLengthValues = rawHeaderMap["content-length"];
  const transferEncodingValues = rawHeaderMap["transfer-encoding"];

  if (contentLengthValues !== undefined && transferEncodingValues !== undefined) {
    throw new ControlPlaneHttpError(
      400,
      "INVALID_PAYLOAD",
      "Conflicting Content-Length and Transfer-Encoding headers are not allowed.",
    );
  }

  if (contentLengthValues !== undefined) {
    if (contentLengthValues.length !== 1) {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        "Duplicate Content-Length headers are not allowed.",
      );
    }
    const lengthStr = contentLengthValues[0]?.trim() ?? "";
    if (!DIGITS_ONLY_PATTERN.test(lengthStr)) {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        "Invalid Content-Length header value.",
      );
    }
    const parsedLength = Number(lengthStr);
    if (!Number.isSafeInteger(parsedLength) || parsedLength < 0) {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        "Invalid Content-Length header value.",
      );
    }
    if (parsedLength > maxBytes) {
      throw new ControlPlaneHttpError(
        413,
        "PAYLOAD_TOO_LARGE",
        `Payload exceeds maximum allowed size of ${maxBytes} bytes.`,
      );
    }
  }

  if (transferEncodingValues !== undefined) {
    if (transferEncodingValues.length !== 1) {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        "Duplicate Transfer-Encoding headers are not allowed.",
      );
    }
    const te = transferEncodingValues[0]?.trim().toLowerCase();
    if (te !== "chunked" && te !== "identity") {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        "Unsupported Transfer-Encoding value.",
      );
    }
  }
}

/**
 * Stream-read the exact raw request body up to `maxBytes`.
 * On overflow, stops buffering immediately, frees collected chunks, marks `Connection: close`
 * on `res` (when provided), destroys the request stream cleanly once the 413 response
 * finishes (or immediately if no `res` is supplied), and rejects with `413 PAYLOAD_TOO_LARGE`.
 */
export function readRawBodyBounded(
  req: IncomingMessage,
  maxBytes: number = MAX_INGEST_PAYLOAD_BYTES,
  res?: ServerResponse,
): Promise<Buffer> {
  return new Promise<Buffer>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    const cleanup = (): void => {
      req.removeListener("data", onData);
      req.removeListener("end", onEnd);
      req.removeListener("error", onError);
      req.removeListener("aborted", onAborted);
    };

    const fail = (err: ControlPlaneHttpError): void => {
      if (settled) {
        return;
      }
      settled = true;
      chunks.length = 0;
      cleanup();
      reject(err);
    };

    const onData = (chunk: Buffer | string): void => {
      if (settled) {
        return;
      }
      const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
      totalBytes += buf.byteLength;
      if (totalBytes > maxBytes) {
        req.pause();
        if (res !== undefined) {
          if (!res.headersSent) {
            res.setHeader("Connection", "close");
          }
          const sock = req.socket;
          let graceTimer: ReturnType<typeof setTimeout> | undefined;
          const clearGraceTimer = (): void => {
            if (graceTimer !== undefined) {
              clearTimeout(graceTimer);
              graceTimer = undefined;
            }
          };
          // Clear timer only when the underlying TCP socket closes (NOT on
          // `res` stream "close", which fires immediately after res.end() on Node 24).
          sock?.once("close", clearGraceTimer);
          const onFinish = (): void => {
            // Half-close with TCP FIN after flushing the 413 response so clients
            // read the JSON envelope instead of seeing TCP RST / ECONNRESET.
            res.socket?.end();
            if (sock === null || !sock.destroyed) {
              graceTimer = setTimeout(() => {
                if (sock !== null && !sock.destroyed) {
                  sock.destroy();
                }
                if (!req.destroyed) {
                  req.destroy();
                }
              }, 500);
              graceTimer.unref();
            }
          };
          res.once("finish", onFinish);
        } else if (!req.destroyed) {
          req.destroy();
        }
        fail(
          new ControlPlaneHttpError(
            413,
            "PAYLOAD_TOO_LARGE",
            `Payload exceeds maximum allowed size of ${maxBytes} bytes.`,
          ),
        );
        return;
      }
      chunks.push(buf);
    };

    const onEnd = (): void => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      resolve(chunks.length === 0 ? Buffer.alloc(0) : Buffer.concat(chunks, totalBytes));
    };

    const onError = (): void => {
      fail(
        new ControlPlaneHttpError(
          400,
          "INVALID_PAYLOAD",
          "Failed while reading request body stream.",
        ),
      );
    };

    const onAborted = (): void => {
      fail(
        new ControlPlaneHttpError(
          400,
          "INVALID_PAYLOAD",
          "Request body stream was aborted before completion.",
        ),
      );
    };

    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
    req.on("aborted", onAborted);
  });
}

export function decodeUtf8Strict(buffer: Buffer): string {
  try {
    return UTF8_DECODER.decode(buffer);
  } catch {
    throw new ControlPlaneHttpError(
      400,
      "INVALID_PAYLOAD",
      "Request body must be valid UTF-8.",
    );
  }
}

export function parseJsonStrict(text: string): unknown {
  if (text.length === 0) {
    throw new ControlPlaneHttpError(
      400,
      "INVALID_PAYLOAD",
      "Request body must not be empty.",
    );
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new ControlPlaneHttpError(
      400,
      "INVALID_PAYLOAD",
      "Request body must be valid JSON.",
    );
  }
}

export function extractRequestId(rawHeaderMap: RawHeaderMap): string {
  const values = rawHeaderMap["x-request-id"];
  if (values !== undefined && values.length === 1) {
    const candidate = values[0]?.trim();
    if (candidate !== undefined && REQUEST_ID_PATTERN.test(candidate)) {
      return candidate;
    }
  }
  return randomUUID();
}

function assertCleanString(text: string): void {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code === 0) {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        "Payload must not contain NUL bytes.",
      );
    }
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < text.length ? text.charCodeAt(i + 1) : -1;
      if (next < 0xdc00 || next > 0xdfff) {
        throw new ControlPlaneHttpError(
          400,
          "INVALID_PAYLOAD",
          "Payload must not contain lone UTF-16 surrogates.",
        );
      }
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        "Payload must not contain lone UTF-16 surrogates.",
      );
    }
  }
}

/**
 * Iterative bounded check rejecting NUL bytes (`\u0000`) and lone UTF-16 surrogates
 * in all keys and string values before PostgreSQL `jsonb`/text persistence.
 */
export function rejectNullBytesAndLoneSurrogates(root: unknown): void {
  interface StackEntry {
    value: unknown;
    depth: number;
  }

  const seen = new WeakSet<object>();
  const stack: StackEntry[] = [{ value: root, depth: 0 }];
  let visited = 0;

  while (stack.length > 0) {
    const entry = stack.pop();
    if (entry === undefined) {
      break;
    }
    visited += 1;
    if (visited > MAX_SAFETY_SCAN_NODES) {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        "Payload exceeds maximum structural node limit.",
      );
    }

    const { value, depth } = entry;
    if (typeof value === "string") {
      assertCleanString(value);
      continue;
    }
    if (typeof value !== "object" || value === null) {
      continue;
    }
    if (seen.has(value)) {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        "Payload must not contain circular references.",
      );
    }
    if (depth > MAX_SCAN_DEPTH) {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        "Payload exceeds maximum nesting depth.",
      );
    }
    seen.add(value);

    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i += 1) {
        stack.push({ value: value[i], depth: depth + 1 });
      }
      continue;
    }

    const record = value as Record<string, unknown>;
    for (const key of Object.keys(record)) {
      assertCleanString(key);
      stack.push({ value: record[key], depth: depth + 1 });
    }
  }
}

/**
 * Extract raw query parameter pairs strictly without `qs` nesting or prototype pollution.
 */
export function parseRawQueryPairs(rawUrl: string | undefined): Array<[string, string]> {
  if (rawUrl === undefined) {
    return [];
  }
  const qIdx = rawUrl.indexOf("?");
  if (qIdx === -1) {
    return [];
  }
  const hashIdx = rawUrl.indexOf("#", qIdx + 1);
  const queryText = hashIdx === -1 ? rawUrl.slice(qIdx + 1) : rawUrl.slice(qIdx + 1, hashIdx);
  if (queryText.length === 0) {
    return [];
  }

  const pairs: Array<[string, string]> = [];
  const rawParts = queryText.split("&");
  for (let i = 0; i < rawParts.length; i += 1) {
    const part = rawParts[i];
    if (part === undefined || part.length === 0) {
      continue;
    }
    const eqIdx = part.indexOf("=");
    const rawKey = eqIdx === -1 ? part : part.slice(0, eqIdx);
    const rawVal = eqIdx === -1 ? "" : part.slice(eqIdx + 1);
    let key: string;
    let value: string;
    try {
      key = decodeURIComponent(rawKey.replace(/\+/g, " "));
      value = decodeURIComponent(rawVal.replace(/\+/g, " "));
    } catch {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        "Query string contains invalid percent-encoding.",
      );
    }
    pairs.push([key, value]);
  }
  return pairs;
}

/**
 * Parse query string against an explicit allowlist, rejecting unknown keys,
 * duplicate keys, array/object bracket syntax, prototype-pollution keys, and control chars.
 */
export function parseAllowlistedQueryParams(
  rawUrl: string | undefined,
  allowedKeys: ReadonlySet<string>,
): Record<string, string> {
  const result = Object.create(null) as Record<string, string>;
  const pairs = parseRawQueryPairs(rawUrl);

  for (let i = 0; i < pairs.length; i += 1) {
    const pair = pairs[i];
    if (pair === undefined) {
      continue;
    }
    const [key, value] = pair;
    if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
      throw new ControlPlaneHttpError(
        400,
        "PROTOTYPE_POLLUTION_REJECTED",
        "Forbidden query parameter key rejected.",
      );
    }
    if (
      key.includes("[") ||
      key.includes("]") ||
      !allowedKeys.has(key)
    ) {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        "Unsupported query parameter.",
      );
    }
    if (Object.prototype.hasOwnProperty.call(result, key)) {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        "Duplicate query parameters are not allowed.",
      );
    }
    if (CONTROL_CHAR_PATTERN.test(value)) {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        "Query parameter contains forbidden control characters.",
      );
    }
    assertCleanString(value);
    result[key] = value;
  }

  return result;
}

export interface PaginationParams {
  readonly limit: number;
  readonly offset: number;
}

export function parsePagination(query: Record<string, string>): PaginationParams {
  let limit: number = DEFAULT_PAGINATION_LIMIT;
  const rawLimit = query["limit"];
  if (rawLimit !== undefined) {
    if (!DIGITS_ONLY_PATTERN.test(rawLimit)) {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        `limit must be an integer between 1 and ${MAX_PAGINATION_LIMIT}.`,
      );
    }
    const parsedLimit = Number(rawLimit);
    if (
      !Number.isSafeInteger(parsedLimit) ||
      parsedLimit < 1 ||
      parsedLimit > MAX_PAGINATION_LIMIT
    ) {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        `limit must be an integer between 1 and ${MAX_PAGINATION_LIMIT}.`,
      );
    }
    limit = parsedLimit;
  }

  let offset = 0;
  const rawOffset = query["offset"];
  if (rawOffset !== undefined) {
    if (!DIGITS_ONLY_PATTERN.test(rawOffset)) {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        `offset must be an integer between 0 and ${MAX_PAGINATION_OFFSET}.`,
      );
    }
    const parsedOffset = Number(rawOffset);
    if (
      !Number.isSafeInteger(parsedOffset) ||
      parsedOffset < 0 ||
      parsedOffset > MAX_PAGINATION_OFFSET
    ) {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        `offset must be an integer between 0 and ${MAX_PAGINATION_OFFSET}.`,
      );
    }
    offset = parsedOffset;
  }

  return { limit, offset };
}

export function assertValidUuid(value: string, label: string): string {
  if (typeof value !== "string" || !UUID_PATTERN.test(value)) {
    throw new ControlPlaneHttpError(
      400,
      "INVALID_PAYLOAD",
      `${label} must be a valid UUID.`,
    );
  }
  return value.toLowerCase();
}

export function assertValidTraceKey(value: string): string {
  if (typeof value !== "string" || !TRACE_KEY_PATTERN.test(value)) {
    throw new ControlPlaneHttpError(
      400,
      "INVALID_PAYLOAD",
      "traceKey has an invalid format.",
    );
  }
  return value;
}

export function extractClientIp(
  req: IncomingMessage,
  rawHeaderMap: RawHeaderMap,
  trustProxy: boolean,
): string {
  if (trustProxy) {
    const xff = rawHeaderMap["x-forwarded-for"];
    if (xff !== undefined && xff.length === 1) {
      const first = xff[0]?.split(",", 1)[0]?.trim();
      if (first !== undefined && SAFE_IP_PATTERN.test(first)) {
        return first;
      }
    }
  }
  const remote = req.socket?.remoteAddress;
  if (typeof remote === "string" && remote.length > 0 && remote.length <= 64) {
    return remote;
  }
  return "unknown";
}
