/**
 * Hardened HTTP utilities for `@driftguard/proxy`.
 *
 * Security invariants:
 *   - RFC 9110 hop-by-hop header stripping plus dynamic `Connection` header tokens.
 *   - Rejects CRLF/control chars, absolute-form / authority-form / `*` / `//` targets,
 *     duplicate `Host`, conflicting `Content-Length`, and `Transfer-Encoding` + `Content-Length`.
 *   - Unconditionally strips inbound `X-DriftGuard-*` headers.
 *   - Strips `X-Forwarded-*` and `Forwarded` unless `trustProxy` is explicitly `true`.
 *   - Constant-time bearer comparison using SHA-256 digests + `timingSafeEqual` (zero length leak).
 *   - Deterministic SHA-256 bucket routing (`0..99`).
 */

import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import type { IncomingMessage } from "node:http";
import {
  CONTROL_CHAR_PATTERN,
  PROTOTYPE_POLLUTION_KEYS,
  sanitizeRoutePattern,
} from "@driftguard/contracts";
import type { RouteDecision, ValidatedUpstream } from "./types.js";

export const STATIC_HOP_BY_HOP_HEADERS: ReadonlySet<string> = new Set([
  "connection",
  "keep-alive",
  "transfer-encoding",
  "te",
  "trailer",
  "upgrade",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
]);

const IDEMPOTENT_METHODS: ReadonlySet<string> = new Set([
  "GET",
  "HEAD",
  "OPTIONS",
]);

const HTTP_TOKEN_PATTERN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const DIGITS_ONLY_PATTERN = /^[0-9]+$/;

export interface ValidatedInboundRequest {
  readonly method: string;
  readonly path: string;
  readonly targetUrl: URL;
  readonly headers: Record<string, string | string[]>;
  readonly contentLength: number | null;
  readonly hasTransferEncoding: boolean;
  readonly contentEncoding: string | undefined;
  readonly contentType: string | undefined;
}

export type InboundValidationResult =
  | { readonly ok: true; readonly value: ValidatedInboundRequest }
  | { readonly ok: false; readonly reason: string };

/**
 * Parse a `Connection` header value (single or multi-value) into lowercase hop-by-hop tokens.
 */
export function collectConnectionTokens(
  connectionValues: string | string[] | undefined,
): Set<string> {
  const tokens = new Set<string>();
  if (connectionValues === undefined) {
    return tokens;
  }
  const values = Array.isArray(connectionValues)
    ? connectionValues
    : [connectionValues];
  for (const raw of values) {
    const parts = raw.split(",");
    for (const part of parts) {
      const normalized = part.trim().toLowerCase();
      if (normalized.length > 0 && HTTP_TOKEN_PATTERN.test(normalized)) {
        tokens.add(normalized);
      }
    }
  }
  return tokens;
}

/**
 * Return true if the header name is a static or dynamic hop-by-hop header.
 */
export function isHopByHopHeader(
  lowercaseName: string,
  dynamicConnectionTokens: ReadonlySet<string>,
): boolean {
  return (
    STATIC_HOP_BY_HOP_HEADERS.has(lowercaseName) ||
    dynamicConnectionTokens.has(lowercaseName)
  );
}

/**
 * Check whether an IP/host string refers to a loopback address.
 * Handles `localhost`, IPv4 `127.0.0.0/8`, IPv6 `::1`, and IPv4-mapped IPv6 `::ffff:127.x.y.z`.
 */
export function isLoopbackHost(rawHost: string): boolean {
  if (typeof rawHost !== "string") {
    return false;
  }
  let host = rawHost.trim().toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) {
    host = host.slice(1, -1);
  }
  // Strip IPv6 zone ID if present (e.g., fe80::1%eth0 — not loopback anyway)
  if (host.includes("%")) {
    return false;
  }
  if (host === "localhost" || host === "::1" || host === "0:0:0:0:0:0:0:1") {
    return true;
  }
  if (isIpv4InPrefix127(host)) {
    return true;
  }
  const mappedIpv4 = extractIpv4FromMappedIpv6(host);
  if (mappedIpv4 !== null && isIpv4InPrefix127(mappedIpv4)) {
    return true;
  }
  return false;
}

export function isValidIpv4(host: string): boolean {
  const parts = host.split(".");
  if (parts.length !== 4) {
    return false;
  }
  for (const part of parts) {
    if (part.length === 0 || part.length > 3 || !DIGITS_ONLY_PATTERN.test(part)) {
      return false;
    }
    if (part.length > 1 && part.startsWith("0")) {
      return false;
    }
    const n = Number(part);
    if (n < 0 || n > 255) {
      return false;
    }
  }
  return true;
}

function isIpv4InPrefix127(host: string): boolean {
  if (!isValidIpv4(host)) {
    return false;
  }
  return host.startsWith("127.");
}

/**
 * Extract dotted IPv4 address from IPv4-mapped IPv6 literals:
 *   - `::ffff:169.254.169.254`
 *   - `::ffff:a9fe:a9fe`
 *   - `0:0:0:0:0:ffff:169.254.169.254`
 *   - `0:0:0:0:0:ffff:a9fe:a9fe`
 */
export function extractIpv4FromMappedIpv6(rawHost: string): string | null {
  const host = rawHost.trim().toLowerCase();
  const dottedMatch = /^(?:::ffff:|0:0:0:0:0:ffff:)(\d{1,3}(?:\.\d{1,3}){3})$/.exec(
    host,
  );
  if (dottedMatch?.[1] && isValidIpv4(dottedMatch[1])) {
    return dottedMatch[1];
  }
  const hexMatch = /^(?:::ffff:|0:0:0:0:0:ffff:)([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(
    host,
  );
  if (hexMatch?.[1] && hexMatch[2]) {
    const hi = Number.parseInt(hexMatch[1], 16);
    const lo = Number.parseInt(hexMatch[2], 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  return null;
}

/**
 * Constant-time HTTP Bearer token match.
 * Hashes both presented and expected tokens with SHA-256 before `timingSafeEqual`
 * so secret length is never leaked by timing or early exit.
 */
export function constantTimeBearerMatch(
  authHeader: string | string[] | undefined,
  expectedToken: string,
): boolean {
  if (typeof authHeader !== "string" || expectedToken.length === 0) {
    return false;
  }
  if (CONTROL_CHAR_PATTERN.test(authHeader)) {
    return false;
  }
  if (authHeader.length < 8) {
    return false;
  }
  const scheme = authHeader.slice(0, 7).toLowerCase();
  if (scheme !== "bearer ") {
    return false;
  }
  const presented = authHeader.slice(7);
  if (presented.length === 0 || /\s/.test(presented)) {
    return false;
  }
  const presentedDigest = createHash("sha256").update(presented, "utf8").digest();
  const expectedDigest = createHash("sha256").update(expectedToken, "utf8").digest();
  return timingSafeEqual(presentedDigest, expectedDigest);
}

/**
 * Deterministic SHA-256 route bucketing (`0..99`).
 */
export function selectRouteBucket(
  traceKey: string,
  shadowPercent: number,
  canaryPercent: number,
): RouteDecision {
  const digest = createHash("sha256").update(traceKey, "utf8").digest();
  const bucket = digest.readUInt32BE(0) % 100;
  if (canaryPercent > 0 && bucket < canaryPercent) {
    return "canary";
  }
  if (shadowPercent > 0 && bucket < canaryPercent + shadowPercent) {
    return "shadow";
  }
  return "baseline_only";
}

/**
 * Generate a CSPRNG trace key conforming to `TRACE_KEY_PATTERN`.
 */
export function generateTraceKey(): string {
  return `dg-${randomUUID()}`;
}

export function isIdempotentMethod(method: string): boolean {
  return IDEMPOTENT_METHODS.has(method.toUpperCase());
}

/**
 * Strip query string and fragment before passing route pattern to redaction/logging.
 */
export function stripQueryAndFragment(rawUrl: string): string {
  let end = rawUrl.length;
  const qIdx = rawUrl.indexOf("?");
  if (qIdx !== -1 && qIdx < end) {
    end = qIdx;
  }
  const hIdx = rawUrl.indexOf("#");
  if (hIdx !== -1 && hIdx < end) {
    end = hIdx;
  }
  return rawUrl.slice(0, end);
}

export function normalizePathForTrace(rawUrl: string | undefined): string {
  if (typeof rawUrl !== "string" || rawUrl.length === 0) {
    return "/";
  }
  return sanitizeRoutePattern(stripQueryAndFragment(rawUrl));
}

export function isCompressedEncoding(
  contentEncoding: string | string[] | undefined,
): boolean {
  if (contentEncoding === undefined) {
    return false;
  }
  const raw = Array.isArray(contentEncoding)
    ? contentEncoding.join(",")
    : contentEncoding;
  const trimmed = raw.trim().toLowerCase();
  return trimmed.length > 0 && trimmed !== "identity";
}

export function isJsonContentType(
  contentType: string | string[] | undefined,
): boolean {
  if (typeof contentType !== "string") {
    return false;
  }
  const semiIdx = contentType.indexOf(";");
  const mediaType = (semiIdx === -1 ? contentType : contentType.slice(0, semiIdx))
    .trim()
    .toLowerCase();
  return mediaType === "application/json" || mediaType.endsWith("+json");
}

/**
 * Validate an inbound proxy request against request-smuggling/injection vectors
 * and construct safe outbound headers targeting the configured upstream.
 */
export function validateInboundRequest(
  req: IncomingMessage,
  upstream: ValidatedUpstream,
  trustProxy: boolean,
  traceKey: string,
): InboundValidationResult {
  if (req.httpVersion !== "1.0" && req.httpVersion !== "1.1") {
    return { ok: false, reason: "UNSUPPORTED_HTTP_VERSION" };
  }

  const method = req.method;
  if (
    typeof method !== "string" ||
    method.length === 0 ||
    CONTROL_CHAR_PATTERN.test(method) ||
    !HTTP_TOKEN_PATTERN.test(method)
  ) {
    return { ok: false, reason: "INVALID_METHOD" };
  }

  const rawUrl = req.url;
  if (typeof rawUrl !== "string" || rawUrl.length === 0) {
    return { ok: false, reason: "MISSING_URL" };
  }
  if (CONTROL_CHAR_PATTERN.test(rawUrl)) {
    return { ok: false, reason: "CONTROL_CHAR_IN_URL" };
  }
  // Strict origin-form target only: rejects absolute-form (http://...), authority-form
  // (host:port), asterisk-form (*), scheme-relative (//evil.com), and backslash tricks.
  if (
    !rawUrl.startsWith("/") ||
    rawUrl.startsWith("//") ||
    rawUrl.startsWith("/\\") ||
    rawUrl.includes("\\")
  ) {
    return { ok: false, reason: "INVALID_REQUEST_TARGET" };
  }

  let targetUrl: URL;
  try {
    targetUrl = new URL(rawUrl, upstream.origin);
  } catch {
    return { ok: false, reason: "MALFORMED_URL" };
  }
  if (targetUrl.origin !== upstream.origin) {
    return { ok: false, reason: "ORIGIN_MISMATCH" };
  }

  // Inspect rawHeaders pairs for duplicate Host, conflicting Content-Length,
  // ambiguous Transfer-Encoding + Content-Length, and control chars.
  const rawHeaders = req.rawHeaders;
  if (!Array.isArray(rawHeaders) || rawHeaders.length % 2 !== 0) {
    return { ok: false, reason: "MALFORMED_HEADERS" };
  }

  let hostCount = 0;
  let hasTransferEncoding = false;
  let contentLength: number | null = null;
  let contentEncoding: string | undefined;
  let contentType: string | undefined;
  const connectionValues: string[] = [];
  const headerEntries: Array<[string, string]> = [];

  for (let i = 0; i < rawHeaders.length; i += 2) {
    const rawName = rawHeaders[i];
    const rawValue = rawHeaders[i + 1];
    if (typeof rawName !== "string" || typeof rawValue !== "string") {
      return { ok: false, reason: "MALFORMED_HEADERS" };
    }
    if (
      rawName.length === 0 ||
      CONTROL_CHAR_PATTERN.test(rawName) ||
      !HTTP_TOKEN_PATTERN.test(rawName)
    ) {
      return { ok: false, reason: "INVALID_HEADER_NAME" };
    }
    if (CONTROL_CHAR_PATTERN.test(rawValue)) {
      return { ok: false, reason: "CONTROL_CHAR_IN_HEADER" };
    }

    const lower = rawName.toLowerCase();
    if (lower === "host") {
      hostCount += 1;
      if (hostCount > 1) {
        return { ok: false, reason: "DUPLICATE_HOST" };
      }
      continue;
    }
    if (lower === "connection") {
      connectionValues.push(rawValue);
    } else if (lower === "transfer-encoding") {
      hasTransferEncoding = true;
    } else if (lower === "content-length") {
      const trimmed = rawValue.trim();
      if (!DIGITS_ONLY_PATTERN.test(trimmed)) {
        return { ok: false, reason: "INVALID_CONTENT_LENGTH" };
      }
      const parsedLen = Number(trimmed);
      if (!Number.isSafeInteger(parsedLen) || parsedLen < 0) {
        return { ok: false, reason: "INVALID_CONTENT_LENGTH" };
      }
      if (contentLength !== null && contentLength !== parsedLen) {
        return { ok: false, reason: "CONFLICTING_CONTENT_LENGTH" };
      }
      contentLength = parsedLen;
    } else if (lower === "content-encoding") {
      contentEncoding =
        contentEncoding === undefined ? rawValue : `${contentEncoding},${rawValue}`;
    } else if (lower === "content-type") {
      contentType = rawValue;
    }

    headerEntries.push([lower, rawValue]);
  }

  if (hasTransferEncoding && contentLength !== null) {
    return { ok: false, reason: "AMBIGUOUS_FRAMING" };
  }

  const dynamicHopByHop = collectConnectionTokens(connectionValues);
  const outboundHeaders: Record<string, string | string[]> = Object.create(
    null,
  ) as Record<string, string | string[]>;

  for (const [lower, value] of headerEntries) {
    if (PROTOTYPE_POLLUTION_KEYS.has(lower)) {
      continue;
    }
    if (isHopByHopHeader(lower, dynamicHopByHop)) {
      continue;
    }
    // Unconditionally strip client-supplied DriftGuard internal headers
    if (lower.startsWith("x-driftguard-")) {
      continue;
    }
    // Strip forwarding headers unless proxy is explicitly trusted
    if (!trustProxy && (lower.startsWith("x-forwarded-") || lower === "forwarded")) {
      continue;
    }
    const existing = outboundHeaders[lower];
    if (existing === undefined) {
      outboundHeaders[lower] = value;
    } else if (Array.isArray(existing)) {
      existing.push(value);
    } else {
      outboundHeaders[lower] = [existing, value];
    }
  }

  // Always overwrite outbound Host with configured upstream host
  outboundHeaders["host"] = upstream.host;
  outboundHeaders["x-driftguard-trace-key"] = traceKey;

  return {
    ok: true,
    value: {
      method: method.toUpperCase(),
      path: `${targetUrl.pathname}${targetUrl.search}`,
      targetUrl,
      headers: outboundHeaders,
      contentLength,
      hasTransferEncoding,
      contentEncoding,
      contentType,
    },
  };
}

/**
 * Strip RFC 9110 static + dynamic hop-by-hop headers and control chars from upstream response headers.
 */
export function sanitizeOutboundResponseHeaders(
  rawHeaders: string[],
): Record<string, string | string[]> {
  const connectionValues: string[] = [];
  const entries: Array<[string, string]> = [];

  for (let i = 0; i < rawHeaders.length; i += 2) {
    const rawName = rawHeaders[i];
    const rawValue = rawHeaders[i + 1];
    if (typeof rawName !== "string" || typeof rawValue !== "string") {
      continue;
    }
    if (CONTROL_CHAR_PATTERN.test(rawName) || CONTROL_CHAR_PATTERN.test(rawValue)) {
      continue;
    }
    const lower = rawName.toLowerCase();
    if (lower === "connection") {
      connectionValues.push(rawValue);
      continue;
    }
    entries.push([lower, rawValue]);
  }

  const dynamicHopByHop = collectConnectionTokens(connectionValues);
  const out: Record<string, string | string[]> = Object.create(null) as Record<
    string,
    string | string[]
  >;

  for (const [lower, value] of entries) {
    if (PROTOTYPE_POLLUTION_KEYS.has(lower)) {
      continue;
    }
    if (isHopByHopHeader(lower, dynamicHopByHop)) {
      continue;
    }
    const existing = out[lower];
    if (existing === undefined) {
      out[lower] = value;
    } else if (Array.isArray(existing)) {
      existing.push(value);
    } else {
      out[lower] = [existing, value];
    }
  }

  return out;
}

/**
 * Check recursively for prototype-pollution own keys (including non-enumerable).
 */
export function hasPrototypePollutionKey(value: unknown, maxDepth = 8): boolean {
  const stack: Array<{ node: unknown; depth: number }> = [{ node: value, depth: 0 }];
  const seen = new Set<object>();
  while (stack.length > 0) {
    const frame = stack.pop();
    if (!frame || frame.node === null || typeof frame.node !== "object") {
      continue;
    }
    if (frame.depth > maxDepth) {
      return true;
    }
    if (seen.has(frame.node)) {
      continue;
    }
    seen.add(frame.node);
    const names = Object.getOwnPropertyNames(frame.node);
    for (const key of names) {
      if (key === "__proto__" || key === "constructor" || key === "prototype") {
        return true;
      }
      if (!Array.isArray(frame.node)) {
        const child = (frame.node as Record<string, unknown>)[key];
        if (child !== null && typeof child === "object") {
          stack.push({ node: child, depth: frame.depth + 1 });
        }
      }
    }
    if (Array.isArray(frame.node)) {
      for (const item of frame.node) {
        if (item !== null && typeof item === "object") {
          stack.push({ node: item, depth: frame.depth + 1 });
        }
      }
    }
  }
  return false;
}
