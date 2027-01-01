/**
 * Pure validation, SSRF protection, CSRF verification, and contract guards
 * shared between Route Handlers, Client Components, and unit tests.
 *
 * Strictly zero `node:*`, zero `server-only`, and zero `next/*` imports.
 */

import {
  GATE_DECISIONS,
  PARITY_STATUSES,
  UPSTREAM_ERROR_CODES,
  type CreatePolicyInput,
  type EvaluateGateInput,
  type GateDecision,
  type ManualOverrideInput,
  type ManualRollbackInput,
  type SafeErrorCode,
  type SafeErrorEnvelope,
  type UpstreamErrorCode,
} from "./types";

// Limits synchronized with `@driftguard/control-plane`
export const MAX_CONSOLE_REQUEST_BYTES = 16_384 as const;
export const MAX_STANDARD_RESPONSE_BYTES = 1_048_576 as const; // 1 MiB
export const MAX_TRACES_RESPONSE_BYTES = 16_777_216 as const; // 16 MiB
export const MAX_ERROR_MESSAGE_LENGTH = 512 as const;
export const MIN_CONTROL_PLANE_TOKEN_LENGTH = 16 as const;
export const MAX_CONTROL_PLANE_TOKEN_LENGTH = 512 as const;
export const DEFAULT_UPSTREAM_TIMEOUT_MS = 8_000 as const;
export const MIN_UPSTREAM_TIMEOUT_MS = 1_000 as const;
export const MAX_UPSTREAM_TIMEOUT_MS = 30_000 as const;
export const MAX_RETRY_AFTER_SECONDS = 3_600 as const;
export const DEFAULT_CONSOLE_ORIGINS: readonly string[] = Object.freeze([
  "http://127.0.0.1:3000",
  "http://localhost:3000",
]);

export const MIN_LIMIT = 1 as const;
export const MAX_LIMIT = 100 as const;
export const DEFAULT_LIMIT = 25 as const;
export const MIN_OFFSET = 0 as const;
export const MAX_OFFSET = 100_000 as const;
export const MAX_INT4 = 2_147_483_647 as const;
export const MIN_WINDOW_SECONDS = 10 as const;
export const MAX_WINDOW_SECONDS = 86_400 as const;
export const MAX_POLICY_P99_RATIO = 9_999.99 as const;
export const MIN_OVERRIDE_REASON_LENGTH = 10 as const;
export const MAX_OVERRIDE_REASON_LENGTH = 1_000 as const;
export const MAX_ACTOR_LABEL_LENGTH = 64 as const;
export const MAX_ROUTE_PATTERN_LENGTH = 256 as const;
export const RESERVED_AUTO_GATE_ACTOR = "auto-gate" as const;

export const CONSOLE_ACTION_HEADER = "x-console-action" as const;
export const CONSOLE_ACTION_VALUE = "1" as const;

// Strictly linear-time patterns
export const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const TRACE_KEY_PATTERN = /^[A-Za-z0-9._:-]{16,128}$/;
export const REQUEST_ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;
export const ISO_TIMESTAMP_PATTERN =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;
export const ROUTE_FORBIDDEN_CHAR_PATTERN = /[?#]/;
export const CONTROL_CHAR_C0_PATTERN = /[\x00-\x1F\x7F]/;
export const CONTROL_CHAR_C1_PATTERN = /[\x80-\x9F]/;
export const CONTROL_CHAR_GLOBAL_PATTERN = /[\x00-\x1F\x7F-\x9F]+/g;
export const WHITESPACE_PATTERN = /\s/;
const PORT_DIGITS_PATTERN = /^[1-9]\d{0,4}$/;
const INTEGER_STRING_PATTERN = /^(?:0|[1-9]\d*)$/;
const IPV4_PATTERN = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const POSITIVE_INT_PATTERN = /^[1-9]\d{0,6}$/;
const MAX_JSON_SCAN_NODES = 100_000 as const;

export const PROTOTYPE_POLLUTION_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const PARITY_STATUS_SET: ReadonlySet<string> = new Set(PARITY_STATUSES);
const GATE_DECISION_SET: ReadonlySet<string> = new Set(GATE_DECISIONS);
const UPSTREAM_ERROR_CODE_SET: ReadonlySet<string> = new Set(UPSTREAM_ERROR_CODES);

const CREATE_POLICY_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "shadowPercent",
  "canaryPercent",
  "allowLiveWrites",
  "minSampleSize",
  "windowSeconds",
  "minParityRate",
  "hardParityFloor",
  "maxErrorRateDelta",
  "maxP99Ratio",
  "maxDbDriftEvents",
]);

const CREATE_POLICY_REQUIRED_KEYS: readonly string[] = [
  "shadowPercent",
  "canaryPercent",
  "allowLiveWrites",
  "minSampleSize",
  "windowSeconds",
  "minParityRate",
  "hardParityFloor",
  "maxErrorRateDelta",
  "maxP99Ratio",
  "maxDbDriftEvents",
];

const EVALUATE_GATE_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "windowStart",
  "windowEnd",
]);
const ROLLBACK_ALLOWED_KEYS: ReadonlySet<string> = new Set(["reason", "label"]);
const OVERRIDE_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "decision",
  "reason",
  "label",
]);

export type ValidationResult<T> =
  | { readonly ok: true; readonly value: T }
  | {
      readonly ok: false;
      readonly httpStatus: 400 | 403 | 413 | 415 | 422;
      readonly errorCode: SafeErrorCode;
      readonly message: string;
    };

function fail(
  httpStatus: 400 | 403 | 413 | 415 | 422,
  errorCode: SafeErrorCode,
  message: string,
): ValidationResult<never> {
  return { ok: false, httpStatus, errorCode, message };
}

export function hasAnyControlChar(value: string): boolean {
  return CONTROL_CHAR_C0_PATTERN.test(value) || CONTROL_CHAR_C1_PATTERN.test(value);
}

export function hasNullOrLoneSurrogate(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code === 0) {
      return true;
    }
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) {
        return true;
      }
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

export function sanitizeRequestId(
  raw: string | null | undefined,
  fallbackId: string,
): string {
  if (typeof raw !== "string" || !REQUEST_ID_PATTERN.test(raw)) {
    return fallbackId;
  }
  return raw;
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

export function inspectParsedJsonSafety(
  root: unknown,
): ValidationResult<unknown> {
  const seen = new WeakSet<object>();
  const stack: unknown[] = [root];
  let visited = 0;

  while (stack.length > 0) {
    visited += 1;
    if (visited > MAX_JSON_SCAN_NODES) {
      return fail(400, "INVALID_PAYLOAD", "JSON payload exceeds structural limit.");
    }
    const current = stack.pop();
    if (typeof current === "string") {
      if (hasNullOrLoneSurrogate(current)) {
        return fail(
          400,
          "INVALID_PAYLOAD",
          "Request payload must not contain NUL bytes or lone UTF-16 surrogates.",
        );
      }
      continue;
    }
    if (typeof current !== "object" || current === null) {
      continue;
    }
    if (seen.has(current)) {
      return fail(400, "INVALID_PAYLOAD", "JSON payload must not contain cycles.");
    }
    seen.add(current);

    for (const key of Object.getOwnPropertyNames(current)) {
      if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
        return fail(
          400,
          "PROTOTYPE_POLLUTION_REJECTED",
          "Forbidden key rejected in request payload.",
        );
      }
      if (hasNullOrLoneSurrogate(key)) {
        return fail(
          400,
          "INVALID_PAYLOAD",
          "Request payload keys must not contain NUL bytes or lone UTF-16 surrogates.",
        );
      }
    }

    if (Array.isArray(current)) {
      for (let i = 0; i < current.length; i += 1) {
        stack.push(current[i]);
      }
    } else {
      const record = current as Record<string, unknown>;
      for (const key of Object.keys(record)) {
        stack.push(record[key]);
      }
    }
  }
  return { ok: true, value: root };
}

function assertStrictPlainObject(
  value: unknown,
  allowedKeys: ReadonlySet<string>,
  requiredKeys: readonly string[] = [],
): ValidationResult<Record<string, unknown>> {
  const safety = inspectParsedJsonSafety(value);
  if (!safety.ok) {
    return safety;
  }
  if (!isPlainObject(value)) {
    return fail(400, "INVALID_PAYLOAD", "Request body must be a JSON object.");
  }
  for (const key of Object.keys(value)) {
    if (!allowedKeys.has(key)) {
      return fail(
        400,
        "INVALID_PAYLOAD",
        "Request body contains an unsupported property.",
      );
    }
  }
  for (let i = 0; i < requiredKeys.length; i += 1) {
    const required = requiredKeys[i];
    if (
      required !== undefined &&
      !Object.prototype.hasOwnProperty.call(value, required)
    ) {
      return fail(
        400,
        "INVALID_PAYLOAD",
        `Missing required property '${required}'.`,
      );
    }
  }
  return { ok: true, value };
}

// ---------------------------------------------------------------------------
// IPv4 / IPv6 & SSRF Origin Validation
// ---------------------------------------------------------------------------

function parseIpv4(host: string): [number, number, number, number] | null {
  const match = IPV4_PATTERN.exec(host);
  if (match === null) {
    return null;
  }
  const octets: number[] = [];
  for (let i = 1; i <= 4; i += 1) {
    const part = match[i];
    if (part === undefined || !INTEGER_STRING_PATTERN.test(part)) {
      return null;
    }
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) {
      return null;
    }
    octets.push(n);
  }
  const o0 = octets[0];
  const o1 = octets[1];
  const o2 = octets[2];
  const o3 = octets[3];
  if (o0 === undefined || o1 === undefined || o2 === undefined || o3 === undefined) {
    return null;
  }
  return [o0, o1, o2, o3];
}

function parseIpv6(rawHost: string): number[] | null {
  if (!rawHost.includes(":")) {
    return null;
  }
  // Handle dotted-quad tail (e.g. ::ffff:169.254.169.254)
  let work = rawHost.toLowerCase();
  const lastColon = work.lastIndexOf(":");
  if (lastColon !== -1 && work.includes(".")) {
    const tail = work.slice(lastColon + 1);
    const v4 = parseIpv4(tail);
    if (v4 === null) {
      return null;
    }
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    work = `${work.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const parts = work.split("::");
  if (parts.length > 2) {
    return null;
  }

  const parseGroup = (segment: string): number[] | null => {
    if (segment === "") {
      return [];
    }
    const items = segment.split(":");
    const out: number[] = [];
    for (const item of items) {
      if (!/^[0-9a-f]{1,4}$/.test(item)) {
        return null;
      }
      out.push(Number.parseInt(item, 16));
    }
    return out;
  };

  if (parts.length === 1) {
    const only = parts[0];
    if (only === undefined) {
      return null;
    }
    const full = parseGroup(only);
    return full !== null && full.length === 8 ? full : null;
  }

  const leftPart = parts[0];
  const rightPart = parts[1];
  if (leftPart === undefined || rightPart === undefined) {
    return null;
  }
  const left = parseGroup(leftPart);
  const right = parseGroup(rightPart);
  if (left === null || right === null || left.length + right.length >= 8) {
    return null;
  }
  const missing = 8 - left.length - right.length;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function isBlockedMetadataHostname(hostNoDot: string): boolean {
  return (
    hostNoDot === "metadata.google.internal" ||
    hostNoDot.endsWith(".metadata.google.internal") ||
    hostNoDot === "metadata.goog" ||
    hostNoDot.endsWith(".metadata.goog")
  );
}

function isBlockedMetadataIpv4(o: readonly [number, number, number, number]): boolean {
  return (
    (o[0] === 169 && o[1] === 254 && o[2] === 169 && o[3] === 254) ||
    (o[0] === 169 && o[1] === 254 && o[2] === 170 && o[3] === 2) ||
    (o[0] === 169 && o[1] === 254 && o[2] === 170 && o[3] === 23) ||
    (o[0] === 100 && o[1] === 100 && o[2] === 100 && o[3] === 200)
  );
}

function isLinkLocalIpv4(o: readonly [number, number, number, number]): boolean {
  return o[0] === 169 && o[1] === 254;
}

function isUnspecifiedIpv4(o: readonly [number, number, number, number]): boolean {
  return o[0] === 0;
}

function isIpv4MappedIpv6(hextets: readonly number[]): boolean {
  return (
    hextets[0] === 0 &&
    hextets[1] === 0 &&
    hextets[2] === 0 &&
    hextets[3] === 0 &&
    hextets[4] === 0 &&
    hextets[5] === 0xffff
  );
}

function isBlockedMetadataIpv6(hextets: readonly number[]): boolean {
  return (
    hextets[0] === 0xfd00 &&
    hextets[1] === 0x0ec2 &&
    hextets[2] === 0 &&
    hextets[3] === 0 &&
    hextets[4] === 0 &&
    hextets[5] === 0 &&
    hextets[6] === 0 &&
    hextets[7] === 0x0254
  );
}

function isLinkLocalIpv6(hextets: readonly number[]): boolean {
  return ((hextets[0] ?? 0) & 0xffc0) === 0xfe80;
}

function isUnspecifiedIpv6(hextets: readonly number[]): boolean {
  return hextets.every((h) => h === 0);
}

function isStrictLoopbackHost(
  hostNoDot: string,
  ipv4: readonly [number, number, number, number] | null,
  ipv6: readonly number[] | null,
): boolean {
  if (hostNoDot === "localhost") {
    return true;
  }
  if (ipv4 !== null) {
    return ipv4[0] === 127;
  }
  if (ipv6 !== null) {
    return (
      ipv6[0] === 0 &&
      ipv6[1] === 0 &&
      ipv6[2] === 0 &&
      ipv6[3] === 0 &&
      ipv6[4] === 0 &&
      ipv6[5] === 0 &&
      ipv6[6] === 0 &&
      ipv6[7] === 1
    );
  }
  return false;
}

function validateOriginShape(
  raw: string,
  label: string,
): { readonly ok: true; readonly parsed: URL; readonly origin: string; readonly isLoopback: boolean } | { readonly ok: false; readonly message: string } {
  if (raw.length === 0 || raw !== raw.trim() || hasAnyControlChar(raw)) {
    return {
      ok: false,
      message: `${label} must be a valid http:// or https:// origin without whitespace or control characters.`,
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return { ok: false, message: `${label} must be a valid URL.` };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, message: `${label} must use http: or https: protocol.` };
  }

  const schemeEnd = raw.indexOf("://");
  if (schemeEnd === -1) {
    return { ok: false, message: `${label} must include ://.` };
  }
  const restAfterScheme = raw.slice(schemeEnd + 3);
  const authorityEnd = restAfterScheme.search(/[/?#]/);
  const authority =
    authorityEnd === -1 ? restAfterScheme : restAfterScheme.slice(0, authorityEnd);
  if (parsed.username !== "" || parsed.password !== "" || authority.includes("@")) {
    return { ok: false, message: `${label} must not contain userinfo credentials.` };
  }

  if (
    raw.includes("?") ||
    raw.includes("#") ||
    parsed.search !== "" ||
    parsed.hash !== ""
  ) {
    return { ok: false, message: `${label} must not contain query parameters or fragments.` };
  }

  if (parsed.pathname !== "/") {
    return { ok: false, message: `${label} must be an origin URL without a sub-path.` };
  }

  // Also reject explicit trailing slash on non-origin form? Keep URL.origin normalization strict.
  const portPart = authority.startsWith("[")
    ? (() => {
        const close = authority.indexOf("]");
        if (close === -1) return "";
        const after = authority.slice(close + 1);
        return after.startsWith(":") ? after.slice(1) : "";
      })()
    : (() => {
        const colon = authority.lastIndexOf(":");
        return colon === -1 ? "" : authority.slice(colon + 1);
      })();

  if (portPart !== "") {
    if (!PORT_DIGITS_PATTERN.test(portPart)) {
      return { ok: false, message: `${label} port must be between 1 and 65535.` };
    }
    const portNum = Number(portPart);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65_535) {
      return { ok: false, message: `${label} port must be between 1 and 65535.` };
    }
  }

  // Extract raw host (before WHATWG URL canonicalizes decimal/hex/octal/shorthand IPv4).
  const rawHostToken = authority.startsWith("[")
    ? authority.slice(0, authority.indexOf("]") + 1)
    : (() => {
        const colon = authority.lastIndexOf(":");
        return colon === -1 ? authority : authority.slice(0, colon);
      })();
  const rawHostNoDot = rawHostToken.replace(/\.+$/, "");
  if (
    !rawHostNoDot.startsWith("[") &&
    /^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+))*$/i.test(rawHostNoDot) &&
    !/^(?:0|[1-9]\d{0,2})\.(?:0|[1-9]\d{0,2})\.(?:0|[1-9]\d{0,2})\.(?:0|[1-9]\d{0,2})$/.test(
      rawHostNoDot,
    )
  ) {
    return { ok: false, message: `${label} must not use numeric obfuscated host notation.` };
  }

  const rawHostname = parsed.hostname.toLowerCase();
  if (rawHostname.length === 0 || rawHostname.includes("%")) {
    return { ok: false, message: `${label} must have a valid hostname.` };
  }

  const isBracketedIpv6 = rawHostname.startsWith("[") && rawHostname.endsWith("]");
  const bareHost = isBracketedIpv6 ? rawHostname.slice(1, -1) : rawHostname;
  const hostNoDot = isBracketedIpv6 ? bareHost : bareHost.replace(/\.+$/, "");
  if (hostNoDot.length === 0) {
    return { ok: false, message: `${label} must have a valid hostname.` };
  }

  const ipv4 = isBracketedIpv6 ? null : parseIpv4(hostNoDot);
  const ipv6 = isBracketedIpv6 ? parseIpv6(bareHost) : null;
  if (isBracketedIpv6 && ipv6 === null) {
    return { ok: false, message: `${label} contains an invalid IPv6 address.` };
  }

  // Reject non-canonical integer/hex/octal IPv4 literals (e.g., 0x7f000001, 2852039166)
  if (!isBracketedIpv6 && ipv4 === null && /^(?:0x[0-9a-f]+|\d+)$/i.test(hostNoDot)) {
    return { ok: false, message: `${label} must not use numeric obfuscated host notation.` };
  }

  const isLoopback = isStrictLoopbackHost(hostNoDot, ipv4, ipv6);
  return { ok: true, parsed, origin: parsed.origin, isLoopback };
}

export function validateControlPlaneOrigin(
  raw: string | undefined,
): { readonly ok: true; readonly origin: string } | { readonly ok: false; readonly message: string } {
  if (raw === undefined || raw.length === 0) {
    return { ok: false, message: "DRIFTGUARD_CONTROL_PLANE_URL is required." };
  }

  const shape = validateOriginShape(raw, "DRIFTGUARD_CONTROL_PLANE_URL");
  if (!shape.ok) {
    return shape;
  }

  const rawHostname = shape.parsed.hostname.toLowerCase();
  const isBracketedIpv6 = rawHostname.startsWith("[") && rawHostname.endsWith("]");
  const bareHost = isBracketedIpv6 ? rawHostname.slice(1, -1) : rawHostname;
  const hostNoDot = isBracketedIpv6 ? bareHost : bareHost.replace(/\.+$/, "");
  const ipv4 = isBracketedIpv6 ? null : parseIpv4(hostNoDot);
  const ipv6 = isBracketedIpv6 ? parseIpv6(bareHost) : null;

  if (isBlockedMetadataHostname(hostNoDot)) {
    return { ok: false, message: "DRIFTGUARD_CONTROL_PLANE_URL must not target cloud metadata hosts." };
  }

  if (ipv4 !== null) {
    if (isUnspecifiedIpv4(ipv4)) {
      return { ok: false, message: "DRIFTGUARD_CONTROL_PLANE_URL must not target unspecified IPv4 addresses." };
    }
    if (isBlockedMetadataIpv4(ipv4)) {
      return { ok: false, message: "DRIFTGUARD_CONTROL_PLANE_URL must not target metadata IPv4 addresses." };
    }
    if (isLinkLocalIpv4(ipv4)) {
      return { ok: false, message: "DRIFTGUARD_CONTROL_PLANE_URL must not target link-local IPv4 addresses." };
    }
  }

  if (ipv6 !== null) {
    if (isIpv4MappedIpv6(ipv6)) {
      return { ok: false, message: "DRIFTGUARD_CONTROL_PLANE_URL must not use IPv4-mapped IPv6 addresses." };
    }
    if (isUnspecifiedIpv6(ipv6)) {
      return { ok: false, message: "DRIFTGUARD_CONTROL_PLANE_URL must not target unspecified IPv6 addresses." };
    }
    if (isBlockedMetadataIpv6(ipv6)) {
      return { ok: false, message: "DRIFTGUARD_CONTROL_PLANE_URL must not target metadata IPv6 addresses." };
    }
    if (isLinkLocalIpv6(ipv6)) {
      return { ok: false, message: "DRIFTGUARD_CONTROL_PLANE_URL must not target link-local IPv6 addresses." };
    }
  }

  if (!shape.isLoopback && shape.parsed.protocol !== "https:") {
    return {
      ok: false,
      message: "DRIFTGUARD_CONTROL_PLANE_URL must use https: for non-loopback hosts.",
    };
  }

  return { ok: true, origin: shape.origin };
}

export function validateControlPlaneToken(
  raw: string | undefined,
): { readonly ok: true; readonly token: string } | { readonly ok: false; readonly message: string } {
  if (raw === undefined || raw.length === 0) {
    return { ok: false, message: "DRIFTGUARD_CONTROL_PLANE_TOKEN is required." };
  }
  if (
    raw.length < MIN_CONTROL_PLANE_TOKEN_LENGTH ||
    raw.length > MAX_CONTROL_PLANE_TOKEN_LENGTH ||
    hasAnyControlChar(raw) ||
    WHITESPACE_PATTERN.test(raw)
  ) {
    return {
      ok: false,
      message: `DRIFTGUARD_CONTROL_PLANE_TOKEN must be ${MIN_CONTROL_PLANE_TOKEN_LENGTH}..${MAX_CONTROL_PLANE_TOKEN_LENGTH} characters without whitespace or control characters.`,
    };
  }
  return { ok: true, token: raw };
}

export function validateUpstreamTimeoutMs(
  raw: string | undefined,
): { readonly ok: true; readonly timeoutMs: number } | { readonly ok: false; readonly message: string } {
  if (raw === undefined || raw.length === 0) {
    return { ok: true, timeoutMs: DEFAULT_UPSTREAM_TIMEOUT_MS };
  }
  if (!INTEGER_STRING_PATTERN.test(raw)) {
    return {
      ok: false,
      message: "DRIFTGUARD_CONTROL_PLANE_TIMEOUT_MS must be an integer.",
    };
  }
  const value = Number(raw);
  if (
    !Number.isInteger(value) ||
    value < MIN_UPSTREAM_TIMEOUT_MS ||
    value > MAX_UPSTREAM_TIMEOUT_MS
  ) {
    return {
      ok: false,
      message: `DRIFTGUARD_CONTROL_PLANE_TIMEOUT_MS must be between ${MIN_UPSTREAM_TIMEOUT_MS} and ${MAX_UPSTREAM_TIMEOUT_MS}.`,
    };
  }
  return { ok: true, timeoutMs: value };
}

export function validateConsoleOrigins(
  raw: string | undefined,
): { readonly ok: true; readonly origins: ReadonlySet<string> } | { readonly ok: false; readonly message: string } {
  if (raw === undefined || raw.length === 0) {
    return { ok: true, origins: new Set(DEFAULT_CONSOLE_ORIGINS) };
  }
  const parts = raw.split(",");
  const origins = new Set<string>();
  for (const part of parts) {
    const trimmed = part.trim();
    if (trimmed.length === 0) {
      return {
        ok: false,
        message: "DRIFTGUARD_CONSOLE_ORIGIN must not contain empty entries.",
      };
    }
    const shape = validateOriginShape(trimmed, "DRIFTGUARD_CONSOLE_ORIGIN");
    if (!shape.ok) {
      return shape;
    }
    if (!shape.isLoopback && shape.parsed.protocol !== "https:") {
      return {
        ok: false,
        message: "DRIFTGUARD_CONSOLE_ORIGIN must use https: for non-loopback hosts.",
      };
    }
    origins.add(shape.origin);
  }
  if (origins.size === 0) {
    return { ok: false, message: "DRIFTGUARD_CONSOLE_ORIGIN must specify at least one valid origin." };
  }
  return { ok: true, origins };
}

// ---------------------------------------------------------------------------
// CSRF Verification (for every mutating POST /api/** route handler)
// ---------------------------------------------------------------------------

export interface CsrfHeadersInput {
  readonly secFetchSite: string | null;
  readonly origin: string | null;
  readonly consoleAction: string | null;
  readonly contentType: string | null;
  readonly contentEncoding: string | null;
  readonly allowedOrigins: ReadonlySet<string>;
}

export function verifyMutatingRequestCsrf(
  input: CsrfHeadersInput,
): ValidationResult<true> {
  if (
    input.secFetchSite !== null &&
    input.secFetchSite !== "same-origin" &&
    input.secFetchSite !== "none"
  ) {
    return fail(403, "FORBIDDEN", "Cross-site browser requests are rejected.");
  }

  if (input.origin === null || input.origin.length === 0) {
    return fail(403, "FORBIDDEN", "Missing Origin header.");
  }

  let normalizedOrigin: string;
  try {
    const parsed = new URL(input.origin);
    if (
      (parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
      parsed.pathname !== "/" ||
      parsed.search !== "" ||
      parsed.hash !== "" ||
      parsed.origin !== input.origin
    ) {
      return fail(403, "FORBIDDEN", "Invalid Origin header.");
    }
    normalizedOrigin = parsed.origin;
  } catch {
    return fail(403, "FORBIDDEN", "Invalid Origin header.");
  }

  if (!input.allowedOrigins.has(normalizedOrigin)) {
    return fail(403, "FORBIDDEN", "Request Origin is not allowed.");
  }

  if (input.consoleAction !== CONSOLE_ACTION_VALUE) {
    return fail(403, "FORBIDDEN", "Missing required console action header.");
  }

  // Content-Encoding check: omitted or single "identity"
  if (input.contentEncoding !== null) {
    const trimmedEnc = input.contentEncoding.trim().toLowerCase();
    if (trimmedEnc !== "identity") {
      return fail(
        415,
        "UNSUPPORTED_MEDIA_TYPE",
        "Unsupported Content-Encoding header.",
      );
    }
  }

  // Content-Type check: single application/json (optional parameters allowed)
  if (input.contentType === null || input.contentType.includes(",")) {
    return fail(
      415,
      "UNSUPPORTED_MEDIA_TYPE",
      "Content-Type must be application/json.",
    );
  }
  const mediaType = input.contentType.split(";", 1)[0]?.trim().toLowerCase() ?? "";
  if (mediaType !== "application/json") {
    return fail(
      415,
      "UNSUPPORTED_MEDIA_TYPE",
      "Content-Type must be application/json.",
    );
  }

  return { ok: true, value: true };
}

// ---------------------------------------------------------------------------
// Path, Query, and Target URL Builders
// ---------------------------------------------------------------------------

export function validateUuidParam(
  raw: string,
  fieldName: string,
): ValidationResult<string> {
  if (!UUID_PATTERN.test(raw)) {
    return fail(400, "INVALID_PAYLOAD", `Invalid ${fieldName} UUID parameter.`);
  }
  return { ok: true, value: raw.toLowerCase() };
}

export function validateTraceKeyParam(raw: string): ValidationResult<string> {
  if (!TRACE_KEY_PATTERN.test(raw)) {
    return fail(400, "INVALID_PAYLOAD", "Invalid traceKey parameter.");
  }
  return { ok: true, value: raw };
}

export function parseAllowlistedSearchParams(
  searchParams: URLSearchParams,
  allowedKeys: ReadonlySet<string>,
): ValidationResult<Map<string, string>> {
  const out = new Map<string, string>();
  for (const [key, value] of searchParams.entries()) {
    if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
      return fail(
        400,
        "PROTOTYPE_POLLUTION_REJECTED",
        "Forbidden query parameter key.",
      );
    }
    if (key.includes("[") || key.includes("]")) {
      return fail(400, "INVALID_PAYLOAD", "Bracket query syntax is rejected.");
    }
    if (!allowedKeys.has(key)) {
      return fail(400, "INVALID_PAYLOAD", "Unsupported query parameter.");
    }
    if (out.has(key)) {
      return fail(400, "INVALID_PAYLOAD", "Duplicate query parameter.");
    }
    if (hasAnyControlChar(value) || hasNullOrLoneSurrogate(value)) {
      return fail(400, "INVALID_PAYLOAD", "Invalid control character in query parameter.");
    }
    out.set(key, value);
  }
  return { ok: true, value: out };
}

export function parsePaginationParams(
  query: ReadonlyMap<string, string>,
): ValidationResult<{ readonly limit: number; readonly offset: number }> {
  let limit: number = DEFAULT_LIMIT;
  let offset: number = MIN_OFFSET;

  const rawLimit = query.get("limit");
  if (rawLimit !== undefined) {
    if (!INTEGER_STRING_PATTERN.test(rawLimit)) {
      return fail(400, "INVALID_PAYLOAD", "limit must be an integer.");
    }
    const n = Number(rawLimit);
    if (!Number.isInteger(n) || n < MIN_LIMIT || n > MAX_LIMIT) {
      return fail(
        400,
        "INVALID_PAYLOAD",
        `limit must be between ${MIN_LIMIT} and ${MAX_LIMIT}.`,
      );
    }
    limit = n;
  }

  const rawOffset = query.get("offset");
  if (rawOffset !== undefined) {
    if (!INTEGER_STRING_PATTERN.test(rawOffset)) {
      return fail(400, "INVALID_PAYLOAD", "offset must be an integer.");
    }
    const n = Number(rawOffset);
    if (!Number.isInteger(n) || n < MIN_OFFSET || n > MAX_OFFSET) {
      return fail(
        400,
        "INVALID_PAYLOAD",
        `offset must be between ${MIN_OFFSET} and ${MAX_OFFSET}.`,
      );
    }
    offset = n;
  }

  return { ok: true, value: { limit, offset } };
}

export function parseTraceListQuery(
  searchParams: URLSearchParams,
): ValidationResult<URLSearchParams> {
  const allowed = new Set([
    "limit",
    "offset",
    "parityStatus",
    "driftDetected",
    "routePattern",
  ]);
  const parsed = parseAllowlistedSearchParams(searchParams, allowed);
  if (!parsed.ok) {
    return parsed;
  }
  const pagination = parsePaginationParams(parsed.value);
  if (!pagination.ok) {
    return pagination;
  }

  const rebuilt = new URLSearchParams();
  rebuilt.set("limit", String(pagination.value.limit));
  rebuilt.set("offset", String(pagination.value.offset));

  const parityStatus = parsed.value.get("parityStatus");
  if (parityStatus !== undefined) {
    if (!PARITY_STATUS_SET.has(parityStatus)) {
      return fail(400, "INVALID_PAYLOAD", "Invalid parityStatus filter value.");
    }
    rebuilt.set("parityStatus", parityStatus);
  }

  const driftDetected = parsed.value.get("driftDetected");
  if (driftDetected !== undefined) {
    if (driftDetected !== "true" && driftDetected !== "false") {
      return fail(
        400,
        "INVALID_PAYLOAD",
        "driftDetected filter must be 'true' or 'false'.",
      );
    }
    rebuilt.set("driftDetected", driftDetected);
  }

  const routePattern = parsed.value.get("routePattern");
  if (routePattern !== undefined) {
    if (
      routePattern.trim().length === 0 ||
      routePattern.length > MAX_ROUTE_PATTERN_LENGTH ||
      ROUTE_FORBIDDEN_CHAR_PATTERN.test(routePattern) ||
      hasAnyControlChar(routePattern)
    ) {
      return fail(400, "INVALID_PAYLOAD", "Invalid routePattern filter value.");
    }
    rebuilt.set("routePattern", routePattern);
  }

  return { ok: true, value: rebuilt };
}

export function buildUpstreamUrl(
  validatedOrigin: string,
  encodedPath: string,
  query?: URLSearchParams,
): ValidationResult<URL> {
  if (!encodedPath.startsWith("/")) {
    return fail(400, "INVALID_PAYLOAD", "Upstream path must be absolute.");
  }
  let target: URL;
  try {
    target = new URL(encodedPath, validatedOrigin);
  } catch {
    return fail(400, "INVALID_PAYLOAD", "Failed to build upstream URL.");
  }
  if (target.origin !== validatedOrigin) {
    return fail(400, "INVALID_PAYLOAD", "Upstream target origin mismatch.");
  }
  if (query !== undefined) {
    const qs = query.toString();
    target.search = qs.length > 0 ? `?${qs}` : "";
  }
  if (target.origin !== validatedOrigin) {
    return fail(400, "INVALID_PAYLOAD", "Upstream target origin mismatch.");
  }
  return { ok: true, value: target };
}

// ---------------------------------------------------------------------------
// Strict ISO-8601 Timestamp Validator (with calendar round-trip check)
// ---------------------------------------------------------------------------

export function isValidIsoTimestamp(value: string): boolean {
  if (!ISO_TIMESTAMP_PATTERN.test(value)) {
    return false;
  }
  const year = Number(value.slice(0, 4));
  const month = Number(value.slice(5, 7));
  const day = Number(value.slice(8, 10));
  const hour = Number(value.slice(11, 13));
  const minute = Number(value.slice(14, 16));
  const second = Number(value.slice(17, 19));

  if (
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > 31 ||
    hour > 23 ||
    minute > 59 ||
    second > 59
  ) {
    return false;
  }

  const checkDate = new Date(Date.UTC(year, month - 1, day));
  if (
    checkDate.getUTCFullYear() !== year ||
    checkDate.getUTCMonth() !== month - 1 ||
    checkDate.getUTCDate() !== day
  ) {
    return false;
  }

  // Validate timezone offset bounds if not Z
  const tzMatch = /([+-])(\d{2}):(\d{2})$/.exec(value);
  if (tzMatch !== null) {
    const tzHour = Number(tzMatch[2]);
    const tzMinute = Number(tzMatch[3]);
    if (tzHour > 23 || tzMinute > 59) {
      return false;
    }
  }

  return Number.isFinite(Date.parse(value));
}

// ---------------------------------------------------------------------------
// Mutating Request Body Validators
// ---------------------------------------------------------------------------

function getFiniteNumber(
  body: Record<string, unknown>,
  key: string,
): ValidationResult<number> {
  const value = body[key];
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return fail(400, "INVALID_PAYLOAD", `${key} must be a finite number.`);
  }
  return { ok: true, value };
}

function getBoolean(
  body: Record<string, unknown>,
  key: string,
): ValidationResult<boolean> {
  const value = body[key];
  if (typeof value !== "boolean") {
    return fail(400, "INVALID_PAYLOAD", `${key} must be a boolean.`);
  }
  return { ok: true, value };
}

function validateReasonText(raw: unknown): ValidationResult<string> {
  if (typeof raw !== "string") {
    return fail(400, "INVALID_PAYLOAD", "reason must be a string.");
  }
  if (hasAnyControlChar(raw) || hasNullOrLoneSurrogate(raw)) {
    return fail(
      400,
      "INVALID_PAYLOAD",
      "reason must not contain control characters, NUL bytes, or lone surrogates.",
    );
  }
  const trimmed = raw.trim();
  if (
    trimmed.length < MIN_OVERRIDE_REASON_LENGTH ||
    raw.length > MAX_OVERRIDE_REASON_LENGTH
  ) {
    return fail(
      400,
      "INVALID_PAYLOAD",
      `reason must be ${MIN_OVERRIDE_REASON_LENGTH}..${MAX_OVERRIDE_REASON_LENGTH} characters.`,
    );
  }
  return { ok: true, value: raw };
}

function validateOptionalActorLabel(
  raw: unknown,
): ValidationResult<string | undefined> {
  if (raw === undefined) {
    return { ok: true, value: undefined };
  }
  if (typeof raw !== "string") {
    return fail(400, "INVALID_PAYLOAD", "label must be a string.");
  }
  if (hasAnyControlChar(raw) || hasNullOrLoneSurrogate(raw)) {
    return fail(
      400,
      "INVALID_PAYLOAD",
      "label must not contain control characters, NUL bytes, or lone surrogates.",
    );
  }
  const stripped = raw.trim();
  if (stripped.length === 0) {
    return { ok: true, value: undefined };
  }
  if (stripped.length > MAX_ACTOR_LABEL_LENGTH) {
    return fail(
      400,
      "INVALID_PAYLOAD",
      `label must be at most ${MAX_ACTOR_LABEL_LENGTH} characters.`,
    );
  }
  if (stripped.toLowerCase() === RESERVED_AUTO_GATE_ACTOR) {
    return fail(
      400,
      "INVALID_PAYLOAD",
      "label 'auto-gate' is reserved for automated gate evaluations.",
    );
  }
  return { ok: true, value: stripped };
}

export function validateCreatePolicyBody(
  parsed: unknown,
): ValidationResult<CreatePolicyInput> {
  const obj = assertStrictPlainObject(
    parsed,
    CREATE_POLICY_ALLOWED_KEYS,
    CREATE_POLICY_REQUIRED_KEYS,
  );
  if (!obj.ok) return obj;
  const b = obj.value;

  const shadowPercent = getFiniteNumber(b, "shadowPercent");
  if (!shadowPercent.ok) return shadowPercent;
  const canaryPercent = getFiniteNumber(b, "canaryPercent");
  if (!canaryPercent.ok) return canaryPercent;
  const allowLiveWrites = getBoolean(b, "allowLiveWrites");
  if (!allowLiveWrites.ok) return allowLiveWrites;
  const minSampleSize = getFiniteNumber(b, "minSampleSize");
  if (!minSampleSize.ok) return minSampleSize;
  const windowSeconds = getFiniteNumber(b, "windowSeconds");
  if (!windowSeconds.ok) return windowSeconds;
  const minParityRate = getFiniteNumber(b, "minParityRate");
  if (!minParityRate.ok) return minParityRate;
  const hardParityFloor = getFiniteNumber(b, "hardParityFloor");
  if (!hardParityFloor.ok) return hardParityFloor;
  const maxErrorRateDelta = getFiniteNumber(b, "maxErrorRateDelta");
  if (!maxErrorRateDelta.ok) return maxErrorRateDelta;
  const maxP99Ratio = getFiniteNumber(b, "maxP99Ratio");
  if (!maxP99Ratio.ok) return maxP99Ratio;
  const maxDbDriftEvents = getFiniteNumber(b, "maxDbDriftEvents");
  if (!maxDbDriftEvents.ok) return maxDbDriftEvents;

  if (
    !Number.isInteger(shadowPercent.value) ||
    shadowPercent.value < 0 ||
    shadowPercent.value > 100
  ) {
    return fail(422, "POLICY_VIOLATION", "shadowPercent must be an integer in 0..100.");
  }
  if (
    !Number.isInteger(canaryPercent.value) ||
    canaryPercent.value < 0 ||
    canaryPercent.value > 100
  ) {
    return fail(422, "POLICY_VIOLATION", "canaryPercent must be an integer in 0..100.");
  }
  if (shadowPercent.value + canaryPercent.value > 100) {
    return fail(
      422,
      "POLICY_VIOLATION",
      "shadowPercent + canaryPercent must be <= 100.",
    );
  }
  if (allowLiveWrites.value && shadowPercent.value > 0) {
    return fail(
      422,
      "POLICY_VIOLATION",
      "allowLiveWrites cannot be true when shadowPercent > 0.",
    );
  }
  if (
    !Number.isInteger(minSampleSize.value) ||
    minSampleSize.value < 1 ||
    minSampleSize.value > MAX_INT4
  ) {
    return fail(
      422,
      "POLICY_VIOLATION",
      `minSampleSize must be an integer in 1..${MAX_INT4}.`,
    );
  }
  if (
    !Number.isInteger(windowSeconds.value) ||
    windowSeconds.value < MIN_WINDOW_SECONDS ||
    windowSeconds.value > MAX_WINDOW_SECONDS
  ) {
    return fail(
      422,
      "POLICY_VIOLATION",
      `windowSeconds must be an integer in ${MIN_WINDOW_SECONDS}..${MAX_WINDOW_SECONDS}.`,
    );
  }
  if (minParityRate.value < 0 || minParityRate.value > 1) {
    return fail(422, "POLICY_VIOLATION", "minParityRate must be in 0..1.");
  }
  if (hardParityFloor.value < 0 || hardParityFloor.value > minParityRate.value) {
    return fail(
      422,
      "POLICY_VIOLATION",
      "hardParityFloor must be in 0..minParityRate.",
    );
  }
  if (maxErrorRateDelta.value < 0 || maxErrorRateDelta.value > 1) {
    return fail(422, "POLICY_VIOLATION", "maxErrorRateDelta must be in 0..1.");
  }
  if (maxP99Ratio.value < 1 || maxP99Ratio.value > MAX_POLICY_P99_RATIO) {
    return fail(
      422,
      "POLICY_VIOLATION",
      `maxP99Ratio must be in 1..${MAX_POLICY_P99_RATIO}.`,
    );
  }
  if (
    !Number.isInteger(maxDbDriftEvents.value) ||
    maxDbDriftEvents.value < 0 ||
    maxDbDriftEvents.value > MAX_INT4
  ) {
    return fail(
      422,
      "POLICY_VIOLATION",
      `maxDbDriftEvents must be an integer in 0..${MAX_INT4}.`,
    );
  }

  return {
    ok: true,
    value: {
      shadowPercent: shadowPercent.value,
      canaryPercent: canaryPercent.value,
      allowLiveWrites: allowLiveWrites.value,
      minSampleSize: minSampleSize.value,
      windowSeconds: windowSeconds.value,
      minParityRate: minParityRate.value,
      hardParityFloor: hardParityFloor.value,
      maxErrorRateDelta: maxErrorRateDelta.value,
      maxP99Ratio: maxP99Ratio.value,
      maxDbDriftEvents: maxDbDriftEvents.value,
    },
  };
}

export function validateEvaluateGateBody(
  parsed: unknown,
): ValidationResult<EvaluateGateInput> {
  const obj = assertStrictPlainObject(parsed, EVALUATE_GATE_ALLOWED_KEYS);
  if (!obj.ok) return obj;
  const b = obj.value;

  const rawStart = b["windowStart"];
  const rawEnd = b["windowEnd"];

  if (rawStart !== undefined && typeof rawStart !== "string") {
    return fail(400, "INVALID_PAYLOAD", "windowStart must be an ISO-8601 string.");
  }
  if (rawEnd !== undefined && typeof rawEnd !== "string") {
    return fail(400, "INVALID_PAYLOAD", "windowEnd must be an ISO-8601 string.");
  }

  if (rawStart !== undefined && !isValidIsoTimestamp(rawStart)) {
    return fail(
      400,
      "INVALID_PAYLOAD",
      "windowStart must be a valid ISO-8601 timestamp with timezone.",
    );
  }
  if (rawEnd !== undefined && !isValidIsoTimestamp(rawEnd)) {
    return fail(
      400,
      "INVALID_PAYLOAD",
      "windowEnd must be a valid ISO-8601 timestamp with timezone.",
    );
  }

  if ((rawStart !== undefined) !== (rawEnd !== undefined)) {
    return fail(
      400,
      "INVALID_PAYLOAD",
      "Specify both windowStart and windowEnd, or omit both.",
    );
  }

  if (rawStart !== undefined && rawEnd !== undefined) {
    const startMs = Date.parse(rawStart);
    const endMs = Date.parse(rawEnd);
    const spanMs = endMs - startMs;
    if (spanMs <= 0 || spanMs > MAX_WINDOW_SECONDS * 1_000) {
      return fail(
        400,
        "INVALID_PAYLOAD",
        `Window span must be greater than 0 and at most ${MAX_WINDOW_SECONDS} seconds.`,
      );
    }
  }

  return {
    ok: true,
    value: {
      ...(rawStart !== undefined ? { windowStart: rawStart } : {}),
      ...(rawEnd !== undefined ? { windowEnd: rawEnd } : {}),
    },
  };
}

export function validateManualRollbackBody(
  parsed: unknown,
): ValidationResult<ManualRollbackInput> {
  const obj = assertStrictPlainObject(parsed, ROLLBACK_ALLOWED_KEYS, ["reason"]);
  if (!obj.ok) return obj;
  const reason = validateReasonText(obj.value["reason"]);
  if (!reason.ok) return reason;
  const label = validateOptionalActorLabel(obj.value["label"]);
  if (!label.ok) return label;
  return {
    ok: true,
    value: {
      reason: reason.value,
      ...(label.value !== undefined ? { label: label.value } : {}),
    },
  };
}

export function validateManualOverrideBody(
  parsed: unknown,
): ValidationResult<ManualOverrideInput> {
  const obj = assertStrictPlainObject(parsed, OVERRIDE_ALLOWED_KEYS, [
    "decision",
    "reason",
  ]);
  if (!obj.ok) return obj;
  const rawDecision = obj.value["decision"];
  if (typeof rawDecision !== "string" || !GATE_DECISION_SET.has(rawDecision)) {
    return fail(
      400,
      "INVALID_PAYLOAD",
      "decision must be 'PASS', 'HOLD', or 'ROLLBACK'.",
    );
  }
  const reason = validateReasonText(obj.value["reason"]);
  if (!reason.ok) return reason;
  const label = validateOptionalActorLabel(obj.value["label"]);
  if (!label.ok) return label;

  return {
    ok: true,
    value: {
      decision: rawDecision as GateDecision,
      reason: reason.value,
      ...(label.value !== undefined ? { label: label.value } : {}),
    },
  };
}

// ---------------------------------------------------------------------------
// Upstream Safe Error Envelope & Retry-After Parsing
// ---------------------------------------------------------------------------

function safeUtf16Slice(value: string, maxChars: number): string {
  if (value.length <= maxChars) {
    return value;
  }
  if (maxChars <= 0) {
    return "";
  }
  let end = maxChars;
  const lastCodeUnit = value.charCodeAt(end - 1);
  if (lastCodeUnit >= 0xd800 && lastCodeUnit <= 0xdbff) {
    end -= 1;
  }
  return value.slice(0, end);
}

export function parseUpstreamErrorEnvelope(
  parsed: unknown,
  fallbackRequestId: string,
): SafeErrorEnvelope | null {
  if (!isPlainObject(parsed)) {
    return null;
  }
  const errorCode = parsed["errorCode"];
  const message = parsed["message"];
  const requestId = parsed["requestId"];
  if (
    typeof errorCode !== "string" ||
    !UPSTREAM_ERROR_CODE_SET.has(errorCode) ||
    typeof message !== "string" ||
    typeof requestId !== "string"
  ) {
    return null;
  }
  if (hasNullOrLoneSurrogate(message) || hasAnyControlChar(message)) {
    return null;
  }
  const safeMessage = safeUtf16Slice(message, MAX_ERROR_MESSAGE_LENGTH);
  const safeRequestId = sanitizeRequestId(requestId, fallbackRequestId);
  return {
    errorCode: errorCode as UpstreamErrorCode,
    message: safeMessage,
    requestId: safeRequestId,
  };
}

export function sanitizeRetryAfterHeader(
  raw: string | string[] | null | undefined,
): string | null {
  const value = Array.isArray(raw) ? raw[0] : raw;
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  if (!POSITIVE_INT_PATTERN.test(trimmed)) {
    return null;
  }
  const seconds = Number(trimmed);
  if (!Number.isInteger(seconds) || seconds < 1) {
    return null;
  }
  return String(Math.min(seconds, MAX_RETRY_AFTER_SECONDS));
}
