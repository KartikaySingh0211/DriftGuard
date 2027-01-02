/**
 * Strict contract validation and HMAC-SHA256 authentication helpers for DriftGuard.
 *
 * Security invariants:
 *   - Strict `additionalProperties: false` on envelope, trace, side, and mutation objects.
 *   - Recursive prototype-pollution key rejection (`__proto__`, `constructor`, `prototype`)
 *     including non-enumerable own keys via `Object.getOwnPropertyNames`.
 *   - Hard block on `mode: "shadow"` paired with `sideEffectMode: "live_canary"`.
 *   - Structured safe error envelopes that never echo raw secrets, signatures, keys, or bodies.
 *   - Zero silent fallback from invalid/incomplete HMAC headers to Bearer auth.
 *   - PostgreSQL `jsonb::text` byte-length parity via `estimatePgJsonbByteLength`.
 */

import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";

import {
  ALLOWED_HEADER_NAMES,
  AUTH_HEADERS,
  BATCH_ID_PATTERN,
  BEARER_PREFIX,
  CONTROL_CHAR_PATTERN,
  CORRELATION_STATUSES,
  DB_OPERATIONS,
  EVENT_KEY_PATTERN,
  HMAC_MAX_SKEW_SECONDS,
  HMAC_SIGNATURE_PATTERN,
  HTTP_METHODS,
  IDEMPOTENCY_KEY_PATTERN,
  KEY_ID_PATTERN,
  MAX_BODY_PREVIEW_BYTES,
  MAX_DB_MUTATIONS_PER_TRACE,
  MAX_DIFF_SUMMARY_BYTES,
  MAX_HEADERS_PREVIEW_BYTES,
  MAX_HTTP_STATUS,
  MAX_INGEST_PAYLOAD_BYTES,
  MAX_INT4,
  MAX_ORPHAN_MUTATIONS_PER_BATCH,
  MAX_REDACTION_DEPTH,
  MAX_ROUTE_PATTERN_LENGTH,
  MAX_SAFETY_SCAN_NODES,
  MAX_TRACES_PER_BATCH,
  MIN_HTTP_STATUS,
  MIN_ROUTE_PATTERN_LENGTH,
  MIN_TRACES_PER_BATCH,
  PARITY_STATUSES,
  PROTOTYPE_POLLUTION_KEYS,
  REDACTION_VERSION_PATTERN,
  ROUTE_FORBIDDEN_CHAR_PATTERN,
  ROW_FINGERPRINT_PATTERN,
  RUNTIME_SIDES,
  SIDE_EFFECT_MODES,
  TABLE_NAME_PATTERN,
  TRACE_KEY_PATTERN,
  TRAFFIC_MODES,
  UNIX_TIMESTAMP_SECONDS_PATTERN,
  UUID_PATTERN,
} from "./constants.js";
import { estimatePgJsonbByteLength, isDeniedHeaderName } from "./redactor.js";
import type {
  AuthModeResult,
  CorrelationStatus,
  DbOperation,
  HeaderMap,
  HmacVerifyOptions,
  HttpMethod,
  IngestionBatchRequest,
  IngestionDbMutationPayload,
  IngestionOrphanMutationPayload,
  IngestionSidePayload,
  IngestionTracePayload,
  JsonValue,
  ParityStatus,
  RuntimeSide,
  SafeErrorCode,
  SideEffectMode,
  TrafficMode,
  ValidationFailure,
  ValidationResult,
} from "./types.js";

const ENVELOPE_KEYS: ReadonlySet<string> = new Set([
  "migrationId",
  "batchId",
  "traces",
  "orphanMutations",
]);

const TRACE_KEYS: ReadonlySet<string> = new Set([
  "traceKey",
  "routePattern",
  "httpMethod",
  "mode",
  "idempotencyKey",
  "sideEffectMode",
  "capturedAt",
  "baseline",
  "candidate",
  "capturedHeaders",
  "parityStatus",
  "diffSummary",
  "driftDetected",
  "redactionApplied",
  "redactionVersion",
  "redactedFieldCount",
  "dbMutations",
]);

const SIDE_KEYS: ReadonlySet<string> = new Set(["status", "latencyMs", "body", "bodyTruncated"]);

const DB_MUTATION_KEYS: ReadonlySet<string> = new Set([
  "runtimeSide",
  "tableName",
  "operation",
  "rowFingerprint",
  "lagMs",
  "driftAgainstBaseline",
  "occurredAt",
]);

const ORPHAN_MUTATION_KEYS: ReadonlySet<string> = new Set([
  "eventKey",
  "traceKey",
  "correlationStatus",
  ...DB_MUTATION_KEYS,
]);

const HTTP_METHOD_SET: ReadonlySet<string> = new Set(HTTP_METHODS);
const TRAFFIC_MODE_SET: ReadonlySet<string> = new Set(TRAFFIC_MODES);
const SIDE_EFFECT_MODE_SET: ReadonlySet<string> = new Set(SIDE_EFFECT_MODES);
const PARITY_STATUS_SET: ReadonlySet<string> = new Set(PARITY_STATUSES);
const RUNTIME_SIDE_SET: ReadonlySet<string> = new Set(RUNTIME_SIDES);
const DB_OPERATION_SET: ReadonlySet<string> = new Set(DB_OPERATIONS);
const CORRELATION_STATUS_SET: ReadonlySet<string> = new Set(CORRELATION_STATUSES);

const MAX_SAFETY_DEPTH = MAX_REDACTION_DEPTH + 4;
const BEARER_PREFIX_LENGTH = BEARER_PREFIX.length;
const ISO_TIMESTAMP_PARTS_PATTERN =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(?:Z|([+-])(\d{2}):(\d{2}))$/;

type SafetyScanResult =
  | { kind: "none" }
  | { kind: "prototype_pollution" }
  | {
      kind: "limit_exceeded";
      reason: "max node limit exceeded" | "circular reference" | "max nesting depth exceeded";
    };

type JsonSizeCheckResult = "ok" | "not_json" | "too_large";

function resolveRequestId(requestId?: string): string {
  if (
    typeof requestId === "string" &&
    requestId.length >= 1 &&
    requestId.length <= 128 &&
    !CONTROL_CHAR_PATTERN.test(requestId)
  ) {
    return requestId;
  }
  return randomUUID();
}

function fail(
  httpStatus: ValidationFailure["httpStatus"],
  errorCode: SafeErrorCode,
  message: string,
  requestId: string,
): ValidationFailure {
  return {
    ok: false,
    httpStatus,
    error: {
      errorCode,
      message,
      requestId,
    },
  };
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

function hasUnknownKeys(obj: Record<string, unknown>, allowedKeys: ReadonlySet<string>): boolean {
  for (const key of Object.keys(obj)) {
    if (!allowedKeys.has(key)) {
      return true;
    }
  }
  return false;
}

function isValidNonNegativeInt4(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= MAX_INT4;
}

/**
 * Iterative, bounded prototype-pollution and structural safety scanner for untrusted inputs.
 * Uses `Object.getOwnPropertyNames` so both enumerable and non-enumerable own
 * `__proto__` / `constructor` / `prototype` keys are caught on objects and arrays.
 */
function scanPayloadSafety(root: unknown): SafetyScanResult {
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
      return { kind: "limit_exceeded", reason: "max node limit exceeded" };
    }

    const { value, depth } = entry;
    if (typeof value !== "object" || value === null) {
      continue;
    }

    if (seen.has(value)) {
      return { kind: "limit_exceeded", reason: "circular reference" };
    }
    if (depth > MAX_SAFETY_DEPTH) {
      return { kind: "limit_exceeded", reason: "max nesting depth exceeded" };
    }
    seen.add(value);

    const ownNames = Object.getOwnPropertyNames(value);
    for (let i = 0; i < ownNames.length; i += 1) {
      const name = ownNames[i];
      if (name !== undefined && PROTOTYPE_POLLUTION_KEYS.has(name)) {
        return { kind: "prototype_pollution" };
      }
    }

    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i += 1) {
        stack.push({
          value: value[i],
          depth: depth + 1,
        });
      }
      continue;
    }

    const record = value as Record<string, unknown>;
    const enumerableKeys = Object.keys(record);
    for (let i = 0; i < enumerableKeys.length; i += 1) {
      const key = enumerableKeys[i];
      if (key !== undefined) {
        stack.push({
          value: record[key],
          depth: depth + 1,
        });
      }
    }
  }

  return { kind: "none" };
}

/**
 * Strict ISO-8601 timestamp validator with timezone and calendar round-trip verification.
 * Rejects rollover dates such as `2026-02-29T00:00:00Z`, `2026-02-31T00:00:00Z`, and `2026-04-31T00:00:00Z`.
 */
export function isValidIsoTimestamp(value: unknown): value is string {
  if (typeof value !== "string") {
    return false;
  }
  const match = ISO_TIMESTAMP_PARTS_PATTERN.exec(value);
  if (match === null) {
    return false;
  }

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const offsetHourStr = match[8];
  const offsetMinuteStr = match[9];

  if (
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > 31 ||
    hour < 0 ||
    hour > 23 ||
    minute < 0 ||
    minute > 59 ||
    second < 0 ||
    second > 59
  ) {
    return false;
  }

  if (offsetHourStr !== undefined && offsetMinuteStr !== undefined) {
    const offsetHour = Number(offsetHourStr);
    const offsetMinute = Number(offsetMinuteStr);
    if (offsetHour > 23 || offsetMinute > 59) {
      return false;
    }
  }

  // Use `setUTCFullYear` so years 0000..0099 are not shifted to 1900..1999.
  const utcCheck = new Date(0);
  utcCheck.setUTCFullYear(year, month - 1, day);
  utcCheck.setUTCHours(hour, minute, second, 0);

  if (
    utcCheck.getUTCFullYear() !== year ||
    utcCheck.getUTCMonth() !== month - 1 ||
    utcCheck.getUTCDate() !== day
  ) {
    return false;
  }

  return Number.isFinite(Date.parse(value));
}

/**
 * Verify a value is strictly JSON-serializable (rejects `undefined`, functions, symbols,
 * `bigint`, non-finite numbers, sparse arrays, and non-plain object instances).
 */
function isStrictJsonValue(root: unknown): boolean {
  const seen = new WeakSet<object>();
  const stack: unknown[] = [root];
  let visited = 0;

  while (stack.length > 0) {
    visited += 1;
    if (visited > MAX_SAFETY_SCAN_NODES) {
      return false;
    }

    const current = stack.pop();
    if (current === null) {
      continue;
    }

    const currentType = typeof current;
    if (currentType === "string" || currentType === "boolean") {
      continue;
    }
    if (currentType === "number") {
      if (!Number.isFinite(current as number)) {
        return false;
      }
      continue;
    }
    if (currentType !== "object") {
      return false;
    }

    const obj = current as object;
    if (seen.has(obj)) {
      return false;
    }
    seen.add(obj);

    if (Array.isArray(obj)) {
      for (let i = 0; i < obj.length; i += 1) {
        if (!Object.prototype.hasOwnProperty.call(obj, i)) {
          return false;
        }
        stack.push(obj[i]);
      }
      continue;
    }

    if (!isPlainRecord(obj)) {
      return false;
    }

    for (const key of Object.keys(obj)) {
      stack.push(obj[key]);
    }
  }

  return true;
}

function checkJsonByteSize(value: unknown, maxBytes: number): JsonSizeCheckResult {
  if (!isStrictJsonValue(value)) {
    return "not_json";
  }
  try {
    const serialized = JSON.stringify(value);
    if (serialized === undefined) {
      return "not_json";
    }
    return estimatePgJsonbByteLength(serialized) <= maxBytes ? "ok" : "too_large";
  } catch {
    return "not_json";
  }
}

function validateJsonField(
  value: unknown,
  maxBytes: number,
  path: string,
  reqId: string,
): ValidationFailure | null {
  const sizeCheck = checkJsonByteSize(value, maxBytes);
  if (sizeCheck === "not_json") {
    return fail(
      400,
      "INVALID_PAYLOAD",
      `${path} must be a valid JSON value (no undefined, functions, symbols, or non-finite numbers).`,
      reqId,
    );
  }
  if (sizeCheck === "too_large") {
    return fail(
      400,
      "INVALID_PAYLOAD",
      `${path} exceeds maximum preview size of ${maxBytes} bytes.`,
      reqId,
    );
  }
  return null;
}

function getHeaderCaseInsensitive(
  headers: HeaderMap,
  targetLowerName: string,
): { present: boolean; value: string | undefined; ambiguous: boolean } {
  let found = false;
  let value: string | undefined;
  let ambiguous = false;

  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() !== targetLowerName) {
      continue;
    }
    const rawVal = headers[key];
    if (rawVal === undefined) {
      continue;
    }
    if (found) {
      ambiguous = true;
      continue;
    }
    found = true;
    if (Array.isArray(rawVal)) {
      ambiguous = true;
    } else if (typeof rawVal === "string") {
      value = rawVal;
    } else {
      ambiguous = true;
    }
  }

  return { present: found, value, ambiguous };
}

function assertSafeCanonicalToken(value: string, label: "timestamp" | "keyId"): void {
  if (typeof value !== "string" || value.length === 0 || CONTROL_CHAR_PATTERN.test(value)) {
    throw new RangeError(`HMAC ${label} must be a non-empty string without control characters.`);
  }
}

// ---------------------------------------------------------------------------
// Content-Type & Raw Payload Size Guard
// ---------------------------------------------------------------------------

/**
 * Validate `Content-Type` (`application/json` only) and raw payload byte size (`<= 2 MiB`).
 */
export function validateContentTypeAndSize(
  contentType: string | string[] | undefined,
  rawByteLength: number,
  requestId?: string,
): ValidationResult<{ mediaType: "application/json"; rawByteLength: number }> {
  const reqId = resolveRequestId(requestId);

  if (typeof contentType !== "string") {
    return fail(415, "UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json.", reqId);
  }

  const mediaType = contentType.split(";", 1)[0]?.trim().toLowerCase();
  if (mediaType !== "application/json") {
    return fail(415, "UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json.", reqId);
  }

  if (!Number.isInteger(rawByteLength) || rawByteLength < 0) {
    return fail(
      400,
      "INVALID_PAYLOAD",
      "Payload byte length must be a non-negative integer.",
      reqId,
    );
  }

  if (rawByteLength > MAX_INGEST_PAYLOAD_BYTES) {
    return fail(
      413,
      "PAYLOAD_TOO_LARGE",
      `Payload exceeds maximum allowed size of ${MAX_INGEST_PAYLOAD_BYTES} bytes.`,
      reqId,
    );
  }

  return {
    ok: true,
    value: {
      mediaType: "application/json",
      rawByteLength,
    },
  };
}

// ---------------------------------------------------------------------------
// Ingestion Batch Contract Validator Helpers
// ---------------------------------------------------------------------------

function validateSidePayload(
  raw: unknown,
  path: string,
  reqId: string,
): ValidationResult<IngestionSidePayload> {
  if (!isPlainRecord(raw)) {
    return fail(400, "INVALID_PAYLOAD", `${path} must be a JSON object.`, reqId);
  }

  if (hasUnknownKeys(raw, SIDE_KEYS)) {
    return fail(400, "INVALID_PAYLOAD", `${path} contains unsupported property.`, reqId);
  }

  const status = raw["status"];
  if (
    typeof status !== "number" ||
    !Number.isInteger(status) ||
    status < MIN_HTTP_STATUS ||
    status > MAX_HTTP_STATUS
  ) {
    return fail(
      400,
      "INVALID_PAYLOAD",
      `${path}.status must be an integer between ${MIN_HTTP_STATUS} and ${MAX_HTTP_STATUS}.`,
      reqId,
    );
  }

  const latencyMs = raw["latencyMs"];
  if (!isValidNonNegativeInt4(latencyMs)) {
    return fail(
      400,
      "INVALID_PAYLOAD",
      `${path}.latencyMs must be an integer between 0 and ${MAX_INT4}.`,
      reqId,
    );
  }

  const side: IngestionSidePayload = { status, latencyMs };

  if (Object.prototype.hasOwnProperty.call(raw, "body")) {
    const body = raw["body"];
    const bodyErr = validateJsonField(body, MAX_BODY_PREVIEW_BYTES, `${path}.body`, reqId);
    if (bodyErr !== null) {
      return bodyErr;
    }
    side.body = body as JsonValue;
  }

  if (Object.prototype.hasOwnProperty.call(raw, "bodyTruncated")) {
    const truncated = raw["bodyTruncated"];
    if (typeof truncated !== "boolean") {
      return fail(400, "INVALID_PAYLOAD", `${path}.bodyTruncated must be a boolean.`, reqId);
    }
    side.bodyTruncated = truncated;
  }

  return { ok: true, value: side };
}

function validateCapturedHeaders(
  rawHeaders: unknown,
  path: string,
  reqId: string,
): ValidationResult<Record<string, string> | null> {
  if (rawHeaders === null) {
    return { ok: true, value: null };
  }

  if (!isPlainRecord(rawHeaders)) {
    return fail(
      400,
      "INVALID_PAYLOAD",
      `${path} must be null or a JSON object of string values.`,
      reqId,
    );
  }

  const sanitizedCopy = Object.create(null) as Record<string, string>;
  for (const rawKey of Object.keys(rawHeaders)) {
    const normalized = rawKey.trim().toLowerCase();
    if (isDeniedHeaderName(normalized)) {
      return fail(422, "POLICY_VIOLATION", `${path} contains a forbidden header name.`, reqId);
    }
    if (!ALLOWED_HEADER_NAMES.has(normalized)) {
      return fail(
        422,
        "POLICY_VIOLATION",
        `${path} contains a header name not on the allowlist.`,
        reqId,
      );
    }
    if (Object.prototype.hasOwnProperty.call(sanitizedCopy, normalized)) {
      return fail(
        400,
        "INVALID_PAYLOAD",
        `${path} contains duplicate header names after normalization.`,
        reqId,
      );
    }
    const headerVal = rawHeaders[rawKey];
    if (typeof headerVal !== "string") {
      return fail(400, "INVALID_PAYLOAD", `${path} values must be strings.`, reqId);
    }
    if (CONTROL_CHAR_PATTERN.test(headerVal)) {
      return fail(
        400,
        "INVALID_PAYLOAD",
        `${path} values must not contain control characters.`,
        reqId,
      );
    }
    sanitizedCopy[normalized] = headerVal;
  }

  const headersErr = validateJsonField(sanitizedCopy, MAX_HEADERS_PREVIEW_BYTES, path, reqId);
  if (headersErr !== null) {
    return headersErr;
  }

  return { ok: true, value: sanitizedCopy };
}

function validateRedactionFields(
  raw: Record<string, unknown>,
  path: string,
  reqId: string,
): ValidationResult<{
  redactionApplied: true;
  redactionVersion: string;
  redactedFieldCount: number;
}> {
  const redactionApplied = raw["redactionApplied"];
  if (redactionApplied !== true) {
    return fail(422, "POLICY_VIOLATION", `${path}.redactionApplied must be true.`, reqId);
  }

  const redactionVersion = raw["redactionVersion"];
  if (typeof redactionVersion !== "string" || !REDACTION_VERSION_PATTERN.test(redactionVersion)) {
    return fail(
      400,
      "INVALID_PAYLOAD",
      `${path}.redactionVersion must be 1..32 valid version characters.`,
      reqId,
    );
  }

  const redactedFieldCount = raw["redactedFieldCount"];
  if (!isValidNonNegativeInt4(redactedFieldCount)) {
    return fail(
      400,
      "INVALID_PAYLOAD",
      `${path}.redactedFieldCount must be an integer between 0 and ${MAX_INT4}.`,
      reqId,
    );
  }

  return {
    ok: true,
    value: {
      redactionApplied: true,
      redactionVersion,
      redactedFieldCount,
    },
  };
}

function validateCommonDbMutationFields(
  raw: Record<string, unknown>,
  path: string,
  reqId: string,
): ValidationResult<IngestionDbMutationPayload> {
  const runtimeSide = raw["runtimeSide"];
  if (typeof runtimeSide !== "string" || !RUNTIME_SIDE_SET.has(runtimeSide)) {
    return fail(
      400,
      "INVALID_PAYLOAD",
      `${path}.runtimeSide must be 'baseline' or 'candidate'.`,
      reqId,
    );
  }

  const tableName = raw["tableName"];
  if (typeof tableName !== "string" || !TABLE_NAME_PATTERN.test(tableName)) {
    return fail(400, "INVALID_PAYLOAD", `${path}.tableName has an invalid format.`, reqId);
  }

  const operation = raw["operation"];
  if (typeof operation !== "string" || !DB_OPERATION_SET.has(operation)) {
    return fail(
      400,
      "INVALID_PAYLOAD",
      `${path}.operation must be 'INSERT', 'UPDATE', or 'DELETE'.`,
      reqId,
    );
  }

  const rowFingerprint = raw["rowFingerprint"];
  if (typeof rowFingerprint !== "string" || !ROW_FINGERPRINT_PATTERN.test(rowFingerprint)) {
    return fail(
      400,
      "INVALID_PAYLOAD",
      `${path}.rowFingerprint must match 'sha256:<64 lowercase hex chars>'.`,
      reqId,
    );
  }

  const mutation: IngestionDbMutationPayload = {
    runtimeSide: runtimeSide as RuntimeSide,
    tableName,
    operation: operation as DbOperation,
    rowFingerprint,
  };

  if (Object.prototype.hasOwnProperty.call(raw, "lagMs")) {
    const lagMs = raw["lagMs"];
    if (!isValidNonNegativeInt4(lagMs)) {
      return fail(
        400,
        "INVALID_PAYLOAD",
        `${path}.lagMs must be an integer between 0 and ${MAX_INT4}.`,
        reqId,
      );
    }
    mutation.lagMs = lagMs;
  }

  if (Object.prototype.hasOwnProperty.call(raw, "driftAgainstBaseline")) {
    const drift = raw["driftAgainstBaseline"];
    if (typeof drift !== "boolean") {
      return fail(400, "INVALID_PAYLOAD", `${path}.driftAgainstBaseline must be a boolean.`, reqId);
    }
    mutation.driftAgainstBaseline = drift;
  }

  if (Object.prototype.hasOwnProperty.call(raw, "occurredAt")) {
    const occurredAt = raw["occurredAt"];
    if (!isValidIsoTimestamp(occurredAt)) {
      return fail(
        400,
        "INVALID_PAYLOAD",
        `${path}.occurredAt must be a valid ISO-8601 timestamp with timezone.`,
        reqId,
      );
    }
    mutation.occurredAt = occurredAt;
  }

  return { ok: true, value: mutation };
}

function validateDbMutation(
  raw: unknown,
  path: string,
  reqId: string,
): ValidationResult<IngestionDbMutationPayload> {
  if (!isPlainRecord(raw)) {
    return fail(400, "INVALID_PAYLOAD", `${path} must be a JSON object.`, reqId);
  }

  if (hasUnknownKeys(raw, DB_MUTATION_KEYS)) {
    return fail(400, "INVALID_PAYLOAD", `${path} contains unsupported property.`, reqId);
  }

  return validateCommonDbMutationFields(raw, path, reqId);
}

function validateOrphanMutation(
  raw: unknown,
  path: string,
  reqId: string,
): ValidationResult<IngestionOrphanMutationPayload> {
  if (!isPlainRecord(raw)) {
    return fail(400, "INVALID_PAYLOAD", `${path} must be a JSON object.`, reqId);
  }

  if (hasUnknownKeys(raw, ORPHAN_MUTATION_KEYS)) {
    return fail(400, "INVALID_PAYLOAD", `${path} contains unsupported property.`, reqId);
  }

  const eventKey = raw["eventKey"];
  if (typeof eventKey !== "string" || !EVENT_KEY_PATTERN.test(eventKey)) {
    return fail(
      400,
      "INVALID_PAYLOAD",
      `${path}.eventKey must match 'sha256:<64 lowercase hex chars>'.`,
      reqId,
    );
  }

  const traceKey = raw["traceKey"];
  if (typeof traceKey !== "string" || !TRACE_KEY_PATTERN.test(traceKey)) {
    return fail(400, "INVALID_PAYLOAD", `${path}.traceKey must be 16..128 safe characters.`, reqId);
  }

  const commonRes = validateCommonDbMutationFields(raw, path, reqId);
  if (!commonRes.ok) {
    return commonRes;
  }

  let correlationStatus: CorrelationStatus | undefined;
  if (Object.prototype.hasOwnProperty.call(raw, "correlationStatus")) {
    const rawStatus = raw["correlationStatus"];
    if (typeof rawStatus !== "string" || !CORRELATION_STATUS_SET.has(rawStatus)) {
      return fail(
        400,
        "INVALID_PAYLOAD",
        `${path}.correlationStatus must be one of ${CORRELATION_STATUSES.join(", ")}.`,
        reqId,
      );
    }
    correlationStatus = rawStatus as CorrelationStatus;
  }

  return {
    ok: true,
    value: {
      eventKey,
      traceKey,
      ...commonRes.value,
      ...(correlationStatus !== undefined ? { correlationStatus } : {}),
    },
  };
}

function validateOrphanMutations(
  rawMutations: unknown,
  reqId: string,
): ValidationResult<IngestionOrphanMutationPayload[]> {
  if (!Array.isArray(rawMutations)) {
    return fail(400, "INVALID_PAYLOAD", "orphanMutations must be an array.", reqId);
  }
  if (rawMutations.length > MAX_ORPHAN_MUTATIONS_PER_BATCH) {
    return fail(
      400,
      "INVALID_PAYLOAD",
      `orphanMutations exceeds maximum of ${MAX_ORPHAN_MUTATIONS_PER_BATCH} entries.`,
      reqId,
    );
  }
  const mutations: IngestionOrphanMutationPayload[] = [];
  for (let m = 0; m < rawMutations.length; m += 1) {
    const mutRes = validateOrphanMutation(rawMutations[m], `orphanMutations[${m}]`, reqId);
    if (!mutRes.ok) {
      return mutRes;
    }
    mutations.push(mutRes.value);
  }
  return { ok: true, value: mutations };
}

function validateDbMutations(
  rawMutations: unknown,
  path: string,
  reqId: string,
): ValidationResult<IngestionDbMutationPayload[]> {
  if (!Array.isArray(rawMutations)) {
    return fail(400, "INVALID_PAYLOAD", `${path} must be an array.`, reqId);
  }
  if (rawMutations.length > MAX_DB_MUTATIONS_PER_TRACE) {
    return fail(
      400,
      "INVALID_PAYLOAD",
      `${path} exceeds maximum of ${MAX_DB_MUTATIONS_PER_TRACE} entries.`,
      reqId,
    );
  }
  const mutations: IngestionDbMutationPayload[] = [];
  for (let m = 0; m < rawMutations.length; m += 1) {
    const mutRes = validateDbMutation(rawMutations[m], `${path}[${m}]`, reqId);
    if (!mutRes.ok) {
      return mutRes;
    }
    mutations.push(mutRes.value);
  }
  return { ok: true, value: mutations };
}

function validateTrace(
  raw: unknown,
  index: number,
  reqId: string,
): ValidationResult<IngestionTracePayload> {
  const path = `traces[${index}]`;
  if (!isPlainRecord(raw)) {
    return fail(400, "INVALID_PAYLOAD", `${path} must be a JSON object.`, reqId);
  }

  if (hasUnknownKeys(raw, TRACE_KEYS)) {
    return fail(400, "INVALID_PAYLOAD", `${path} contains unsupported property.`, reqId);
  }

  const traceKey = raw["traceKey"];
  if (typeof traceKey !== "string" || !TRACE_KEY_PATTERN.test(traceKey)) {
    return fail(400, "INVALID_PAYLOAD", `${path}.traceKey must be 16..128 safe characters.`, reqId);
  }

  const routePattern = raw["routePattern"];
  if (
    typeof routePattern !== "string" ||
    routePattern.trim().length < MIN_ROUTE_PATTERN_LENGTH ||
    routePattern.length > MAX_ROUTE_PATTERN_LENGTH ||
    ROUTE_FORBIDDEN_CHAR_PATTERN.test(routePattern) ||
    CONTROL_CHAR_PATTERN.test(routePattern)
  ) {
    return fail(
      400,
      "INVALID_PAYLOAD",
      `${path}.routePattern must be 1..256 non-blank characters without query strings, fragments, or control characters.`,
      reqId,
    );
  }

  const httpMethod = raw["httpMethod"];
  if (typeof httpMethod !== "string" || !HTTP_METHOD_SET.has(httpMethod)) {
    return fail(400, "INVALID_PAYLOAD", `${path}.httpMethod must be a supported HTTP verb.`, reqId);
  }

  const mode = raw["mode"];
  if (typeof mode !== "string" || !TRAFFIC_MODE_SET.has(mode)) {
    return fail(400, "INVALID_PAYLOAD", `${path}.mode must be 'shadow' or 'canary'.`, reqId);
  }

  const sideEffectMode = raw["sideEffectMode"];
  if (typeof sideEffectMode !== "string" || !SIDE_EFFECT_MODE_SET.has(sideEffectMode)) {
    return fail(
      400,
      "INVALID_PAYLOAD",
      `${path}.sideEffectMode must be 'isolated', 'dry_run', 'mocked', or 'live_canary'.`,
      reqId,
    );
  }

  // HARD INVARIANT: shadow traffic must NEVER execute live canary side effects.
  if (mode === "shadow" && sideEffectMode === "live_canary") {
    return fail(
      422,
      "POLICY_VIOLATION",
      `${path} violates safety invariant: mode 'shadow' cannot use sideEffectMode 'live_canary'.`,
      reqId,
    );
  }

  const capturedAt = raw["capturedAt"];
  if (!isValidIsoTimestamp(capturedAt)) {
    return fail(
      400,
      "INVALID_PAYLOAD",
      `${path}.capturedAt must be a valid ISO-8601 timestamp with timezone.`,
      reqId,
    );
  }

  const redactionRes = validateRedactionFields(raw, path, reqId);
  if (!redactionRes.ok) {
    return redactionRes;
  }

  const trace: IngestionTracePayload = {
    traceKey,
    routePattern,
    httpMethod: httpMethod as HttpMethod,
    mode: mode as TrafficMode,
    sideEffectMode: sideEffectMode as SideEffectMode,
    capturedAt,
    redactionApplied: redactionRes.value.redactionApplied,
    redactionVersion: redactionRes.value.redactionVersion,
    redactedFieldCount: redactionRes.value.redactedFieldCount,
  };

  if (Object.prototype.hasOwnProperty.call(raw, "idempotencyKey")) {
    const idempotencyKey = raw["idempotencyKey"];
    if (
      idempotencyKey !== null &&
      (typeof idempotencyKey !== "string" || !IDEMPOTENCY_KEY_PATTERN.test(idempotencyKey))
    ) {
      return fail(
        400,
        "INVALID_PAYLOAD",
        `${path}.idempotencyKey must be null or 1..128 safe characters.`,
        reqId,
      );
    }
    trace.idempotencyKey = idempotencyKey;
  }

  if (Object.prototype.hasOwnProperty.call(raw, "baseline")) {
    const baselineRes = validateSidePayload(raw["baseline"], `${path}.baseline`, reqId);
    if (!baselineRes.ok) {
      return baselineRes;
    }
    trace.baseline = baselineRes.value;
  }

  if (Object.prototype.hasOwnProperty.call(raw, "candidate")) {
    const candidateRes = validateSidePayload(raw["candidate"], `${path}.candidate`, reqId);
    if (!candidateRes.ok) {
      return candidateRes;
    }
    trace.candidate = candidateRes.value;
  }

  if (Object.prototype.hasOwnProperty.call(raw, "capturedHeaders")) {
    const headersRes = validateCapturedHeaders(
      raw["capturedHeaders"],
      `${path}.capturedHeaders`,
      reqId,
    );
    if (!headersRes.ok) {
      return headersRes;
    }
    trace.capturedHeaders = headersRes.value;
  }

  if (Object.prototype.hasOwnProperty.call(raw, "parityStatus")) {
    const parityStatus = raw["parityStatus"];
    if (typeof parityStatus !== "string" || !PARITY_STATUS_SET.has(parityStatus)) {
      return fail(
        400,
        "INVALID_PAYLOAD",
        `${path}.parityStatus must be a valid parity status.`,
        reqId,
      );
    }
    trace.parityStatus = parityStatus as ParityStatus;
  }

  if (Object.prototype.hasOwnProperty.call(raw, "diffSummary")) {
    const diffSummary = raw["diffSummary"];
    const diffErr = validateJsonField(
      diffSummary,
      MAX_DIFF_SUMMARY_BYTES,
      `${path}.diffSummary`,
      reqId,
    );
    if (diffErr !== null) {
      return diffErr;
    }
    trace.diffSummary = diffSummary as JsonValue;
  }

  if (Object.prototype.hasOwnProperty.call(raw, "driftDetected")) {
    const driftDetected = raw["driftDetected"];
    if (typeof driftDetected !== "boolean") {
      return fail(400, "INVALID_PAYLOAD", `${path}.driftDetected must be a boolean.`, reqId);
    }
    trace.driftDetected = driftDetected;
  }

  if (Object.prototype.hasOwnProperty.call(raw, "dbMutations")) {
    const mutsRes = validateDbMutations(raw["dbMutations"], `${path}.dbMutations`, reqId);
    if (!mutsRes.ok) {
      return mutsRes;
    }
    trace.dbMutations = mutsRes.value;
  }

  return { ok: true, value: trace };
}

/**
 * Strictly validate an incoming `POST /v1/ingest/correlation` batch payload.
 * Never echoes raw values, keys, secrets, or payload contents in error messages.
 * Fails closed on hostile Proxy traps or unexpected runtime errors.
 */
export function validateIngestionBatch(
  rawInput: unknown,
  requestId?: string,
): ValidationResult<IngestionBatchRequest> {
  const reqId = resolveRequestId(requestId);

  try {
    const safety = scanPayloadSafety(rawInput);
    if (safety.kind === "prototype_pollution") {
      return fail(
        400,
        "PROTOTYPE_POLLUTION_REJECTED",
        "Forbidden prototype-pollution key detected in payload.",
        reqId,
      );
    }
    if (safety.kind === "limit_exceeded") {
      return fail(400, "INVALID_PAYLOAD", `Payload rejected: ${safety.reason}.`, reqId);
    }

    if (!isPlainRecord(rawInput)) {
      return fail(400, "INVALID_PAYLOAD", "Request body must be a JSON object.", reqId);
    }

    if (hasUnknownKeys(rawInput, ENVELOPE_KEYS)) {
      return fail(400, "INVALID_PAYLOAD", "Request body contains unsupported property.", reqId);
    }

    const migrationId = rawInput["migrationId"];
    if (typeof migrationId !== "string" || !UUID_PATTERN.test(migrationId)) {
      return fail(400, "INVALID_PAYLOAD", "migrationId must be a valid UUID.", reqId);
    }

    const batchId = rawInput["batchId"];
    if (typeof batchId !== "string" || !BATCH_ID_PATTERN.test(batchId)) {
      return fail(400, "INVALID_PAYLOAD", "batchId must be 1..128 safe characters.", reqId);
    }

    const hasTraces = Object.prototype.hasOwnProperty.call(rawInput, "traces");
    const hasOrphanMutations = Object.prototype.hasOwnProperty.call(rawInput, "orphanMutations");

    let orphanMutations: IngestionOrphanMutationPayload[] | undefined;
    if (hasOrphanMutations) {
      const orphansRes = validateOrphanMutations(rawInput["orphanMutations"], reqId);
      if (!orphansRes.ok) {
        return orphansRes;
      }
      orphanMutations = orphansRes.value;
    }

    let traces: IngestionTracePayload[] | undefined;
    if (hasTraces) {
      const rawTraces = rawInput["traces"];
      if (!Array.isArray(rawTraces)) {
        return fail(400, "INVALID_PAYLOAD", "traces must be an array.", reqId);
      }

      const minTraces =
        orphanMutations !== undefined && orphanMutations.length > 0 ? 0 : MIN_TRACES_PER_BATCH;
      if (rawTraces.length < minTraces || rawTraces.length > MAX_TRACES_PER_BATCH) {
        return fail(
          400,
          "INVALID_PAYLOAD",
          `traces must contain between ${minTraces} and ${MAX_TRACES_PER_BATCH} entries.`,
          reqId,
        );
      }

      traces = [];
      for (let i = 0; i < rawTraces.length; i += 1) {
        const traceRes = validateTrace(rawTraces[i], i, reqId);
        if (!traceRes.ok) {
          return traceRes;
        }
        traces.push(traceRes.value);
      }
    } else if (orphanMutations !== undefined && orphanMutations.length === 0) {
      return fail(
        400,
        "INVALID_PAYLOAD",
        "Request body must contain at least one trace or orphanMutation.",
        reqId,
      );
    } else if (orphanMutations === undefined) {
      return fail(400, "INVALID_PAYLOAD", "traces must be an array.", reqId);
    }

    const totalItems = (traces?.length ?? 0) + (orphanMutations?.length ?? 0);
    if (totalItems < 1) {
      return fail(
        400,
        "INVALID_PAYLOAD",
        "Request body must contain at least one trace or orphanMutation.",
        reqId,
      );
    }

    const result: IngestionBatchRequest = {
      migrationId,
      batchId,
    };
    if (traces !== undefined) {
      result.traces = traces;
    }
    if (orphanMutations !== undefined) {
      result.orphanMutations = orphanMutations;
    }

    return {
      ok: true,
      value: result,
    };
  } catch {
    return fail(400, "INVALID_PAYLOAD", "Request payload could not be safely validated.", reqId);
  }
}

// ---------------------------------------------------------------------------
// HMAC-SHA256 Canonical Signing & Strict Auth-Mode Verification
// ---------------------------------------------------------------------------

/**
 * Build the canonical HMAC signing string: `<timestamp>\n<keyId>\n<rawBody>`.
 * Throws a safe `RangeError` if `timestamp` or `keyId` contains control characters.
 */
export function buildHmacCanonicalString(
  timestamp: string,
  keyId: string,
  rawBody: string | Uint8Array,
): string {
  assertSafeCanonicalToken(timestamp, "timestamp");
  assertSafeCanonicalToken(keyId, "keyId");
  const bodyText = typeof rawBody === "string" ? rawBody : Buffer.from(rawBody).toString("utf8");
  return `${timestamp}\n${keyId}\n${bodyText}`;
}

/**
 * Compute `v1=<64 lowercase hex chars>` HMAC-SHA256 signature over exact raw body bytes.
 * Throws a safe `RangeError` if `timestamp` or `keyId` contains control characters.
 */
export function computeHmacSignature(
  secret: string,
  timestamp: string,
  keyId: string,
  rawBody: string | Uint8Array,
): string {
  assertSafeCanonicalToken(timestamp, "timestamp");
  assertSafeCanonicalToken(keyId, "keyId");
  const prefix = Buffer.from(`${timestamp}\n${keyId}\n`, "utf8");
  const bodyBytes =
    typeof rawBody === "string" ? Buffer.from(rawBody, "utf8") : Buffer.from(rawBody);
  const hmac = createHmac("sha256", Buffer.from(secret, "utf8"));
  hmac.update(prefix);
  hmac.update(bodyBytes);
  return `v1=${hmac.digest("hex")}`;
}

function hasAnyDriftGuardHeader(headers: HeaderMap): boolean {
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase().startsWith("x-driftguard-") && headers[key] !== undefined) {
      return true;
    }
  }
  return false;
}

/**
 * Determine authentication mode with strict precedence:
 * if ANY `x-driftguard-*` header is present (case-insensitive), HMAC mode is
 * selected exclusively (never falls through to Bearer auth on typos,
 * incomplete, or invalid HMAC headers).
 */
export function parseAuthMode(headers: HeaderMap): AuthModeResult {
  const keyId = getHeaderCaseInsensitive(headers, AUTH_HEADERS.KEY_ID);
  const timestamp = getHeaderCaseInsensitive(headers, AUTH_HEADERS.TIMESTAMP);
  const signature = getHeaderCaseInsensitive(headers, AUTH_HEADERS.SIGNATURE);

  const anyHmacHeaderPresent =
    keyId.present || timestamp.present || signature.present || hasAnyDriftGuardHeader(headers);

  if (anyHmacHeaderPresent) {
    if (keyId.ambiguous || timestamp.ambiguous || signature.ambiguous) {
      return { mode: "hmac", complete: false, reason: "AMBIGUOUS_HMAC_HEADERS" };
    }
    if (
      keyId.value === undefined ||
      keyId.value.length === 0 ||
      timestamp.value === undefined ||
      timestamp.value.length === 0 ||
      signature.value === undefined ||
      signature.value.length === 0
    ) {
      return { mode: "hmac", complete: false, reason: "INCOMPLETE_HMAC_HEADERS" };
    }
    return {
      mode: "hmac",
      complete: true,
      headers: {
        keyId: keyId.value,
        timestamp: timestamp.value,
        signature: signature.value,
      },
    };
  }

  const authHeader = getHeaderCaseInsensitive(headers, AUTH_HEADERS.AUTHORIZATION);
  if (!authHeader.present) {
    return { mode: "none" };
  }
  if (authHeader.ambiguous || authHeader.value === undefined) {
    return { mode: "invalid", reason: "AMBIGUOUS_AUTH_HEADER" };
  }

  const trimmed = authHeader.value.trim();
  if (
    trimmed.length > BEARER_PREFIX_LENGTH &&
    trimmed.slice(0, BEARER_PREFIX_LENGTH).toLowerCase() === BEARER_PREFIX
  ) {
    const token = trimmed.slice(BEARER_PREFIX_LENGTH).trim();
    if (token.length > 0 && !/\s/.test(token)) {
      return { mode: "bearer", tokenPresent: true };
    }
  }

  return { mode: "invalid", reason: "UNSUPPORTED_AUTH_SCHEME" };
}

/**
 * Verify `X-DriftGuard-Key-Id`, `X-DriftGuard-Timestamp`, and `X-DriftGuard-Signature`
 * using a bounded replay window (`±300s` default) and constant-time comparison.
 * Never silently falls back to another auth mode or leaks lookup errors.
 */
export function verifyHmacHeaders(
  headers: HeaderMap,
  rawBody: string | Uint8Array,
  lookupSecret: (keyId: string) => string | null | undefined,
  options?: HmacVerifyOptions,
): ValidationResult<{ keyId: string; timestampSeconds: number }> {
  const reqId = resolveRequestId(options?.requestId);
  const authMode = parseAuthMode(headers);

  if (authMode.mode !== "hmac" || !authMode.complete) {
    return fail(401, "UNAUTHORIZED", "Valid HMAC authentication headers are required.", reqId);
  }

  const { keyId, timestamp, signature } = authMode.headers;
  if (!KEY_ID_PATTERN.test(keyId)) {
    return fail(401, "UNAUTHORIZED", "Invalid HMAC authentication credentials.", reqId);
  }

  if (!UNIX_TIMESTAMP_SECONDS_PATTERN.test(timestamp)) {
    return fail(401, "UNAUTHORIZED", "Invalid HMAC timestamp.", reqId);
  }

  const timestampSeconds = Number(timestamp);
  const nowSeconds = options?.nowSeconds ?? Math.floor(Date.now() / 1000);
  const maxSkewSeconds = options?.maxSkewSeconds ?? HMAC_MAX_SKEW_SECONDS;
  if (
    !Number.isSafeInteger(timestampSeconds) ||
    !Number.isFinite(nowSeconds) ||
    !Number.isFinite(maxSkewSeconds) ||
    maxSkewSeconds < 0 ||
    Math.abs(nowSeconds - timestampSeconds) > maxSkewSeconds
  ) {
    return fail(401, "UNAUTHORIZED", "HMAC timestamp outside allowed replay window.", reqId);
  }

  if (!HMAC_SIGNATURE_PATTERN.test(signature)) {
    return fail(401, "UNAUTHORIZED", "Invalid HMAC signature.", reqId);
  }

  let secret: string | null | undefined;
  try {
    secret = lookupSecret(keyId);
  } catch {
    return fail(401, "UNAUTHORIZED", "Invalid HMAC signature.", reqId);
  }
  if (typeof secret !== "string" || secret.length === 0) {
    return fail(401, "UNAUTHORIZED", "Invalid HMAC signature.", reqId);
  }

  const expected = computeHmacSignature(secret, timestamp, keyId, rawBody);
  const providedBuf = Buffer.from(signature, "utf8");
  const expectedBuf = Buffer.from(expected, "utf8");

  if (providedBuf.length !== expectedBuf.length || !timingSafeEqual(providedBuf, expectedBuf)) {
    return fail(401, "UNAUTHORIZED", "Invalid HMAC signature.", reqId);
  }

  return {
    ok: true,
    value: {
      keyId,
      timestampSeconds,
    },
  };
}
