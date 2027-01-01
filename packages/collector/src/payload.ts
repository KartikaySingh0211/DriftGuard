/**
 * Strict PostgreSQL `LISTEN/NOTIFY` payload parser and deterministic event-key generator.
 *
 * Security invariants:
 *   - Rejects unlisted channels before touching payload contents.
 *   - Enforces PostgreSQL `pg_notify` payload size ceiling (`< 8000` UTF-8 bytes).
 *   - Rejects NUL bytes and lone UTF-16 surrogates.
 *   - Blocks prototype-pollution keys (`__proto__`, `constructor`, `prototype`)
 *     including non-enumerable own keys via `Object.getOwnPropertyNames`.
 *   - Requires the exact closed 7-key contract emitted by `db/hooks/row_fingerprint_emitter.sql`.
 *   - Rejects & drops any payload whose `runtimeSide` disagrees with the authenticated
 *     connection source (`connectionSide`); never silently coerces spoofed provenance.
 *   - Strips `columnCount` before constructing `RawMutationRecord`.
 */

import { createHash } from "node:crypto";
import {
  DB_OPERATIONS,
  PROTOTYPE_POLLUTION_KEYS,
  ROW_FINGERPRINT_PATTERN,
  RUNTIME_SIDES,
  TABLE_NAME_PATTERN,
  TRACE_KEY_PATTERN,
  isValidIsoTimestamp,
  type DbOperation,
  type RuntimeSide,
} from "@driftguard/contracts";
import type { CorrelatedMutationEvent, RawMutationRecord } from "@driftguard/emitter";

export const MAX_NOTIFY_PAYLOAD_BYTES = 8_000 as const;
export const MAX_COLUMN_COUNT = 1_024 as const;

const REQUIRED_NOTIFY_KEYS: readonly string[] = [
  "tableName",
  "operation",
  "runtimeSide",
  "traceKey",
  "rowFingerprint",
  "columnCount",
  "occurredAt",
];

const NOTIFY_KEY_SET: ReadonlySet<string> = new Set(REQUIRED_NOTIFY_KEYS);
const RUNTIME_SIDE_SET: ReadonlySet<string> = new Set(RUNTIME_SIDES);
const DB_OPERATION_SET: ReadonlySet<string> = new Set(DB_OPERATIONS);

export type NotifyRejectReason =
  | "UNLISTED_CHANNEL"
  | "PAYLOAD_TOO_LARGE"
  | "INVALID_ENCODING"
  | "INVALID_JSON"
  | "INVALID_SHAPE"
  | "PROTOTYPE_POLLUTION"
  | "INVALID_KEYS"
  | "INVALID_FIELD"
  | "RUNTIME_SIDE_MISMATCH";

export type ParseNotifyResult =
  | {
      readonly ok: true;
      readonly value: RawMutationRecord;
    }
  | {
      readonly ok: false;
      readonly reasonCode: NotifyRejectReason;
    };

function hasNullOrLoneSurrogate(text: string): boolean {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code === 0) {
      return true;
    }
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < text.length ? text.charCodeAt(i + 1) : -1;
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

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

function hasPrototypePollutionKey(obj: Record<string, unknown>): boolean {
  const names = Object.getOwnPropertyNames(obj);
  for (let i = 0; i < names.length; i += 1) {
    const name = names[i];
    if (name !== undefined && PROTOTYPE_POLLUTION_KEYS.has(name)) {
      return true;
    }
  }
  return false;
}

export function parseNotifyPayload(
  channel: string,
  rawPayload: unknown,
  connectionSide: RuntimeSide,
  allowedChannels: ReadonlySet<string>,
  migrationId: string,
): ParseNotifyResult {
  if (!allowedChannels.has(channel)) {
    return { ok: false, reasonCode: "UNLISTED_CHANNEL" };
  }

  if (typeof rawPayload !== "string") {
    return { ok: false, reasonCode: "INVALID_SHAPE" };
  }

  const byteLength = Buffer.byteLength(rawPayload, "utf8");
  if (byteLength === 0 || byteLength >= MAX_NOTIFY_PAYLOAD_BYTES) {
    return { ok: false, reasonCode: "PAYLOAD_TOO_LARGE" };
  }

  if (hasNullOrLoneSurrogate(rawPayload)) {
    return { ok: false, reasonCode: "INVALID_ENCODING" };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawPayload) as unknown;
  } catch {
    return { ok: false, reasonCode: "INVALID_JSON" };
  }

  if (!isPlainObject(parsed)) {
    return { ok: false, reasonCode: "INVALID_SHAPE" };
  }

  if (hasPrototypePollutionKey(parsed)) {
    return { ok: false, reasonCode: "PROTOTYPE_POLLUTION" };
  }

  const keys = Object.keys(parsed);
  if (keys.length !== REQUIRED_NOTIFY_KEYS.length) {
    return { ok: false, reasonCode: "INVALID_KEYS" };
  }
  for (let i = 0; i < keys.length; i += 1) {
    const key = keys[i];
    if (key === undefined || !NOTIFY_KEY_SET.has(key)) {
      return { ok: false, reasonCode: "INVALID_KEYS" };
    }
    const val = parsed[key];
    if (typeof val === "string" && hasNullOrLoneSurrogate(val)) {
      return { ok: false, reasonCode: "INVALID_ENCODING" };
    }
  }

  const tableName = parsed["tableName"];
  const operation = parsed["operation"];
  const runtimeSide = parsed["runtimeSide"];
  const traceKey = parsed["traceKey"];
  const rowFingerprint = parsed["rowFingerprint"];
  const columnCount = parsed["columnCount"];
  const occurredAt = parsed["occurredAt"];

  if (typeof tableName !== "string" || !TABLE_NAME_PATTERN.test(tableName)) {
    return { ok: false, reasonCode: "INVALID_FIELD" };
  }
  if (typeof operation !== "string" || !DB_OPERATION_SET.has(operation)) {
    return { ok: false, reasonCode: "INVALID_FIELD" };
  }
  if (typeof runtimeSide !== "string" || !RUNTIME_SIDE_SET.has(runtimeSide)) {
    return { ok: false, reasonCode: "INVALID_FIELD" };
  }
  if (typeof traceKey !== "string" || !TRACE_KEY_PATTERN.test(traceKey)) {
    return { ok: false, reasonCode: "INVALID_FIELD" };
  }
  if (typeof rowFingerprint !== "string" || !ROW_FINGERPRINT_PATTERN.test(rowFingerprint)) {
    return { ok: false, reasonCode: "INVALID_FIELD" };
  }
  if (
    typeof columnCount !== "number" ||
    !Number.isInteger(columnCount) ||
    columnCount < 1 ||
    columnCount > MAX_COLUMN_COUNT
  ) {
    return { ok: false, reasonCode: "INVALID_FIELD" };
  }
  if (!isValidIsoTimestamp(occurredAt)) {
    return { ok: false, reasonCode: "INVALID_FIELD" };
  }

  // Provenance check: reject and drop spoofed runtimeSide rather than coercing.
  if (runtimeSide !== connectionSide) {
    return { ok: false, reasonCode: "RUNTIME_SIDE_MISMATCH" };
  }

  return {
    ok: true,
    value: {
      migrationId: migrationId.toLowerCase(),
      traceKey,
      runtimeSide: runtimeSide as RuntimeSide,
      tableName,
      operation: operation as DbOperation,
      rowFingerprint,
      occurredAt,
    },
  };
}

/**
 * Compute deterministic SHA-256 idempotency key for out-of-band DB mutation events.
 */
export function computeMutationEventKey(
  migrationId: string,
  event: Pick<
    CorrelatedMutationEvent,
    "traceKey" | "runtimeSide" | "tableName" | "operation" | "rowFingerprint" | "occurredAt"
  >,
): string {
  const canonical = JSON.stringify([
    migrationId.toLowerCase(),
    event.traceKey,
    event.runtimeSide,
    event.tableName,
    event.operation,
    event.rowFingerprint,
    event.occurredAt,
  ]);
  const digest = createHash("sha256").update(canonical, "utf8").digest("hex");
  return `sha256:${digest}`;
}
