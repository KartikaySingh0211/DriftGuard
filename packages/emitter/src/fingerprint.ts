/**
 * Privacy-safe deterministic row fingerprint computation for `@driftguard/emitter`.
 *
 * Security invariants:
 *   - Requires an explicit non-empty `includeColumns` allowlist (never hashes whole rows).
 *   - Enforces ASCII column names (`^[A-Za-z_][A-Za-z0-9_]{0,62}$`) so JS UTF-16
 *     code-unit sort order matches PostgreSQL byte / `COLLATE "C"` order 1:1.
 *   - Rejects sensitive column names via `isSensitiveJsonKey` from `@driftguard/contracts`.
 *   - Rejects prototype-pollution own properties (`__proto__`, `constructor`, `prototype`)
 *     at every object level via `Object.getOwnPropertyNames`.
 *   - Canonicalizes values into compact JSON (`{"col1":val1,"col2":val2}`) matching
 *     `db/hooks/row_fingerprint_emitter.sql` byte-for-byte for standard SQL types.
 *   - Returns ONLY the digest and safe metadata — zero raw row values or secrets.
 *
 * WARNING: Unkeyed SHA-256 (`hmacSecret` omitted) MUST NOT be used on low-entropy
 * or PII-bearing columns because digests are vulnerable to offline dictionary and
 * rainbow-table reversal. Provide a high-entropy `hmacSecret` (>= 16 chars) whenever
 * columns may contain guessable or sensitive values.
 */

import { createHash, createHmac } from "node:crypto";
import {
  MAX_REDACTION_DEPTH,
  PROTOTYPE_POLLUTION_KEYS,
  isSensitiveJsonKey,
} from "@driftguard/contracts";
import {
  EmitterConfigError,
  type RowFingerprintOptions,
  type RowFingerprintResult,
} from "./types.js";

const COLUMN_NAME_PATTERN = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/;
const DEFAULT_MAX_CANONICAL_BYTES = 65_536;
const MIN_HMAC_SECRET_LENGTH = 16;

function compareAsciiCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function assertNoPrototypePollutionKeys(obj: object): void {
  const ownNames = Object.getOwnPropertyNames(obj);
  for (const name of ownNames) {
    if (PROTOTYPE_POLLUTION_KEYS.has(name)) {
      throw new EmitterConfigError(
        "Row payload contains forbidden prototype-pollution property name",
      );
    }
  }
}

function isPlainObject(value: object): value is Record<string, unknown> {
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

interface SerializeState {
  readonly maxDepth: number;
  readonly maxBytes: number;
  readonly active: WeakSet<object>;
  bytes: number;
}

function appendChunk(state: SerializeState, chunk: string): string {
  state.bytes += Buffer.byteLength(chunk, "utf8");
  if (state.bytes > state.maxBytes) {
    throw new EmitterConfigError(
      `Canonical row representation exceeds maximum byte limit (${state.maxBytes})`,
    );
  }
  return chunk;
}

function canonicalizeValue(
  value: unknown,
  depth: number,
  state: SerializeState,
): string {
  if (value === null) {
    return appendChunk(state, "null");
  }

  const valueType = typeof value;
  if (valueType === "boolean") {
    return appendChunk(state, value ? "true" : "false");
  }

  if (valueType === "number") {
    const num = value as number;
    if (!Number.isFinite(num)) {
      throw new EmitterConfigError(
        "Row value contains non-finite number (NaN or Infinity)",
      );
    }
    const normalized = Object.is(num, -0) ? 0 : num;
    return appendChunk(state, String(normalized));
  }

  if (valueType === "string") {
    return appendChunk(state, JSON.stringify(value));
  }

  if (
    valueType === "undefined" ||
    valueType === "function" ||
    valueType === "symbol" ||
    valueType === "bigint"
  ) {
    throw new EmitterConfigError(
      `Row value contains unsupported non-JSON type: ${valueType}`,
    );
  }

  // Remaining values are non-null objects or arrays.
  if (depth >= state.maxDepth) {
    throw new EmitterConfigError(
      `Row value exceeds maximum nesting depth (${state.maxDepth})`,
    );
  }

  const obj = value as object;
  if (state.active.has(obj)) {
    throw new EmitterConfigError("Row value contains circular reference");
  }

  if (Array.isArray(obj)) {
    assertNoPrototypePollutionKeys(obj);
    state.active.add(obj);
    try {
      let out = appendChunk(state, "[");
      for (let i = 0; i < obj.length; i += 1) {
        if (i > 0) {
          out += appendChunk(state, ",");
        }
        if (!(i in obj)) {
          throw new EmitterConfigError("Row array value contains sparse hole");
        }
        out += canonicalizeValue(obj[i], depth + 1, state);
      }
      out += appendChunk(state, "]");
      return out;
    } finally {
      state.active.delete(obj);
    }
  }

  if (!isPlainObject(obj)) {
    throw new EmitterConfigError("Row value contains unsupported object type");
  }

  assertNoPrototypePollutionKeys(obj);

  const keys = Object.keys(obj).sort(compareAsciiCodeUnits);
  state.active.add(obj);
  try {
    let out = appendChunk(state, "{");
    for (let i = 0; i < keys.length; i += 1) {
      const key = keys[i];
      if (key === undefined) {
        continue;
      }
      if (i > 0) {
        out += appendChunk(state, ",");
      }
      out += appendChunk(state, `${JSON.stringify(key)}:`);
      out += canonicalizeValue(obj[key], depth + 1, state);
    }
    out += appendChunk(state, "}");
    return out;
  } finally {
    state.active.delete(obj);
  }
}

/**
 * Compute a deterministic, privacy-safe SHA-256 or HMAC-SHA256 fingerprint for a row
 * using an explicit allowlist of non-sensitive ASCII column names.
 *
 * SECURITY WARNING: Unkeyed SHA-256 (`hmacSecret` omitted) MUST NOT be used on
 * low-entropy or PII columns due to offline dictionary reversal attacks.
 */
export function computeRowFingerprint(
  row: Record<string, unknown>,
  options: RowFingerprintOptions,
): RowFingerprintResult {
  if (
    options === null ||
    typeof options !== "object" ||
    Array.isArray(options)
  ) {
    throw new EmitterConfigError("Fingerprint options must be a plain object");
  }

  if (
    !Array.isArray(options.includeColumns) ||
    options.includeColumns.length === 0
  ) {
    throw new EmitterConfigError(
      "includeColumns must be a non-empty allowlist array of column names",
    );
  }

  const maxBytes =
    options.maxBytes === undefined
      ? DEFAULT_MAX_CANONICAL_BYTES
      : options.maxBytes;
  if (
    typeof maxBytes !== "number" ||
    !Number.isInteger(maxBytes) ||
    maxBytes < 2 ||
    maxBytes > DEFAULT_MAX_CANONICAL_BYTES
  ) {
    throw new EmitterConfigError(
      `maxBytes must be an integer between 2 and ${DEFAULT_MAX_CANONICAL_BYTES}`,
    );
  }

  const maxDepth =
    options.maxDepth === undefined ? MAX_REDACTION_DEPTH : options.maxDepth;
  if (
    typeof maxDepth !== "number" ||
    !Number.isInteger(maxDepth) ||
    maxDepth < 1 ||
    maxDepth > MAX_REDACTION_DEPTH
  ) {
    throw new EmitterConfigError(
      `maxDepth must be an integer between 1 and ${MAX_REDACTION_DEPTH}`,
    );
  }

  const hmacSecret = options.hmacSecret;
  if (hmacSecret !== undefined) {
    if (
      typeof hmacSecret !== "string" ||
      hmacSecret.trim().length < MIN_HMAC_SECRET_LENGTH
    ) {
      throw new EmitterConfigError(
        `hmacSecret must be a string with at least ${MIN_HMAC_SECRET_LENGTH} non-whitespace characters`,
      );
    }
  }

  if (row === null || typeof row !== "object" || Array.isArray(row)) {
    throw new EmitterConfigError("row must be a non-null plain object");
  }
  if (!isPlainObject(row)) {
    throw new EmitterConfigError("row must be a plain object");
  }
  assertNoPrototypePollutionKeys(row);

  const uniqueColumns = new Set<string>();
  for (const col of options.includeColumns) {
    if (typeof col !== "string" || !COLUMN_NAME_PATTERN.test(col)) {
      throw new EmitterConfigError(
        "includeColumns entries must match ASCII identifier pattern ^[A-Za-z_][A-Za-z0-9_]{0,62}$",
      );
    }
    if (PROTOTYPE_POLLUTION_KEYS.has(col)) {
      throw new EmitterConfigError(
        "includeColumns contains forbidden prototype-pollution column name",
      );
    }
    if (isSensitiveJsonKey(col)) {
      throw new EmitterConfigError(
        "includeColumns must not include sensitive or PII column names",
      );
    }
    uniqueColumns.add(col);
  }

  const sortedColumns = Array.from(uniqueColumns).sort(compareAsciiCodeUnits);

  const state: SerializeState = {
    maxDepth,
    maxBytes,
    active: new WeakSet<object>(),
    bytes: 0,
  };

  state.active.add(row);
  let canonicalJson = appendChunk(state, "{");
  let columnCount = 0;
  try {
    for (const col of sortedColumns) {
      // Missing property is omitted to match PostgreSQL absent/dropped columns.
      if (!Object.prototype.hasOwnProperty.call(row, col)) {
        continue;
      }
      if (columnCount > 0) {
        canonicalJson += appendChunk(state, ",");
      }
      canonicalJson += appendChunk(state, `${JSON.stringify(col)}:`);
      canonicalJson += canonicalizeValue(row[col], 0, state);
      columnCount += 1;
    }
    canonicalJson += appendChunk(state, "}");
  } finally {
    state.active.delete(row);
  }

  const canonicalByteLength = state.bytes;
  const algorithm = hmacSecret !== undefined ? "hmac-sha256" : "sha256";
  const digestHex =
    hmacSecret !== undefined
      ? createHmac("sha256", hmacSecret)
          .update(canonicalJson, "utf8")
          .digest("hex")
      : createHash("sha256").update(canonicalJson, "utf8").digest("hex");

  return Object.freeze({
    rowFingerprint: `sha256:${digestHex}`,
    algorithm,
    columnCount,
    canonicalByteLength,
  });
}
