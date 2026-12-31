/**
 * Shared strict mutation-record validation helpers for `@driftguard/emitter`.
 *
 * Reuses `@driftguard/contracts` regexes, enums, and `isValidIsoTimestamp` so
 * `DbMutationCorrelator` and `BoundedMutationEmitter` enforce identical contracts
 * with zero duplicated logic and zero enum `as` casts.
 */

import {
  DB_OPERATIONS,
  ROW_FINGERPRINT_PATTERN,
  RUNTIME_SIDES,
  TABLE_NAME_PATTERN,
  TRACE_KEY_PATTERN,
  UUID_PATTERN,
  isValidIsoTimestamp,
  type DbOperation,
  type RuntimeSide,
} from "@driftguard/contracts";

const RUNTIME_SIDE_SET: ReadonlySet<string> = new Set(RUNTIME_SIDES);
const DB_OPERATION_SET: ReadonlySet<string> = new Set(DB_OPERATIONS);

export function isRuntimeSide(value: unknown): value is RuntimeSide {
  return typeof value === "string" && RUNTIME_SIDE_SET.has(value);
}

export function isDbOperation(value: unknown): value is DbOperation {
  return typeof value === "string" && DB_OPERATION_SET.has(value);
}

export interface ValidatedMutationBase {
  readonly migrationId: string;
  readonly traceKey: string;
  readonly runtimeSide: RuntimeSide;
  readonly tableName: string;
  readonly operation: DbOperation;
  readonly rowFingerprint: string;
  readonly occurredAt: string;
  readonly occurredMs: number;
}

/**
 * Validate the common identity/metadata fields shared by raw and correlated
 * mutation records. Returns `null` if any field fails strict contract checks.
 */
export function validateMutationBase(
  raw: unknown,
): { readonly base: ValidatedMutationBase; readonly record: Record<string, unknown> } | null {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    return null;
  }
  const record = raw as Record<string, unknown>;
  const migrationId = record["migrationId"];
  const traceKey = record["traceKey"];
  const runtimeSide = record["runtimeSide"];
  const tableName = record["tableName"];
  const operation = record["operation"];
  const rowFingerprint = record["rowFingerprint"];
  const occurredAt = record["occurredAt"];

  if (typeof migrationId !== "string" || !UUID_PATTERN.test(migrationId)) {
    return null;
  }
  if (typeof traceKey !== "string" || !TRACE_KEY_PATTERN.test(traceKey)) {
    return null;
  }
  if (!isRuntimeSide(runtimeSide)) {
    return null;
  }
  if (typeof tableName !== "string" || !TABLE_NAME_PATTERN.test(tableName)) {
    return null;
  }
  if (!isDbOperation(operation)) {
    return null;
  }
  if (
    typeof rowFingerprint !== "string" ||
    !ROW_FINGERPRINT_PATTERN.test(rowFingerprint)
  ) {
    return null;
  }
  if (!isValidIsoTimestamp(occurredAt)) {
    return null;
  }
  const occurredMs = Date.parse(occurredAt);
  if (!Number.isFinite(occurredMs)) {
    return null;
  }

  return {
    base: {
      migrationId,
      traceKey,
      runtimeSide,
      tableName,
      operation,
      rowFingerprint,
      occurredAt,
      occurredMs,
    },
    record,
  };
}
