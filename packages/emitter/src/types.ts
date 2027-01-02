/**
 * Public TypeScript contracts for `@driftguard/emitter`.
 */

import type { CorrelationStatus, DbOperation, RuntimeSide } from "@driftguard/contracts";
export type { CorrelationStatus };

export class EmitterConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "EmitterConfigError";
  }
}

export interface RowFingerprintOptions {
  /**
   * Explicit non-empty allowlist of column names to include in the canonical digest.
   * Sensitive column names (per `isSensitiveJsonKey`) are rejected fail-closed.
   */
  includeColumns: readonly string[];
  /**
   * Optional HMAC-SHA256 secret (minimum 16 characters).
   * Strongly recommended whenever columns contain low-entropy or business-sensitive data.
   */
  hmacSecret?: string | undefined;
  /**
   * Maximum canonical UTF-8 byte length allowed before hashing (default: 65536).
   */
  maxBytes?: number | undefined;
  /**
   * Maximum nesting depth for structured JSON column values (default: 16).
   */
  maxDepth?: number | undefined;
}

export interface RowFingerprintResult {
  readonly rowFingerprint: string;
  readonly algorithm: "hmac-sha256" | "sha256";
  readonly columnCount: number;
  readonly canonicalByteLength: number;
}

export interface RawMutationRecord {
  migrationId: string;
  traceKey: string;
  runtimeSide: RuntimeSide;
  tableName: string;
  operation: DbOperation;
  rowFingerprint: string;
  occurredAt: string;
}

export interface CorrelatedMutationEvent {
  readonly migrationId: string;
  readonly traceKey: string;
  readonly runtimeSide: RuntimeSide;
  readonly tableName: string;
  readonly operation: DbOperation;
  readonly rowFingerprint: string;
  readonly lagMs: number;
  readonly driftAgainstBaseline: boolean;
  readonly occurredAt: string;
  readonly correlationStatus?: CorrelationStatus | undefined;
  readonly waitingSinceMs?: number | undefined;
}

export interface CorrelatorConfig {
  maxEntries?: number | undefined;
  ttlMs?: number | undefined;
  maxEventsPerKey?: number | undefined;
  clock?: (() => number) | undefined;
}

export interface CorrelatorIngestResult {
  readonly accepted: boolean;
  readonly emitted: CorrelatedMutationEvent[];
}

export interface CorrelatorSnapshot {
  readonly pendingKeys: number;
  readonly pendingEvents: number;
  readonly correlatedMatched: number;
  readonly correlatedDrift: number;
  readonly flushedUnmatched: number;
  readonly rejectedInvalid: number;
  readonly evictedExpired: number;
  readonly evictedCapacity: number;
  readonly overflowDuplicates: number;
}

export interface MutationEmitterConfig {
  maxItems?: number | undefined;
  maxBytes?: number | undefined;
  onMutation?: ((event: CorrelatedMutationEvent) => void | Promise<void>) | undefined;
}

export interface MutationEmitterSnapshot {
  readonly enqueued: number;
  readonly dropped: number;
  readonly rejectedInvalid: number;
  readonly emitted: number;
  readonly emitErrors: number;
  readonly inFlightAsync: number;
  readonly currentDepth: number;
  readonly currentBytes: number;
  readonly closed: boolean;
}
