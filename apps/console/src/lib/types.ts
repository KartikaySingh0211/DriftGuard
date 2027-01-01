/**
 * Browser-safe domain contracts for the DriftGuard operator console.
 * Mirrors `@driftguard/contracts`, `@driftguard/diff`, and
 * `@driftguard/control-plane` HTTP payloads without pulling in `node:*`.
 */

export const MIGRATION_STATUSES = [
  "draft",
  "shadow",
  "canary",
  "paused",
  "rolled_back",
  "completed",
] as const;

export const HTTP_METHODS = [
  "GET",
  "HEAD",
  "OPTIONS",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
] as const;

export const TRAFFIC_MODES = ["shadow", "canary"] as const;

export const SIDE_EFFECT_MODES = [
  "isolated",
  "dry_run",
  "mocked",
  "live_canary",
] as const;

export const PARITY_STATUSES = [
  "pending",
  "match",
  "mismatch",
  "error",
  "baseline_only",
  "candidate_only",
] as const;

export const RUNTIME_SIDES = ["baseline", "candidate"] as const;

export const DB_OPERATIONS = ["INSERT", "UPDATE", "DELETE"] as const;

export const GATE_DECISIONS = ["PASS", "HOLD", "ROLLBACK"] as const;

export const SAFE_ERROR_CODES = [
  "INVALID_PAYLOAD",
  "UNSUPPORTED_MEDIA_TYPE",
  "PAYLOAD_TOO_LARGE",
  "POLICY_VIOLATION",
  "PROTOTYPE_POLLUTION_REJECTED",
  "UNAUTHORIZED",
  "FORBIDDEN",
  "NOT_FOUND",
  "RATE_LIMITED",
  "INTERNAL_ERROR",
  "UPSTREAM_ERROR",
  "UPSTREAM_TIMEOUT",
  "CONFIG_ERROR",
] as const;

export const UPSTREAM_ERROR_CODES = [
  "INVALID_PAYLOAD",
  "UNSUPPORTED_MEDIA_TYPE",
  "PAYLOAD_TOO_LARGE",
  "POLICY_VIOLATION",
  "PROTOTYPE_POLLUTION_REJECTED",
  "UNAUTHORIZED",
  "FORBIDDEN",
  "NOT_FOUND",
  "RATE_LIMITED",
  "INTERNAL_ERROR",
] as const;

export type MigrationStatus = (typeof MIGRATION_STATUSES)[number];
export type HttpMethod = (typeof HTTP_METHODS)[number];
export type TrafficMode = (typeof TRAFFIC_MODES)[number];
export type SideEffectMode = (typeof SIDE_EFFECT_MODES)[number];
export type ParityStatus = (typeof PARITY_STATUSES)[number];
export type RuntimeSide = (typeof RUNTIME_SIDES)[number];
export type DbOperation = (typeof DB_OPERATIONS)[number];
export type GateDecision = (typeof GATE_DECISIONS)[number];
export type SafeErrorCode = (typeof SAFE_ERROR_CODES)[number];
export type UpstreamErrorCode = (typeof UPSTREAM_ERROR_CODES)[number];
export type RollbackWebhookStatus = "succeeded" | "failed" | "skipped";

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonObject | JsonArray;
export interface JsonObject {
  [key: string]: JsonValue;
}
export type JsonArray = JsonValue[];

export interface SafeErrorEnvelope {
  readonly errorCode: SafeErrorCode;
  readonly message: string;
  readonly requestId: string;
}

export interface MigrationRow {
  readonly id: string;
  readonly name: string;
  readonly slug: string;
  readonly status: MigrationStatus;
  readonly baseline_service: string;
  readonly candidate_service: string;
  readonly shadow_percent: number;
  readonly canary_percent: number;
  readonly allow_live_writes: boolean;
  readonly created_at: string;
  readonly updated_at: string;
}

export interface CutoverPolicyRow {
  readonly id: string;
  readonly migration_id: string;
  readonly version: number;
  readonly shadow_percent: number;
  readonly canary_percent: number;
  readonly allow_live_writes: boolean;
  readonly min_sample_size: number;
  readonly window_seconds: number;
  readonly min_parity_rate: string;
  readonly hard_parity_floor: string;
  readonly max_error_rate_delta: string;
  readonly max_p99_ratio: string;
  readonly max_db_drift_events: number;
  readonly created_by: string;
  readonly created_at: string;
}

export interface DiffEntry {
  readonly path: string;
  readonly kind: string;
  readonly baseline?: JsonValue | undefined;
  readonly candidate?: JsonValue | undefined;
  readonly message?: string | undefined;
}

export interface BoundedDiffSummary {
  readonly statusMatch?: boolean | null | undefined;
  readonly dbDriftDetected?: boolean | undefined;
  readonly entries?: readonly DiffEntry[] | undefined;
  readonly totalDiffCount?: number | undefined;
  readonly omittedCount?: number | undefined;
  readonly strippedPaths?: readonly string[] | undefined;
  readonly strippedCount?: number | undefined;
  readonly strippedTruncated?: boolean | undefined;
  readonly truncated?: boolean | undefined;
  readonly errorCode?: string | undefined;
  readonly redactionApplied?: boolean | undefined;
  readonly redactionVersion?: string | undefined;
}

export interface TrafficTraceRow {
  readonly id: string;
  readonly migration_id: string;
  readonly batch_id: string;
  readonly trace_key: string;
  readonly route_pattern: string;
  readonly http_method: HttpMethod;
  readonly mode: TrafficMode;
  readonly idempotency_key: string | null;
  readonly side_effect_mode: SideEffectMode;
  readonly captured_at: string;
  readonly ingested_at: string;
  readonly baseline_status: number | null;
  readonly baseline_latency_ms: number | null;
  readonly baseline_body: JsonValue | null;
  readonly baseline_body_truncated: boolean;
  readonly candidate_status: number | null;
  readonly candidate_latency_ms: number | null;
  readonly candidate_body: JsonValue | null;
  readonly candidate_body_truncated: boolean;
  readonly captured_headers: Record<string, string> | null;
  readonly parity_status: ParityStatus;
  readonly diff_summary: JsonValue | null;
  readonly drift_detected: boolean;
  readonly redaction_applied: true;
  readonly redaction_version: string;
  readonly redacted_field_count: number;
}

export interface DbMutationEventRow {
  readonly id: string;
  readonly migration_id: string;
  readonly trace_id: string | null;
  readonly trace_key: string;
  readonly runtime_side: RuntimeSide;
  readonly table_name: string;
  readonly operation: DbOperation;
  readonly row_fingerprint: string;
  readonly lag_ms: number;
  readonly drift_against_baseline: boolean;
  readonly occurred_at: string;
  readonly ingested_at: string;
}

export interface GateEvaluationRow {
  readonly id: string;
  readonly migration_id: string;
  readonly policy_id: string;
  readonly window_start: string;
  readonly window_end: string;
  readonly sample_count: number;
  readonly parity_rate: string;
  readonly error_rate_delta: string;
  readonly p99_ratio: string | null;
  readonly db_drift_count: number;
  readonly decision: GateDecision;
  readonly reason: string;
  readonly is_override: boolean;
  readonly override_actor: string | null;
  readonly override_reason: string | null;
  readonly evaluated_at: string;
}

export interface DriftSummaryResponse {
  readonly migrationId: string;
  readonly totalTraces: number;
  readonly matchCount: number;
  readonly mismatchCount: number;
  readonly errorCount: number;
  readonly pendingCount: number;
  readonly baselineOnlyCount: number;
  readonly candidateOnlyCount: number;
  readonly driftDetectedTraces: number;
  readonly parityRate: number | null;
  readonly totalMutations: number;
  readonly driftMutations: number;
  readonly uncorrelatedOrphanMutations: number;
}

export interface HealthResponse {
  readonly status: "ok" | "degraded";
}

export interface GateEvaluationResponse {
  readonly evaluation: GateEvaluationRow;
  readonly migrationStatus: MigrationStatus;
  readonly webhookStatus?: RollbackWebhookStatus | undefined;
}

export interface CreatePolicyInput {
  readonly shadowPercent: number;
  readonly canaryPercent: number;
  readonly allowLiveWrites: boolean;
  readonly minSampleSize: number;
  readonly windowSeconds: number;
  readonly minParityRate: number;
  readonly hardParityFloor: number;
  readonly maxErrorRateDelta: number;
  readonly maxP99Ratio: number;
  readonly maxDbDriftEvents: number;
}

export interface EvaluateGateInput {
  readonly windowStart?: string | undefined;
  readonly windowEnd?: string | undefined;
}

export interface ManualRollbackInput {
  readonly reason: string;
  readonly label?: string | undefined;
}

export interface ManualOverrideInput {
  readonly decision: GateDecision;
  readonly reason: string;
  readonly label?: string | undefined;
}
