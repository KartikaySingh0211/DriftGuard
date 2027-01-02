/**
 * Public TypeScript contracts for DriftGuard Phase 1.1:
 *   - PostgreSQL table row models (1:1 with `0001_initial_schema.sql`)
 *   - `POST /v1/ingest/correlation` request/response envelopes
 *   - Safe error envelopes (never echo secrets/bodies)
 *   - Auth header & redaction metadata structures
 */

import type {
  CORRELATION_STATUSES,
  DB_OPERATIONS,
  GATE_DECISIONS,
  HTTP_METHODS,
  MIGRATION_STATUSES,
  PARITY_STATUSES,
  REDACTION_CATEGORIES,
  RUNTIME_SIDES,
  SIDE_EFFECT_MODES,
  TRAFFIC_MODES,
} from "./constants.js";

export type MigrationStatus = (typeof MIGRATION_STATUSES)[number];
export type HttpMethod = (typeof HTTP_METHODS)[number];
export type TrafficMode = (typeof TRAFFIC_MODES)[number];
export type SideEffectMode = (typeof SIDE_EFFECT_MODES)[number];
export type ParityStatus = (typeof PARITY_STATUSES)[number];
export type RuntimeSide = (typeof RUNTIME_SIDES)[number];
export type DbOperation = (typeof DB_OPERATIONS)[number];
export type CorrelationStatus = (typeof CORRELATION_STATUSES)[number];
export type GateDecision = (typeof GATE_DECISIONS)[number];
export type RedactionCategory = (typeof REDACTION_CATEGORIES)[number];

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonObject | JsonArray;
export interface JsonObject {
  [key: string]: JsonValue;
}
export type JsonArray = JsonValue[];

export type RedactionCategoryCounts = Record<RedactionCategory, number>;

export interface RedactionMetadata {
  redactionApplied: true;
  redactionVersion: string;
  redactedFieldCount: number;
  categoryCounts: RedactionCategoryCounts;
}

export interface RedactJsonOptions {
  maxBytes?: number | undefined;
  maxDepth?: number | undefined;
  maxKeys?: number | undefined;
  maxArrayLength?: number | undefined;
}

export interface RedactJsonResult extends RedactionMetadata {
  value: JsonValue;
  truncated: boolean;
}

export interface RedactStringResult extends RedactionMetadata {
  value: string;
}

export interface SanitizeHeadersResult extends RedactionMetadata {
  value: Record<string, string> | null;
  truncated: boolean;
}

// ---------------------------------------------------------------------------
// Database Row Models (1:1 with PostgreSQL snake_case columns)
// ---------------------------------------------------------------------------

export interface MigrationRow {
  id: string;
  name: string;
  slug: string;
  status: MigrationStatus;
  baseline_service: string;
  candidate_service: string;
  shadow_percent: number;
  canary_percent: number;
  allow_live_writes: boolean;
  created_at: string;
  updated_at: string;
}

export interface CutoverPolicyRow {
  id: string;
  migration_id: string;
  version: number;
  shadow_percent: number;
  canary_percent: number;
  allow_live_writes: boolean;
  min_sample_size: number;
  window_seconds: number;
  min_parity_rate: string;
  hard_parity_floor: string;
  max_error_rate_delta: string;
  max_p99_ratio: string;
  max_db_drift_events: number;
  created_by: string;
  created_at: string;
}

export interface TrafficTraceRow {
  id: string;
  migration_id: string;
  batch_id: string;
  trace_key: string;
  route_pattern: string;
  http_method: HttpMethod;
  mode: TrafficMode;
  idempotency_key: string | null;
  side_effect_mode: SideEffectMode;
  captured_at: string;
  ingested_at: string;
  baseline_status: number | null;
  baseline_latency_ms: number | null;
  baseline_body: JsonValue | null;
  baseline_body_truncated: boolean;
  candidate_status: number | null;
  candidate_latency_ms: number | null;
  candidate_body: JsonValue | null;
  candidate_body_truncated: boolean;
  captured_headers: Record<string, string> | null;
  parity_status: ParityStatus;
  diff_summary: JsonValue | null;
  drift_detected: boolean;
  redaction_applied: true;
  redaction_version: string;
  redacted_field_count: number;
}

export interface DbMutationEventRow {
  id: string;
  migration_id: string;
  trace_id: string | null;
  trace_key: string;
  event_key?: string | null;
  runtime_side: RuntimeSide;
  table_name: string;
  operation: DbOperation;
  row_fingerprint: string;
  lag_ms: number;
  drift_against_baseline: boolean;
  correlation_status?: CorrelationStatus | null;
  occurred_at: string;
  ingested_at: string;
}

export interface GateEvaluationRow {
  id: string;
  migration_id: string;
  policy_id: string;
  window_start: string;
  window_end: string;
  sample_count: number;
  parity_rate: string;
  error_rate_delta: string;
  p99_ratio: string | null;
  p99_breached?: boolean;
  db_drift_count: number;
  decision: GateDecision;
  reason: string;
  is_override: boolean;
  override_actor: string | null;
  override_reason: string | null;
  evaluated_at: string;
}

// ---------------------------------------------------------------------------
// Ingestion API Contract (`POST /v1/ingest/correlation`)
// ---------------------------------------------------------------------------

export interface IngestionSidePayload {
  status: number;
  latencyMs: number;
  body?: JsonValue | undefined;
  bodyTruncated?: boolean | undefined;
}

export interface IngestionDbMutationPayload {
  runtimeSide: RuntimeSide;
  tableName: string;
  operation: DbOperation;
  rowFingerprint: string;
  lagMs?: number | undefined;
  driftAgainstBaseline?: boolean | undefined;
  occurredAt?: string | undefined;
}

export interface IngestionOrphanMutationPayload {
  eventKey: string;
  traceKey: string;
  runtimeSide: RuntimeSide;
  tableName: string;
  operation: DbOperation;
  rowFingerprint: string;
  lagMs?: number | undefined;
  driftAgainstBaseline?: boolean | undefined;
  correlationStatus?: CorrelationStatus | undefined;
  occurredAt?: string | undefined;
}

export interface IngestionTracePayload {
  traceKey: string;
  routePattern: string;
  httpMethod: HttpMethod;
  mode: TrafficMode;
  idempotencyKey?: string | null | undefined;
  sideEffectMode: SideEffectMode;
  capturedAt: string;
  baseline?: IngestionSidePayload | undefined;
  candidate?: IngestionSidePayload | undefined;
  capturedHeaders?: Record<string, string> | null | undefined;
  parityStatus?: ParityStatus | undefined;
  diffSummary?: JsonValue | undefined;
  driftDetected?: boolean | undefined;
  redactionApplied: true;
  redactionVersion: string;
  redactedFieldCount: number;
  dbMutations?: IngestionDbMutationPayload[] | undefined;
}

export interface IngestionBatchRequest {
  migrationId: string;
  batchId: string;
  traces?: IngestionTracePayload[] | undefined;
  orphanMutations?: IngestionOrphanMutationPayload[] | undefined;
}

export interface IngestionBatchTraceError {
  readonly index: number;
  readonly traceKey?: string | undefined;
  readonly errorCode: SafeErrorCode;
}

export interface IngestionBatchMutationError {
  readonly index: number;
  readonly eventKey?: string | undefined;
  readonly errorCode: SafeErrorCode;
}

export interface IngestionBatchResponse {
  readonly migrationId: string;
  readonly batchId: string;
  readonly requestId: string;
  readonly acceptedTraces: number;
  readonly deduplicatedTraces: number;
  readonly acceptedMutations: number;
  readonly deduplicatedMutations?: number | undefined;
  readonly rejectedTraces: number;
  readonly rejectedMutations?: number | undefined;
  readonly errors?: readonly IngestionBatchTraceError[] | undefined;
  readonly mutationErrors?: readonly IngestionBatchMutationError[] | undefined;
}

// ---------------------------------------------------------------------------
// Error & Authentication Contracts
// ---------------------------------------------------------------------------

export type SafeErrorCode =
  | "INVALID_PAYLOAD"
  | "UNSUPPORTED_MEDIA_TYPE"
  | "PAYLOAD_TOO_LARGE"
  | "POLICY_VIOLATION"
  | "PROTOTYPE_POLLUTION_REJECTED"
  | "UNAUTHORIZED"
  | "FORBIDDEN"
  | "NOT_FOUND"
  | "RATE_LIMITED"
  | "INTERNAL_ERROR";

export interface SafeErrorEnvelope {
  errorCode: SafeErrorCode;
  message: string;
  requestId: string;
}

export type HeaderMap = Record<string, string | string[] | undefined>;

export interface HmacAuthHeaders {
  keyId: string;
  timestamp: string;
  signature: string;
}

export type AuthModeResult =
  | {
      mode: "hmac";
      complete: true;
      headers: HmacAuthHeaders;
    }
  | {
      mode: "hmac";
      complete: false;
      reason: "INCOMPLETE_HMAC_HEADERS" | "AMBIGUOUS_HMAC_HEADERS";
    }
  | {
      mode: "bearer";
      tokenPresent: true;
    }
  | {
      mode: "invalid";
      reason: "UNSUPPORTED_AUTH_SCHEME" | "AMBIGUOUS_AUTH_HEADER";
    }
  | {
      mode: "none";
    };

export interface HmacVerifyOptions {
  nowSeconds?: number | undefined;
  maxSkewSeconds?: number | undefined;
  requestId?: string | undefined;
}

export type ValidationSuccess<T> = {
  ok: true;
  value: T;
};

export type ValidationFailure = {
  ok: false;
  httpStatus: 400 | 401 | 413 | 415 | 422;
  error: SafeErrorEnvelope;
};

export type ValidationResult<T> = ValidationSuccess<T> | ValidationFailure;
