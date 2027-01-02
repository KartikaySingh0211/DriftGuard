/**
 * Advisory-locked cutover policy, gate evaluation, manual rollback, and audit
 * override service for `@driftguard/control-plane`.
 *
 * Security & correctness invariants:
 *   - 100% parameterized SQL (`$1, $2, ...`).
 *   - Zero `UPDATE`, `DELETE`, or `TRUNCATE` against `cutover_policies` or
 *     `gate_evaluations` (strictly append-only audit trail).
 *   - Transaction-scoped advisory lock (`pg_advisory_xact_lock(hashtextextended($1, 0))`)
 *     acquired strictly BEFORE locking `migrations` (`FOR UPDATE` when mutating,
 *     `FOR SHARE` otherwise) to guarantee deadlock-free serialization.
 *   - Rollback resets (`status = 'rolled_back', shadow_percent = 0, canary_percent = 0, allow_live_writes = false`)
 *     commit atomically with the `gate_evaluations` row.
 *   - Outbound proxy rollback webhooks fire STRICTLY AFTER transaction commit
 *     with zero retries and a bounded timeout.
 *   - Never logs `proxyAdminToken`, raw webhook errors, or `override_reason`.
 */

import { performance } from "node:perf_hooks";
import {
  CONTROL_CHAR_PATTERN,
  GATE_DECISIONS,
  ISO_TIMESTAMP_PATTERN,
  MAX_INT4,
  MAX_OVERRIDE_REASON_LENGTH,
  MAX_WINDOW_SECONDS,
  MIN_OVERRIDE_REASON_LENGTH,
  MIN_WINDOW_SECONDS,
  redactStringValue,
  type CutoverPolicyRow,
  type GateDecision,
  type GateEvaluationRow,
  type MigrationStatus,
} from "@driftguard/contracts";
import { Inject, Injectable } from "@nestjs/common";
import type pg from "pg";
import { AuthService, RESERVED_AUTO_GATE_ACTOR, type AuthPrincipal } from "./auth.service.js";
import { DatabaseService } from "./database.service.js";
import { ControlPlaneHttpError } from "./errors.js";
import {
  MAX_POLICY_P99_RATIO,
  evaluateGateWindow,
  type GateWindowMetrics,
  type PreviousGateEvaluation,
} from "./gate-evaluator.js";
import { rejectNullBytesAndLoneSurrogates, type PaginationParams } from "./http-utils.js";
import { StructuredLogger, safeUtf16Slice } from "./logger.js";
import { RollbackWebhookClient, type RollbackWebhookStatus } from "./rollback-webhook.js";

const C1_CONTROL_CHAR_PATTERN = /[\x80-\x9F]/;
const GATE_DECISION_SET: ReadonlySet<string> = new Set(GATE_DECISIONS);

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

export interface EvaluateGateOptions {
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

export interface GateEvaluationResponse {
  readonly evaluation: GateEvaluationRow;
  readonly migrationStatus: MigrationStatus;
  readonly webhookStatus?: RollbackWebhookStatus | undefined;
}

interface RawCutoverPolicyRow extends Omit<CutoverPolicyRow, "created_at"> {
  created_at: Date | string;
}

interface RawGateEvaluationRow extends Omit<
  GateEvaluationRow,
  "window_start" | "window_end" | "evaluated_at"
> {
  window_start: Date | string;
  window_end: Date | string;
  evaluated_at: Date | string;
}

interface MigrationLockRow {
  id: string;
  status: MigrationStatus;
}

interface NextVersionRow {
  next_version: number;
}

interface WindowTraceMetricsRow {
  sample_count: string;
  match_count: string;
  baseline_error_count: string;
  candidate_error_count: string;
  baseline_p99_ms: number | string | null;
  candidate_p99_ms: number | string | null;
  unmatched_trace_drift_count: string;
}

interface WindowDriftCountRow {
  db_drift_count: string;
  reconnect_degraded_count: string;
}

interface PreviousEvalRow {
  decision: GateDecision;
  p99_ratio: string | null;
  p99_breached: boolean;
  reason: string;
}

interface ValidatedPolicyValues {
  readonly shadowPercent: number;
  readonly canaryPercent: number;
  readonly allowLiveWrites: boolean;
  readonly minSampleSize: number;
  readonly windowSeconds: number;
  readonly minParityRate: string;
  readonly hardParityFloor: string;
  readonly maxErrorRateDelta: string;
  readonly maxP99Ratio: string;
  readonly maxDbDriftEvents: number;
}

const POLICY_SELECT_COLUMNS = `
  id, migration_id, version, shadow_percent, canary_percent, allow_live_writes,
  min_sample_size, window_seconds, min_parity_rate, hard_parity_floor,
  max_error_rate_delta, max_p99_ratio, max_db_drift_events, created_by, created_at
`;

const GATE_SELECT_COLUMNS = `
  id, migration_id, policy_id, window_start, window_end, sample_count,
  parity_rate, error_rate_delta, p99_ratio, p99_breached, db_drift_count, decision, reason,
  is_override, override_actor, override_reason, evaluated_at
`;

function toIsoString(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : value;
}

function mapPolicyRow(row: RawCutoverPolicyRow): CutoverPolicyRow {
  return {
    ...row,
    created_at: toIsoString(row.created_at),
  };
}

function mapGateRow(row: RawGateEvaluationRow): GateEvaluationRow {
  return {
    ...row,
    window_start: toIsoString(row.window_start),
    window_end: toIsoString(row.window_end),
    evaluated_at: toIsoString(row.evaluated_at),
  };
}

function parseCount(value: string | undefined): number {
  if (value === undefined) {
    return 0;
  }
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed >= 0 ? Math.trunc(parsed) : 0;
}

function toNullableFiniteNumber(value: number | string | null | undefined): number | null {
  if (value === null || value === undefined) {
    return null;
  }
  const parsed = typeof value === "number" ? value : Number(value);
  return Number.isFinite(parsed) ? parsed : null;
}

function hasAnyControlChar(value: string): boolean {
  return CONTROL_CHAR_PATTERN.test(value) || C1_CONTROL_CHAR_PATTERN.test(value);
}

function parseStrictIsoTimestamp(raw: unknown, label: string): Date {
  if (typeof raw !== "string" || !ISO_TIMESTAMP_PATTERN.test(raw)) {
    throw new ControlPlaneHttpError(
      400,
      "INVALID_PAYLOAD",
      `${label} must be a valid ISO-8601 timestamp with timezone.`,
    );
  }
  const datePart = raw.slice(0, 10);
  const year = Number(datePart.slice(0, 4));
  const month = Number(datePart.slice(5, 7));
  const day = Number(datePart.slice(8, 10));
  const check = new Date(Date.UTC(year, month - 1, day));
  if (
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() !== month - 1 ||
    check.getUTCDate() !== day
  ) {
    throw new ControlPlaneHttpError(
      400,
      "INVALID_PAYLOAD",
      `${label} contains an invalid calendar date.`,
    );
  }
  const parsed = new Date(raw);
  if (!Number.isFinite(parsed.getTime())) {
    throw new ControlPlaneHttpError(
      400,
      "INVALID_PAYLOAD",
      `${label} must be a valid ISO-8601 timestamp.`,
    );
  }
  return parsed;
}

function sanitizeOverrideReason(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new ControlPlaneHttpError(400, "INVALID_PAYLOAD", "reason must be a string.");
  }
  rejectNullBytesAndLoneSurrogates(raw);
  if (hasAnyControlChar(raw)) {
    throw new ControlPlaneHttpError(
      400,
      "INVALID_PAYLOAD",
      "reason must not contain control characters.",
    );
  }
  const trimmed = raw.trim();
  if (trimmed.length < MIN_OVERRIDE_REASON_LENGTH || trimmed.length > MAX_OVERRIDE_REASON_LENGTH) {
    throw new ControlPlaneHttpError(
      400,
      "INVALID_PAYLOAD",
      `reason must be between ${MIN_OVERRIDE_REASON_LENGTH} and ${MAX_OVERRIDE_REASON_LENGTH} characters.`,
    );
  }
  const scrubbed = redactStringValue(trimmed).value.trim();
  if (hasAnyControlChar(scrubbed) || scrubbed.length < MIN_OVERRIDE_REASON_LENGTH) {
    throw new ControlPlaneHttpError(
      400,
      "INVALID_PAYLOAD",
      `reason must be between ${MIN_OVERRIDE_REASON_LENGTH} and ${MAX_OVERRIDE_REASON_LENGTH} characters.`,
    );
  }
  return safeUtf16Slice(scrubbed, MAX_OVERRIDE_REASON_LENGTH).trim();
}

function preValidateExplicitWindowOptions(options?: EvaluateGateOptions): void {
  const start =
    options?.windowStart !== undefined
      ? parseStrictIsoTimestamp(options.windowStart, "windowStart")
      : undefined;
  const end =
    options?.windowEnd !== undefined
      ? parseStrictIsoTimestamp(options.windowEnd, "windowEnd")
      : undefined;
  if (start !== undefined && end !== undefined) {
    const spanMs = end.getTime() - start.getTime();
    if (spanMs <= 0) {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        "windowEnd must be strictly after windowStart.",
      );
    }
    if (spanMs > MAX_WINDOW_SECONDS * 1_000) {
      throw new ControlPlaneHttpError(
        422,
        "POLICY_VIOLATION",
        `Evaluation window must not exceed ${MAX_WINDOW_SECONDS} seconds.`,
      );
    }
  }
}

function validateIntegerField(
  value: unknown,
  label: string,
  min: number,
  max: number,
  outOfRangeStatus: 400 | 422,
): number {
  if (typeof value !== "number" || !Number.isInteger(value)) {
    throw new ControlPlaneHttpError(400, "INVALID_PAYLOAD", `${label} must be an integer.`);
  }
  if (value < min || value > max) {
    throw new ControlPlaneHttpError(
      outOfRangeStatus,
      outOfRangeStatus === 422 ? "POLICY_VIOLATION" : "INVALID_PAYLOAD",
      `${label} must be an integer between ${min} and ${max}.`,
    );
  }
  return value;
}

function validateFiniteNumberField(
  value: unknown,
  label: string,
  min: number,
  max: number,
): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new ControlPlaneHttpError(400, "INVALID_PAYLOAD", `${label} must be a finite number.`);
  }
  if (value < min || value > max) {
    throw new ControlPlaneHttpError(
      422,
      "POLICY_VIOLATION",
      `${label} must be between ${min} and ${max}.`,
    );
  }
  return value;
}

function validateCreatePolicyInput(input: CreatePolicyInput): ValidatedPolicyValues {
  const shadowPercent = validateIntegerField(input.shadowPercent, "shadowPercent", 0, 100, 422);
  const canaryPercent = validateIntegerField(input.canaryPercent, "canaryPercent", 0, 100, 422);
  if (shadowPercent + canaryPercent > 100) {
    throw new ControlPlaneHttpError(
      422,
      "POLICY_VIOLATION",
      "shadowPercent + canaryPercent must not exceed 100.",
    );
  }

  if (typeof input.allowLiveWrites !== "boolean") {
    throw new ControlPlaneHttpError(400, "INVALID_PAYLOAD", "allowLiveWrites must be a boolean.");
  }
  if (input.allowLiveWrites && shadowPercent > 0) {
    throw new ControlPlaneHttpError(
      422,
      "POLICY_VIOLATION",
      "allowLiveWrites cannot be true when shadowPercent > 0.",
    );
  }

  const minSampleSize = validateIntegerField(
    input.minSampleSize,
    "minSampleSize",
    1,
    MAX_INT4,
    422,
  );
  const windowSeconds = validateIntegerField(
    input.windowSeconds,
    "windowSeconds",
    MIN_WINDOW_SECONDS,
    MAX_WINDOW_SECONDS,
    422,
  );
  const minParityRateNum = validateFiniteNumberField(input.minParityRate, "minParityRate", 0, 1);
  const hardParityFloorNum = validateFiniteNumberField(
    input.hardParityFloor,
    "hardParityFloor",
    0,
    1,
  );
  if (hardParityFloorNum > minParityRateNum) {
    throw new ControlPlaneHttpError(
      422,
      "POLICY_VIOLATION",
      "hardParityFloor must not exceed minParityRate.",
    );
  }
  const maxErrorRateDeltaNum = validateFiniteNumberField(
    input.maxErrorRateDelta,
    "maxErrorRateDelta",
    0,
    1,
  );
  const maxP99RatioNum = validateFiniteNumberField(
    input.maxP99Ratio,
    "maxP99Ratio",
    1,
    MAX_POLICY_P99_RATIO,
  );
  const maxDbDriftEvents = validateIntegerField(
    input.maxDbDriftEvents,
    "maxDbDriftEvents",
    0,
    MAX_INT4,
    422,
  );

  return {
    shadowPercent,
    canaryPercent,
    allowLiveWrites: input.allowLiveWrites,
    minSampleSize,
    windowSeconds,
    minParityRate: minParityRateNum.toFixed(4),
    hardParityFloor: hardParityFloorNum.toFixed(4),
    maxErrorRateDelta: maxErrorRateDeltaNum.toFixed(4),
    maxP99Ratio: maxP99RatioNum.toFixed(2),
    maxDbDriftEvents,
  };
}

/**
 * Acquire a transaction-scoped PostgreSQL advisory lock namespaced per
 * migration ID. Always acquired BEFORE locking `migrations` rows.
 */
export async function acquireMigrationGateLock(
  client: pg.PoolClient,
  migrationId: string,
): Promise<void> {
  const lockKey = `driftguard:gate:${migrationId.toLowerCase()}`;
  await client.query(`SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, [lockKey]);
}

@Injectable()
export class GateService {
  public constructor(
    @Inject(DatabaseService)
    private readonly db: DatabaseService,
    @Inject(AuthService)
    private readonly authService: AuthService,
    @Inject(RollbackWebhookClient)
    private readonly rollbackWebhook: RollbackWebhookClient,
    @Inject(StructuredLogger)
    private readonly logger: StructuredLogger,
  ) {}

  private async ensureMigrationExists(migrationId: string): Promise<void> {
    const res = await this.db.query<{ id: string }>(`SELECT id FROM migrations WHERE id = $1`, [
      migrationId,
    ]);
    if (res.rows.length === 0) {
      throw new ControlPlaneHttpError(404, "NOT_FOUND", "Migration not found.");
    }
  }

  private async lockMigrationRow(
    client: pg.PoolClient,
    migrationId: string,
    forUpdate: boolean,
  ): Promise<MigrationLockRow> {
    const sql = forUpdate
      ? `SELECT id, status FROM migrations WHERE id = $1 FOR UPDATE`
      : `SELECT id, status FROM migrations WHERE id = $1 FOR SHARE`;
    const res = await client.query<MigrationLockRow>(sql, [migrationId]);
    const row = res.rows[0];
    if (row === undefined) {
      throw new ControlPlaneHttpError(404, "NOT_FOUND", "Migration not found.");
    }
    return row;
  }

  private async fetchLatestPolicy(
    client: pg.PoolClient,
    migrationId: string,
  ): Promise<RawCutoverPolicyRow> {
    const res = await client.query<RawCutoverPolicyRow>(
      `SELECT ${POLICY_SELECT_COLUMNS}
       FROM cutover_policies
       WHERE migration_id = $1
       ORDER BY version DESC, id DESC
       LIMIT 1`,
      [migrationId],
    );
    const policy = res.rows[0];
    if (policy === undefined) {
      throw new ControlPlaneHttpError(
        422,
        "POLICY_VIOLATION",
        "No cutover policy is configured for this migration.",
      );
    }
    return policy;
  }

  private async fetchWindowMetrics(
    client: pg.PoolClient,
    migrationId: string,
    windowStartIso: string,
    windowEndIso: string,
  ): Promise<GateWindowMetrics> {
    const traceRes = await client.query<WindowTraceMetricsRow>(
      `SELECT
         COALESCE(COUNT(*), 0)::text AS sample_count,
         COALESCE(COUNT(*) FILTER (WHERE parity_status = 'match'), 0)::text AS match_count,
         COALESCE(COUNT(*) FILTER (WHERE baseline_status >= 500), 0)::text AS baseline_error_count,
         COALESCE(COUNT(*) FILTER (WHERE candidate_status >= 500), 0)::text AS candidate_error_count,
         percentile_cont(0.99) WITHIN GROUP (ORDER BY baseline_latency_ms)
           FILTER (WHERE baseline_latency_ms IS NOT NULL) AS baseline_p99_ms,
         percentile_cont(0.99) WITHIN GROUP (ORDER BY candidate_latency_ms)
           FILTER (WHERE candidate_latency_ms IS NOT NULL) AS candidate_p99_ms,
         COALESCE(COUNT(*) FILTER (
           WHERE parity_status = 'match'
             AND drift_detected = true
             AND NOT EXISTS (
               SELECT 1
               FROM db_mutation_events m
               WHERE m.migration_id = traffic_traces.migration_id
                 AND m.trace_key = traffic_traces.trace_key
                 AND m.drift_against_baseline = true
                 AND m.occurred_at >= $2::timestamptz
                 AND m.occurred_at < $3::timestamptz
             )
         ), 0)::text AS unmatched_trace_drift_count
       FROM traffic_traces
       WHERE migration_id = $1
         AND captured_at >= $2::timestamptz
         AND captured_at < $3::timestamptz`,
      [migrationId, windowStartIso, windowEndIso],
    );

    const driftRes = await client.query<WindowDriftCountRow>(
      `SELECT
         COALESCE(COUNT(*) FILTER (WHERE drift_against_baseline = true), 0)::text AS db_drift_count,
         COALESCE(COUNT(*) FILTER (WHERE correlation_status = 'reconnect_degraded'), 0)::text AS reconnect_degraded_count
       FROM db_mutation_events
       WHERE migration_id = $1
         AND (drift_against_baseline = true OR correlation_status = 'reconnect_degraded')
         AND occurred_at >= $2::timestamptz
         AND occurred_at < $3::timestamptz`,
      [migrationId, windowStartIso, windowEndIso],
    );

    const t = traceRes.rows[0];
    const d = driftRes.rows[0];
    const dbMutationDriftCount = parseCount(d?.db_drift_count);
    const reconnectDegradedCount = parseCount(d?.reconnect_degraded_count);
    const unmatchedTraceDriftCount = parseCount(t?.unmatched_trace_drift_count);

    return {
      sampleCount: parseCount(t?.sample_count),
      matchCount: parseCount(t?.match_count),
      baselineErrorCount: parseCount(t?.baseline_error_count),
      candidateErrorCount: parseCount(t?.candidate_error_count),
      baselineP99Ms: toNullableFiniteNumber(t?.baseline_p99_ms),
      candidateP99Ms: toNullableFiniteNumber(t?.candidate_p99_ms),
      dbDriftCount: dbMutationDriftCount + unmatchedTraceDriftCount,
      reconnectDegradedCount,
    };
  }

  private async fetchLatestEvaluation(
    client: pg.PoolClient,
    migrationId: string,
    nonOverrideOnly: boolean,
  ): Promise<PreviousGateEvaluation | null> {
    const sql = nonOverrideOnly
      ? `SELECT decision, p99_ratio, p99_breached, reason
         FROM gate_evaluations
         WHERE migration_id = $1 AND is_override = false
         ORDER BY evaluated_at DESC, id DESC
         LIMIT 1`
      : `SELECT decision, p99_ratio, p99_breached, reason
         FROM gate_evaluations
         WHERE migration_id = $1
         ORDER BY evaluated_at DESC, id DESC
         LIMIT 1`;
    const res = await client.query<PreviousEvalRow>(sql, [migrationId]);
    const row = res.rows[0];
    if (row === undefined) {
      return null;
    }
    return {
      decision: row.decision,
      p99Breached: row.p99_breached,
      p99Ratio: row.p99_ratio,
      reason: row.reason,
    };
  }

  private async resetMigrationForRollback(
    client: pg.PoolClient,
    migrationId: string,
  ): Promise<void> {
    await client.query(
      `UPDATE migrations
       SET status = 'rolled_back',
           shadow_percent = 0,
           canary_percent = 0,
           allow_live_writes = false,
           updated_at = now()
       WHERE id = $1`,
      [migrationId],
    );
  }

  private resolveWindowBounds(
    policyWindowSeconds: number,
    options?: EvaluateGateOptions,
  ): { windowStartIso: string; windowEndIso: string } {
    const windowEnd =
      options?.windowEnd !== undefined
        ? parseStrictIsoTimestamp(options.windowEnd, "windowEnd")
        : new Date();

    const windowStart =
      options?.windowStart !== undefined
        ? parseStrictIsoTimestamp(options.windowStart, "windowStart")
        : new Date(windowEnd.getTime() - policyWindowSeconds * 1_000);

    const spanMs = windowEnd.getTime() - windowStart.getTime();
    if (spanMs <= 0) {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        "windowEnd must be strictly after windowStart.",
      );
    }
    if (spanMs > MAX_WINDOW_SECONDS * 1_000) {
      throw new ControlPlaneHttpError(
        422,
        "POLICY_VIOLATION",
        `Evaluation window must not exceed ${MAX_WINDOW_SECONDS} seconds.`,
      );
    }

    return {
      windowStartIso: windowStart.toISOString(),
      windowEndIso: windowEnd.toISOString(),
    };
  }

  public async listPolicies(
    migrationId: string,
    pagination: PaginationParams,
  ): Promise<CutoverPolicyRow[]> {
    const normalizedId = migrationId.toLowerCase();
    await this.ensureMigrationExists(normalizedId);

    const res = await this.db.query<RawCutoverPolicyRow>(
      `SELECT ${POLICY_SELECT_COLUMNS}
       FROM cutover_policies
       WHERE migration_id = $1
       ORDER BY version DESC, id DESC
       LIMIT $2 OFFSET $3`,
      [normalizedId, pagination.limit, pagination.offset],
    );
    return res.rows.map(mapPolicyRow);
  }

  public async createPolicy(
    migrationId: string,
    input: CreatePolicyInput,
    principal: AuthPrincipal,
    requestId?: string,
  ): Promise<CutoverPolicyRow> {
    const normalizedId = migrationId.toLowerCase();
    const validated = validateCreatePolicyInput(input);
    const createdBy = this.authService.bindActor(principal);

    const policy = await this.db.withTransaction(async (client) => {
      await acquireMigrationGateLock(client, normalizedId);
      await this.lockMigrationRow(client, normalizedId, false);

      const versionRes = await client.query<NextVersionRow>(
        `SELECT (COALESCE(MAX(version), 0) + 1)::int AS next_version
         FROM cutover_policies
         WHERE migration_id = $1`,
        [normalizedId],
      );
      const nextVersion = versionRes.rows[0]?.next_version ?? 1;

      const insertRes = await client.query<RawCutoverPolicyRow>(
        `INSERT INTO cutover_policies (
           migration_id, version, shadow_percent, canary_percent, allow_live_writes,
           min_sample_size, window_seconds, min_parity_rate, hard_parity_floor,
           max_error_rate_delta, max_p99_ratio, max_db_drift_events, created_by
         ) VALUES (
           $1, $2, $3, $4, $5,
           $6, $7, $8::numeric(5,4), $9::numeric(5,4),
           $10::numeric(5,4), $11::numeric(6,2), $12, $13
         )
         RETURNING ${POLICY_SELECT_COLUMNS}`,
        [
          normalizedId,
          nextVersion,
          validated.shadowPercent,
          validated.canaryPercent,
          validated.allowLiveWrites,
          validated.minSampleSize,
          validated.windowSeconds,
          validated.minParityRate,
          validated.hardParityFloor,
          validated.maxErrorRateDelta,
          validated.maxP99Ratio,
          validated.maxDbDriftEvents,
          createdBy,
        ],
      );

      const inserted = insertRes.rows[0];
      if (inserted === undefined) {
        throw new ControlPlaneHttpError(500, "INTERNAL_ERROR", "Failed to persist cutover policy.");
      }
      return mapPolicyRow(inserted);
    });

    this.logger.emit({
      level: "info",
      event: "policy_created",
      requestId,
      migrationId: normalizedId,
      policyId: policy.id,
      policyVersion: policy.version,
      actor: createdBy,
    });

    return policy;
  }

  public async listGates(
    migrationId: string,
    pagination: PaginationParams,
  ): Promise<GateEvaluationRow[]> {
    const normalizedId = migrationId.toLowerCase();
    await this.ensureMigrationExists(normalizedId);

    const res = await this.db.query<RawGateEvaluationRow>(
      `SELECT ${GATE_SELECT_COLUMNS}
       FROM gate_evaluations
       WHERE migration_id = $1
       ORDER BY evaluated_at DESC, id DESC
       LIMIT $2 OFFSET $3`,
      [normalizedId, pagination.limit, pagination.offset],
    );
    return res.rows.map(mapGateRow);
  }

  public async evaluateMigrationGate(
    migrationId: string,
    options?: EvaluateGateOptions,
    requestId?: string,
  ): Promise<GateEvaluationResponse> {
    const startedAt = performance.now();
    const normalizedId = migrationId.toLowerCase();
    preValidateExplicitWindowOptions(options);

    const committed = await this.db.withTransaction(async (client) => {
      await acquireMigrationGateLock(client, normalizedId);
      const migration = await this.lockMigrationRow(client, normalizedId, true);
      const policy = await this.fetchLatestPolicy(client, normalizedId);
      const { windowStartIso, windowEndIso } = this.resolveWindowBounds(
        policy.window_seconds,
        options,
      );

      const metrics = await this.fetchWindowMetrics(
        client,
        normalizedId,
        windowStartIso,
        windowEndIso,
      );
      const previous = await this.fetchLatestEvaluation(client, normalizedId, true);

      const outcome = evaluateGateWindow(
        metrics,
        {
          minSampleSize: policy.min_sample_size,
          minParityRate: Number(policy.min_parity_rate),
          hardParityFloor: Number(policy.hard_parity_floor),
          maxErrorRateDelta: Number(policy.max_error_rate_delta),
          maxP99Ratio: Number(policy.max_p99_ratio),
          maxDbDriftEvents: policy.max_db_drift_events,
        },
        previous,
      );

      const insertRes = await client.query<RawGateEvaluationRow>(
        `INSERT INTO gate_evaluations (
           migration_id, policy_id, window_start, window_end,
           sample_count, parity_rate, error_rate_delta, p99_ratio, p99_breached, db_drift_count,
           decision, reason, is_override, override_actor, override_reason
         ) VALUES (
           $1, $2, $3::timestamptz, $4::timestamptz,
           $5, $6::numeric(5,4), $7::numeric(5,4), $8::numeric(8,3), $9, $10,
           $11, $12, false, NULL, NULL
         )
         RETURNING ${GATE_SELECT_COLUMNS}`,
        [
          normalizedId,
          policy.id,
          windowStartIso,
          windowEndIso,
          outcome.sampleCount,
          outcome.parityRate,
          outcome.errorRateDelta,
          outcome.p99Ratio,
          outcome.p99Breached,
          outcome.dbDriftCount,
          outcome.decision,
          outcome.reason,
        ],
      );

      const inserted = insertRes.rows[0];
      if (inserted === undefined) {
        throw new ControlPlaneHttpError(
          500,
          "INTERNAL_ERROR",
          "Failed to persist gate evaluation.",
        );
      }

      let migrationStatus: MigrationStatus = migration.status;
      if (outcome.decision === "ROLLBACK") {
        await this.resetMigrationForRollback(client, normalizedId);
        migrationStatus = "rolled_back";
      }

      return {
        evaluation: mapGateRow(inserted),
        policyVersion: policy.version,
        migrationStatus,
      };
    });

    // Trigger outbound proxy rollback webhook STRICTLY AFTER commit.
    let webhookStatus: RollbackWebhookStatus | undefined;
    let webhookHttpStatus: number | undefined;
    if (committed.evaluation.decision === "ROLLBACK") {
      const hookResult = await this.rollbackWebhook.triggerRollback(
        normalizedId,
        committed.evaluation.id,
      );
      webhookStatus = hookResult.status;
      webhookHttpStatus = hookResult.httpStatus;

      this.logger.emit({
        level: hookResult.status === "failed" ? "error" : "warn",
        event: "gate_rollback_triggered",
        requestId,
        migrationId: normalizedId,
        evaluationId: committed.evaluation.id,
        policyId: committed.evaluation.policy_id,
        policyVersion: committed.policyVersion,
        decision: "ROLLBACK",
        isOverride: false,
        sampleCount: committed.evaluation.sample_count,
        dbDriftCount: committed.evaluation.db_drift_count,
        webhookStatus: hookResult.status,
        webhookHttpStatus: hookResult.httpStatus,
        actor: RESERVED_AUTO_GATE_ACTOR,
      });
    }

    this.logger.emit({
      level: committed.evaluation.decision === "PASS" ? "info" : "warn",
      event: "gate_evaluated",
      requestId,
      migrationId: normalizedId,
      evaluationId: committed.evaluation.id,
      policyId: committed.evaluation.policy_id,
      policyVersion: committed.policyVersion,
      decision: committed.evaluation.decision,
      isOverride: false,
      sampleCount: committed.evaluation.sample_count,
      dbDriftCount: committed.evaluation.db_drift_count,
      webhookStatus,
      webhookHttpStatus,
      actor: RESERVED_AUTO_GATE_ACTOR,
      durationMs: performance.now() - startedAt,
    });

    return {
      evaluation: committed.evaluation,
      migrationStatus: committed.migrationStatus,
      ...(webhookStatus !== undefined ? { webhookStatus } : {}),
    };
  }

  public async manualRollback(
    migrationId: string,
    input: ManualRollbackInput,
    principal: AuthPrincipal,
    requestId?: string,
  ): Promise<GateEvaluationResponse> {
    const normalizedId = migrationId.toLowerCase();
    const scrubbedReason = sanitizeOverrideReason(input.reason);
    const actor = this.authService.bindActor(principal, input.label);

    const committed = await this.db.withTransaction(async (client) => {
      await acquireMigrationGateLock(client, normalizedId);
      await this.lockMigrationRow(client, normalizedId, true);
      const policy = await this.fetchLatestPolicy(client, normalizedId);
      const { windowStartIso, windowEndIso } = this.resolveWindowBounds(policy.window_seconds);

      const metrics = await this.fetchWindowMetrics(
        client,
        normalizedId,
        windowStartIso,
        windowEndIso,
      );
      const computed = evaluateGateWindow(
        metrics,
        {
          minSampleSize: policy.min_sample_size,
          minParityRate: Number(policy.min_parity_rate),
          hardParityFloor: Number(policy.hard_parity_floor),
          maxErrorRateDelta: Number(policy.max_error_rate_delta),
          maxP99Ratio: Number(policy.max_p99_ratio),
          maxDbDriftEvents: policy.max_db_drift_events,
        },
        null,
      );

      const insertRes = await client.query<RawGateEvaluationRow>(
        `INSERT INTO gate_evaluations (
           migration_id, policy_id, window_start, window_end,
           sample_count, parity_rate, error_rate_delta, p99_ratio, p99_breached, db_drift_count,
           decision, reason, is_override, override_actor, override_reason
         ) VALUES (
           $1, $2, $3::timestamptz, $4::timestamptz,
           $5, $6::numeric(5,4), $7::numeric(5,4), $8::numeric(8,3), false, $9,
           'ROLLBACK', $10, true, $11, $12
         )
         RETURNING ${GATE_SELECT_COLUMNS}`,
        [
          normalizedId,
          policy.id,
          windowStartIso,
          windowEndIso,
          computed.sampleCount,
          computed.parityRate,
          computed.errorRateDelta,
          computed.p99Ratio,
          computed.dbDriftCount,
          scrubbedReason,
          actor,
          scrubbedReason,
        ],
      );

      const inserted = insertRes.rows[0];
      if (inserted === undefined) {
        throw new ControlPlaneHttpError(
          500,
          "INTERNAL_ERROR",
          "Failed to persist rollback audit record.",
        );
      }

      await this.resetMigrationForRollback(client, normalizedId);

      return {
        evaluation: mapGateRow(inserted),
        policyVersion: policy.version,
      };
    });

    // Trigger outbound proxy rollback webhook STRICTLY AFTER commit.
    const hookResult = await this.rollbackWebhook.triggerRollback(
      normalizedId,
      committed.evaluation.id,
    );

    this.logger.emit({
      level: hookResult.status === "failed" ? "error" : "warn",
      event: "gate_rollback_triggered",
      requestId,
      migrationId: normalizedId,
      evaluationId: committed.evaluation.id,
      policyId: committed.evaluation.policy_id,
      policyVersion: committed.policyVersion,
      decision: "ROLLBACK",
      isOverride: true,
      sampleCount: committed.evaluation.sample_count,
      dbDriftCount: committed.evaluation.db_drift_count,
      webhookStatus: hookResult.status,
      webhookHttpStatus: hookResult.httpStatus,
      actor,
    });

    return {
      evaluation: committed.evaluation,
      migrationStatus: "rolled_back",
      webhookStatus: hookResult.status,
    };
  }

  public async manualOverride(
    migrationId: string,
    input: ManualOverrideInput,
    principal: AuthPrincipal,
    requestId?: string,
  ): Promise<GateEvaluationResponse> {
    if (typeof input.decision !== "string" || !GATE_DECISION_SET.has(input.decision)) {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        "decision must be 'PASS', 'HOLD', or 'ROLLBACK'.",
      );
    }

    const normalizedId = migrationId.toLowerCase();
    const scrubbedReason = sanitizeOverrideReason(input.reason);
    const actor = this.authService.bindActor(principal, input.label);

    const committed = await this.db.withTransaction(async (client) => {
      await acquireMigrationGateLock(client, normalizedId);
      const migration = await this.lockMigrationRow(client, normalizedId, true);
      const policy = await this.fetchLatestPolicy(client, normalizedId);
      const latest = await this.fetchLatestEvaluation(client, normalizedId, false);

      if (
        input.decision === "PASS" &&
        (migration.status === "rolled_back" || latest?.decision === "ROLLBACK")
      ) {
        throw new ControlPlaneHttpError(
          422,
          "POLICY_VIOLATION",
          "Cannot override an active ROLLBACK state with PASS.",
        );
      }

      const { windowStartIso, windowEndIso } = this.resolveWindowBounds(policy.window_seconds);
      const metrics = await this.fetchWindowMetrics(
        client,
        normalizedId,
        windowStartIso,
        windowEndIso,
      );
      const computed = evaluateGateWindow(
        metrics,
        {
          minSampleSize: policy.min_sample_size,
          minParityRate: Number(policy.min_parity_rate),
          hardParityFloor: Number(policy.hard_parity_floor),
          maxErrorRateDelta: Number(policy.max_error_rate_delta),
          maxP99Ratio: Number(policy.max_p99_ratio),
          maxDbDriftEvents: policy.max_db_drift_events,
        },
        null,
      );

      const insertRes = await client.query<RawGateEvaluationRow>(
        `INSERT INTO gate_evaluations (
           migration_id, policy_id, window_start, window_end,
           sample_count, parity_rate, error_rate_delta, p99_ratio, p99_breached, db_drift_count,
           decision, reason, is_override, override_actor, override_reason
         ) VALUES (
           $1, $2, $3::timestamptz, $4::timestamptz,
           $5, $6::numeric(5,4), $7::numeric(5,4), $8::numeric(8,3), false, $9,
           $10, $11, true, $12, $13
         )
         RETURNING ${GATE_SELECT_COLUMNS}`,
        [
          normalizedId,
          policy.id,
          windowStartIso,
          windowEndIso,
          computed.sampleCount,
          computed.parityRate,
          computed.errorRateDelta,
          computed.p99Ratio,
          computed.dbDriftCount,
          input.decision,
          scrubbedReason,
          actor,
          scrubbedReason,
        ],
      );

      const inserted = insertRes.rows[0];
      if (inserted === undefined) {
        throw new ControlPlaneHttpError(
          500,
          "INTERNAL_ERROR",
          "Failed to persist gate override audit record.",
        );
      }

      let migrationStatus: MigrationStatus = migration.status;
      if (input.decision === "ROLLBACK") {
        await this.resetMigrationForRollback(client, normalizedId);
        migrationStatus = "rolled_back";
      }

      return {
        evaluation: mapGateRow(inserted),
        policyVersion: policy.version,
        migrationStatus,
      };
    });

    let webhookStatus: RollbackWebhookStatus | undefined;
    let webhookHttpStatus: number | undefined;
    if (input.decision === "ROLLBACK") {
      const hookResult = await this.rollbackWebhook.triggerRollback(
        normalizedId,
        committed.evaluation.id,
      );
      webhookStatus = hookResult.status;
      webhookHttpStatus = hookResult.httpStatus;

      this.logger.emit({
        level: hookResult.status === "failed" ? "error" : "warn",
        event: "gate_rollback_triggered",
        requestId,
        migrationId: normalizedId,
        evaluationId: committed.evaluation.id,
        policyId: committed.evaluation.policy_id,
        policyVersion: committed.policyVersion,
        decision: "ROLLBACK",
        isOverride: true,
        sampleCount: committed.evaluation.sample_count,
        dbDriftCount: committed.evaluation.db_drift_count,
        webhookStatus: hookResult.status,
        webhookHttpStatus: hookResult.httpStatus,
        actor,
      });
    }

    this.logger.emit({
      level: "warn",
      event: "gate_override_recorded",
      requestId,
      migrationId: normalizedId,
      evaluationId: committed.evaluation.id,
      policyId: committed.evaluation.policy_id,
      policyVersion: committed.policyVersion,
      decision: input.decision,
      isOverride: true,
      sampleCount: committed.evaluation.sample_count,
      dbDriftCount: committed.evaluation.db_drift_count,
      webhookStatus,
      webhookHttpStatus,
      actor,
    });

    return {
      evaluation: committed.evaluation,
      migrationStatus: committed.migrationStatus,
      ...(webhookStatus !== undefined ? { webhookStatus } : {}),
    };
  }
}
