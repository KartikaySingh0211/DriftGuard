/**
 * Parameterized PostgreSQL correlation repository for `@driftguard/control-plane`.
 *
 * Security & correctness invariants:
 *   - 100% parameterized SQL (`$1, $2, ...`); zero interpolation of untrusted inputs.
 *   - Re-runs server-side semantic diff (`compareResponses`) when either side is present
 *     WITHOUT logging/persisting raw payloads, then unconditionally re-redacts
 *     `routePattern`, `capturedHeaders`, `baseline.body`, `candidate.body`, and `diffSummary`
 *     to PostgreSQL byte caps (`4_096`, `65_536`, `16_384` bytes).
 *   - Rejects NUL bytes and lone UTF-16 surrogates prior to PostgreSQL inserts.
 *   - Per-trace static `SAVEPOINT sp_trace_${i}` isolates single-trace failures cleanly,
 *     rethrows transaction-fatal SQLSTATEs, and preserves original errors on savepoint cleanup failure.
 *   - First-write-wins idempotent trace insert (`ON CONFLICT DO NOTHING`) prevents replay
 *     mutation bloat while still backfilling out-of-order orphan `db_mutation_events`
 *     and monotonically reconciling `drift_detected = true` (never downgrading `true`).
 *   - Explicitly converts PostgreSQL `TIMESTAMPTZ` `Date` values to ISO-8601 strings.
 */

import {
  EVENT_KEY_PATTERN,
  MAX_BODY_PREVIEW_BYTES,
  MAX_DIFF_SUMMARY_BYTES,
  MAX_INT4,
  TRACE_KEY_PATTERN,
  redactJsonValue,
  sanitizeHeaders,
  sanitizeRoutePattern,
  type DbMutationEventRow,
  type IngestionBatchMutationError,
  type IngestionBatchRequest,
  type IngestionBatchResponse,
  type IngestionBatchTraceError,
  type IngestionTracePayload,
  type JsonValue,
  type MigrationRow,
  type ParityStatus,
  type SafeErrorCode,
  type TrafficTraceRow,
} from "@driftguard/contracts";
import { compareResponses, type TraceComparisonResult } from "@driftguard/diff";
import { Inject, Injectable } from "@nestjs/common";
import type pg from "pg";
import { DatabaseService } from "./database.service.js";
import { ControlPlaneHttpError } from "./errors.js";
import { rejectNullBytesAndLoneSurrogates, type PaginationParams } from "./http-utils.js";
import { StructuredLogger, extractPgCode } from "./logger.js";

export interface TraceListFilters {
  readonly parityStatus?: ParityStatus | undefined;
  readonly driftDetected?: boolean | undefined;
  readonly routePattern?: string | undefined;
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

interface MigrationLockRow {
  id: string;
  allow_live_writes: boolean;
}

interface TraceIdRow {
  id: string;
}

interface MutationUpsertRow {
  id: string;
  trace_id: string | null;
  inserted: boolean;
}

interface RawMigrationRow extends Omit<MigrationRow, "created_at" | "updated_at"> {
  created_at: Date | string;
  updated_at: Date | string;
}

interface RawTrafficTraceRow extends Omit<TrafficTraceRow, "captured_at" | "ingested_at"> {
  captured_at: Date | string;
  ingested_at: Date | string;
}

interface RawDbMutationEventRow extends Omit<DbMutationEventRow, "occurred_at" | "ingested_at"> {
  occurred_at: Date | string;
  ingested_at: Date | string;
}

interface DriftAggregateRow {
  total_traces: string;
  match_count: string;
  mismatch_count: string;
  error_count: string;
  pending_count: string;
  baseline_only_count: string;
  candidate_only_count: string;
  drift_detected_traces: string;
}

interface MutationAggregateRow {
  total_mutations: string;
  drift_mutations: string;
  uncorrelated_orphan_mutations: string;
}

function toIsoString(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : value;
}

function mapMigrationRow(row: RawMigrationRow): MigrationRow {
  return {
    ...row,
    created_at: toIsoString(row.created_at),
    updated_at: toIsoString(row.updated_at),
  };
}

function mapTrafficTraceRow(row: RawTrafficTraceRow): TrafficTraceRow {
  return {
    ...row,
    captured_at: toIsoString(row.captured_at),
    ingested_at: toIsoString(row.ingested_at),
  };
}

function mapDbMutationEventRow(row: RawDbMutationEventRow): DbMutationEventRow {
  return {
    ...row,
    occurred_at: toIsoString(row.occurred_at),
    ingested_at: toIsoString(row.ingested_at),
  };
}

function isFatalTransactionError(err: unknown): boolean {
  const pgCode = extractPgCode(err);
  if (pgCode === undefined) {
    return false;
  }
  return (
    pgCode.startsWith("08") || // connection exception
    pgCode.startsWith("40") || // transaction rollback / deadlock / serialization
    pgCode.startsWith("57P") || // operator intervention / shutdown
    pgCode === "25P03" || // idle_in_transaction_session_timeout
    pgCode === "57014" // query_canceled / statement_timeout
  );
}

function mapPgErrorToSafeCode(err: unknown): SafeErrorCode {
  if (err instanceof ControlPlaneHttpError) {
    return err.errorCode;
  }
  const pgCode = extractPgCode(err);
  if (pgCode === "23514") {
    return "POLICY_VIOLATION";
  }
  if (pgCode === "22P02" || pgCode === "22P05" || pgCode === "22003" || pgCode === "22021") {
    return "INVALID_PAYLOAD";
  }
  return "INTERNAL_ERROR";
}

function parseCount(value: string | undefined): number {
  if (value === undefined) {
    return 0;
  }
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed >= 0 ? Math.trunc(parsed) : 0;
}

function prepareTraceForPersistence(trace: IngestionTracePayload): {
  safeRoutePattern: string;
  capturedHeaders: Record<string, string> | null;
  baselineBody: JsonValue | null;
  baselineBodyTruncated: boolean;
  candidateBody: JsonValue | null;
  candidateBodyTruncated: boolean;
  parityStatus: ParityStatus;
  diffSummary: JsonValue | null;
  driftDetected: boolean;
  redactionVersion: string;
  redactedFieldCount: number;
} {
  // Server-side semantic diff runs in memory without logging or persisting raw payloads.
  let serverComparison: TraceComparisonResult | undefined;
  const hasBaseline = trace.baseline !== undefined;
  const hasCandidate = trace.candidate !== undefined;
  const mutationInputs = trace.dbMutations?.map((m) => ({
    driftAgainstBaseline: m.driftAgainstBaseline ?? false,
    runtimeSide: m.runtimeSide,
    tableName: m.tableName,
    operation: m.operation,
  }));

  if (hasBaseline || hasCandidate) {
    try {
      serverComparison = compareResponses({
        baseline: trace.baseline
          ? { status: trace.baseline.status, body: trace.baseline.body }
          : undefined,
        candidate: trace.candidate
          ? { status: trace.candidate.status, body: trace.candidate.body }
          : undefined,
        dbMutations: mutationInputs,
      });
    } catch {
      serverComparison = {
        parityStatus: "error",
        driftDetected: true,
        diffSummary: {
          statusMatch: null,
          dbDriftDetected: Boolean(mutationInputs?.some((m) => m.driftAgainstBaseline)),
          entries: [],
          totalDiffCount: 1,
          omittedCount: 0,
          strippedPaths: [],
          strippedCount: 0,
          strippedTruncated: false,
          truncated: false,
          errorCode: "INTERNAL_ERROR",
          redactionApplied: true,
          redactionVersion: trace.redactionVersion,
        },
      };
    }
  }

  // Unconditional defense-in-depth re-redaction before persistence.
  const safeRoutePattern = sanitizeRoutePattern(trace.routePattern);
  const headersRes = sanitizeHeaders(trace.capturedHeaders ?? null);
  const baselineBodyRes =
    trace.baseline !== undefined && trace.baseline.body !== undefined
      ? redactJsonValue(trace.baseline.body, { maxBytes: MAX_BODY_PREVIEW_BYTES })
      : null;
  const candidateBodyRes =
    trace.candidate !== undefined && trace.candidate.body !== undefined
      ? redactJsonValue(trace.candidate.body, { maxBytes: MAX_BODY_PREVIEW_BYTES })
      : null;

  const rawDiffSummary: unknown =
    serverComparison !== undefined ? serverComparison.diffSummary : (trace.diffSummary ?? null);

  const diffSummaryRes =
    rawDiffSummary !== null
      ? redactJsonValue(rawDiffSummary, { maxBytes: MAX_DIFF_SUMMARY_BYTES })
      : null;

  // Reject NUL bytes and lone UTF-16 surrogates prior to PostgreSQL jsonb/text inserts.
  rejectNullBytesAndLoneSurrogates(safeRoutePattern);
  rejectNullBytesAndLoneSurrogates(headersRes.value);
  rejectNullBytesAndLoneSurrogates(baselineBodyRes?.value ?? null);
  rejectNullBytesAndLoneSurrogates(candidateBodyRes?.value ?? null);
  rejectNullBytesAndLoneSurrogates(diffSummaryRes?.value ?? null);
  rejectNullBytesAndLoneSurrogates(trace.traceKey);
  rejectNullBytesAndLoneSurrogates(trace.idempotencyKey ?? null);
  rejectNullBytesAndLoneSurrogates(trace.redactionVersion);

  const baselineBodyTruncated =
    Boolean(trace.baseline?.bodyTruncated) || (baselineBodyRes?.truncated ?? false);
  const candidateBodyTruncated =
    Boolean(trace.candidate?.bodyTruncated) || (candidateBodyRes?.truncated ?? false);

  const serverRedactedCount =
    headersRes.redactedFieldCount +
    (baselineBodyRes?.redactedFieldCount ?? 0) +
    (candidateBodyRes?.redactedFieldCount ?? 0) +
    (diffSummaryRes?.redactedFieldCount ?? 0);

  const redactedFieldCount = Math.min(
    MAX_INT4,
    Math.max(trace.redactedFieldCount, serverRedactedCount),
  );

  const anyMutationDrift = mutationInputs?.some((m) => m.driftAgainstBaseline) ?? false;

  const parityStatus: ParityStatus =
    serverComparison !== undefined
      ? serverComparison.parityStatus
      : (trace.parityStatus ?? "pending");

  const driftDetected =
    Boolean(trace.driftDetected) || (serverComparison?.driftDetected ?? false) || anyMutationDrift;

  return {
    safeRoutePattern,
    capturedHeaders: headersRes.value,
    baselineBody: baselineBodyRes?.value ?? null,
    baselineBodyTruncated,
    candidateBody: candidateBodyRes?.value ?? null,
    candidateBodyTruncated,
    parityStatus,
    diffSummary: diffSummaryRes?.value ?? null,
    driftDetected,
    redactionVersion: trace.redactionVersion,
    redactedFieldCount,
  };
}

const MIGRATION_SELECT_COLUMNS = `
  id, name, slug, status, baseline_service, candidate_service,
  shadow_percent, canary_percent, allow_live_writes, created_at, updated_at
`;

const TRACE_SELECT_COLUMNS = `
  id, migration_id, batch_id, trace_key, route_pattern, http_method,
  mode, idempotency_key, side_effect_mode, captured_at, ingested_at,
  baseline_status, baseline_latency_ms, baseline_body, baseline_body_truncated,
  candidate_status, candidate_latency_ms, candidate_body, candidate_body_truncated,
  captured_headers, parity_status, diff_summary, drift_detected,
  redaction_applied, redaction_version, redacted_field_count
`;

const MUTATION_SELECT_COLUMNS = `
  id, migration_id, trace_id, trace_key, runtime_side, table_name,
  operation, row_fingerprint, lag_ms, drift_against_baseline, correlation_status, occurred_at, ingested_at
`;

@Injectable()
export class CorrelationRepository {
  public constructor(
    @Inject(DatabaseService)
    private readonly db: DatabaseService,
    @Inject(StructuredLogger)
    private readonly logger: StructuredLogger,
  ) {}

  public async listMigrations(
    scopedIds: readonly string[],
    pagination: PaginationParams,
  ): Promise<MigrationRow[]> {
    if (scopedIds.includes("*")) {
      const res = await this.db.query<RawMigrationRow>(
        `SELECT ${MIGRATION_SELECT_COLUMNS}
         FROM migrations
         ORDER BY created_at DESC, id DESC
         LIMIT $1 OFFSET $2`,
        [pagination.limit, pagination.offset],
      );
      return res.rows.map(mapMigrationRow);
    }

    const res = await this.db.query<RawMigrationRow>(
      `SELECT ${MIGRATION_SELECT_COLUMNS}
       FROM migrations
       WHERE id = ANY($1::uuid[])
       ORDER BY created_at DESC, id DESC
       LIMIT $2 OFFSET $3`,
      [scopedIds, pagination.limit, pagination.offset],
    );
    return res.rows.map(mapMigrationRow);
  }

  public async getMigrationById(migrationId: string): Promise<MigrationRow | null> {
    const res = await this.db.query<RawMigrationRow>(
      `SELECT ${MIGRATION_SELECT_COLUMNS}
       FROM migrations
       WHERE id = $1`,
      [migrationId],
    );
    const row = res.rows[0];
    return row !== undefined ? mapMigrationRow(row) : null;
  }

  private async ensureMigrationExists(
    client: pg.PoolClient,
    migrationId: string,
  ): Promise<MigrationLockRow> {
    const lockRes = await client.query<MigrationLockRow>(
      `SELECT id, allow_live_writes
       FROM migrations
       WHERE id = $1
       FOR SHARE`,
      [migrationId],
    );
    const migration = lockRes.rows[0];
    if (migration === undefined) {
      throw new ControlPlaneHttpError(404, "NOT_FOUND", "Migration not found.");
    }
    return migration;
  }

  private async backfillOrphansAndReconcileDrift(
    client: pg.PoolClient,
    migrationId: string,
    traceId: string,
    traceKey: string,
  ): Promise<void> {
    await client.query(
      `UPDATE db_mutation_events
       SET trace_id = $1
       WHERE migration_id = $2
         AND trace_key = $3
         AND trace_id IS NULL`,
      [traceId, migrationId, traceKey],
    );

    // Monotonic drift reconciliation: never downgrades drift_detected from true to false.
    await client.query(
      `UPDATE traffic_traces
       SET drift_detected = true
       WHERE id = $1
         AND migration_id = $2
         AND drift_detected = false
         AND EXISTS (
           SELECT 1
           FROM db_mutation_events
           WHERE migration_id = $2
             AND trace_key = $3
             AND drift_against_baseline = true
         )`,
      [traceId, migrationId, traceKey],
    );
  }

  public async ingestBatch(
    migrationId: string,
    batch: IngestionBatchRequest,
    requestId: string,
  ): Promise<IngestionBatchResponse> {
    const normalizedMigrationId = migrationId.toLowerCase();
    rejectNullBytesAndLoneSurrogates(batch.batchId);

    return this.db.withTransaction(async (client) => {
      const migration = await this.ensureMigrationExists(client, normalizedMigrationId);
      const traces = batch.traces ?? [];
      const orphanMutations = batch.orphanMutations ?? [];

      for (let i = 0; i < traces.length; i += 1) {
        const trace = traces[i];
        if (trace === undefined) {
          continue;
        }
        if (trace.mode === "shadow" && trace.sideEffectMode === "live_canary") {
          throw new ControlPlaneHttpError(
            422,
            "POLICY_VIOLATION",
            `traces[${i}] violates safety invariant: mode 'shadow' cannot use sideEffectMode 'live_canary'.`,
          );
        }
        if (trace.sideEffectMode === "live_canary" && !migration.allow_live_writes) {
          throw new ControlPlaneHttpError(
            422,
            "POLICY_VIOLATION",
            "Migration does not permit live_canary side effects.",
          );
        }
      }

      let acceptedTraces = 0;
      let deduplicatedTraces = 0;
      let acceptedMutations = 0;
      let deduplicatedMutations = 0;
      let rejectedTraces = 0;
      let rejectedMutations = 0;
      const errors: IngestionBatchTraceError[] = [];
      const mutationErrors: IngestionBatchMutationError[] = [];

      for (let i = 0; i < traces.length; i += 1) {
        const trace = traces[i];
        if (trace === undefined) {
          continue;
        }
        // Strictly static savepoint identifier (integer loop index only).
        const savepoint = `sp_trace_${i}`;
        await client.query(`SAVEPOINT ${savepoint}`);

        let traceMutationsInserted = 0;
        let wasInserted = false;

        try {
          const prepared = prepareTraceForPersistence(trace);

          const insertRes = await client.query<TraceIdRow>(
            `INSERT INTO traffic_traces (
               migration_id, batch_id, trace_key, route_pattern, http_method,
               mode, idempotency_key, side_effect_mode, captured_at,
               baseline_status, baseline_latency_ms, baseline_body, baseline_body_truncated,
               candidate_status, candidate_latency_ms, candidate_body, candidate_body_truncated,
               captured_headers, parity_status, diff_summary, drift_detected,
               redaction_applied, redaction_version, redacted_field_count
             ) VALUES (
               $1, $2, $3, $4, $5,
               $6, $7, $8, $9::timestamptz,
               $10, $11, $12::jsonb, $13,
               $14, $15, $16::jsonb, $17,
               $18::jsonb, $19, $20::jsonb, $21,
               true, $22, $23
             )
             ON CONFLICT (migration_id, trace_key) DO NOTHING
             RETURNING id`,
            [
              normalizedMigrationId,
              batch.batchId,
              trace.traceKey,
              prepared.safeRoutePattern,
              trace.httpMethod,
              trace.mode,
              trace.idempotencyKey ?? null,
              trace.sideEffectMode,
              trace.capturedAt,
              trace.baseline?.status ?? null,
              trace.baseline?.latencyMs ?? null,
              prepared.baselineBody !== null ? JSON.stringify(prepared.baselineBody) : null,
              prepared.baselineBodyTruncated,
              trace.candidate?.status ?? null,
              trace.candidate?.latencyMs ?? null,
              prepared.candidateBody !== null ? JSON.stringify(prepared.candidateBody) : null,
              prepared.candidateBodyTruncated,
              prepared.capturedHeaders !== null ? JSON.stringify(prepared.capturedHeaders) : null,
              prepared.parityStatus,
              prepared.diffSummary !== null ? JSON.stringify(prepared.diffSummary) : null,
              prepared.driftDetected,
              prepared.redactionVersion,
              prepared.redactedFieldCount,
            ],
          );

          const insertedRow = insertRes.rows[0];
          if (insertedRow !== undefined) {
            wasInserted = true;
            const traceId = insertedRow.id;

            if (trace.dbMutations !== undefined && trace.dbMutations.length > 0) {
              for (let m = 0; m < trace.dbMutations.length; m += 1) {
                const mut = trace.dbMutations[m];
                if (mut === undefined) {
                  continue;
                }
                rejectNullBytesAndLoneSurrogates(mut.tableName);
                rejectNullBytesAndLoneSurrogates(mut.rowFingerprint);
                await client.query(
                  `INSERT INTO db_mutation_events (
                     migration_id, trace_id, trace_key, runtime_side,
                     table_name, operation, row_fingerprint, lag_ms,
                     drift_against_baseline, occurred_at
                   ) VALUES (
                     $1, $2, $3, $4,
                     $5, $6, $7, $8,
                     $9, COALESCE($10::timestamptz, now())
                   )`,
                  [
                    normalizedMigrationId,
                    traceId,
                    trace.traceKey,
                    mut.runtimeSide,
                    mut.tableName,
                    mut.operation,
                    mut.rowFingerprint,
                    mut.lagMs ?? 0,
                    mut.driftAgainstBaseline ?? false,
                    mut.occurredAt ?? null,
                  ],
                );
                traceMutationsInserted += 1;
              }
            }

            await this.backfillOrphansAndReconcileDrift(
              client,
              normalizedMigrationId,
              traceId,
              trace.traceKey,
            );
          } else {
            // Duplicate (migration_id, trace_key): do NOT re-insert dbMutations
            // (prevents replay doubling inside the ±300s window), but still
            // backfill any late-bound orphan mutation rows safely.
            const existingRes = await client.query<TraceIdRow>(
              `SELECT id
               FROM traffic_traces
               WHERE migration_id = $1 AND trace_key = $2`,
              [normalizedMigrationId, trace.traceKey],
            );
            const existingRow = existingRes.rows[0];
            if (existingRow !== undefined) {
              await this.backfillOrphansAndReconcileDrift(
                client,
                normalizedMigrationId,
                existingRow.id,
                trace.traceKey,
              );
            }
          }

          await client.query(`RELEASE SAVEPOINT ${savepoint}`);

          if (wasInserted) {
            acceptedTraces += 1;
            acceptedMutations += traceMutationsInserted;
          } else {
            deduplicatedTraces += 1;
          }
        } catch (err) {
          if (isFatalTransactionError(err)) {
            throw err;
          }

          try {
            await client.query(`ROLLBACK TO SAVEPOINT ${savepoint}`);
            await client.query(`RELEASE SAVEPOINT ${savepoint}`);
          } catch (cleanupErr) {
            this.logger.emit({
              level: "error",
              event: "savepoint_cleanup_failed",
              requestId,
              migrationId: normalizedMigrationId,
              batchId: batch.batchId,
              pgCode: extractPgCode(cleanupErr),
            });
            // Preserve and rethrow the original error so withTransaction rolls back and discards if needed.
            throw err;
          }

          const safeErrorCode = mapPgErrorToSafeCode(err);
          rejectedTraces += 1;
          errors.push({
            index: i,
            traceKey: TRACE_KEY_PATTERN.test(trace.traceKey) ? trace.traceKey : undefined,
            errorCode: safeErrorCode,
          });
          this.logger.emit({
            level: "warn",
            event: "ingest_trace_rejected",
            requestId,
            migrationId: normalizedMigrationId,
            batchId: batch.batchId,
            errorCode: safeErrorCode,
            pgCode: extractPgCode(err),
          });
        }
      }

      // Out-of-band DB mutation events (never create or overwrite traffic_traces parity/status/body).
      for (let i = 0; i < orphanMutations.length; i += 1) {
        const orphan = orphanMutations[i];
        if (orphan === undefined) {
          continue;
        }
        // Strictly static savepoint identifier (integer loop index only).
        const savepoint = `sp_orphan_${i}`;
        await client.query(`SAVEPOINT ${savepoint}`);

        try {
          rejectNullBytesAndLoneSurrogates(orphan.eventKey);
          rejectNullBytesAndLoneSurrogates(orphan.traceKey);
          rejectNullBytesAndLoneSurrogates(orphan.tableName);
          rejectNullBytesAndLoneSurrogates(orphan.rowFingerprint);
          rejectNullBytesAndLoneSurrogates(orphan.occurredAt ?? null);

          const existingRes = await client.query<TraceIdRow>(
            `SELECT id
             FROM traffic_traces
             WHERE migration_id = $1 AND trace_key = $2`,
            [normalizedMigrationId, orphan.traceKey],
          );
          const existingTraceId = existingRes.rows[0]?.id ?? null;

          const upsertRes = await client.query<MutationUpsertRow>(
            `INSERT INTO db_mutation_events (
               migration_id, trace_id, trace_key, event_key, runtime_side,
               table_name, operation, row_fingerprint, lag_ms,
               drift_against_baseline, correlation_status, occurred_at
             ) VALUES (
               $1, $2, $3, $4, $5,
               $6, $7, $8, $9,
               $10, $11, COALESCE($12::timestamptz, now())
             )
             ON CONFLICT (migration_id, event_key) WHERE event_key IS NOT NULL
             DO UPDATE SET
               drift_against_baseline = true,
               correlation_status = COALESCE(EXCLUDED.correlation_status, db_mutation_events.correlation_status)
             WHERE db_mutation_events.drift_against_baseline = false
               AND EXCLUDED.drift_against_baseline = true
             RETURNING id, trace_id, (xmax = 0) AS inserted`,
            [
              normalizedMigrationId,
              existingTraceId,
              orphan.traceKey,
              orphan.eventKey,
              orphan.runtimeSide,
              orphan.tableName,
              orphan.operation,
              orphan.rowFingerprint,
              orphan.lagMs ?? 0,
              orphan.driftAgainstBaseline ?? false,
              orphan.correlationStatus ?? null,
              orphan.occurredAt ?? null,
            ],
          );

          const upsertRow = upsertRes.rows[0];
          const wasInserted = upsertRow !== undefined && upsertRow.inserted === true;

          // Monotonic drift reconciliation: never downgrades drift_detected from true to false.
          // Always target the persisted row's trace_id, never caller-supplied existingTraceId.
          if (
            upsertRow !== undefined &&
            upsertRow.trace_id !== null &&
            orphan.driftAgainstBaseline === true
          ) {
            await client.query(
              `UPDATE traffic_traces
               SET drift_detected = true
               WHERE id = $1
                 AND migration_id = $2
                 AND drift_detected = false`,
              [upsertRow.trace_id, normalizedMigrationId],
            );
          }

          await client.query(`RELEASE SAVEPOINT ${savepoint}`);

          if (wasInserted) {
            acceptedMutations += 1;
          } else {
            deduplicatedMutations += 1;
          }
        } catch (err) {
          if (isFatalTransactionError(err)) {
            throw err;
          }

          try {
            await client.query(`ROLLBACK TO SAVEPOINT ${savepoint}`);
            await client.query(`RELEASE SAVEPOINT ${savepoint}`);
          } catch (cleanupErr) {
            this.logger.emit({
              level: "error",
              event: "savepoint_cleanup_failed",
              requestId,
              migrationId: normalizedMigrationId,
              batchId: batch.batchId,
              pgCode: extractPgCode(cleanupErr),
            });
            throw err;
          }

          const safeErrorCode = mapPgErrorToSafeCode(err);
          rejectedMutations += 1;
          mutationErrors.push({
            index: i,
            eventKey: EVENT_KEY_PATTERN.test(orphan.eventKey) ? orphan.eventKey : undefined,
            errorCode: safeErrorCode,
          });
          this.logger.emit({
            level: "warn",
            event: "ingest_orphan_mutation_rejected",
            requestId,
            migrationId: normalizedMigrationId,
            batchId: batch.batchId,
            errorCode: safeErrorCode,
            pgCode: extractPgCode(err),
          });
        }
      }

      return {
        migrationId: normalizedMigrationId,
        batchId: batch.batchId,
        requestId,
        acceptedTraces,
        deduplicatedTraces,
        acceptedMutations,
        ...(orphanMutations.length > 0 ? { deduplicatedMutations, rejectedMutations } : {}),
        rejectedTraces,
        ...(errors.length > 0 ? { errors } : {}),
        ...(mutationErrors.length > 0 ? { mutationErrors } : {}),
      };
    });
  }

  public async listTraces(
    migrationId: string,
    filters: TraceListFilters,
    pagination: PaginationParams,
  ): Promise<TrafficTraceRow[]> {
    const normalizedId = migrationId.toLowerCase();
    const exists = await this.getMigrationById(normalizedId);
    if (exists === null) {
      throw new ControlPlaneHttpError(404, "NOT_FOUND", "Migration not found.");
    }

    const conditions: string[] = ["migration_id = $1"];
    const params: unknown[] = [normalizedId];

    if (filters.parityStatus !== undefined) {
      params.push(filters.parityStatus);
      conditions.push(`parity_status = $${params.length}`);
    }
    if (filters.driftDetected !== undefined) {
      params.push(filters.driftDetected);
      conditions.push(`drift_detected = $${params.length}`);
    }
    if (filters.routePattern !== undefined) {
      params.push(filters.routePattern);
      conditions.push(`route_pattern = $${params.length}`);
    }

    params.push(pagination.limit);
    const limitIdx = params.length;
    params.push(pagination.offset);
    const offsetIdx = params.length;

    const res = await this.db.query<RawTrafficTraceRow>(
      `SELECT ${TRACE_SELECT_COLUMNS}
       FROM traffic_traces
       WHERE ${conditions.join(" AND ")}
       ORDER BY captured_at DESC, id DESC
       LIMIT $${limitIdx} OFFSET $${offsetIdx}`,
      params,
    );
    return res.rows.map(mapTrafficTraceRow);
  }

  public async listTraceMutations(
    migrationId: string,
    traceKey: string,
  ): Promise<DbMutationEventRow[]> {
    const normalizedId = migrationId.toLowerCase();
    const exists = await this.getMigrationById(normalizedId);
    if (exists === null) {
      throw new ControlPlaneHttpError(404, "NOT_FOUND", "Migration not found.");
    }

    const res = await this.db.query<RawDbMutationEventRow>(
      `SELECT ${MUTATION_SELECT_COLUMNS}
       FROM db_mutation_events
       WHERE migration_id = $1 AND trace_key = $2
       ORDER BY occurred_at ASC, runtime_side ASC, id ASC`,
      [normalizedId, traceKey],
    );
    return res.rows.map(mapDbMutationEventRow);
  }

  public async getDriftSummary(migrationId: string): Promise<DriftSummaryResponse> {
    const normalizedId = migrationId.toLowerCase();
    const exists = await this.getMigrationById(normalizedId);
    if (exists === null) {
      throw new ControlPlaneHttpError(404, "NOT_FOUND", "Migration not found.");
    }

    const traceAggRes = await this.db.query<DriftAggregateRow>(
      `SELECT
         COALESCE(COUNT(*), 0)::text AS total_traces,
         COALESCE(COUNT(*) FILTER (WHERE parity_status = 'match'), 0)::text AS match_count,
         COALESCE(COUNT(*) FILTER (WHERE parity_status = 'mismatch'), 0)::text AS mismatch_count,
         COALESCE(COUNT(*) FILTER (WHERE parity_status = 'error'), 0)::text AS error_count,
         COALESCE(COUNT(*) FILTER (WHERE parity_status = 'pending'), 0)::text AS pending_count,
         COALESCE(COUNT(*) FILTER (WHERE parity_status = 'baseline_only'), 0)::text AS baseline_only_count,
         COALESCE(COUNT(*) FILTER (WHERE parity_status = 'candidate_only'), 0)::text AS candidate_only_count,
         COALESCE(COUNT(*) FILTER (WHERE drift_detected = true), 0)::text AS drift_detected_traces
       FROM traffic_traces
       WHERE migration_id = $1`,
      [normalizedId],
    );

    const mutAggRes = await this.db.query<MutationAggregateRow>(
      `SELECT
         COALESCE(COUNT(*), 0)::text AS total_mutations,
         COALESCE(COUNT(*) FILTER (WHERE drift_against_baseline = true), 0)::text AS drift_mutations,
         COALESCE(COUNT(*) FILTER (WHERE trace_id IS NULL), 0)::text AS uncorrelated_orphan_mutations
       FROM db_mutation_events
       WHERE migration_id = $1`,
      [normalizedId],
    );

    const t = traceAggRes.rows[0];
    const m = mutAggRes.rows[0];

    const matchCount = parseCount(t?.match_count);
    const mismatchCount = parseCount(t?.mismatch_count);
    const errorCount = parseCount(t?.error_count);
    const comparedTotal = matchCount + mismatchCount + errorCount;
    const parityRate = comparedTotal > 0 ? Number((matchCount / comparedTotal).toFixed(4)) : null;

    return {
      migrationId: normalizedId,
      totalTraces: parseCount(t?.total_traces),
      matchCount,
      mismatchCount,
      errorCount,
      pendingCount: parseCount(t?.pending_count),
      baselineOnlyCount: parseCount(t?.baseline_only_count),
      candidateOnlyCount: parseCount(t?.candidate_only_count),
      driftDetectedTraces: parseCount(t?.drift_detected_traces),
      parityRate,
      totalMutations: parseCount(m?.total_mutations),
      driftMutations: parseCount(m?.drift_mutations),
      uncorrelatedOrphanMutations: parseCount(m?.uncorrelated_orphan_mutations),
    };
  }
}
