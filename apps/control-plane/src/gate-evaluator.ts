/**
 * Pure, deterministic sliding-window cutover gate state machine.
 *
 * Invariants:
 *   - Zero side effects, zero I/O, zero `Date.now()`, zero `Math.random()`.
 *   - Strict priority order:
 *       1. Hard DB drift (`dbDriftCount > maxDbDriftEvents`) -> ROLLBACK
 *          (even when `sampleCount < minSampleSize` or `sampleCount === 0`).
 *       2. Anti-flapping guard (`sampleCount < minSampleSize`) -> HOLD.
 *       3. Error-rate delta breach (`errorRateDelta > maxErrorRateDelta`) -> ROLLBACK.
 *       4. Hard parity floor (`parityRate < hardParityFloor`) -> ROLLBACK.
 *       5. Soft parity threshold (`parityRate < minParityRate`) -> HOLD.
 *       6. 2-consecutive-window p99 breach -> HOLD (1st window records `p99_spike_watch`).
 *       7. Otherwise -> PASS.
 *   - Numeric values are sanitized and formatted cleanly for PostgreSQL
 *     `NUMERIC(5,4)` and `NUMERIC(8,3)` columns without `NaN` or `Infinity`.
 */

import {
  CONTROL_CHAR_GLOBAL_PATTERN,
  MAX_GATE_REASON_LENGTH,
  MAX_INT4,
  redactStringValue,
  type GateDecision,
} from "@driftguard/contracts";
import { safeUtf16Slice } from "./logger.js";

export const MAX_P99_RATIO_NUMERIC = 99_999.999 as const; // NUMERIC(8,3) max
export const MAX_POLICY_P99_RATIO = 9_999.99 as const; // NUMERIC(6,2) max
export const P99_BREACH_REASON_MARKER = "p99_ratio > max_p99_ratio" as const;
export const P99_SPIKE_WATCH_MARKER = "p99_spike_watch" as const;

export interface GateWindowMetrics {
  readonly sampleCount: number;
  readonly matchCount: number;
  readonly baselineErrorCount: number;
  readonly candidateErrorCount: number;
  readonly baselineP99Ms: number | null;
  readonly candidateP99Ms: number | null;
  readonly dbDriftCount: number;
  readonly reconnectDegradedCount?: number | undefined;
}

export interface GatePolicyThresholds {
  readonly minSampleSize: number;
  readonly minParityRate: number;
  readonly hardParityFloor: number;
  readonly maxErrorRateDelta: number;
  readonly maxP99Ratio: number;
  readonly maxDbDriftEvents: number;
}

export interface PreviousGateEvaluation {
  readonly decision: GateDecision;
  readonly p99Breached?: boolean | undefined;
  readonly p99Ratio?: number | string | null | undefined;
  readonly reason?: string | undefined;
}

export interface GateEvaluationOutcome {
  readonly decision: GateDecision;
  readonly reason: string;
  readonly sampleCount: number;
  readonly parityRate: string;
  readonly errorRateDelta: string;
  readonly p99Ratio: string | null;
  readonly dbDriftCount: number;
  readonly p99Breached: boolean;
}

function clamp(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) {
    return min;
  }
  if (value < min) {
    return min;
  }
  if (value > max) {
    return max;
  }
  return value;
}

function sanitizeNonNegativeInt(value: number, max?: number): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    return 0;
  }
  const truncated = Math.trunc(value);
  if (max !== undefined && truncated > max) {
    return max;
  }
  return truncated;
}

function sanitizeNullableNonNegativeNumber(value: number | null): number | null {
  if (value === null || typeof value !== "number" || !Number.isFinite(value)) {
    return null;
  }
  return value < 0 ? 0 : value;
}

function sanitizeRateThreshold(value: number): number {
  return clamp(value, 0, 1);
}

function sanitizeReason(raw: string): string {
  const scrubbed = redactStringValue(raw).value;
  const cleaned = scrubbed.replace(CONTROL_CHAR_GLOBAL_PATTERN, " ").replace(/\s+/g, " ").trim();
  if (cleaned.length === 0) {
    return "gate evaluation completed";
  }
  return safeUtf16Slice(cleaned, MAX_GATE_REASON_LENGTH);
}

function formatP99Summary(
  p99RatioFormatted: string | null,
  baselineP99Ms: number | null,
  candidateP99Ms: number | null,
  maxP99Ratio: number,
): string {
  if (p99RatioFormatted !== null) {
    return `p99_ratio=${p99RatioFormatted}, max_p99_ratio=${maxP99Ratio.toFixed(2)}`;
  }
  const bStr = baselineP99Ms !== null ? baselineP99Ms.toFixed(3) : "null";
  const cStr = candidateP99Ms !== null ? candidateP99Ms.toFixed(3) : "null";
  return `p99_ratio=null (baseline_p99_ms=${bStr}, candidate_p99_ms=${cStr}), max_p99_ratio=${maxP99Ratio.toFixed(2)}`;
}

export function didPreviousEvaluationBreachP99(
  previous: PreviousGateEvaluation | null | undefined,
): boolean {
  return previous?.p99Breached === true;
}

export function evaluateGateWindow(
  metrics: GateWindowMetrics,
  policy: GatePolicyThresholds,
  previousEvaluation: PreviousGateEvaluation | null | undefined,
): GateEvaluationOutcome {
  const sampleCount = sanitizeNonNegativeInt(metrics.sampleCount, MAX_INT4);
  const matchCount = sanitizeNonNegativeInt(metrics.matchCount, sampleCount);
  const baselineErrorCount = sanitizeNonNegativeInt(metrics.baselineErrorCount, sampleCount);
  const candidateErrorCount = sanitizeNonNegativeInt(metrics.candidateErrorCount, sampleCount);
  const dbDriftCount = sanitizeNonNegativeInt(metrics.dbDriftCount, MAX_INT4);
  const reconnectDegradedCount = sanitizeNonNegativeInt(
    metrics.reconnectDegradedCount ?? 0,
    MAX_INT4,
  );

  const minSampleSize = Math.max(1, sanitizeNonNegativeInt(policy.minSampleSize));
  const minParityRate = sanitizeRateThreshold(policy.minParityRate);
  const hardParityFloor = clamp(policy.hardParityFloor, 0, minParityRate);
  const maxErrorRateDelta = sanitizeRateThreshold(policy.maxErrorRateDelta);
  const maxP99Ratio = clamp(policy.maxP99Ratio, 1, MAX_POLICY_P99_RATIO);
  const maxDbDriftEvents = sanitizeNonNegativeInt(policy.maxDbDriftEvents);

  const parityRateNum = sampleCount > 0 ? clamp(matchCount / sampleCount, 0, 1) : 0;

  const baselineErrorRate = sampleCount > 0 ? clamp(baselineErrorCount / sampleCount, 0, 1) : 0;
  const candidateErrorRate = sampleCount > 0 ? clamp(candidateErrorCount / sampleCount, 0, 1) : 0;
  const errorRateDeltaNum = clamp(Math.max(0, candidateErrorRate - baselineErrorRate), 0, 1);

  const baselineP99Ms = sanitizeNullableNonNegativeNumber(metrics.baselineP99Ms);
  const candidateP99Ms = sanitizeNullableNonNegativeNumber(metrics.candidateP99Ms);

  let p99RatioNum: number | null;
  let p99Breached: boolean;

  if (baselineP99Ms === null || baselineP99Ms <= 0) {
    p99RatioNum = null;
    p99Breached = candidateP99Ms !== null && candidateP99Ms > 0;
  } else if (candidateP99Ms === null) {
    p99RatioNum = null;
    p99Breached = false;
  } else {
    const rawRatio = candidateP99Ms / baselineP99Ms;
    p99RatioNum = Number.isFinite(rawRatio)
      ? clamp(rawRatio, 0, MAX_P99_RATIO_NUMERIC)
      : MAX_P99_RATIO_NUMERIC;
    p99Breached = p99RatioNum > maxP99Ratio;
  }

  const parityRate = parityRateNum.toFixed(4);
  const errorRateDelta = errorRateDeltaNum.toFixed(4);
  const p99Ratio = p99RatioNum !== null ? p99RatioNum.toFixed(3) : null;
  const p99Summary = formatP99Summary(p99Ratio, baselineP99Ms, candidateP99Ms, maxP99Ratio);

  const baseMetricsSummary =
    `samples=${sampleCount}, parity_rate=${parityRate}, ` +
    `error_rate_delta=${errorRateDelta}, ${p99Summary}, db_drift_count=${dbDriftCount}` +
    (reconnectDegradedCount > 0 ? `, reconnect_degraded_count=${reconnectDegradedCount}` : "");

  // 1. Hard DB drift always triggers immediate ROLLBACK regardless of sample count.
  if (dbDriftCount > maxDbDriftEvents) {
    return {
      decision: "ROLLBACK",
      reason: sanitizeReason(
        `db_drift_count (${dbDriftCount}) > max_db_drift_events (${maxDbDriftEvents}); ${baseMetricsSummary}`,
      ),
      sampleCount,
      parityRate,
      errorRateDelta,
      p99Ratio,
      dbDriftCount,
      p99Breached: sampleCount >= minSampleSize && p99Breached,
    };
  }

  // 2. Anti-flapping guard for low traffic.
  if (sampleCount < minSampleSize) {
    return {
      decision: "HOLD",
      reason: sanitizeReason(
        `insufficient_samples: sample_count (${sampleCount}) < min_sample_size (${minSampleSize}); ${baseMetricsSummary}`,
      ),
      sampleCount,
      parityRate,
      errorRateDelta,
      p99Ratio,
      dbDriftCount,
      p99Breached: false,
    };
  }

  // 3. Error-rate delta breach.
  if (errorRateDeltaNum > maxErrorRateDelta) {
    return {
      decision: "ROLLBACK",
      reason: sanitizeReason(
        `error_rate_delta (${errorRateDelta}) > max_error_rate_delta (${maxErrorRateDelta.toFixed(4)}); ${baseMetricsSummary}`,
      ),
      sampleCount,
      parityRate,
      errorRateDelta,
      p99Ratio,
      dbDriftCount,
      p99Breached,
    };
  }

  // 4. Hard parity floor breach.
  if (parityRateNum < hardParityFloor) {
    return {
      decision: "ROLLBACK",
      reason: sanitizeReason(
        `parity_rate (${parityRate}) < hard_parity_floor (${hardParityFloor.toFixed(4)}); ${baseMetricsSummary}`,
      ),
      sampleCount,
      parityRate,
      errorRateDelta,
      p99Ratio,
      dbDriftCount,
      p99Breached,
    };
  }

  // 5. Soft parity threshold breach.
  if (parityRateNum < minParityRate) {
    return {
      decision: "HOLD",
      reason: sanitizeReason(
        `parity_rate (${parityRate}) < min_parity_rate (${minParityRate.toFixed(4)}); ${baseMetricsSummary}`,
      ),
      sampleCount,
      parityRate,
      errorRateDelta,
      p99Ratio,
      dbDriftCount,
      p99Breached,
    };
  }

  // 5b. Unmatched DB mutations whose wait overlapped a collector outage/reconnect window.
  // Hold explicitly rather than silently passing or triggering a false rollback.
  if (reconnectDegradedCount > 0) {
    return {
      decision: "HOLD",
      reason: sanitizeReason(
        `reconnect_degraded_events: ${reconnectDegradedCount} unmatched DB mutation(s) overlapped collector reconnect; ${baseMetricsSummary}`,
      ),
      sampleCount,
      parityRate,
      errorRateDelta,
      p99Ratio,
      dbDriftCount,
      p99Breached: false,
    };
  }

  // 6. Two-consecutive-window p99 ratio breach.
  if (p99Breached) {
    const previousBreached = didPreviousEvaluationBreachP99(previousEvaluation);
    if (previousBreached) {
      return {
        decision: "HOLD",
        reason: sanitizeReason(
          `${P99_BREACH_REASON_MARKER} for 2 consecutive windows; ${baseMetricsSummary}`,
        ),
        sampleCount,
        parityRate,
        errorRateDelta,
        p99Ratio,
        dbDriftCount,
        p99Breached,
      };
    }
    return {
      decision: "PASS",
      reason: sanitizeReason(
        `${P99_SPIKE_WATCH_MARKER}: ${P99_BREACH_REASON_MARKER} in single window; ${baseMetricsSummary}`,
      ),
      sampleCount,
      parityRate,
      errorRateDelta,
      p99Ratio,
      dbDriftCount,
      p99Breached,
    };
  }

  // 7. All thresholds satisfied.
  return {
    decision: "PASS",
    reason: sanitizeReason(`all gate thresholds passed; ${baseMetricsSummary}`),
    sampleCount,
    parityRate,
    errorRateDelta,
    p99Ratio,
    dbDriftCount,
    p99Breached,
  };
}
