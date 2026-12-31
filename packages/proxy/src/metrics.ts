/**
 * Low-cardinality metrics collector and Prometheus text formatter for `@driftguard/proxy`.
 *
 * Security invariant: aggregate counters only — ZERO raw URL, route, query, IP,
 * or traceKey labels.
 */

import type {
  ProxyMetricsSnapshot,
  ShadowQueueSnapshot,
  StatusClassCounts,
  TraceSinkSnapshot,
} from "./types.js";

function createStatusCounts(): StatusClassCounts {
  return { s2xx: 0, s3xx: 0, s4xx: 0, s5xx: 0, other: 0 };
}

function recordStatusClass(counts: StatusClassCounts, status: number): void {
  if (status >= 200 && status < 300) counts.s2xx += 1;
  else if (status >= 300 && status < 400) counts.s3xx += 1;
  else if (status >= 400 && status < 500) counts.s4xx += 1;
  else if (status >= 500 && status < 600) counts.s5xx += 1;
  else counts.other += 1;
}

export class ProxyMetrics {
  private readonly startedAtMs = Date.now();
  private requestsTotal = 0;
  private rejectedRequests = 0;
  private baselineRequests = 0;
  private shadowEligible = 0;
  private canaryRequests = 0;
  private baselineErrors = 0;
  private readonly baselineResponses = createStatusCounts();
  private baselineLatencyCount = 0;
  private baselineLatencySumMs = 0;
  private baselineLatencyMaxMs = 0;
  private canaryErrors = 0;
  private readonly canaryResponses = createStatusCounts();
  private policyUpdatesTotal = 0;
  private adminAuthFailuresTotal = 0;
  private skippedDuplicateWrite = 0;
  private skippedMissingIdempotencyKey = 0;
  private skippedInvalidIdempotencyKey = 0;
  private skippedConflictingIdempotencyKey = 0;
  private skippedIdempotencyCacheFull = 0;
  private skippedMethodOverride = 0;
  private shadowIsolatedWrites = 0;

  public recordRequest(): void {
    this.requestsTotal += 1;
  }

  public recordRejected(): void {
    this.rejectedRequests += 1;
  }

  public recordBaselineRequest(shadowSelected: boolean): void {
    this.baselineRequests += 1;
    if (shadowSelected) {
      this.shadowEligible += 1;
    }
  }

  public recordCanaryRequest(): void {
    this.canaryRequests += 1;
  }

  public recordBaselineResponse(status: number, latencyMs: number): void {
    recordStatusClass(this.baselineResponses, status);
    const safeLatency = Number.isFinite(latencyMs) && latencyMs >= 0 ? latencyMs : 0;
    this.baselineLatencyCount += 1;
    this.baselineLatencySumMs += safeLatency;
    if (safeLatency > this.baselineLatencyMaxMs) {
      this.baselineLatencyMaxMs = safeLatency;
    }
  }

  public recordBaselineError(): void {
    this.baselineErrors += 1;
  }

  public recordCanaryResponse(status: number): void {
    recordStatusClass(this.canaryResponses, status);
  }

  public recordCanaryError(): void {
    this.canaryErrors += 1;
  }

  public recordPolicyUpdate(): void {
    this.policyUpdatesTotal += 1;
  }

  public recordAdminAuthFailure(): void {
    this.adminAuthFailuresTotal += 1;
  }

  public recordSkippedDuplicateWrite(): void {
    this.skippedDuplicateWrite += 1;
  }

  public recordSkippedMissingIdempotencyKey(): void {
    this.skippedMissingIdempotencyKey += 1;
  }

  public recordSkippedInvalidIdempotencyKey(): void {
    this.skippedInvalidIdempotencyKey += 1;
  }

  public recordSkippedConflictingIdempotencyKey(): void {
    this.skippedConflictingIdempotencyKey += 1;
  }

  public recordSkippedIdempotencyCacheFull(): void {
    this.skippedIdempotencyCacheFull += 1;
  }

  public recordSkippedMethodOverride(): void {
    this.skippedMethodOverride += 1;
  }

  public recordShadowIsolatedWrite(): void {
    this.shadowIsolatedWrites += 1;
  }

  public snapshot(
    shuttingDown: boolean,
    shadow: ShadowQueueSnapshot,
    sink: TraceSinkSnapshot,
  ): ProxyMetricsSnapshot {
    return {
      uptimeMs: Math.max(0, Date.now() - this.startedAtMs),
      shuttingDown,
      requestsTotal: this.requestsTotal,
      rejectedRequests: this.rejectedRequests,
      baselineRequests: this.baselineRequests,
      shadowEligible: this.shadowEligible,
      canaryRequests: this.canaryRequests,
      baselineErrors: this.baselineErrors,
      baselineResponses: { ...this.baselineResponses },
      baselineLatencyCount: this.baselineLatencyCount,
      baselineLatencySumMs: Math.round(this.baselineLatencySumMs * 100) / 100,
      baselineLatencyMaxMs: Math.round(this.baselineLatencyMaxMs * 100) / 100,
      canaryErrors: this.canaryErrors,
      canaryResponses: { ...this.canaryResponses },
      policyUpdatesTotal: this.policyUpdatesTotal,
      adminAuthFailuresTotal: this.adminAuthFailuresTotal,
      skippedDuplicateWrite: this.skippedDuplicateWrite,
      skippedMissingIdempotencyKey: this.skippedMissingIdempotencyKey,
      skippedInvalidIdempotencyKey: this.skippedInvalidIdempotencyKey,
      skippedConflictingIdempotencyKey: this.skippedConflictingIdempotencyKey,
      skippedIdempotencyCacheFull: this.skippedIdempotencyCacheFull,
      skippedMethodOverride: this.skippedMethodOverride,
      shadowIsolatedWrites: this.shadowIsolatedWrites,
      shadow,
      sink,
    };
  }
}

export function formatPrometheusMetrics(snapshot: ProxyMetricsSnapshot): string {
  const lines: string[] = [
    "# HELP driftguard_proxy_uptime_ms Proxy uptime in milliseconds.",
    "# TYPE driftguard_proxy_uptime_ms gauge",
    `driftguard_proxy_uptime_ms ${snapshot.uptimeMs}`,
    "# HELP driftguard_proxy_shutting_down Whether the proxy is shutting down (1 or 0).",
    "# TYPE driftguard_proxy_shutting_down gauge",
    `driftguard_proxy_shutting_down ${snapshot.shuttingDown ? 1 : 0}`,
    "# HELP driftguard_proxy_requests_total Total inbound requests seen by the proxy.",
    "# TYPE driftguard_proxy_requests_total counter",
    `driftguard_proxy_requests_total ${snapshot.requestsTotal}`,
    "# HELP driftguard_proxy_requests_rejected_total Total inbound requests rejected before forwarding.",
    "# TYPE driftguard_proxy_requests_rejected_total counter",
    `driftguard_proxy_requests_rejected_total ${snapshot.rejectedRequests}`,
    "# HELP driftguard_proxy_baseline_requests_total Total requests routed to baseline.",
    "# TYPE driftguard_proxy_baseline_requests_total counter",
    `driftguard_proxy_baseline_requests_total ${snapshot.baselineRequests}`,
    "# HELP driftguard_proxy_shadow_eligible_total Total requests eligible for shadow tee.",
    "# TYPE driftguard_proxy_shadow_eligible_total counter",
    `driftguard_proxy_shadow_eligible_total ${snapshot.shadowEligible}`,
    "# HELP driftguard_proxy_canary_requests_total Total requests routed to canary.",
    "# TYPE driftguard_proxy_canary_requests_total counter",
    `driftguard_proxy_canary_requests_total ${snapshot.canaryRequests}`,
    "# HELP driftguard_proxy_baseline_errors_total Total baseline upstream errors or timeouts.",
    "# TYPE driftguard_proxy_baseline_errors_total counter",
    `driftguard_proxy_baseline_errors_total ${snapshot.baselineErrors}`,
    "# HELP driftguard_proxy_baseline_responses_total Baseline responses by HTTP status class.",
    "# TYPE driftguard_proxy_baseline_responses_total counter",
    `driftguard_proxy_baseline_responses_total{class="2xx"} ${snapshot.baselineResponses.s2xx}`,
    `driftguard_proxy_baseline_responses_total{class="3xx"} ${snapshot.baselineResponses.s3xx}`,
    `driftguard_proxy_baseline_responses_total{class="4xx"} ${snapshot.baselineResponses.s4xx}`,
    `driftguard_proxy_baseline_responses_total{class="5xx"} ${snapshot.baselineResponses.s5xx}`,
    `driftguard_proxy_baseline_responses_total{class="other"} ${snapshot.baselineResponses.other}`,
    "# HELP driftguard_proxy_baseline_latency_ms_sum Sum of baseline response latencies in ms.",
    "# TYPE driftguard_proxy_baseline_latency_ms_sum counter",
    `driftguard_proxy_baseline_latency_ms_sum ${snapshot.baselineLatencySumMs}`,
    "# HELP driftguard_proxy_baseline_latency_ms_count Count of baseline response latencies recorded.",
    "# TYPE driftguard_proxy_baseline_latency_ms_count counter",
    `driftguard_proxy_baseline_latency_ms_count ${snapshot.baselineLatencyCount}`,
    "# HELP driftguard_proxy_baseline_latency_ms_max Max observed baseline latency in ms.",
    "# TYPE driftguard_proxy_baseline_latency_ms_max gauge",
    `driftguard_proxy_baseline_latency_ms_max ${snapshot.baselineLatencyMaxMs}`,
    "# HELP driftguard_proxy_canary_errors_total Total canary upstream errors or timeouts.",
    "# TYPE driftguard_proxy_canary_errors_total counter",
    `driftguard_proxy_canary_errors_total ${snapshot.canaryErrors}`,
    "# HELP driftguard_proxy_canary_responses_total Canary responses by HTTP status class.",
    "# TYPE driftguard_proxy_canary_responses_total counter",
    `driftguard_proxy_canary_responses_total{class="2xx"} ${snapshot.canaryResponses.s2xx}`,
    `driftguard_proxy_canary_responses_total{class="3xx"} ${snapshot.canaryResponses.s3xx}`,
    `driftguard_proxy_canary_responses_total{class="4xx"} ${snapshot.canaryResponses.s4xx}`,
    `driftguard_proxy_canary_responses_total{class="5xx"} ${snapshot.canaryResponses.s5xx}`,
    `driftguard_proxy_canary_responses_total{class="other"} ${snapshot.canaryResponses.other}`,
    "# HELP driftguard_proxy_shadow_enqueued_total Total shadow tasks enqueued.",
    "# TYPE driftguard_proxy_shadow_enqueued_total counter",
    `driftguard_proxy_shadow_enqueued_total ${snapshot.shadow.enqueued}`,
    "# HELP driftguard_proxy_shadow_started_total Total shadow tasks started.",
    "# TYPE driftguard_proxy_shadow_started_total counter",
    `driftguard_proxy_shadow_started_total ${snapshot.shadow.started}`,
    "# HELP driftguard_proxy_shadow_completed_total Total shadow tasks completed.",
    "# TYPE driftguard_proxy_shadow_completed_total counter",
    `driftguard_proxy_shadow_completed_total ${snapshot.shadow.completed}`,
    "# HELP driftguard_proxy_shadow_dropped_total Total shadow tasks dropped by reason.",
    "# TYPE driftguard_proxy_shadow_dropped_total counter",
    `driftguard_proxy_shadow_dropped_total{reason="drop_newest"} ${snapshot.shadow.droppedNewest}`,
    `driftguard_proxy_shadow_dropped_total{reason="drop_oldest"} ${snapshot.shadow.droppedOldest}`,
    `driftguard_proxy_shadow_dropped_total{reason="stale"} ${snapshot.shadow.droppedStale}`,
    `driftguard_proxy_shadow_dropped_total{reason="concurrency"} ${snapshot.shadow.droppedConcurrency}`,
    "# HELP driftguard_proxy_shadow_timed_out_total Total shadow tasks timed out.",
    "# TYPE driftguard_proxy_shadow_timed_out_total counter",
    `driftguard_proxy_shadow_timed_out_total ${snapshot.shadow.timedOut}`,
    "# HELP driftguard_proxy_shadow_failed_total Total shadow tasks failed.",
    "# TYPE driftguard_proxy_shadow_failed_total counter",
    `driftguard_proxy_shadow_failed_total ${snapshot.shadow.failed}`,
    "# HELP driftguard_proxy_shadow_skipped_total Total shadow tasks skipped by reason.",
    "# TYPE driftguard_proxy_shadow_skipped_total counter",
    `driftguard_proxy_shadow_skipped_total{reason="non_idempotent"} ${snapshot.shadow.skippedNonIdempotent}`,
    `driftguard_proxy_shadow_skipped_total{reason="oversized"} ${snapshot.shadow.skippedOversized}`,
    `driftguard_proxy_shadow_skipped_total{reason="encoding"} ${snapshot.shadow.skippedEncoding}`,
    `driftguard_proxy_shadow_skipped_total{reason="duplicate_write"} ${snapshot.skippedDuplicateWrite}`,
    `driftguard_proxy_shadow_skipped_total{reason="missing_idempotency_key"} ${snapshot.skippedMissingIdempotencyKey}`,
    `driftguard_proxy_shadow_skipped_total{reason="invalid_idempotency_key"} ${snapshot.skippedInvalidIdempotencyKey}`,
    `driftguard_proxy_shadow_skipped_total{reason="conflicting_idempotency_key"} ${snapshot.skippedConflictingIdempotencyKey}`,
    `driftguard_proxy_shadow_skipped_total{reason="idempotency_cache_full"} ${snapshot.skippedIdempotencyCacheFull}`,
    `driftguard_proxy_shadow_skipped_total{reason="method_override"} ${snapshot.skippedMethodOverride}`,
    "# HELP driftguard_proxy_shadow_isolated_writes_total Total non-idempotent shadow write requests transmitted to candidate under write-path isolation.",
    "# TYPE driftguard_proxy_shadow_isolated_writes_total counter",
    `driftguard_proxy_shadow_isolated_writes_total ${snapshot.shadowIsolatedWrites}`,
    "# HELP driftguard_proxy_shadow_queue_depth Current shadow queue item depth.",
    "# TYPE driftguard_proxy_shadow_queue_depth gauge",
    `driftguard_proxy_shadow_queue_depth ${snapshot.shadow.currentDepth}`,
    "# HELP driftguard_proxy_shadow_queue_bytes Current shadow queue byte usage.",
    "# TYPE driftguard_proxy_shadow_queue_bytes gauge",
    `driftguard_proxy_shadow_queue_bytes ${snapshot.shadow.currentBytes}`,
    "# HELP driftguard_proxy_shadow_in_flight Current in-flight shadow requests.",
    "# TYPE driftguard_proxy_shadow_in_flight gauge",
    `driftguard_proxy_shadow_in_flight ${snapshot.shadow.inFlight}`,
    "# HELP driftguard_proxy_sink_enqueued_total Total correlation trace events enqueued.",
    "# TYPE driftguard_proxy_sink_enqueued_total counter",
    `driftguard_proxy_sink_enqueued_total ${snapshot.sink.enqueued}`,
    "# HELP driftguard_proxy_sink_dropped_total Total correlation trace events dropped.",
    "# TYPE driftguard_proxy_sink_dropped_total counter",
    `driftguard_proxy_sink_dropped_total ${snapshot.sink.dropped}`,
    "# HELP driftguard_proxy_sink_flushed_total Total correlation trace events flushed.",
    "# TYPE driftguard_proxy_sink_flushed_total counter",
    `driftguard_proxy_sink_flushed_total ${snapshot.sink.flushed}`,
    "# HELP driftguard_proxy_sink_export_errors_total Total correlation trace export errors.",
    "# TYPE driftguard_proxy_sink_export_errors_total counter",
    `driftguard_proxy_sink_export_errors_total ${snapshot.sink.exportErrors}`,
    "# HELP driftguard_proxy_sink_queue_depth Current trace sink queue depth.",
    "# TYPE driftguard_proxy_sink_queue_depth gauge",
    `driftguard_proxy_sink_queue_depth ${snapshot.sink.currentDepth}`,
    "# HELP driftguard_proxy_sink_queue_bytes Current trace sink queue byte usage.",
    "# TYPE driftguard_proxy_sink_queue_bytes gauge",
    `driftguard_proxy_sink_queue_bytes ${snapshot.sink.currentBytes}`,
    "# HELP driftguard_proxy_policy_updates_total Total successful runtime policy updates.",
    "# TYPE driftguard_proxy_policy_updates_total counter",
    `driftguard_proxy_policy_updates_total ${snapshot.policyUpdatesTotal}`,
    "# HELP driftguard_proxy_admin_auth_failures_total Total rejected admin authentication attempts.",
    "# TYPE driftguard_proxy_admin_auth_failures_total counter",
    `driftguard_proxy_admin_auth_failures_total ${snapshot.adminAuthFailuresTotal}`,
  ];
  return `${lines.join("\n")}\n`;
}
