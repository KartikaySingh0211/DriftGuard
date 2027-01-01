/**
 * Allowlisted counter-only NDJSON logger for `@driftguard/collector`.
 *
 * Security invariants:
 *   - NEVER emits raw notification payloads, `traceKey`, `hmacSecret`, database URLs,
 *     or raw PostgreSQL error messages / stacks.
 *   - Only allows validated reason codes, SQLSTATEs, event names, and numeric counters.
 */

import type { RuntimeSide } from "@driftguard/contracts";
import { CHANNEL_NAME_PATTERN } from "./config.js";

export type CollectorLogLevel = "info" | "warn" | "error";

const ALLOWED_EVENTS: ReadonlySet<string> = new Set([
  "collector_started",
  "collector_stopped",
  "collector_shutdown_signal",
  "collector_shutdown_failed",
  "pg_listening",
  "pg_reconnecting",
  "correlator_unmatched_during_reconnect_grace",
  "notify_payload_rejected",
  "sink_batch_too_large",
  "sink_batch_failed",
  "sink_batch_unexpected_error",
]);

export interface CollectorLogEvent {
  readonly level: CollectorLogLevel;
  readonly event: string;
  readonly migrationId?: string | undefined;
  readonly side?: RuntimeSide | undefined;
  readonly channel?: string | undefined;
  readonly channelCount?: number | undefined;
  readonly reasonCode?: string | undefined;
  readonly pgCode?: string | undefined;
  readonly httpStatus?: number | undefined;
  readonly batchSize?: number | undefined;
  readonly attempt?: number | undefined;
  readonly accepted?: number | undefined;
  readonly deduplicated?: number | undefined;
  readonly rejected?: number | undefined;
  readonly received?: number | undefined;
  readonly droppedQueueFull?: number | undefined;
  readonly droppedUnlistedChannel?: number | undefined;
  readonly droppedInvalidPayload?: number | undefined;
  readonly runtimeSideSpoofRejected?: number | undefined;
  readonly reconnectCount?: number | undefined;
  readonly suppressedReconnectGraceDrift?: number | undefined;
  readonly correlatorFlushed?: number | undefined;
  readonly sinkExportErrors?: number | undefined;
  readonly sinkExportedBatches?: number | undefined;
  readonly backoffMs?: number | undefined;
  readonly durationMs?: number | undefined;
  readonly nonDurableGapPossible?: boolean | undefined;
}

export type CollectorLogSink = (line: string) => void;

const PG_SQLSTATE_PATTERN = /^[0-9A-Z]{5}$/;
const SAFE_CODE_PATTERN = /^[A-Z0-9_]{1,64}$/;
const SAFE_EVENT_PATTERN = /^[a-z0-9_]{1,64}$/;
const UUID_SAFE_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function extractSafePgCode(err: unknown): string | undefined {
  if (typeof err !== "object" || err === null || !("code" in err)) {
    return undefined;
  }
  const code = err.code;
  if (typeof code === "string" && PG_SQLSTATE_PATTERN.test(code)) {
    return code;
  }
  return undefined;
}

function safeNonNegInt(value: number | undefined): number | undefined {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return undefined;
  }
  return Math.max(0, Math.trunc(value));
}

export class CollectorLogger {
  private readonly sink: CollectorLogSink;

  public constructor(sink?: CollectorLogSink) {
    this.sink =
      sink ??
      ((line: string): void => {
        process.stdout.write(`${line}\n`);
      });
  }

  public emit(entry: CollectorLogEvent): void {
    if (!ALLOWED_EVENTS.has(entry.event) || !SAFE_EVENT_PATTERN.test(entry.event)) {
      return;
    }

    const payload: Record<string, string | number | boolean> = {
      timestamp: new Date().toISOString(),
      level: entry.level,
      event: entry.event,
    };

    if (entry.migrationId !== undefined && UUID_SAFE_PATTERN.test(entry.migrationId)) {
      payload["migrationId"] = entry.migrationId.toLowerCase();
    }
    if (entry.side === "baseline" || entry.side === "candidate") {
      payload["side"] = entry.side;
    }
    if (entry.channel !== undefined && CHANNEL_NAME_PATTERN.test(entry.channel)) {
      payload["channel"] = entry.channel;
    }
    if (entry.reasonCode !== undefined && SAFE_CODE_PATTERN.test(entry.reasonCode)) {
      payload["reasonCode"] = entry.reasonCode;
    }
    if (entry.pgCode !== undefined && PG_SQLSTATE_PATTERN.test(entry.pgCode)) {
      payload["pgCode"] = entry.pgCode;
    }
    if (
      typeof entry.httpStatus === "number" &&
      Number.isInteger(entry.httpStatus) &&
      entry.httpStatus >= 100 &&
      entry.httpStatus <= 599
    ) {
      payload["httpStatus"] = entry.httpStatus;
    }

    const numericFields: ReadonlyArray<readonly [string, number | undefined]> = [
      ["channelCount", safeNonNegInt(entry.channelCount)],
      ["batchSize", safeNonNegInt(entry.batchSize)],
      ["attempt", safeNonNegInt(entry.attempt)],
      ["accepted", safeNonNegInt(entry.accepted)],
      ["deduplicated", safeNonNegInt(entry.deduplicated)],
      ["rejected", safeNonNegInt(entry.rejected)],
      ["received", safeNonNegInt(entry.received)],
      ["droppedQueueFull", safeNonNegInt(entry.droppedQueueFull)],
      ["droppedUnlistedChannel", safeNonNegInt(entry.droppedUnlistedChannel)],
      ["droppedInvalidPayload", safeNonNegInt(entry.droppedInvalidPayload)],
      ["runtimeSideSpoofRejected", safeNonNegInt(entry.runtimeSideSpoofRejected)],
      ["reconnectCount", safeNonNegInt(entry.reconnectCount)],
      ["suppressedReconnectGraceDrift", safeNonNegInt(entry.suppressedReconnectGraceDrift)],
      ["correlatorFlushed", safeNonNegInt(entry.correlatorFlushed)],
      ["sinkExportErrors", safeNonNegInt(entry.sinkExportErrors)],
      ["sinkExportedBatches", safeNonNegInt(entry.sinkExportedBatches)],
      ["backoffMs", safeNonNegInt(entry.backoffMs)],
    ];

    for (const [key, val] of numericFields) {
      if (val !== undefined) {
        payload[key] = val;
      }
    }

    if (typeof entry.durationMs === "number" && Number.isFinite(entry.durationMs)) {
      payload["durationMs"] = Math.max(0, Math.round(entry.durationMs * 100) / 100);
    }
    if (entry.nonDurableGapPossible === true) {
      payload["nonDurableGapPossible"] = true;
    }

    try {
      this.sink(JSON.stringify(payload));
    } catch {
      // Never crash collector loops on logger write failure.
    }
  }
}
