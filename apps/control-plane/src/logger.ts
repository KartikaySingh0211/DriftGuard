/**
 * Structured NDJSON logger for `@driftguard/control-plane`.
 *
 * Security invariants:
 *   - Strict allowlist of emitted fields.
 *   - Never logs Authorization headers, X-DriftGuard-* signatures/secrets, Bearer tokens,
 *     raw request/response bodies, query strings, `err.detail`, `err.parameters`,
 *     `err.stack`, or `DATABASE_URL`.
 *   - All inline string fields pass through `redactStringValue` and have C0/C1 control
 *     characters replaced with `" "` (preventing log injection and split-secret reassembly).
 */

import {
  CONTROL_CHAR_GLOBAL_PATTERN,
  GATE_DECISIONS,
  redactStringValue,
  type GateDecision,
  type SafeErrorCode,
} from "@driftguard/contracts";
import { Injectable } from "@nestjs/common";

export type LogLevel = "info" | "warn" | "error";
export type WebhookLogStatus = "succeeded" | "failed" | "skipped";

export interface StructuredLogEvent {
  level: LogLevel;
  event: string;
  requestId?: string | undefined;
  migrationId?: string | undefined;
  batchId?: string | undefined;
  keyId?: string | undefined;
  host?: string | undefined;
  port?: number | undefined;
  status?: number | undefined;
  errorCode?: SafeErrorCode | undefined;
  pgCode?: string | undefined;
  durationMs?: number | undefined;
  accepted?: number | undefined;
  duplicates?: number | undefined;
  rejected?: number | undefined;
  acceptedMutations?: number | undefined;
  decision?: GateDecision | undefined;
  policyId?: string | undefined;
  policyVersion?: number | undefined;
  isOverride?: boolean | undefined;
  sampleCount?: number | undefined;
  dbDriftCount?: number | undefined;
  evaluationId?: string | undefined;
  webhookStatus?: WebhookLogStatus | undefined;
  webhookHttpStatus?: number | undefined;
  intervalMs?: number | undefined;
  actor?: string | undefined;
}

const PG_SQLSTATE_PATTERN = /^[0-9A-Z]{5}$/;
const GATE_DECISION_SET: ReadonlySet<string> = new Set(GATE_DECISIONS);
const WEBHOOK_STATUS_SET: ReadonlySet<string> = new Set([
  "succeeded",
  "failed",
  "skipped",
]);

export function safeUtf16Slice(value: string, maxLength: number): string {
  if (maxLength <= 0) {
    return "";
  }
  if (value.length <= maxLength) {
    return value;
  }
  const lastCode = value.charCodeAt(maxLength - 1);
  if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
    return value.slice(0, maxLength - 1);
  }
  return value.slice(0, maxLength);
}

export function scrubLogString(value: string, maxLength = 128): string {
  const scrubbed = redactStringValue(value).value;
  const cleaned = scrubbed.replace(CONTROL_CHAR_GLOBAL_PATTERN, " ").trim();
  return safeUtf16Slice(cleaned, maxLength);
}

/**
 * Safely extract a 5-character PostgreSQL SQLSTATE code without touching
 * `err.message`, `err.detail`, `err.parameters`, or `err.stack`.
 */
export function extractPgCode(err: unknown): string | undefined {
  if (typeof err !== "object" || err === null || !("code" in err)) {
    return undefined;
  }
  const code = err.code;
  if (typeof code === "string" && PG_SQLSTATE_PATTERN.test(code)) {
    return code;
  }
  return undefined;
}

export type LogSink = (line: string) => void;

@Injectable()
export class StructuredLogger {
  private readonly sink: LogSink;

  public constructor() {
    this.sink = (line: string): void => {
      process.stdout.write(`${line}\n`);
    };
  }

  public emit(entry: StructuredLogEvent): void {
    const payload: Record<string, string | number | boolean> = {
      timestamp: new Date().toISOString(),
      level: entry.level,
      event: scrubLogString(entry.event, 64),
    };

    if (entry.requestId !== undefined) {
      payload["requestId"] = scrubLogString(entry.requestId, 128);
    }
    if (entry.migrationId !== undefined) {
      payload["migrationId"] = scrubLogString(entry.migrationId, 64);
    }
    if (entry.batchId !== undefined) {
      payload["batchId"] = scrubLogString(entry.batchId, 128);
    }
    if (entry.keyId !== undefined) {
      payload["keyId"] = scrubLogString(entry.keyId, 128);
    }
    if (entry.host !== undefined) {
      payload["host"] = scrubLogString(entry.host, 255);
    }
    if (
      typeof entry.port === "number" &&
      Number.isInteger(entry.port) &&
      entry.port >= 0 &&
      entry.port <= 65_535
    ) {
      payload["port"] = entry.port;
    }
    if (typeof entry.status === "number" && Number.isFinite(entry.status)) {
      payload["status"] = Math.trunc(entry.status);
    }
    if (entry.errorCode !== undefined) {
      payload["errorCode"] = entry.errorCode;
    }
    if (entry.pgCode !== undefined && PG_SQLSTATE_PATTERN.test(entry.pgCode)) {
      payload["pgCode"] = entry.pgCode;
    }
    if (typeof entry.durationMs === "number" && Number.isFinite(entry.durationMs)) {
      payload["durationMs"] = Math.max(0, Math.round(entry.durationMs * 100) / 100);
    }
    if (typeof entry.accepted === "number" && Number.isFinite(entry.accepted)) {
      payload["accepted"] = Math.max(0, Math.trunc(entry.accepted));
    }
    if (typeof entry.duplicates === "number" && Number.isFinite(entry.duplicates)) {
      payload["duplicates"] = Math.max(0, Math.trunc(entry.duplicates));
    }
    if (typeof entry.rejected === "number" && Number.isFinite(entry.rejected)) {
      payload["rejected"] = Math.max(0, Math.trunc(entry.rejected));
    }
    if (
      typeof entry.acceptedMutations === "number" &&
      Number.isFinite(entry.acceptedMutations)
    ) {
      payload["acceptedMutations"] = Math.max(
        0,
        Math.trunc(entry.acceptedMutations),
      );
    }
    if (entry.decision !== undefined && GATE_DECISION_SET.has(entry.decision)) {
      payload["decision"] = entry.decision;
    }
    if (entry.policyId !== undefined) {
      payload["policyId"] = scrubLogString(entry.policyId, 64);
    }
    if (
      typeof entry.policyVersion === "number" &&
      Number.isInteger(entry.policyVersion) &&
      entry.policyVersion >= 1
    ) {
      payload["policyVersion"] = entry.policyVersion;
    }
    if (typeof entry.isOverride === "boolean") {
      payload["isOverride"] = entry.isOverride;
    }
    if (typeof entry.sampleCount === "number" && Number.isFinite(entry.sampleCount)) {
      payload["sampleCount"] = Math.max(0, Math.trunc(entry.sampleCount));
    }
    if (
      typeof entry.dbDriftCount === "number" &&
      Number.isFinite(entry.dbDriftCount)
    ) {
      payload["dbDriftCount"] = Math.max(0, Math.trunc(entry.dbDriftCount));
    }
    if (entry.evaluationId !== undefined) {
      payload["evaluationId"] = scrubLogString(entry.evaluationId, 64);
    }
    if (
      entry.webhookStatus !== undefined &&
      WEBHOOK_STATUS_SET.has(entry.webhookStatus)
    ) {
      payload["webhookStatus"] = entry.webhookStatus;
    }
    if (
      typeof entry.webhookHttpStatus === "number" &&
      Number.isInteger(entry.webhookHttpStatus) &&
      entry.webhookHttpStatus >= 100 &&
      entry.webhookHttpStatus <= 599
    ) {
      payload["webhookHttpStatus"] = entry.webhookHttpStatus;
    }
    if (typeof entry.intervalMs === "number" && Number.isFinite(entry.intervalMs)) {
      payload["intervalMs"] = Math.max(0, Math.trunc(entry.intervalMs));
    }
    if (entry.actor !== undefined) {
      payload["actor"] = scrubLogString(entry.actor, 128);
    }

    try {
      this.sink(JSON.stringify(payload));
    } catch {
      // Never crash request handling on logger write failure.
    }
  }
}
