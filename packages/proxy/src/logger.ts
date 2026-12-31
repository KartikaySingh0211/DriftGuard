/**
 * Structured NDJSON logger for `@driftguard/proxy`.
 *
 * Security invariants:
 *   - Strict allowlist of emitted fields only.
 *   - Never logs `Authorization`, `Cookie`, `Set-Cookie`, tokens, PII, raw `req.url`,
 *     query strings, raw bodies, or raw `err.message`.
 *   - All string fields are scrubbed via `redactStringValue` / `sanitizeRoutePattern`
 *     and control characters are replaced with spaces.
 */

import {
  CONTROL_CHAR_GLOBAL_PATTERN,
  redactStringValue,
  sanitizeRoutePattern,
} from "@driftguard/contracts";
import type { LogEntry, LogLevel, StructuredLogger } from "./types.js";

function scrubLogToken(input: string, maxLen = 128): string {
  const scrubbed = redactStringValue(input)
    .value.replace(CONTROL_CHAR_GLOBAL_PATTERN, " ")
    .trim();
  return scrubbed.length > maxLen ? scrubbed.slice(0, maxLen) : scrubbed;
}

export interface LoggerOptions {
  write?: ((line: string) => void) | undefined;
  migrationId?: string | undefined;
}

export function createStructuredLogger(options?: LoggerOptions): StructuredLogger {
  const write =
    options?.write ??
    ((line: string): void => {
      process.stdout.write(line);
    });
  const defaultMigrationId = options?.migrationId;

  function emit(
    level: LogLevel,
    event: string,
    fields?: Omit<LogEntry, "timestamp" | "level" | "event">,
  ): void {
    const entry: LogEntry = {
      timestamp: new Date().toISOString(),
      level,
      event: scrubLogToken(event, 96),
    };

    const migrationId = fields?.migrationId ?? defaultMigrationId;
    if (typeof migrationId === "string" && migrationId.length > 0) {
      entry.migrationId = scrubLogToken(migrationId, 64);
    }
    if (typeof fields?.traceKey === "string" && fields.traceKey.length > 0) {
      entry.traceKey = scrubLogToken(fields.traceKey, 128);
    }
    if (fields?.mode !== undefined) {
      entry.mode = fields.mode;
    }
    if (typeof fields?.routePattern === "string") {
      entry.routePattern = sanitizeRoutePattern(fields.routePattern);
    }
    if (fields?.faultCode !== undefined) {
      entry.faultCode = fields.faultCode;
    }
    if (typeof fields?.status === "number" && Number.isFinite(fields.status)) {
      entry.status = Math.trunc(fields.status);
    }
    if (typeof fields?.latencyMs === "number" && Number.isFinite(fields.latencyMs)) {
      entry.latencyMs = Math.max(0, Math.round(fields.latencyMs * 100) / 100);
    }
    if (typeof fields?.queueDepth === "number" && Number.isFinite(fields.queueDepth)) {
      entry.queueDepth = Math.max(0, Math.trunc(fields.queueDepth));
    }
    if (typeof fields?.dropCount === "number" && Number.isFinite(fields.dropCount)) {
      entry.dropCount = Math.max(0, Math.trunc(fields.dropCount));
    }
    if (Array.isArray(fields?.changedFields)) {
      entry.changedFields = fields.changedFields
        .slice(0, 16)
        .map((field) => scrubLogToken(String(field), 64));
    }
    if (typeof fields?.actor === "string" && fields.actor.length > 0) {
      entry.actor = scrubLogToken(fields.actor, 128);
    }
    if (typeof fields?.requestId === "string" && fields.requestId.length > 0) {
      entry.requestId = scrubLogToken(fields.requestId, 128);
    }

    try {
      write(`${JSON.stringify(entry)}\n`);
    } catch {
      // Never allow logging failures to crash or stall the request path.
    }
  }

  return {
    debug: (event, fields) => emit("debug", event, fields),
    info: (event, fields) => emit("info", event, fields),
    warn: (event, fields) => emit("warn", event, fields),
    error: (event, fields) => emit("error", event, fields),
  };
}
