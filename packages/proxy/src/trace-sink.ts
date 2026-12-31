/**
 * Bounded, non-blocking correlation trace sink for `@driftguard/proxy`.
 *
 * Security & safety invariants:
 *   - Events MUST already be redacted prior to enqueue.
 *   - Always bounded by both `maxItems` and `maxBytes` with `drop_newest`.
 *   - Optional HTTP batch exporter signs exact UTF-8 payload bytes using
 *     `computeHmacSignature` from `@driftguard/contracts` (NO unauthenticated fallback).
 *   - Direct `node:http` / `node:https` transport (ignores proxy env vars, never redirects,
 *     hard timeout on every flush, zero automatic retries).
 */

import { randomUUID } from "node:crypto";
import * as http from "node:http";
import * as https from "node:https";
import {
  AUTH_HEADERS,
  MAX_INGEST_PAYLOAD_BYTES,
  MAX_INT4,
  MAX_HTTP_STATUS,
  MIN_HTTP_STATUS,
  computeHmacSignature,
  type IngestionBatchRequest,
  type IngestionSidePayload,
  type IngestionTracePayload,
} from "@driftguard/contracts";
import type {
  CorrelationSink,
  TraceSinkEvent,
  TraceSinkSide,
  TraceSinkSnapshot,
  ValidatedUpstream,
} from "./types.js";

export interface TraceSinkOptions {
  maxItems: number;
  maxBytes: number;
  batchSize: number;
  flushTimeoutMs: number;
  onTrace?: ((event: TraceSinkEvent) => void | Promise<void>) | undefined;
  ingest?: ValidatedUpstream | undefined;
  migrationId?: string | undefined;
  ingestKeyId?: string | undefined;
  ingestHmacSecret?: string | undefined;
  flushIntervalMs?: number | undefined;
}

interface QueuedTrace {
  readonly event: TraceSinkEvent;
  readonly byteSize: number;
}

const INGEST_ENVELOPE_RESERVE_BYTES = 512;

function toIngestionSidePayload(
  side: TraceSinkSide | undefined,
): IngestionSidePayload | undefined {
  if (
    side === undefined ||
    !Number.isInteger(side.status) ||
    side.status < MIN_HTTP_STATUS ||
    side.status > MAX_HTTP_STATUS
  ) {
    return undefined;
  }
  const safeLatency = Number.isFinite(side.latencyMs)
    ? Math.min(MAX_INT4, Math.max(0, Math.round(side.latencyMs)))
    : 0;
  return {
    status: side.status,
    latencyMs: safeLatency,
    body: side.body,
    bodyTruncated: side.bodyTruncated,
  };
}

function toIngestionTracePayload(event: TraceSinkEvent): IngestionTracePayload {
  const payload: IngestionTracePayload = {
    traceKey: event.traceKey,
    routePattern: event.routePattern,
    httpMethod: event.httpMethod,
    mode: event.mode,
    sideEffectMode: event.sideEffectMode,
    capturedAt: event.capturedAt,
    capturedHeaders: event.capturedHeaders,
    redactionApplied: true,
    redactionVersion: event.redactionVersion,
    redactedFieldCount: event.redactedFieldCount,
  };
  const baseline = toIngestionSidePayload(event.baseline);
  if (baseline !== undefined) {
    payload.baseline = baseline;
  }
  const candidate = toIngestionSidePayload(event.candidate);
  if (candidate !== undefined) {
    payload.candidate = candidate;
  }
  if (event.idempotencyKey !== undefined) {
    payload.idempotencyKey = event.idempotencyKey;
  }
  return payload;
}

export class BoundedTraceSink implements CorrelationSink {
  private readonly maxItems: number;
  private readonly maxBytes: number;
  private readonly batchSize: number;
  private readonly flushTimeoutMs: number;
  private readonly onTrace: ((event: TraceSinkEvent) => void | Promise<void>) | undefined;
  private readonly ingest: ValidatedUpstream | undefined;
  private readonly migrationId: string | undefined;
  private readonly ingestKeyId: string | undefined;
  private readonly ingestHmacSecret: string | undefined;
  private readonly agent: http.Agent | https.Agent | undefined;

  private readonly queue: QueuedTrace[] = [];
  private headIndex = 0;
  private currentBytes = 0;
  private inFlightAsync = 0;
  private flushing = false;
  private closed = false;
  private flushTimer: NodeJS.Timeout | undefined;
  private activeRequest: http.ClientRequest | undefined;

  private enqueued = 0;
  private dropped = 0;
  private flushed = 0;
  private exportErrors = 0;

  constructor(options: TraceSinkOptions) {
    this.maxItems = options.maxItems;
    this.maxBytes = options.maxBytes;
    this.batchSize = options.batchSize;
    this.flushTimeoutMs = options.flushTimeoutMs;
    this.onTrace = options.onTrace;
    this.ingest = options.ingest;
    this.migrationId = options.migrationId;
    this.ingestKeyId = options.ingestKeyId;
    this.ingestHmacSecret = options.ingestHmacSecret;

    if (this.ingest !== undefined) {
      if (
        this.migrationId === undefined ||
        this.ingestKeyId === undefined ||
        this.ingestHmacSecret === undefined
      ) {
        throw new Error(
          "BoundedTraceSink requires migrationId, ingestKeyId, and ingestHmacSecret when ingest URL is configured",
        );
      }
      this.agent =
        this.ingest.protocol === "https:"
          ? new https.Agent({ keepAlive: true, maxSockets: 4, maxFreeSockets: 2 })
          : new http.Agent({ keepAlive: true, maxSockets: 4, maxFreeSockets: 2 });

      const intervalMs = options.flushIntervalMs ?? 500;
      this.flushTimer = setInterval(() => {
        this.scheduleFlush();
      }, intervalMs);
      this.flushTimer.unref();
    }
  }

  private get queueLength(): number {
    return this.queue.length - this.headIndex;
  }

  private shiftOldest(): QueuedTrace | undefined {
    if (this.headIndex >= this.queue.length) {
      return undefined;
    }
    const item = this.queue[this.headIndex];
    this.headIndex += 1;
    if (this.headIndex >= 64 && this.headIndex * 2 >= this.queue.length) {
      this.queue.splice(0, this.headIndex);
      this.headIndex = 0;
    }
    return item;
  }

  public enqueue(event: TraceSinkEvent): boolean {
    if (this.closed) {
      this.dropped += 1;
      return false;
    }

    // Defensive: never accept unredacted trace events.
    if (event.redactionApplied !== true) {
      this.dropped += 1;
      return false;
    }

    let serializedSize: number;
    try {
      serializedSize = Buffer.byteLength(JSON.stringify(event), "utf8");
    } catch {
      this.dropped += 1;
      return false;
    }

    if (
      this.queueLength + this.inFlightAsync >= this.maxItems ||
      this.currentBytes + serializedSize > this.maxBytes
    ) {
      this.dropped += 1;
      return false;
    }

    this.enqueued += 1;

    // Immediate non-blocking local consumer delivery if configured and no HTTP exporter
    if (this.onTrace !== undefined && this.ingest === undefined) {
      try {
        const result = this.onTrace(event);
        if (result !== undefined && typeof result.then === "function") {
          this.inFlightAsync += 1;
          this.currentBytes += serializedSize;
          result
            .then(
              () => {
                this.flushed += 1;
              },
              () => {
                this.exportErrors += 1;
              },
            )
            .finally(() => {
              this.inFlightAsync = Math.max(0, this.inFlightAsync - 1);
              this.currentBytes = Math.max(0, this.currentBytes - serializedSize);
            });
        } else {
          this.flushed += 1;
        }
      } catch {
        this.exportErrors += 1;
      }
      return true;
    }

    // Otherwise queue for bounded HTTP batch export (and optional onTrace hook).
    if (this.onTrace !== undefined) {
      try {
        const maybePromise = this.onTrace(event);
        if (maybePromise !== undefined && typeof maybePromise.then === "function") {
          maybePromise.catch(() => {
            this.exportErrors += 1;
          });
        }
      } catch {
        this.exportErrors += 1;
      }
    }

    if (this.ingest === undefined) {
      // No exporter configured; count as dropped? No — drop_newest only when full.
      // Without any consumer or ingestUrl, do not retain unbounded events in memory.
      this.flushed += 1;
      return true;
    }

    this.queue.push({ event, byteSize: serializedSize });
    this.currentBytes += serializedSize;

    if (this.queueLength >= this.batchSize) {
      this.scheduleFlush();
    }
    return true;
  }

  private scheduleFlush(): void {
    if (this.closed || this.flushing || this.ingest === undefined || this.queueLength === 0) {
      return;
    }
    this.flushing = true;

    const batch: QueuedTrace[] = [];
    const maxBatchPayloadBytes = Math.max(
      1,
      MAX_INGEST_PAYLOAD_BYTES - INGEST_ENVELOPE_RESERVE_BYTES,
    );
    let batchBytes = 0;

    while (batch.length < this.batchSize && this.queueLength > 0) {
      const peek = this.queue[this.headIndex];
      if (peek === undefined) {
        break;
      }
      // Compute projected UTF-8 byte size including comma separator
      const projectedBytes =
        batchBytes + (batch.length > 0 ? 1 : 0) + peek.byteSize;
      if (batch.length > 0 && projectedBytes > maxBatchPayloadBytes) {
        break;
      }
      const next = this.shiftOldest();
      if (next !== undefined) {
        this.currentBytes = Math.max(0, this.currentBytes - next.byteSize);
        if (next.byteSize > maxBatchPayloadBytes) {
          // Single trace exceeds entire 2 MiB ingestion cap — never send invalid batch.
          this.dropped += 1;
          continue;
        }
        batch.push(next);
        batchBytes = projectedBytes;
      }
    }

    if (batch.length === 0) {
      this.flushing = false;
      return;
    }

    this.sendBatch(batch)
      .then(
        (ok) => {
          if (ok) {
            this.flushed += batch.length;
          } else {
            this.exportErrors += batch.length;
          }
        },
        () => {
          this.exportErrors += batch.length;
        },
      )
      .finally(() => {
        this.flushing = false;
        if (!this.closed && this.queueLength >= this.batchSize) {
          this.scheduleFlush();
        }
      });
  }

  private sendBatch(batch: QueuedTrace[]): Promise<boolean> {
    const ingest = this.ingest;
    const migrationId = this.migrationId;
    const keyId = this.ingestKeyId;
    const secret = this.ingestHmacSecret;
    if (!ingest || !migrationId || !keyId || !secret || !this.agent) {
      return Promise.resolve(false);
    }

    const requestPayload: IngestionBatchRequest = {
      migrationId,
      batchId: `proxy-${randomUUID()}`,
      traces: batch.map((entry) => toIngestionTracePayload(entry.event)),
    };

    const bodyBytes = Buffer.from(JSON.stringify(requestPayload), "utf8");
    if (bodyBytes.byteLength > MAX_INGEST_PAYLOAD_BYTES) {
      return Promise.resolve(false);
    }
    const timestamp = String(Math.floor(Date.now() / 1000));
    const signature = computeHmacSignature(secret, timestamp, keyId, bodyBytes);

    return new Promise<boolean>((resolve) => {
      let settled = false;
      let timer: NodeJS.Timeout | undefined;
      let req: http.ClientRequest | undefined;

      const finish = (ok: boolean): void => {
        if (settled) return;
        settled = true;
        if (timer !== undefined) {
          clearTimeout(timer);
          timer = undefined;
        }
        if (this.activeRequest === req) {
          this.activeRequest = undefined;
        }
        resolve(ok);
      };

      timer = setTimeout(() => {
        req?.destroy();
        finish(false);
      }, this.flushTimeoutMs);
      timer.unref();

      const requestFn = ingest.protocol === "https:" ? https.request : http.request;
      try {
        req = requestFn(
          {
            protocol: ingest.protocol,
            hostname: ingest.hostname,
            port: ingest.port,
            method: "POST",
            path: "/v1/ingest/correlation",
            agent: this.agent,
            headers: {
              host: ingest.host,
              "content-type": "application/json",
              "content-length": String(bodyBytes.byteLength),
              [AUTH_HEADERS.KEY_ID]: keyId,
              [AUTH_HEADERS.TIMESTAMP]: timestamp,
              [AUTH_HEADERS.SIGNATURE]: signature,
            },
          },
          (res) => {
            res.on("error", () => finish(false));
            res.on("close", () => finish(false));
            // Discard response body without buffering
            res.resume();
            const status = res.statusCode ?? 0;
            res.on("end", () => finish(status >= 200 && status < 300));
          },
        );
        this.activeRequest = req;

        req.on("error", () => finish(false));
        req.end(bodyBytes);
      } catch {
        finish(false);
      }
    });
  }

  public snapshot(): TraceSinkSnapshot {
    return {
      enqueued: this.enqueued,
      dropped: this.dropped,
      flushed: this.flushed,
      exportErrors: this.exportErrors,
      currentDepth: this.queueLength + this.inFlightAsync,
      currentBytes: this.currentBytes,
    };
  }

  public async close(): Promise<void> {
    this.closed = true;
    if (this.flushTimer !== undefined) {
      clearInterval(this.flushTimer);
      this.flushTimer = undefined;
    }
    if (this.activeRequest !== undefined) {
      this.activeRequest.destroy();
      this.activeRequest = undefined;
    }
    this.queue.length = 0;
    this.headIndex = 0;
    this.currentBytes = 0;
    this.agent?.destroy();
  }
}
