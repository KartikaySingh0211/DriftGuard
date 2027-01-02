/**
 * Bounded, HMAC-signed HTTP ingestion sink for `@driftguard/collector`.
 *
 * Security & reliability invariants:
 *   - Bounded FIFO queue (`maxQueuedEvents`, `maxQueuedBytes`, `maxInFlightBatches`)
 *     with `drop_newest` backpressure policy and explicit drop counters.
 *   - Dynamic batch splitting strictly under `1_900_000` UTF-8 bytes and
 *     `<= MAX_ORPHAN_MUTATIONS_PER_BATCH` (500) items.
 *   - Direct `node:http` / `node:https` with `agent: false` (ignores proxy env vars),
 *     zero redirects (`3xx` treated as fatal non-retryable failure), hard timeout
 *     (`AbortController` + timer `.unref()` + `req.destroy()`), `Connection: close`,
 *     and bounded `<= 16 KiB` response body discard.
 *   - Exact-byte `computeHmacSignature` regenerated with a fresh
 *     `X-DriftGuard-Timestamp` on EVERY attempt including retries.
 *   - Retries only `429`, `5xx`, and network/timeout errors with bounded attempts
 *     and jittered backoff. Never retries `3xx`, `400`, `401`, `403`, `413`, `415`, or `422`.
 */

import { randomUUID } from "node:crypto";
import * as http from "node:http";
import * as https from "node:https";
import {
  AUTH_HEADERS,
  MAX_ORPHAN_MUTATIONS_PER_BATCH,
  computeHmacSignature,
  type IngestionBatchRequest,
  type IngestionOrphanMutationPayload,
} from "@driftguard/contracts";
import type { CorrelatedMutationEvent } from "@driftguard/emitter";
import type { CollectorConfig } from "./config.js";
import type { CollectorLogger } from "./logger.js";
import { computeMutationEventKey } from "./payload.js";

export const MAX_SAFE_INGEST_BYTES = 1_900_000 as const;
export const MAX_RESPONSE_DISCARD_BYTES = 16_384 as const;
const MAX_RETRY_BACKOFF_MS = 5_000 as const;
const BASE_RETRY_BACKOFF_MS = 100 as const;
const ENVELOPE_OVERHEAD_RESERVE_BYTES = 512 as const;

export interface CollectorSinkSnapshot {
  readonly enqueued: number;
  readonly droppedQueueFull: number;
  readonly exportedBatches: number;
  readonly exportedEvents: number;
  readonly exportErrors: number;
  readonly retryAttempts: number;
  readonly currentQueuedEvents: number;
  readonly currentQueuedBytes: number;
  readonly inFlightBatches: number;
  readonly closed: boolean;
}

export interface CollectorIngestSinkOptions {
  readonly logger: CollectorLogger;
  readonly nowMs?: (() => number) | undefined;
  readonly random?: (() => number) | undefined;
}

interface QueuedOrphanMutation {
  readonly payload: IngestionOrphanMutationPayload;
  readonly byteSize: number;
}

interface HttpSendResult {
  readonly statusCode: number | undefined;
  readonly ok: boolean;
  readonly retryable: boolean;
  readonly reasonCode: string;
}

function isRetryableStatus(statusCode: number): boolean {
  return statusCode === 429 || (statusCode >= 500 && statusCode <= 599);
}

function toOrphanMutationPayload(
  migrationId: string,
  event: CorrelatedMutationEvent,
): IngestionOrphanMutationPayload {
  return {
    eventKey: computeMutationEventKey(migrationId, event),
    traceKey: event.traceKey,
    runtimeSide: event.runtimeSide,
    tableName: event.tableName,
    operation: event.operation,
    rowFingerprint: event.rowFingerprint,
    lagMs: event.lagMs,
    driftAgainstBaseline: event.driftAgainstBaseline,
    ...(event.correlationStatus !== undefined
      ? { correlationStatus: event.correlationStatus }
      : {}),
    occurredAt: event.occurredAt,
  };
}

export class CollectorIngestSink {
  private readonly ingestUrl: URL;
  private readonly migrationId: string;
  private readonly hmacKeyId: string;
  private readonly hmacSecret: string;
  private readonly maxQueuedEvents: number;
  private readonly maxQueuedBytes: number;
  private readonly maxInFlightBatches: number;
  private readonly maxBatchSize: number;
  private readonly flushIntervalMs: number;
  private readonly flushTimeoutMs: number;
  private readonly retryMaxAttempts: number;
  private readonly logger: CollectorLogger;
  private readonly nowMs: () => number;
  private readonly random: () => number;

  private readonly queue: QueuedOrphanMutation[] = [];
  private headIndex = 0;
  private currentBytes = 0;
  private inFlightBatches = 0;
  private flushTimer: ReturnType<typeof setInterval> | undefined;
  private closed = false;
  private accepting = true;
  private readonly activeControllers = new Set<AbortController>();
  private readonly activeRequests = new Set<http.ClientRequest>();
  private readonly sleepCancels = new Set<() => void>();
  private readonly inFlightPromises = new Set<Promise<void>>();

  private enqueued = 0;
  private droppedQueueFull = 0;
  private exportedBatches = 0;
  private exportedEvents = 0;
  private exportErrors = 0;
  private retryAttempts = 0;

  public constructor(config: CollectorConfig, options: CollectorIngestSinkOptions) {
    this.ingestUrl = new URL(config.ingestUrl);
    this.migrationId = config.migrationId;
    this.hmacKeyId = config.hmacKeyId;
    this.hmacSecret = config.hmacSecret;
    this.maxQueuedEvents = config.maxQueuedEvents;
    this.maxQueuedBytes = config.maxQueuedBytes;
    this.maxInFlightBatches = config.maxInFlightBatches;
    this.maxBatchSize = Math.min(config.batchSize, MAX_ORPHAN_MUTATIONS_PER_BATCH);
    this.flushIntervalMs = config.flushIntervalMs;
    this.flushTimeoutMs = config.flushTimeoutMs;
    this.retryMaxAttempts = config.retryMaxAttempts;
    this.logger = options.logger;
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.random = options.random ?? (() => Math.random());

    this.flushTimer = setInterval(() => {
      this.scheduleDrains();
    }, this.flushIntervalMs);
    this.flushTimer.unref();
  }

  private get queuedCount(): number {
    return this.queue.length - this.headIndex;
  }

  private compactQueue(): void {
    if (this.headIndex > 0 && (this.headIndex >= 256 || this.headIndex * 2 >= this.queue.length)) {
      this.queue.splice(0, this.headIndex);
      this.headIndex = 0;
    }
  }

  public enqueue(event: CorrelatedMutationEvent): boolean {
    if (!this.accepting || this.closed) {
      this.droppedQueueFull += 1;
      return false;
    }

    const payload = toOrphanMutationPayload(this.migrationId, event);
    const byteSize = Buffer.byteLength(JSON.stringify(payload), "utf8") + 1;

    if (
      this.queuedCount >= this.maxQueuedEvents ||
      this.currentBytes + byteSize > this.maxQueuedBytes
    ) {
      this.droppedQueueFull += 1;
      return false;
    }

    this.queue.push({ payload, byteSize });
    this.currentBytes += byteSize;
    this.enqueued += 1;

    if (this.queuedCount >= this.maxBatchSize) {
      this.scheduleDrains();
    }
    return true;
  }

  public enqueueMany(events: readonly CorrelatedMutationEvent[]): number {
    let accepted = 0;
    for (let i = 0; i < events.length; i += 1) {
      const event = events[i];
      if (event !== undefined && this.enqueue(event)) {
        accepted += 1;
      }
    }
    return accepted;
  }

  private dequeueNextBatch(): QueuedOrphanMutation[] {
    const batch: QueuedOrphanMutation[] = [];
    let batchBytes = ENVELOPE_OVERHEAD_RESERVE_BYTES;

    while (this.headIndex < this.queue.length && batch.length < this.maxBatchSize) {
      const item = this.queue[this.headIndex];
      if (item === undefined) {
        this.headIndex += 1;
        continue;
      }

      if (batch.length > 0 && batchBytes + item.byteSize > MAX_SAFE_INGEST_BYTES) {
        break;
      }

      this.headIndex += 1;
      this.currentBytes = Math.max(0, this.currentBytes - item.byteSize);
      batch.push(item);
      batchBytes += item.byteSize;
    }

    this.compactQueue();
    return batch;
  }

  private scheduleDrains(): void {
    while (this.queuedCount > 0 && this.inFlightBatches < this.maxInFlightBatches) {
      const batch = this.dequeueNextBatch();
      if (batch.length === 0) {
        break;
      }
      this.launchBatch(batch);
    }
  }

  private launchBatch(batch: readonly QueuedOrphanMutation[]): void {
    this.inFlightBatches += 1;
    const promise = this.sendBatchWithRetry(batch)
      .catch(() => {
        this.exportErrors += batch.length;
        this.logger.emit({
          level: "error",
          event: "sink_batch_unexpected_error",
          migrationId: this.migrationId,
          batchSize: batch.length,
          reasonCode: "SINK_UNEXPECTED_ERROR",
        });
      })
      .finally(() => {
        this.inFlightBatches = Math.max(0, this.inFlightBatches - 1);
        this.inFlightPromises.delete(promise);
        if (!this.closed && this.queuedCount > 0) {
          this.scheduleDrains();
        }
      });
    this.inFlightPromises.add(promise);
  }

  private sleepCancellable(ms: number): Promise<void> {
    if (this.closed || ms <= 0) {
      return Promise.resolve();
    }
    return new Promise<void>((resolve) => {
      let done = false;
      const finish = (): void => {
        if (done) {
          return;
        }
        done = true;
        clearTimeout(timer);
        this.sleepCancels.delete(finish);
        resolve();
      };
      const timer = setTimeout(finish, ms);
      timer.unref();
      this.sleepCancels.add(finish);
    });
  }

  private sendOnce(bodyBuf: Buffer): Promise<HttpSendResult> {
    const timestamp = String(Math.floor(this.nowMs() / 1000));
    const signature = computeHmacSignature(this.hmacSecret, timestamp, this.hmacKeyId, bodyBuf);
    const transport = this.ingestUrl.protocol === "https:" ? https : http;
    const controller = new AbortController();
    this.activeControllers.add(controller);

    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      "Content-Length": String(bodyBuf.byteLength),
      [AUTH_HEADERS.KEY_ID]: this.hmacKeyId,
      [AUTH_HEADERS.TIMESTAMP]: timestamp,
      [AUTH_HEADERS.SIGNATURE]: signature,
      Connection: "close",
    };

    return new Promise<HttpSendResult>((resolve) => {
      let settled = false;
      let timer: ReturnType<typeof setTimeout> | undefined;
      let req: http.ClientRequest | undefined;

      const finish = (result: HttpSendResult): void => {
        if (settled) {
          return;
        }
        settled = true;
        if (timer !== undefined) {
          clearTimeout(timer);
          timer = undefined;
        }
        this.activeControllers.delete(controller);
        if (req !== undefined) {
          this.activeRequests.delete(req);
        }
        resolve(result);
      };

      timer = setTimeout(() => {
        controller.abort();
        if (req !== undefined && !req.destroyed) {
          req.destroy();
        }
        finish({
          statusCode: undefined,
          ok: false,
          retryable: true,
          reasonCode: "REQUEST_TIMEOUT",
        });
      }, this.flushTimeoutMs);
      timer.unref();

      try {
        req = transport.request(
          this.ingestUrl,
          {
            method: "POST",
            headers,
            signal: controller.signal,
            agent: false,
          },
          (res) => {
            const statusCode = res.statusCode;
            let bytesRead = 0;

            res.on("data", (chunk: Buffer | string) => {
              bytesRead +=
                typeof chunk === "string" ? Buffer.byteLength(chunk, "utf8") : chunk.byteLength;
              if (bytesRead > MAX_RESPONSE_DISCARD_BYTES && !res.destroyed) {
                res.destroy();
              }
            });

            const finalize = (): void => {
              if (typeof statusCode !== "number") {
                finish({
                  statusCode: undefined,
                  ok: false,
                  retryable: true,
                  reasonCode: "NO_HTTP_STATUS",
                });
                return;
              }
              if (statusCode >= 200 && statusCode < 300) {
                finish({
                  statusCode,
                  ok: true,
                  retryable: false,
                  reasonCode: "OK",
                });
                return;
              }
              if (statusCode >= 300 && statusCode < 400) {
                finish({
                  statusCode,
                  ok: false,
                  retryable: false,
                  reasonCode: "REDIRECT_REFUSED",
                });
                return;
              }
              if (isRetryableStatus(statusCode)) {
                finish({
                  statusCode,
                  ok: false,
                  retryable: true,
                  reasonCode: statusCode === 429 ? "RATE_LIMITED" : "SERVER_ERROR",
                });
                return;
              }
              finish({
                statusCode,
                ok: false,
                retryable: false,
                reasonCode: "CLIENT_ERROR",
              });
            };

            res.once("end", finalize);
            res.once("close", finalize);
            res.once("error", () => {
              finish({
                statusCode,
                ok: false,
                retryable: true,
                reasonCode: "RESPONSE_ERROR",
              });
            });
          },
        );

        this.activeRequests.add(req);

        req.once("error", () => {
          finish({
            statusCode: undefined,
            ok: false,
            retryable: true,
            reasonCode: "NETWORK_ERROR",
          });
        });

        req.end(bodyBuf);
      } catch {
        if (req !== undefined && !req.destroyed) {
          req.destroy();
        }
        finish({
          statusCode: undefined,
          ok: false,
          retryable: true,
          reasonCode: "REQUEST_ERROR",
        });
      }
    });
  }

  private async sendBatchWithRetry(batch: readonly QueuedOrphanMutation[]): Promise<void> {
    const batchId = `collector-${randomUUID()}`;
    const requestPayload: IngestionBatchRequest = {
      migrationId: this.migrationId,
      batchId,
      orphanMutations: batch.map((item) => item.payload),
    };
    const bodyBuf = Buffer.from(JSON.stringify(requestPayload), "utf8");

    if (bodyBuf.byteLength > MAX_SAFE_INGEST_BYTES) {
      this.exportErrors += batch.length;
      this.logger.emit({
        level: "error",
        event: "sink_batch_too_large",
        migrationId: this.migrationId,
        batchSize: batch.length,
        reasonCode: "BATCH_TOO_LARGE",
      });
      return;
    }

    for (let attempt = 1; attempt <= this.retryMaxAttempts; attempt += 1) {
      if (this.closed) {
        this.exportErrors += batch.length;
        return;
      }

      const res = await this.sendOnce(bodyBuf);
      if (res.ok) {
        this.exportedBatches += 1;
        this.exportedEvents += batch.length;
        return;
      }

      const canRetry = res.retryable && attempt < this.retryMaxAttempts && !this.closed;
      if (!canRetry) {
        this.exportErrors += batch.length;
        this.logger.emit({
          level: "warn",
          event: "sink_batch_failed",
          migrationId: this.migrationId,
          batchSize: batch.length,
          attempt,
          httpStatus: res.statusCode,
          reasonCode: res.reasonCode,
        });
        return;
      }

      this.retryAttempts += 1;
      const exp = Math.min(MAX_RETRY_BACKOFF_MS, BASE_RETRY_BACKOFF_MS * 2 ** (attempt - 1));
      const jitteredMs = Math.max(10, Math.round(exp * (0.5 + 0.5 * this.random())));
      await this.sleepCancellable(jitteredMs);
    }
  }

  public async flush(): Promise<void> {
    this.scheduleDrains();
    while (this.queuedCount > 0 || this.inFlightPromises.size > 0) {
      if (this.inFlightPromises.size === 0) {
        this.scheduleDrains();
        if (this.inFlightPromises.size === 0) {
          break;
        }
      }
      await Promise.allSettled([...this.inFlightPromises]);
    }
  }

  public async close(timeoutMs: number): Promise<void> {
    if (this.closed) {
      return;
    }
    this.accepting = false;

    if (this.flushTimer !== undefined) {
      clearInterval(this.flushTimer);
      this.flushTimer = undefined;
    }

    let timeoutTimer: ReturnType<typeof setTimeout> | undefined;
    let timedOut = false;

    const drainPromise = this.flush();
    await Promise.race([
      drainPromise,
      new Promise<void>((resolve) => {
        timeoutTimer = setTimeout(
          () => {
            timedOut = true;
            resolve();
          },
          Math.max(1, timeoutMs),
        );
        timeoutTimer.unref();
      }),
    ]);

    if (timeoutTimer !== undefined) {
      clearTimeout(timeoutTimer);
      timeoutTimer = undefined;
    }

    this.closed = true;

    for (const cancel of this.sleepCancels) {
      cancel();
    }
    this.sleepCancels.clear();

    if (timedOut) {
      for (const controller of this.activeControllers) {
        controller.abort();
      }
      for (const req of this.activeRequests) {
        if (!req.destroyed) {
          req.destroy();
        }
      }
      if (this.queuedCount > 0) {
        this.exportErrors += this.queuedCount;
        this.queue.length = 0;
        this.headIndex = 0;
        this.currentBytes = 0;
      }
    }
  }

  public snapshot(): CollectorSinkSnapshot {
    return {
      enqueued: this.enqueued,
      droppedQueueFull: this.droppedQueueFull,
      exportedBatches: this.exportedBatches,
      exportedEvents: this.exportedEvents,
      exportErrors: this.exportErrors,
      retryAttempts: this.retryAttempts,
      currentQueuedEvents: this.queuedCount,
      currentQueuedBytes: this.currentBytes,
      inFlightBatches: this.inFlightBatches,
      closed: this.closed,
    };
  }
}
