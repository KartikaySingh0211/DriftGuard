/**
 * Bounded async shadow work queue with item + byte limits, concurrency cap,
 * stale-item shedding, explicit drop policy, zero retries, and immediate abort.
 */

import type { DropPolicy, FaultCode, ShadowQueueSnapshot } from "./types.js";

export type ShadowTaskStatus = "completed" | "timed_out" | "failed";

export interface ShadowTaskItem {
  byteSize: number;
  run: (signal: AbortSignal) => Promise<ShadowTaskStatus>;
  onDrop?: ((faultCode: FaultCode) => void) | undefined;
}

export interface ShadowEnqueueResult {
  readonly accepted: boolean;
  readonly faultCode?: FaultCode | undefined;
}

interface QueuedEntry {
  readonly byteSize: number;
  readonly enqueuedAt: number;
  readonly run: (signal: AbortSignal) => Promise<ShadowTaskStatus>;
  readonly onDrop: ((faultCode: FaultCode) => void) | undefined;
}

export interface ShadowQueueOptions {
  maxItems: number;
  maxBytes: number;
  maxInFlight: number;
  maxQueueWaitMs: number;
  dropPolicy: DropPolicy;
}

export class ShadowQueue {
  private readonly maxItems: number;
  private readonly maxBytes: number;
  private readonly maxInFlight: number;
  private maxQueueWaitMs: number;
  private dropPolicy: DropPolicy;

  private readonly queue: QueuedEntry[] = [];
  private readonly activeControllers: Set<AbortController> = new Set();
  private headIndex = 0;
  private currentBytes = 0;
  private inFlight = 0;
  private shuttingDown = false;

  // Accurate cumulative counters
  private enqueued = 0;
  private started = 0;
  private completed = 0;
  private droppedNewest = 0;
  private droppedOldest = 0;
  private droppedStale = 0;
  private droppedConcurrency = 0;
  private timedOut = 0;
  private failed = 0;
  private skippedNonIdempotent = 0;
  private skippedOversized = 0;
  private skippedEncoding = 0;

  constructor(options: ShadowQueueOptions) {
    this.maxItems = options.maxItems;
    this.maxBytes = options.maxBytes;
    this.maxInFlight = options.maxInFlight;
    this.maxQueueWaitMs = options.maxQueueWaitMs;
    this.dropPolicy = options.dropPolicy;
  }

  private get queueLength(): number {
    return this.queue.length - this.headIndex;
  }

  private shiftOldest(): QueuedEntry | undefined {
    if (this.headIndex >= this.queue.length) {
      return undefined;
    }
    const entry = this.queue[this.headIndex];
    this.headIndex += 1;
    // Periodically compact array to prevent unbounded backing-store growth
    if (this.headIndex >= 64 && this.headIndex * 2 >= this.queue.length) {
      this.queue.splice(0, this.headIndex);
      this.headIndex = 0;
    }
    return entry;
  }

  public updateRuntimeLimits(limits: {
    dropPolicy?: DropPolicy | undefined;
    maxQueueWaitMs?: number | undefined;
  }): void {
    if (limits.dropPolicy !== undefined) {
      this.dropPolicy = limits.dropPolicy;
    }
    if (limits.maxQueueWaitMs !== undefined) {
      this.maxQueueWaitMs = limits.maxQueueWaitMs;
    }
  }

  public recordSkip(kind: "non_idempotent" | "oversized" | "encoding"): void {
    if (kind === "non_idempotent") {
      this.skippedNonIdempotent += 1;
    } else if (kind === "oversized") {
      this.skippedOversized += 1;
    } else {
      this.skippedEncoding += 1;
    }
  }

  public recordConcurrencyDrop(): void {
    this.droppedConcurrency += 1;
  }

  public recordDropNewest(): void {
    this.droppedNewest += 1;
  }

  public hasCapacity(byteSize: number): boolean {
    if (this.shuttingDown) {
      return false;
    }
    const size = Math.max(0, byteSize);
    return (
      size <= this.maxBytes &&
      this.queueLength < this.maxItems &&
      this.currentBytes + size <= this.maxBytes
    );
  }

  public enqueue(item: ShadowTaskItem): ShadowEnqueueResult {
    if (this.shuttingDown) {
      item.onDrop?.("ABORTED");
      return { accepted: false, faultCode: "ABORTED" };
    }

    const size = Math.max(0, item.byteSize);
    if (size > this.maxBytes) {
      this.skippedOversized += 1;
      item.onDrop?.("OVERSIZED");
      return { accepted: false, faultCode: "OVERSIZED" };
    }

    // Fast path: if capacity is full, apply configured drop policy.
    if (
      this.queueLength >= this.maxItems ||
      this.currentBytes + size > this.maxBytes
    ) {
      if (this.dropPolicy === "drop_newest") {
        this.droppedNewest += 1;
        item.onDrop?.("QUEUE_FULL");
        return { accepted: false, faultCode: "QUEUE_FULL" };
      }

      // drop_oldest: evict oldest queued items until this item fits.
      while (
        this.queueLength > 0 &&
        (this.queueLength >= this.maxItems ||
          this.currentBytes + size > this.maxBytes)
      ) {
        const evicted = this.shiftOldest();
        if (evicted !== undefined) {
          this.currentBytes = Math.max(0, this.currentBytes - evicted.byteSize);
          this.droppedOldest += 1;
          evicted.onDrop?.("QUEUE_FULL");
        }
      }

      if (
        this.queueLength >= this.maxItems ||
        this.currentBytes + size > this.maxBytes
      ) {
        this.droppedNewest += 1;
        item.onDrop?.("QUEUE_FULL");
        return { accepted: false, faultCode: "QUEUE_FULL" };
      }
    }

    this.queue.push({
      byteSize: size,
      enqueuedAt: Date.now(),
      run: item.run,
      onDrop: item.onDrop,
    });
    this.currentBytes += size;
    this.enqueued += 1;

    this.drain();
    return { accepted: true };
  }

  private drain(): void {
    while (
      !this.shuttingDown &&
      this.inFlight < this.maxInFlight &&
      this.queueLength > 0
    ) {
      const entry = this.shiftOldest();
      if (entry === undefined) {
        break;
      }
      this.currentBytes = Math.max(0, this.currentBytes - entry.byteSize);

      const waitMs = Date.now() - entry.enqueuedAt;
      if (waitMs > this.maxQueueWaitMs) {
        this.droppedStale += 1;
        entry.onDrop?.("QUEUE_STALE");
        continue;
      }

      this.inFlight += 1;
      this.started += 1;
      const controller = new AbortController();
      this.activeControllers.add(controller);

      let taskPromise: Promise<ShadowTaskStatus>;
      try {
        taskPromise = entry.run(controller.signal);
      } catch {
        taskPromise = Promise.resolve("failed");
      }

      taskPromise
        .then(
          (status) => {
            if (status === "completed") {
              this.completed += 1;
            } else if (status === "timed_out") {
              this.timedOut += 1;
            } else {
              this.failed += 1;
            }
          },
          () => {
            this.failed += 1;
          },
        )
        .finally(() => {
          this.activeControllers.delete(controller);
          this.inFlight = Math.max(0, this.inFlight - 1);
          this.drain();
        });
    }
  }

  /**
   * Immediately cancel all queued and active shadow tasks for graceful shutdown.
   */
  public abortAll(): void {
    this.shuttingDown = true;
    while (this.queueLength > 0) {
      const entry = this.shiftOldest();
      if (entry !== undefined) {
        this.currentBytes = Math.max(0, this.currentBytes - entry.byteSize);
        entry.onDrop?.("ABORTED");
      }
    }
    this.queue.length = 0;
    this.headIndex = 0;
    this.currentBytes = 0;

    for (const controller of this.activeControllers) {
      try {
        controller.abort();
      } catch {
        // Ignore abort callback errors during shutdown.
      }
    }
  }

  public snapshot(): ShadowQueueSnapshot {
    return {
      enqueued: this.enqueued,
      started: this.started,
      completed: this.completed,
      droppedNewest: this.droppedNewest,
      droppedOldest: this.droppedOldest,
      droppedStale: this.droppedStale,
      droppedConcurrency: this.droppedConcurrency,
      timedOut: this.timedOut,
      failed: this.failed,
      skippedNonIdempotent: this.skippedNonIdempotent,
      skippedOversized: this.skippedOversized,
      skippedEncoding: this.skippedEncoding,
      currentDepth: this.queueLength,
      currentBytes: this.currentBytes,
      inFlight: this.inFlight,
    };
  }
}
