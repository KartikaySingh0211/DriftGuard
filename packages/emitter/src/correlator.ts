/**
 * Migration-scoped, bounded DB mutation correlator for `@driftguard/emitter`.
 *
 * Correctness & safety invariants:
 *   - Strictly scoped by `migrationId` (UUID) using `Map` keys built via `JSON.stringify`.
 *   - Validates every field against `@driftguard/contracts` regexes and enums.
 *   - Never allows `candidate` to overwrite `baseline` and never silently overwrites
 *     duplicate events on the same `(migrationId, traceKey, tableName, operation, runtimeSide)`.
 *   - Handles out-of-order arrivals (`candidate` before `baseline`).
 *   - Never silently drops unmatched events on TTL expiry or capacity eviction — emits
 *     every unmatched `baseline` or `candidate` event with `driftAgainstBaseline: true`.
 */

import { performance } from "node:perf_hooks";
import { MAX_INT4 } from "@driftguard/contracts";
import {
  EmitterConfigError,
  type CorrelatedMutationEvent,
  type CorrelationStatus,
  type CorrelatorConfig,
  type CorrelatorIngestResult,
  type CorrelatorSnapshot,
  type RawMutationRecord,
} from "./types.js";
import { validateMutationBase, type ValidatedMutationBase } from "./validation.js";

const DEFAULT_MAX_ENTRIES = 10_000;
const DEFAULT_TTL_MS = 30_000;
const DEFAULT_MAX_EVENTS_PER_KEY = 16;

type StoredMutation = ValidatedMutationBase;

interface CorrelationBucket {
  readonly baselines: StoredMutation[];
  readonly candidates: StoredMutation[];
  pairedCount: number;
  createdAtMs: number;
}

function clampLagMs(rawDeltaMs: number): number {
  if (!Number.isFinite(rawDeltaMs)) {
    return 0;
  }
  const rounded = Math.round(rawDeltaMs);
  if (rounded <= 0) {
    return 0;
  }
  return rounded > MAX_INT4 ? MAX_INT4 : rounded;
}

function toCorrelatedEvent(
  item: StoredMutation,
  lagMs: number,
  driftAgainstBaseline: boolean,
  correlationStatus: CorrelationStatus,
  waitingSinceMs?: number,
): CorrelatedMutationEvent {
  return Object.freeze({
    migrationId: item.migrationId,
    traceKey: item.traceKey,
    runtimeSide: item.runtimeSide,
    tableName: item.tableName,
    operation: item.operation,
    rowFingerprint: item.rowFingerprint,
    lagMs: clampLagMs(lagMs),
    driftAgainstBaseline,
    occurredAt: item.occurredAt,
    correlationStatus,
    ...(waitingSinceMs !== undefined ? { waitingSinceMs } : {}),
  });
}

function compareStoredMutations(a: StoredMutation, b: StoredMutation): number {
  if (a.rowFingerprint !== b.rowFingerprint) {
    return a.rowFingerprint < b.rowFingerprint ? -1 : 1;
  }
  if (a.occurredMs !== b.occurredMs) {
    return a.occurredMs - b.occurredMs;
  }
  if (a.occurredAt !== b.occurredAt) {
    return a.occurredAt < b.occurredAt ? -1 : 1;
  }
  return 0;
}

function validateMutationRecord(raw: unknown): StoredMutation | null {
  const validated = validateMutationBase(raw);
  return validated === null ? null : validated.base;
}

function buildBucketKey(item: StoredMutation): string {
  return JSON.stringify([item.migrationId, item.traceKey, item.tableName, item.operation]);
}

export class DbMutationCorrelator {
  private readonly maxEntries: number;
  private readonly ttlMs: number;
  private readonly maxEventsPerKey: number;
  private readonly now: () => number;
  private readonly buckets = new Map<string, CorrelationBucket>();
  private readonly sentinelKeys = new Set<string>();

  private correlatedMatched = 0;
  private correlatedDrift = 0;
  private flushedUnmatched = 0;
  private rejectedInvalid = 0;
  private evictedExpired = 0;
  private evictedCapacity = 0;
  private overflowDuplicates = 0;

  constructor(config?: CorrelatorConfig) {
    const maxEntries = config?.maxEntries ?? DEFAULT_MAX_ENTRIES;
    const ttlMs = config?.ttlMs ?? DEFAULT_TTL_MS;
    const maxEventsPerKey = config?.maxEventsPerKey ?? DEFAULT_MAX_EVENTS_PER_KEY;

    if (!Number.isInteger(maxEntries) || maxEntries < 1 || maxEntries > 1_000_000) {
      throw new EmitterConfigError(
        "Correlator maxEntries must be an integer between 1 and 1000000",
      );
    }
    if (!Number.isInteger(ttlMs) || ttlMs < 1 || ttlMs > 3_600_000) {
      throw new EmitterConfigError("Correlator ttlMs must be an integer between 1 and 3600000");
    }
    if (!Number.isInteger(maxEventsPerKey) || maxEventsPerKey < 1 || maxEventsPerKey > 256) {
      throw new EmitterConfigError(
        "Correlator maxEventsPerKey must be an integer between 1 and 256",
      );
    }
    if (config?.clock !== undefined && typeof config.clock !== "function") {
      throw new EmitterConfigError("Correlator clock must be a function");
    }

    this.maxEntries = maxEntries;
    this.ttlMs = ttlMs;
    this.maxEventsPerKey = maxEventsPerKey;
    this.now = config?.clock ?? (() => performance.now());
  }

  private drainBucketUnmatched(bucket: CorrelationBucket, out: CorrelatedMutationEvent[]): number {
    const baselines = [...bucket.baselines].sort(compareStoredMutations);
    const candidates = [...bucket.candidates].sort(compareStoredMutations);
    const pairedLen = Math.min(baselines.length, candidates.length);
    let drained = 0;

    // Deterministically pair leftover two-sided rows (guaranteed different rowFingerprints
    // because exact matches are paired immediately on arrival) as verified mismatches.
    for (let i = 0; i < pairedLen; i += 1) {
      const baseline = baselines[i];
      const candidate = candidates[i];
      if (baseline === undefined || candidate === undefined) {
        continue;
      }
      const lagMs = clampLagMs(candidate.occurredMs - baseline.occurredMs);
      this.correlatedDrift += 1;
      out.push(toCorrelatedEvent(baseline, 0, false, "mismatch"));
      out.push(toCorrelatedEvent(candidate, lagMs, true, "mismatch"));
      drained += 2;
    }

    for (let i = pairedLen; i < baselines.length; i += 1) {
      const item = baselines[i];
      if (item === undefined) {
        continue;
      }
      this.flushedUnmatched += 1;
      this.correlatedDrift += 1;
      out.push(toCorrelatedEvent(item, 0, true, "unmatched", bucket.createdAtMs));
      drained += 1;
    }

    for (let i = pairedLen; i < candidates.length; i += 1) {
      const item = candidates[i];
      if (item === undefined) {
        continue;
      }
      this.flushedUnmatched += 1;
      this.correlatedDrift += 1;
      out.push(toCorrelatedEvent(item, 0, true, "unmatched", bucket.createdAtMs));
      drained += 1;
    }

    bucket.baselines.length = 0;
    bucket.candidates.length = 0;
    return drained;
  }

  private evictOldestSentinel(): boolean {
    const oldest = this.sentinelKeys.values().next();
    if (oldest.done) {
      return false;
    }
    const key = oldest.value;
    this.sentinelKeys.delete(key);
    this.buckets.delete(key);
    return true;
  }

  private evictForCapacity(out: CorrelatedMutationEvent[]): void {
    while (this.buckets.size >= this.maxEntries) {
      // Prefer evicting completed empty sentinel buckets before pending unmatched ones (O(1)).
      if (this.evictOldestSentinel()) {
        continue;
      }
      const oldest = this.buckets.entries().next();
      if (oldest.done) {
        break;
      }
      const [key, bucket] = oldest.value;
      this.buckets.delete(key);
      this.sentinelKeys.delete(key);
      this.evictedCapacity += 1;
      this.drainBucketUnmatched(bucket, out);
    }
  }

  /**
   * Ingest a single validated DB mutation record and emit any newly correlated,
   * overflow-duplicate, or evicted unmatched mutation events.
   */
  public ingest(record: RawMutationRecord): CorrelatorIngestResult {
    const validated = validateMutationRecord(record);
    if (validated === null) {
      this.rejectedInvalid += 1;
      return { accepted: false, emitted: [] };
    }

    const nowMs = this.now();
    const emitted = this.flushExpired(nowMs);
    const key = buildBucketKey(validated);
    let bucket = this.buckets.get(key);

    if (bucket === undefined) {
      this.evictForCapacity(emitted);
      bucket = {
        baselines: [],
        candidates: [],
        pairedCount: 0,
        createdAtMs: nowMs,
      };
      this.buckets.set(key, bucket);
    }

    const sameSide = validated.runtimeSide === "baseline" ? bucket.baselines : bucket.candidates;
    const oppositeSide =
      validated.runtimeSide === "baseline" ? bucket.candidates : bucket.baselines;

    // Duplicate/extra row arriving strictly after a 1-to-1 pair already completed
    // within TTL: flag immediately as drift without overwriting earlier state.
    if (bucket.pairedCount > 0 && oppositeSide.length === 0) {
      this.overflowDuplicates += 1;
      this.correlatedDrift += 1;
      emitted.push(toCorrelatedEvent(validated, 0, true, "overflow_duplicate"));
      return { accepted: true, emitted };
    }

    // Order-independent exact rowFingerprint multiset matching: search oppositeSide
    // for an identical fingerprint instead of FIFO arrival-order shifting.
    if (oppositeSide.length > 0) {
      const matchIndex = oppositeSide.findIndex(
        (item) => item.rowFingerprint === validated.rowFingerprint,
      );
      if (matchIndex !== -1) {
        const [peer] = oppositeSide.splice(matchIndex, 1);
        if (peer !== undefined) {
          const baseline = validated.runtimeSide === "baseline" ? validated : peer;
          const candidate = validated.runtimeSide === "candidate" ? validated : peer;
          const lagMs = clampLagMs(candidate.occurredMs - baseline.occurredMs);
          bucket.pairedCount += 1;
          this.correlatedMatched += 1;

          emitted.push(toCorrelatedEvent(baseline, 0, false, "matched"));
          emitted.push(toCorrelatedEvent(candidate, lagMs, false, "matched"));
          if (bucket.baselines.length === 0 && bucket.candidates.length === 0) {
            this.sentinelKeys.add(key);
          }
          return { accepted: true, emitted };
        }
      }
    }

    // No exact fingerprint match yet. Buffer without overwriting existing entries
    // so reordered peers arriving within TTL can still match cleanly.
    if (sameSide.length >= this.maxEventsPerKey) {
      this.overflowDuplicates += 1;
      this.correlatedDrift += 1;
      emitted.push(toCorrelatedEvent(validated, 0, true, "overflow_duplicate"));
      return { accepted: true, emitted };
    }

    this.sentinelKeys.delete(key);
    sameSide.push(validated);
    return { accepted: true, emitted };
  }

  /**
   * Expire buckets whose age >= `ttlMs` and emit every unmatched event with
   * `driftAgainstBaseline: true`.
   */
  public flushExpired(nowMs?: number): CorrelatedMutationEvent[] {
    const currentMs = nowMs ?? this.now();
    const emitted: CorrelatedMutationEvent[] = [];

    for (const [key, bucket] of this.buckets) {
      if (currentMs - bucket.createdAtMs >= this.ttlMs) {
        this.buckets.delete(key);
        this.sentinelKeys.delete(key);
        const drained = this.drainBucketUnmatched(bucket, emitted);
        if (drained > 0) {
          this.evictedExpired += 1;
        }
      } else {
        // Insertion order matches monotonic creation order.
        break;
      }
    }

    return emitted;
  }

  /**
   * Flush all pending buckets regardless of TTL and emit every unmatched event
   * with `driftAgainstBaseline: true`.
   */
  public flushAll(): CorrelatedMutationEvent[] {
    const emitted: CorrelatedMutationEvent[] = [];
    for (const [, bucket] of this.buckets) {
      this.drainBucketUnmatched(bucket, emitted);
    }
    this.buckets.clear();
    this.sentinelKeys.clear();
    return emitted;
  }

  public snapshot(): CorrelatorSnapshot {
    let pendingKeys = 0;
    let pendingEvents = 0;
    for (const bucket of this.buckets.values()) {
      const count = bucket.baselines.length + bucket.candidates.length;
      if (count > 0) {
        pendingKeys += 1;
        pendingEvents += count;
      }
    }
    return {
      pendingKeys,
      pendingEvents,
      correlatedMatched: this.correlatedMatched,
      correlatedDrift: this.correlatedDrift,
      flushedUnmatched: this.flushedUnmatched,
      rejectedInvalid: this.rejectedInvalid,
      evictedExpired: this.evictedExpired,
      evictedCapacity: this.evictedCapacity,
      overflowDuplicates: this.overflowDuplicates,
    };
  }
}
