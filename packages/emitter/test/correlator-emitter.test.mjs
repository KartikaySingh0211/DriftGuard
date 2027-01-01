import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { MAX_INT4, ROW_FINGERPRINT_PATTERN } from "@driftguard/contracts";
import { BoundedMutationEmitter, DbMutationCorrelator, EmitterConfigError } from "../dist/index.js";

const MIG_A = "5b7c8b8e-4c6e-4d5e-9d1a-1234567890ab";
const MIG_B = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const FP_A = "sha256:037bf39a0add00dc5a17793c84c064eaac26e0ff4c10ef989722c86f6a02c37a";
const FP_B = "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const FP_C = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

function makeRecord(overrides = {}) {
  return {
    migrationId: MIG_A,
    traceKey: "dg-trace-key-000001",
    runtimeSide: "baseline",
    tableName: "public.orders",
    operation: "INSERT",
    rowFingerprint: FP_A,
    occurredAt: "2026-12-31T10:00:00.000Z",
    ...overrides,
  };
}

function makeEvent(overrides = {}) {
  return {
    ...makeRecord(),
    lagMs: 12,
    driftAgainstBaseline: false,
    ...overrides,
  };
}

describe("DbMutationCorrelator", () => {
  it("matches out-of-order candidate-before-baseline with clamped lagMs", () => {
    const correlator = new DbMutationCorrelator({ ttlMs: 5_000, clock: () => 100 });

    const r1 = correlator.ingest(
      makeRecord({
        runtimeSide: "candidate",
        occurredAt: "2026-12-31T10:00:00.125Z",
      }),
    );
    assert.equal(r1.accepted, true);
    assert.equal(r1.emitted.length, 0);
    assert.equal(correlator.snapshot().pendingEvents, 1);

    const r2 = correlator.ingest(
      makeRecord({
        runtimeSide: "baseline",
        occurredAt: "2026-12-31T10:00:00.000Z",
      }),
    );
    assert.equal(r2.accepted, true);
    assert.equal(r2.emitted.length, 2);

    const baseEvt = r2.emitted.find((e) => e.runtimeSide === "baseline");
    const candEvt = r2.emitted.find((e) => e.runtimeSide === "candidate");
    assert.equal(baseEvt.driftAgainstBaseline, false);
    assert.equal(baseEvt.lagMs, 0);
    assert.equal(candEvt.driftAgainstBaseline, false);
    assert.equal(candEvt.lagMs, 125);
    assert.equal(candEvt.lagMs <= MAX_INT4, true);

    // Negative skew clamps to 0; huge skew clamps to MAX_INT4
    const skew1 = correlator.ingest(
      makeRecord({
        traceKey: "dg-trace-key-neg-skew",
        runtimeSide: "baseline",
        occurredAt: "2026-12-31T10:00:05.000Z",
      }),
    );
    assert.equal(skew1.emitted.length, 0);
    const skew2 = correlator.ingest(
      makeRecord({
        traceKey: "dg-trace-key-neg-skew",
        runtimeSide: "candidate",
        occurredAt: "2026-12-31T10:00:00.000Z",
      }),
    );
    assert.equal(skew2.emitted.find((e) => e.runtimeSide === "candidate").lagMs, 0);

    correlator.ingest(
      makeRecord({
        traceKey: "dg-trace-key-big-skew",
        runtimeSide: "baseline",
        occurredAt: "2020-01-01T00:00:00.000Z",
      }),
    );
    const bigSkew = correlator.ingest(
      makeRecord({
        traceKey: "dg-trace-key-big-skew",
        runtimeSide: "candidate",
        occurredAt: "2026-12-31T00:00:00.000Z",
      }),
    );
    assert.equal(bigSkew.emitted.find((e) => e.runtimeSide === "candidate").lagMs, MAX_INT4);
  });

  it("never cross-correlates the same traceKey across different migrationIds", () => {
    const correlator = new DbMutationCorrelator({ ttlMs: 5_000, clock: () => 0 });

    const r1 = correlator.ingest(makeRecord({ migrationId: MIG_A, runtimeSide: "baseline" }));
    const r2 = correlator.ingest(makeRecord({ migrationId: MIG_B, runtimeSide: "candidate" }));
    assert.equal(r1.emitted.length, 0);
    assert.equal(r2.emitted.length, 0);
    assert.equal(correlator.snapshot().pendingKeys, 2);

    const flushed = correlator.flushAll();
    assert.equal(flushed.length, 2);
    for (const evt of flushed) {
      assert.equal(evt.driftAgainstBaseline, true);
    }
  });

  it("never overwrites baseline on late duplicate candidate INSERT within TTL and flags drift", () => {
    let now = 0;
    const correlator = new DbMutationCorrelator({ ttlMs: 10_000, clock: () => now });

    correlator.ingest(makeRecord({ runtimeSide: "baseline", rowFingerprint: FP_A }));
    const paired = correlator.ingest(
      makeRecord({ runtimeSide: "candidate", rowFingerprint: FP_A }),
    );
    assert.equal(paired.emitted.length, 2);
    assert.equal(
      paired.emitted.every((e) => e.driftAgainstBaseline === false),
      true,
    );

    // Late duplicate candidate INSERT arrives within TTL
    now = 2_000;
    const dup = correlator.ingest(makeRecord({ runtimeSide: "candidate", rowFingerprint: FP_B }));
    assert.equal(dup.accepted, true);
    assert.equal(dup.emitted.length, 1);
    assert.equal(dup.emitted[0].runtimeSide, "candidate");
    assert.equal(dup.emitted[0].rowFingerprint, FP_B);
    assert.equal(dup.emitted[0].driftAgainstBaseline, true);
    assert.equal(correlator.snapshot().overflowDuplicates, 1);
    assert.equal(correlator.snapshot().correlatedDrift, 1);
  });

  it("flags drift on fingerprint mismatch, operation mismatch, table mismatch, and missing counterparts", () => {
    let now = 0;
    const correlator = new DbMutationCorrelator({
      maxEntries: 2,
      ttlMs: 1_000,
      clock: () => now,
    });

    // Fingerprint mismatch (buffered until flush/eviction so reordered peers can match)
    correlator.ingest(
      makeRecord({
        traceKey: "dg-trace-fp-mismatch",
        runtimeSide: "baseline",
        rowFingerprint: FP_A,
      }),
    );
    const fpMismatchPending = correlator.ingest(
      makeRecord({
        traceKey: "dg-trace-fp-mismatch",
        runtimeSide: "candidate",
        rowFingerprint: FP_B,
      }),
    );
    assert.equal(fpMismatchPending.emitted.length, 0);

    // Operation mismatch (fills capacity = 2)
    correlator.ingest(
      makeRecord({
        traceKey: "dg-trace-op-mismatch",
        runtimeSide: "baseline",
        operation: "INSERT",
      }),
    );

    // Third key triggers capacity eviction of oldest pending bucket (fp-mismatch)
    const capRes = correlator.ingest(
      makeRecord({
        traceKey: "dg-trace-op-mismatch",
        runtimeSide: "candidate",
        operation: "UPDATE",
      }),
    );
    assert.equal(capRes.emitted.length, 2);
    const evictedBase = capRes.emitted.find((e) => e.runtimeSide === "baseline");
    const evictedCand = capRes.emitted.find((e) => e.runtimeSide === "candidate");
    assert.equal(evictedBase.driftAgainstBaseline, false);
    assert.equal(evictedBase.correlationStatus, "mismatch");
    assert.equal(evictedCand.driftAgainstBaseline, true);
    assert.equal(evictedCand.correlationStatus, "mismatch");
    assert.equal(correlator.snapshot().evictedCapacity, 1);

    // Table mismatch triggers another capacity eviction
    correlator.ingest(
      makeRecord({
        traceKey: "dg-trace-tbl-mismatch",
        runtimeSide: "baseline",
        tableName: "public.a",
      }),
    );
    const tblCapRes = correlator.ingest(
      makeRecord({
        traceKey: "dg-trace-tbl-mismatch",
        runtimeSide: "candidate",
        tableName: "public.b",
      }),
    );
    assert.equal(tblCapRes.emitted.length >= 1, true);
    assert.equal(
      tblCapRes.emitted.every((e) => e.driftAgainstBaseline === true),
      true,
    );
    assert.equal(
      tblCapRes.emitted.every((e) => e.correlationStatus === "unmatched"),
      true,
    );

    // flushExpired emits remaining unmatched entries as drift
    now = 1_000;
    const expired = correlator.flushExpired();
    assert.equal(expired.length >= 1, true);
    assert.equal(
      expired.every((e) => e.driftAgainstBaseline === true),
      true,
    );
    assert.equal(
      expired.every((e) => e.correlationStatus === "unmatched"),
      true,
    );
    assert.equal(correlator.snapshot().pendingEvents, 0);
  });

  it("matches reordered inserts [fpA, fpB] vs [fpB, fpA] with zero false drift", () => {
    const correlator = new DbMutationCorrelator({ ttlMs: 5_000, clock: () => 0 });
    const traceKey = "dg-trace-reordered-001";

    assert.equal(
      correlator.ingest(makeRecord({ traceKey, runtimeSide: "baseline", rowFingerprint: FP_A }))
        .emitted.length,
      0,
    );
    assert.equal(
      correlator.ingest(makeRecord({ traceKey, runtimeSide: "baseline", rowFingerprint: FP_B }))
        .emitted.length,
      0,
    );

    const m1 = correlator.ingest(
      makeRecord({ traceKey, runtimeSide: "candidate", rowFingerprint: FP_B }),
    );
    assert.equal(m1.emitted.length, 2);
    assert.equal(
      m1.emitted.every((e) => e.rowFingerprint === FP_B && e.driftAgainstBaseline === false),
      true,
    );
    assert.equal(
      m1.emitted.every((e) => e.correlationStatus === "matched"),
      true,
    );

    const m2 = correlator.ingest(
      makeRecord({ traceKey, runtimeSide: "candidate", rowFingerprint: FP_A }),
    );
    assert.equal(m2.emitted.length, 2);
    assert.equal(
      m2.emitted.every((e) => e.rowFingerprint === FP_A && e.driftAgainstBaseline === false),
      true,
    );
    assert.equal(
      m2.emitted.every((e) => e.correlationStatus === "matched"),
      true,
    );

    assert.deepEqual(correlator.flushAll(), []);
    const snap = correlator.snapshot();
    assert.equal(snap.correlatedMatched, 2);
    assert.equal(snap.correlatedDrift, 0);
    assert.equal(snap.overflowDuplicates, 0);
  });

  it("matches interleaved duplicate multisets [fpA, fpA, fpB] vs [fpB, fpA, fpA] with zero false drift", () => {
    const correlator = new DbMutationCorrelator({ ttlMs: 5_000, clock: () => 0 });
    const traceKey = "dg-trace-multiset-001";

    correlator.ingest(makeRecord({ traceKey, runtimeSide: "baseline", rowFingerprint: FP_A }));
    const m1 = correlator.ingest(
      makeRecord({ traceKey, runtimeSide: "candidate", rowFingerprint: FP_B }),
    );
    assert.equal(m1.emitted.length, 0);

    correlator.ingest(makeRecord({ traceKey, runtimeSide: "baseline", rowFingerprint: FP_A }));
    const m2 = correlator.ingest(
      makeRecord({ traceKey, runtimeSide: "candidate", rowFingerprint: FP_A }),
    );
    assert.equal(m2.emitted.length, 2);
    assert.equal(
      m2.emitted.every((e) => e.rowFingerprint === FP_A && e.driftAgainstBaseline === false),
      true,
    );

    const m3 = correlator.ingest(
      makeRecord({ traceKey, runtimeSide: "baseline", rowFingerprint: FP_B }),
    );
    assert.equal(m3.emitted.length, 2);
    assert.equal(
      m3.emitted.every((e) => e.rowFingerprint === FP_B && e.driftAgainstBaseline === false),
      true,
    );

    const m4 = correlator.ingest(
      makeRecord({ traceKey, runtimeSide: "candidate", rowFingerprint: FP_A }),
    );
    assert.equal(m4.emitted.length, 2);
    assert.equal(
      m4.emitted.every((e) => e.rowFingerprint === FP_A && e.driftAgainstBaseline === false),
      true,
    );

    assert.deepEqual(correlator.flushAll(), []);
    const snap = correlator.snapshot();
    assert.equal(snap.correlatedMatched, 3);
    assert.equal(snap.correlatedDrift, 0);
  });

  it("matches shared fpA with zero drift and emits fpB/fpC mismatch cleanly on flush", () => {
    let now = 0;
    const correlator = new DbMutationCorrelator({ ttlMs: 1_000, clock: () => now });
    const traceKey = "dg-trace-partial-mismatch-001";

    correlator.ingest(makeRecord({ traceKey, runtimeSide: "baseline", rowFingerprint: FP_A }));
    correlator.ingest(makeRecord({ traceKey, runtimeSide: "baseline", rowFingerprint: FP_B }));

    const matchedRes = correlator.ingest(
      makeRecord({ traceKey, runtimeSide: "candidate", rowFingerprint: FP_A }),
    );
    assert.equal(matchedRes.emitted.length, 2);
    assert.equal(
      matchedRes.emitted.every(
        (e) => e.rowFingerprint === FP_A && e.driftAgainstBaseline === false,
      ),
      true,
    );

    const bufferedMismatch = correlator.ingest(
      makeRecord({ traceKey, runtimeSide: "candidate", rowFingerprint: FP_C }),
    );
    assert.equal(bufferedMismatch.emitted.length, 0);

    now = 1_000;
    const flushed = correlator.flushExpired();
    assert.equal(flushed.length, 2);
    const baseMismatch = flushed.find((e) => e.runtimeSide === "baseline");
    const candMismatch = flushed.find((e) => e.runtimeSide === "candidate");
    assert.equal(baseMismatch.rowFingerprint, FP_B);
    assert.equal(baseMismatch.driftAgainstBaseline, false);
    assert.equal(baseMismatch.correlationStatus, "mismatch");
    assert.equal(candMismatch.rowFingerprint, FP_C);
    assert.equal(candMismatch.driftAgainstBaseline, true);
    assert.equal(candMismatch.correlationStatus, "mismatch");

    const snap = correlator.snapshot();
    assert.equal(snap.correlatedMatched, 1);
    assert.equal(snap.correlatedDrift, 1);
    assert.equal(snap.flushedUnmatched, 0);
  });

  it("emits drift on flushAll for any pending unmatched event and rejects invalid records", () => {
    const correlator = new DbMutationCorrelator({ ttlMs: 10_000, clock: () => 0 });
    assert.deepEqual(correlator.ingest({ bad: true }), { accepted: false, emitted: [] });
    assert.equal(correlator.snapshot().rejectedInvalid, 1);

    correlator.ingest(makeRecord({ runtimeSide: "baseline" }));
    const flushed = correlator.flushAll();
    assert.equal(flushed.length, 1);
    assert.equal(flushed[0].driftAgainstBaseline, true);
    assert.equal(correlator.snapshot().flushedUnmatched, 1);
  });

  it("throws EmitterConfigError for invalid correlator config", () => {
    assert.throws(() => new DbMutationCorrelator({ maxEntries: 0 }), EmitterConfigError);
    assert.throws(() => new DbMutationCorrelator({ ttlMs: 0 }), EmitterConfigError);
    assert.throws(() => new DbMutationCorrelator({ maxEventsPerKey: 0 }), EmitterConfigError);
    assert.throws(() => new DbMutationCorrelator({ clock: "nope" }), EmitterConfigError);
  });

  it("rejects impossible ISO calendar dates such as 2026-02-31T00:00:00Z", () => {
    const correlator = new DbMutationCorrelator({ ttlMs: 5_000, clock: () => 0 });
    const res = correlator.ingest(makeRecord({ occurredAt: "2026-02-31T00:00:00Z" }));
    assert.deepEqual(res, { accepted: false, emitted: [] });
    assert.equal(correlator.snapshot().rejectedInvalid, 1);
  });

  it("evicts completed sentinel buckets in O(1) amortized time under sustained throughput", () => {
    let now = 0;
    const maxEntries = 200;
    const totalPairs = 5_000;
    const correlator = new DbMutationCorrelator({
      maxEntries,
      ttlMs: 60_000,
      clock: () => now,
    });

    const t0 = performance.now();
    for (let i = 0; i < totalPairs; i += 1) {
      const traceKey = `dg-sentinel-perf-${String(i).padStart(6, "0")}`;
      correlator.ingest(makeRecord({ traceKey, runtimeSide: "baseline" }));
      correlator.ingest(makeRecord({ traceKey, runtimeSide: "candidate" }));
      now += 1;
    }
    const elapsedMs = performance.now() - t0;

    const snap = correlator.snapshot();
    assert.equal(snap.correlatedMatched, totalPairs);
    assert.equal(snap.correlatedDrift, 0);
    assert.equal(snap.evictedCapacity, 0); // Sentinels evicted cleanly before pending buckets
    assert.equal(snap.pendingEvents, 0);
    assert.equal(
      elapsedMs < 2000,
      true,
      `Sentinel eviction took too long: ${elapsedMs.toFixed(1)}ms`,
    );
  });
});

describe("BoundedMutationEmitter", () => {
  it("projects allowlisted metadata ONLY and strips any extra raw row properties", () => {
    const seen = [];
    const emitter = new BoundedMutationEmitter({
      onMutation: (event) => {
        seen.push(event);
      },
    });

    const inputWithPii = {
      ...makeEvent(),
      email: "victim@example.org",
      rawRow: { ssn: "123-45-6789" },
      extraSecret: "TOP_SECRET_VALUE",
    };
    assert.equal(emitter.emit(inputWithPii), true);
    assert.equal(seen.length, 1);

    const out = seen[0];
    assert.equal(Object.isFrozen(out), true);
    assert.deepEqual(Object.keys(out).sort(), [
      "driftAgainstBaseline",
      "lagMs",
      "migrationId",
      "occurredAt",
      "operation",
      "rowFingerprint",
      "runtimeSide",
      "tableName",
      "traceKey",
    ]);
    const serialized = JSON.stringify(out);
    assert.equal(serialized.includes("victim@example.org"), false);
    assert.equal(serialized.includes("123-45-6789"), false);
    assert.equal(serialized.includes("TOP_SECRET_VALUE"), false);
    assert.match(out.rowFingerprint, ROW_FINGERPRINT_PATTERN);
  });

  it("validates contract regexes and enums and rejects invalid events", () => {
    const emitter = new BoundedMutationEmitter();
    const invalidEvents = [
      null,
      makeEvent({ migrationId: "not-a-uuid" }),
      makeEvent({ traceKey: "short" }),
      makeEvent({ runtimeSide: "admin" }),
      makeEvent({ tableName: "bad-table!" }),
      makeEvent({ operation: "TRUNCATE" }),
      makeEvent({ rowFingerprint: "md5:abc" }),
      makeEvent({ lagMs: -1 }),
      makeEvent({ lagMs: 1.5 }),
      makeEvent({ lagMs: MAX_INT4 + 1 }),
      makeEvent({ driftAgainstBaseline: "true" }),
      makeEvent({ occurredAt: "not-a-date" }),
      makeEvent({ occurredAt: "2026-02-31T00:00:00Z" }),
    ];
    for (const bad of invalidEvents) {
      assert.equal(emitter.emit(bad), false);
    }
    assert.equal(emitter.snapshot().rejectedInvalid, invalidEvents.length);
  });

  it("enforces maxItems and maxBytes with drop_newest and tracks async out-of-order completion", async () => {
    const resolvers = [];
    const emitter = new BoundedMutationEmitter({
      maxItems: 2,
      maxBytes: 1024,
      onMutation: () =>
        new Promise((resolve) => {
          resolvers.push(resolve);
        }),
    });

    assert.equal(emitter.emit(makeEvent({ traceKey: "dg-async-key-0001" })), true);
    assert.equal(emitter.emit(makeEvent({ traceKey: "dg-async-key-0002" })), true);
    // 3rd exceeds maxItems=2 -> drop_newest
    assert.equal(emitter.emit(makeEvent({ traceKey: "dg-async-key-0003" })), false);

    assert.equal(emitter.snapshot().inFlightAsync, 2);
    assert.equal(emitter.snapshot().dropped, 1);

    // Complete out-of-order: second first, then first
    resolvers[1]();
    await Promise.resolve();
    await Promise.resolve();
    assert.equal(emitter.snapshot().inFlightAsync, 1);
    assert.equal(emitter.snapshot().emitted, 1);

    // Slot freed -> new emit accepted
    assert.equal(emitter.emit(makeEvent({ traceKey: "dg-async-key-0004" })), true);
    assert.equal(emitter.snapshot().inFlightAsync, 2);

    resolvers[0]();
    resolvers[2]();
    await new Promise((resolve) => setTimeout(resolve, 10));
    assert.equal(emitter.snapshot().inFlightAsync, 0);
    assert.equal(emitter.snapshot().currentBytes, 0);
    assert.equal(emitter.snapshot().emitted, 3);

    // Test maxBytes enforcement (single event serialized is ~260-300 bytes)
    const byteEmitter = new BoundedMutationEmitter({
      maxItems: 10,
      maxBytes: 400,
      onMutation: () => new Promise(() => {}),
    });
    assert.equal(byteEmitter.emit(makeEvent({ traceKey: "dg-bytes-key-0001" })), true);
    assert.equal(byteEmitter.emit(makeEvent({ traceKey: "dg-bytes-key-0002" })), false);
    assert.equal(byteEmitter.snapshot().dropped, 1);
  });

  it("handles throwing callbacks and rejected promises safely and stops after close()", async () => {
    const syncThrowEmitter = new BoundedMutationEmitter({
      onMutation: () => {
        throw new Error("sync boom");
      },
    });
    assert.equal(syncThrowEmitter.emit(makeEvent()), true);
    assert.equal(syncThrowEmitter.snapshot().emitErrors, 1);

    const asyncRejectEmitter = new BoundedMutationEmitter({
      onMutation: async () => {
        throw new Error("async boom");
      },
    });
    assert.equal(asyncRejectEmitter.emit(makeEvent()), true);
    await new Promise((resolve) => setTimeout(resolve, 10));
    assert.equal(asyncRejectEmitter.snapshot().emitErrors, 1);
    assert.equal(asyncRejectEmitter.snapshot().inFlightAsync, 0);

    await asyncRejectEmitter.close();
    assert.equal(asyncRejectEmitter.emit(makeEvent()), false);
    assert.equal(asyncRejectEmitter.snapshot().dropped, 1);
    assert.equal(asyncRejectEmitter.snapshot().closed, true);

    assert.throws(() => new BoundedMutationEmitter({ maxItems: 0 }), EmitterConfigError);
    assert.throws(() => new BoundedMutationEmitter({ maxBytes: 100 }), EmitterConfigError);
    assert.throws(() => new BoundedMutationEmitter({ onMutation: "nope" }), EmitterConfigError);
  });
});
