import assert from "node:assert/strict";
import http from "node:http";
import { afterEach, describe, it } from "node:test";
import {
  AUTH_HEADERS,
  REDACTION_VERSION,
  validateIngestionBatch,
  verifyHmacHeaders,
} from "@driftguard/contracts";
import {
  BoundedTraceSink,
  ShadowQueue,
  generateTraceKey,
  validateUpstreamUrl,
} from "../dist/index.js";

const VALID_UUID = "5b7c8b8e-4c6e-4d5e-9d1a-1234567890ab";
const VALID_SECRET = "synthetic-hmac-secret-for-tests-987654321";
const VALID_KEY_ID = "proxy-key-1";

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function makeTraceEvent(overrides = {}) {
  return {
    traceKey: generateTraceKey(),
    routePattern: "/v1/orders",
    httpMethod: "GET",
    mode: "shadow",
    sideEffectMode: "isolated",
    capturedAt: new Date().toISOString(),
    baseline: { status: 200, latencyMs: 12.5, body: { ok: true }, bodyTruncated: false },
    candidate: { status: 200, latencyMs: 18.2, body: { ok: true }, bodyTruncated: false },
    capturedHeaders: { "content-type": "application/json" },
    redactionApplied: true,
    redactionVersion: REDACTION_VERSION,
    redactedFieldCount: 0,
    ...overrides,
  };
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(predicate, timeoutMs = 2000, stepMs = 15) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await sleep(stepMs);
  }
  assert.fail(`Timed out after ${timeoutMs}ms waiting for condition`);
}

describe("ShadowQueue", () => {
  it("enforces maxInFlight and maxItems with drop_newest and exact counters", async () => {
    const queue = new ShadowQueue({
      maxItems: 2,
      maxBytes: 1024,
      maxInFlight: 1,
      maxQueueWaitMs: 5000,
      dropPolicy: "drop_newest",
    });

    const d1 = deferred();
    const d2 = deferred();
    const d3 = deferred();
    const drops = [];
    const started = [];

    const r1 = queue.enqueue({
      byteSize: 100,
      run: async () => {
        started.push(1);
        await d1.promise;
        return "completed";
      },
    });
    const r2 = queue.enqueue({
      byteSize: 100,
      run: async () => {
        started.push(2);
        await d2.promise;
        return "completed";
      },
    });
    const r3 = queue.enqueue({
      byteSize: 100,
      run: async () => {
        started.push(3);
        await d3.promise;
        return "completed";
      },
    });
    const r4 = queue.enqueue({
      byteSize: 100,
      onDrop: (code) => drops.push(code),
      run: async () => {
        started.push(4);
        return "completed";
      },
    });

    assert.equal(r1.accepted, true);
    assert.equal(r2.accepted, true);
    assert.equal(r3.accepted, true);
    assert.equal(r4.accepted, false);
    assert.equal(r4.faultCode, "QUEUE_FULL");
    assert.deepEqual(drops, ["QUEUE_FULL"]);
    assert.deepEqual(started, [1]);

    let snap = queue.snapshot();
    assert.equal(snap.enqueued, 3);
    assert.equal(snap.started, 1);
    assert.equal(snap.inFlight, 1);
    assert.equal(snap.currentDepth, 2);
    assert.equal(snap.currentBytes, 200);
    assert.equal(snap.droppedNewest, 1);
    assert.equal(snap.droppedOldest, 0);

    d1.resolve();
    await waitFor(() => queue.snapshot().started === 2);
    d2.resolve();
    await waitFor(() => queue.snapshot().started === 3);
    d3.resolve();
    await waitFor(() => queue.snapshot().completed === 3);

    snap = queue.snapshot();
    assert.equal(snap.completed, 3);
    assert.equal(snap.inFlight, 0);
    assert.equal(snap.currentDepth, 0);
    assert.equal(snap.currentBytes, 0);
    assert.deepEqual(started, [1, 2, 3]);
  });

  it("enforces maxBytes limit independently of maxItems and rejects single oversized items", async () => {
    const queue = new ShadowQueue({
      maxItems: 10,
      maxBytes: 250,
      maxInFlight: 1,
      maxQueueWaitMs: 5000,
      dropPolicy: "drop_newest",
    });

    const blocker = deferred();
    queue.enqueue({
      byteSize: 50,
      run: async () => {
        await blocker.promise;
        return "completed";
      },
    });

    // Oversized item (> maxBytes) skipped immediately
    const overDrops = [];
    const oversized = queue.enqueue({
      byteSize: 251,
      onDrop: (c) => overDrops.push(c),
      run: async () => "completed",
    });
    assert.equal(oversized.accepted, false);
    assert.equal(oversized.faultCode, "OVERSIZED");
    assert.deepEqual(overDrops, ["OVERSIZED"]);

    // Fill queue to 200 bytes
    assert.equal(queue.enqueue({ byteSize: 100, run: async () => "completed" }).accepted, true);
    assert.equal(queue.enqueue({ byteSize: 100, run: async () => "completed" }).accepted, true);

    // Next 60-byte item exceeds maxBytes=250 even though currentDepth=2 < maxItems=10
    const fullDrops = [];
    const rejectedByBytes = queue.enqueue({
      byteSize: 60,
      onDrop: (c) => fullDrops.push(c),
      run: async () => "completed",
    });
    assert.equal(rejectedByBytes.accepted, false);
    assert.equal(rejectedByBytes.faultCode, "QUEUE_FULL");
    assert.deepEqual(fullDrops, ["QUEUE_FULL"]);

    let snap = queue.snapshot();
    assert.equal(snap.skippedOversized, 1);
    assert.equal(snap.droppedNewest, 1);
    assert.equal(snap.currentDepth, 2);
    assert.equal(snap.currentBytes, 200);

    blocker.resolve();
    await waitFor(() => queue.snapshot().completed === 3);
    assert.equal(queue.snapshot().currentBytes, 0);
  });

  it("supports drop_oldest eviction under both item and byte pressure", async () => {
    const queue = new ShadowQueue({
      maxItems: 2,
      maxBytes: 180,
      maxInFlight: 1,
      maxQueueWaitMs: 5000,
      dropPolicy: "drop_oldest",
    });

    const blocker = deferred();
    const order = [];
    const dropped = [];

    queue.enqueue({
      byteSize: 10,
      run: async () => {
        order.push("blocker");
        await blocker.promise;
        return "completed";
      },
    });
    queue.enqueue({
      byteSize: 80,
      onDrop: (c) => dropped.push({ id: "a", code: c }),
      run: async () => {
        order.push("a");
        return "completed";
      },
    });
    queue.enqueue({
      byteSize: 80,
      onDrop: (c) => dropped.push({ id: "b", code: c }),
      run: async () => {
        order.push("b");
        return "completed";
      },
    });
    // Evicts "a" due to maxItems=2 and maxBytes=180
    const rc = queue.enqueue({
      byteSize: 120,
      onDrop: (c) => dropped.push({ id: "c", code: c }),
      run: async () => {
        order.push("c");
        return "completed";
      },
    });
    // 80 + 120 = 200 > 180, so "b" is also evicted!
    assert.equal(rc.accepted, true);
    assert.deepEqual(dropped, [
      { id: "a", code: "QUEUE_FULL" },
      { id: "b", code: "QUEUE_FULL" },
    ]);

    const snapBefore = queue.snapshot();
    assert.equal(snapBefore.droppedOldest, 2);
    assert.equal(snapBefore.currentDepth, 1);
    assert.equal(snapBefore.currentBytes, 120);

    blocker.resolve();
    await waitFor(() => queue.snapshot().completed === 2);
    assert.deepEqual(order, ["blocker", "c"]);
    assert.equal(queue.snapshot().currentBytes, 0);
  });

  it("sheds stale queued items exceeding maxQueueWaitMs without executing them", async () => {
    const queue = new ShadowQueue({
      maxItems: 5,
      maxBytes: 1024,
      maxInFlight: 1,
      maxQueueWaitMs: 30,
      dropPolicy: "drop_newest",
    });

    const blocker = deferred();
    const staleDrops = [];
    let staleRan = false;

    queue.enqueue({
      byteSize: 10,
      run: async () => {
        await blocker.promise;
        return "completed";
      },
    });
    queue.enqueue({
      byteSize: 20,
      onDrop: (c) => staleDrops.push(c),
      run: async () => {
        staleRan = true;
        return "completed";
      },
    });

    await sleep(60);
    blocker.resolve();
    await waitFor(() => queue.snapshot().droppedStale === 1);

    assert.equal(staleRan, false);
    assert.deepEqual(staleDrops, ["QUEUE_STALE"]);
    const snap = queue.snapshot();
    assert.equal(snap.completed, 1);
    assert.equal(snap.droppedStale, 1);
    assert.equal(snap.currentDepth, 0);
    assert.equal(snap.currentBytes, 0);
  });

  it("performs zero automatic retries on failed/timed_out/throwing tasks and tracks exact counters", async () => {
    const queue = new ShadowQueue({
      maxItems: 10,
      maxBytes: 1024,
      maxInFlight: 4,
      maxQueueWaitMs: 5000,
      dropPolicy: "drop_newest",
    });

    let failAttempts = 0;
    let throwAttempts = 0;
    let rejectAttempts = 0;
    let timeoutAttempts = 0;

    queue.enqueue({
      byteSize: 10,
      run: async () => {
        failAttempts += 1;
        return "failed";
      },
    });
    queue.enqueue({
      byteSize: 10,
      run: () => {
        throwAttempts += 1;
        throw new Error("sync boom");
      },
    });
    queue.enqueue({
      byteSize: 10,
      run: async () => {
        rejectAttempts += 1;
        throw new Error("async boom");
      },
    });
    queue.enqueue({
      byteSize: 10,
      run: async () => {
        timeoutAttempts += 1;
        return "timed_out";
      },
    });

    await waitFor(() => {
      const s = queue.snapshot();
      return s.failed === 3 && s.timedOut === 1 && s.inFlight === 0;
    });

    assert.equal(failAttempts, 1);
    assert.equal(throwAttempts, 1);
    assert.equal(rejectAttempts, 1);
    assert.equal(timeoutAttempts, 1);
    assert.equal(queue.snapshot().started, 4);
    assert.equal(queue.snapshot().completed, 0);
  });

  it("abortAll() aborts active signals, drops queued items with ABORTED, and rejects new enqueues", async () => {
    const queue = new ShadowQueue({
      maxItems: 5,
      maxBytes: 1024,
      maxInFlight: 1,
      maxQueueWaitMs: 5000,
      dropPolicy: "drop_newest",
    });

    let activeAborted = false;
    const queuedDrops = [];
    const postShutdownDrops = [];
    let queuedRan = false;

    queue.enqueue({
      byteSize: 10,
      run: (signal) =>
        new Promise((resolve) => {
          signal.addEventListener("abort", () => {
            activeAborted = true;
            resolve("failed");
          });
        }),
    });
    queue.enqueue({
      byteSize: 20,
      onDrop: (c) => queuedDrops.push(c),
      run: async () => {
        queuedRan = true;
        return "completed";
      },
    });

    queue.abortAll();
    await waitFor(() => queue.snapshot().inFlight === 0);

    assert.equal(activeAborted, true);
    assert.equal(queuedRan, false);
    assert.deepEqual(queuedDrops, ["ABORTED"]);
    assert.equal(queue.snapshot().currentDepth, 0);
    assert.equal(queue.snapshot().currentBytes, 0);

    const late = queue.enqueue({
      byteSize: 10,
      onDrop: (c) => postShutdownDrops.push(c),
      run: async () => "completed",
    });
    assert.equal(late.accepted, false);
    assert.equal(late.faultCode, "ABORTED");
    assert.deepEqual(postShutdownDrops, ["ABORTED"]);
  });
});

describe("BoundedTraceSink", () => {
  const servers = [];

  afterEach(async () => {
    while (servers.length > 0) {
      const s = servers.pop();
      await new Promise((resolve) => s.close(resolve));
    }
  });

  it("rejects events where redactionApplied !== true and delivers valid events via onTrace", async () => {
    const received = [];
    const sink = new BoundedTraceSink({
      maxItems: 10,
      maxBytes: 10_000,
      batchSize: 5,
      flushTimeoutMs: 1000,
      onTrace: (evt) => {
        received.push(evt);
      },
    });

    const unredacted = makeTraceEvent({ redactionApplied: false });
    const missingFlag = makeTraceEvent();
    delete missingFlag.redactionApplied;
    const valid = makeTraceEvent();

    assert.equal(sink.enqueue(unredacted), false);
    assert.equal(sink.enqueue(missingFlag), false);
    assert.equal(sink.enqueue(valid), true);

    assert.equal(received.length, 1);
    assert.equal(received[0].traceKey, valid.traceKey);
    const snap = sink.snapshot();
    assert.equal(snap.enqueued, 1);
    assert.equal(snap.dropped, 2);
    assert.equal(snap.flushed, 1);
    assert.equal(snap.exportErrors, 0);

    await sink.close();
  });

  it("enforces maxItems and maxBytes with drop_newest for pending async onTrace deliveries", async () => {
    const d1 = deferred();
    const d2 = deferred();
    const pending = [d1, d2];
    let idx = 0;

    const sink = new BoundedTraceSink({
      maxItems: 2,
      maxBytes: 2_000,
      batchSize: 5,
      flushTimeoutMs: 1000,
      onTrace: () => pending[idx++]?.promise ?? Promise.resolve(),
    });

    const e1 = makeTraceEvent({
      baseline: { status: 200, latencyMs: 1, body: { pad: "a".repeat(200) }, bodyTruncated: false },
    });
    const e2 = makeTraceEvent({
      baseline: { status: 200, latencyMs: 1, body: { pad: "b".repeat(200) }, bodyTruncated: false },
    });
    const e3 = makeTraceEvent({
      baseline: { status: 200, latencyMs: 1, body: { pad: "c".repeat(200) }, bodyTruncated: false },
    });

    assert.equal(sink.enqueue(e1), true);
    assert.equal(sink.enqueue(e2), true);
    // Blocked by maxItems=2
    assert.equal(sink.enqueue(e3), false);

    assert.equal(sink.snapshot().currentDepth, 2);
    assert.equal(sink.snapshot().dropped, 1);

    d1.resolve();
    d2.resolve();
    await waitFor(() => sink.snapshot().flushed === 2 && sink.snapshot().currentDepth === 0);

    // Byte bound test with a single pending item
    const dByte = deferred();
    const byteSink = new BoundedTraceSink({
      maxItems: 10,
      maxBytes: 700,
      batchSize: 5,
      flushTimeoutMs: 1000,
      onTrace: () => dByte.promise,
    });
    const medium = makeTraceEvent({
      baseline: { status: 200, latencyMs: 1, body: { pad: "x".repeat(200) }, bodyTruncated: false },
      candidate: undefined,
    });
    const huge = makeTraceEvent({
      baseline: { status: 200, latencyMs: 1, body: { pad: "y".repeat(600) }, bodyTruncated: false },
      candidate: undefined,
    });
    assert.equal(byteSink.enqueue(medium), true);
    assert.equal(byteSink.enqueue(huge), false);
    assert.equal(byteSink.snapshot().dropped, 1);
    dByte.resolve();
    await waitFor(() => byteSink.snapshot().flushed === 1);

    await sink.close();
    await byteSink.close();
  });

  it("enforces maxItems and maxBytes with drop_newest for buffered HTTP ingest exporter", async () => {
    const ingestUrl = validateUpstreamUrl("http://127.0.0.1:19999", "ingestUrl");
    const sink = new BoundedTraceSink({
      maxItems: 2,
      maxBytes: 2_000,
      batchSize: 10, // prevents auto-flush before we inspect queue bounds
      flushTimeoutMs: 500,
      flushIntervalMs: 60_000,
      ingest: ingestUrl,
      migrationId: VALID_UUID,
      ingestKeyId: VALID_KEY_ID,
      ingestHmacSecret: VALID_SECRET,
    });

    const e1 = makeTraceEvent({
      baseline: { status: 200, latencyMs: 1, body: { p: "a".repeat(200) }, bodyTruncated: false },
    });
    const e2 = makeTraceEvent({
      baseline: { status: 200, latencyMs: 1, body: { p: "b".repeat(200) }, bodyTruncated: false },
    });
    const e3 = makeTraceEvent({
      baseline: { status: 200, latencyMs: 1, body: { p: "c".repeat(200) }, bodyTruncated: false },
    });

    assert.equal(sink.enqueue(e1), true);
    assert.equal(sink.enqueue(e2), true);
    assert.equal(sink.enqueue(e3), false);
    assert.equal(sink.snapshot().enqueued, 2);
    assert.equal(sink.snapshot().dropped, 1);
    assert.equal(sink.snapshot().currentDepth, 2);

    // Independent maxBytes enforcement on HTTP ingest buffer
    const byteSink = new BoundedTraceSink({
      maxItems: 10,
      maxBytes: 900,
      batchSize: 10,
      flushTimeoutMs: 500,
      flushIntervalMs: 60_000,
      ingest: ingestUrl,
      migrationId: VALID_UUID,
      ingestKeyId: VALID_KEY_ID,
      ingestHmacSecret: VALID_SECRET,
    });
    assert.equal(byteSink.enqueue(e1), true);
    assert.equal(byteSink.enqueue(e2), false);
    assert.equal(byteSink.snapshot().enqueued, 1);
    assert.equal(byteSink.snapshot().dropped, 1);
    assert.equal(byteSink.snapshot().currentDepth, 1);

    await sink.close();
    await byteSink.close();
  });

  it("signs HTTP ingest batches over exact raw UTF-8 bytes verified by verifyHmacHeaders", async () => {
    const received = [];
    const server = http.createServer((req, res) => {
      const chunks = [];
      req.on("data", (chunk) => chunks.push(chunk));
      req.on("end", () => {
        const rawBytes = Buffer.concat(chunks);
        received.push({
          method: req.method,
          url: req.url,
          headers: req.headers,
          rawBytes,
        });
        res.writeHead(202, { "content-type": "application/json" });
        res.end('{"accepted":true}');
      });
    });
    servers.push(server);
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();

    const sink = new BoundedTraceSink({
      maxItems: 10,
      maxBytes: 64_000,
      batchSize: 2,
      flushTimeoutMs: 2_000,
      flushIntervalMs: 60_000,
      ingest: validateUpstreamUrl(`http://127.0.0.1:${addr.port}`, "ingestUrl"),
      migrationId: VALID_UUID,
      ingestKeyId: VALID_KEY_ID,
      ingestHmacSecret: VALID_SECRET,
    });

    const e1 = makeTraceEvent({
      routePattern: "/v1/café-orders",
      baseline: { status: 200, latencyMs: 11, body: { note: "héllo 🌍" }, bodyTruncated: false },
      candidate: { status: 200, latencyMs: 14, body: { note: "héllo 🌍" }, bodyTruncated: false },
    });
    const e2 = makeTraceEvent({
      routePattern: "/v1/items",
      baseline: { status: 201, latencyMs: 9, body: { id: 42 }, bodyTruncated: false },
      candidate: { status: 201, latencyMs: 10, body: { id: 42 }, bodyTruncated: false },
    });

    assert.equal(sink.enqueue(e1), true);
    assert.equal(sink.enqueue(e2), true);

    await waitFor(() => received.length === 1 && sink.snapshot().flushed === 2);

    const req = received[0];
    assert.equal(req.method, "POST");
    assert.equal(req.url, "/v1/ingest/correlation");
    assert.equal(req.headers[AUTH_HEADERS.KEY_ID], VALID_KEY_ID);
    assert.equal(typeof req.headers[AUTH_HEADERS.TIMESTAMP], "string");
    assert.equal(typeof req.headers[AUTH_HEADERS.SIGNATURE], "string");

    // Verify signature strictly against raw UTF-8 body bytes using @driftguard/contracts
    const verifyRes = verifyHmacHeaders(req.headers, req.rawBytes, (keyId) =>
      keyId === VALID_KEY_ID ? VALID_SECRET : null,
    );
    assert.equal(verifyRes.ok, true, `HMAC verification failed: ${JSON.stringify(verifyRes)}`);
    assert.equal(verifyRes.value.keyId, VALID_KEY_ID);

    // Tampering a single byte must fail verification
    const tampered = Buffer.from(req.rawBytes);
    tampered[0] = tampered[0] ^ 0x01;
    const tamperRes = verifyHmacHeaders(req.headers, tampered, (keyId) =>
      keyId === VALID_KEY_ID ? VALID_SECRET : null,
    );
    assert.equal(tamperRes.ok, false);
    assert.equal(tamperRes.httpStatus, 401);

    // Verify emitted payload strictly conforms to IngestionBatchRequest schema
    const parsed = JSON.parse(req.rawBytes.toString("utf8"));
    const schemaRes = validateIngestionBatch(parsed);
    assert.equal(
      schemaRes.ok,
      true,
      `Batch schema validation failed: ${JSON.stringify(schemaRes)}`,
    );
    assert.equal(parsed.migrationId, VALID_UUID);
    assert.equal(parsed.traces.length, 2);
    assert.equal(parsed.traces[0].traceKey, e1.traceKey);
    assert.equal(parsed.traces[0].baseline.body.note, "héllo 🌍");

    await sink.close();
  });

  it("throws if ingest URL is provided without migrationId/keyId/secret", () => {
    assert.throws(() => {
      new BoundedTraceSink({
        maxItems: 10,
        maxBytes: 10_000,
        batchSize: 5,
        flushTimeoutMs: 1000,
        ingest: validateUpstreamUrl("http://127.0.0.1:19999", "ingestUrl"),
      });
    }, /migrationId/);
  });

  it("rounds latencyMs to non-negative INT4 and omits invalid-status sides in HTTP ingest batches", async () => {
    const received = [];
    const server = http.createServer((req, res) => {
      const chunks = [];
      req.on("data", (chunk) => chunks.push(chunk));
      req.on("end", () => {
        received.push(Buffer.concat(chunks));
        res.writeHead(202, { "content-type": "application/json" });
        res.end('{"accepted":true}');
      });
    });
    servers.push(server);
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));

    const sink = new BoundedTraceSink({
      maxItems: 10,
      maxBytes: 64_000,
      batchSize: 2,
      flushTimeoutMs: 2_000,
      flushIntervalMs: 60_000,
      ingest: validateUpstreamUrl(`http://127.0.0.1:${server.address().port}`, "ingestUrl"),
      migrationId: VALID_UUID,
      ingestKeyId: VALID_KEY_ID,
      ingestHmacSecret: VALID_SECRET,
    });

    const e1 = makeTraceEvent({
      baseline: { status: 200, latencyMs: 12.7, body: { ok: true }, bodyTruncated: false },
      candidate: { status: 0, latencyMs: 5.4, body: null, bodyTruncated: true }, // omitted
    });
    const e2 = makeTraceEvent({
      baseline: { status: 600, latencyMs: 1.2, body: null, bodyTruncated: true }, // omitted
      candidate: {
        status: 503,
        latencyMs: 9_999_999_999,
        body: { err: true },
        bodyTruncated: false,
      }, // clamped INT4
    });

    assert.equal(sink.enqueue(e1), true);
    assert.equal(sink.enqueue(e2), true);

    await waitFor(() => received.length === 1 && sink.snapshot().flushed === 2);

    const parsed = JSON.parse(received[0].toString("utf8"));
    const validation = validateIngestionBatch(parsed);
    assert.equal(validation.ok, true, `Schema validation failed: ${JSON.stringify(validation)}`);

    assert.equal(parsed.traces[0].baseline.latencyMs, 13);
    assert.equal("candidate" in parsed.traces[0], false);
    assert.equal("baseline" in parsed.traces[1], false);
    assert.equal(parsed.traces[1].candidate.latencyMs, 2_147_483_647);

    await sink.close();
  });

  it("decrements exact per-call byteSize and inFlightAsync on out-of-order async onTrace resolution", async () => {
    const dSlowSmall = deferred();
    const dFastLarge = deferred();
    const queue = [dSlowSmall, dFastLarge];
    let callIdx = 0;

    const sink = new BoundedTraceSink({
      maxItems: 5,
      maxBytes: 5_000,
      batchSize: 5,
      flushTimeoutMs: 1000,
      onTrace: () => queue[callIdx++]?.promise ?? Promise.resolve(),
    });

    const smallEvent = makeTraceEvent({
      baseline: { status: 200, latencyMs: 1, body: { pad: "s".repeat(50) }, bodyTruncated: false },
      candidate: undefined,
    });
    const largeEvent = makeTraceEvent({
      baseline: { status: 200, latencyMs: 1, body: { pad: "L".repeat(800) }, bodyTruncated: false },
      candidate: undefined,
    });
    const smallBytes = Buffer.byteLength(JSON.stringify(smallEvent), "utf8");
    const largeBytes = Buffer.byteLength(JSON.stringify(largeEvent), "utf8");

    assert.equal(sink.enqueue(smallEvent), true);
    assert.equal(sink.enqueue(largeEvent), true);
    assert.equal(sink.snapshot().currentDepth, 2);
    assert.equal(sink.snapshot().currentBytes, smallBytes + largeBytes);

    // Resolve the SECOND (larger) callback FIRST
    dFastLarge.resolve();
    await waitFor(() => sink.snapshot().flushed === 1);
    assert.equal(sink.snapshot().currentDepth, 1);
    assert.equal(sink.snapshot().currentBytes, smallBytes);

    // Now resolve the FIRST (smaller) callback
    dSlowSmall.resolve();
    await waitFor(() => sink.snapshot().flushed === 2);
    assert.equal(sink.snapshot().currentDepth, 0);
    assert.equal(sink.snapshot().currentBytes, 0);

    await sink.close();
  });

  it("dynamically splits HTTP ingest batches before exceeding 2 MiB", async () => {
    const batches = [];
    const server = http.createServer((req, res) => {
      const chunks = [];
      req.on("data", (chunk) => chunks.push(chunk));
      req.on("end", () => {
        const rawBytes = Buffer.concat(chunks);
        batches.push({ headers: req.headers, rawBytes });
        res.writeHead(202, { "content-type": "application/json" });
        res.end('{"accepted":true}');
      });
    });
    servers.push(server);
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));

    const MAX_INGEST = 2_097_152;
    const sink = new BoundedTraceSink({
      maxItems: 100,
      maxBytes: 4 * 1024 * 1024,
      batchSize: 50,
      flushTimeoutMs: 5_000,
      flushIntervalMs: 50,
      ingest: validateUpstreamUrl(`http://127.0.0.1:${server.address().port}`, "ingestUrl"),
      migrationId: VALID_UUID,
      ingestKeyId: VALID_KEY_ID,
      ingestHmacSecret: VALID_SECRET,
    });

    // Each trace ~60 KiB -> 45 traces ~2.7 MiB (> 2 MiB) so batchSize=50 MUST split into >= 2 batches
    const count = 45;
    for (let i = 0; i < count; i += 1) {
      const ev = makeTraceEvent({
        baseline: {
          status: 200,
          latencyMs: 1,
          body: { pad: "x".repeat(60_000) },
          bodyTruncated: false,
        },
        candidate: undefined,
      });
      assert.equal(sink.enqueue(ev), true, `Enqueue failed for event ${i}`);
    }

    // Trigger flush via private scheduleFlush isn't public; enqueue 5 more to hit batchSize=50!
    for (let i = 45; i < 50; i += 1) {
      const ev = makeTraceEvent({
        baseline: {
          status: 200,
          latencyMs: 1,
          body: { pad: "y".repeat(60_000) },
          bodyTruncated: false,
        },
        candidate: undefined,
      });
      assert.equal(sink.enqueue(ev), true, `Enqueue failed for event ${i}`);
    }

    await waitFor(() => sink.snapshot().flushed === 50 && batches.length >= 2, 5000);

    let totalTraces = 0;
    for (const batch of batches) {
      assert.equal(
        batch.rawBytes.byteLength <= MAX_INGEST,
        true,
        `Batch exceeded 2 MiB: ${batch.rawBytes.byteLength}`,
      );
      const hmac = verifyHmacHeaders(batch.headers, batch.rawBytes, (keyId) =>
        keyId === VALID_KEY_ID ? VALID_SECRET : null,
      );
      assert.equal(hmac.ok, true);
      const parsed = JSON.parse(batch.rawBytes.toString("utf8"));
      const valid = validateIngestionBatch(parsed);
      assert.equal(valid.ok, true, `Split batch invalid: ${JSON.stringify(valid)}`);
      totalTraces += parsed.traces.length;
    }
    assert.equal(totalTraces, 50);

    await sink.close();
  });
});
