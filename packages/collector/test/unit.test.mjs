import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import http from "node:http";
import { describe, it } from "node:test";

import { verifyHmacHeaders } from "@driftguard/contracts";
import {
  CollectorConfigError,
  CollectorIngestSink,
  CollectorLogger,
  computeMutationEventKey,
  createCollector,
  loadCollectorConfig,
  loadCollectorConfigFromEnv,
  parseNotifyPayload,
} from "../dist/index.js";

const MIGRATION_ID = "11111111-1111-4111-8111-111111111111";
const TRACE_KEY = "00-collector-unit-test-0000000000000001-01";
const FP_A = "sha256:037bf39a0add00dc5a17793c84c064eaac26e0ff4c10ef989722c86f6a02c37a";
const FP_B = "sha256:137bf39a0add00dc5a17793c84c064eaac26e0ff4c10ef989722c86f6a02c37b";
const HMAC_KEY_ID = "dg_collector_unit_key";
const HMAC_SECRET = "collector-unit-test-hmac-secret-0123456";
const ALLOWED_CHANNELS = new Set(["driftguard_mutations", "orders_mutations"]);

function makeValidNotify(overrides = {}) {
  return {
    tableName: "public.orders",
    operation: "INSERT",
    runtimeSide: "baseline",
    traceKey: TRACE_KEY,
    rowFingerprint: FP_A,
    columnCount: 4,
    occurredAt: "2026-12-31T14:00:00.000Z",
    ...overrides,
  };
}

function makeBaseConfig(overrides = {}) {
  return loadCollectorConfig({
    baselineDatabaseUrl: "postgres://reader:secret_pw@127.0.0.1:5432/baseline_db",
    ingestUrl: "http://127.0.0.1:3000/v1/ingest/correlation",
    migrationId: MIGRATION_ID,
    hmacKeyId: HMAC_KEY_ID,
    hmacSecret: HMAC_SECRET,
    ...overrides,
  });
}

function startStubServer(handler) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler);
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        server.close();
        reject(new Error("Expected TCP address"));
        return;
      }
      resolve({
        url: `http://127.0.0.1:${addr.port}/v1/ingest/correlation`,
        port: addr.port,
        close: () =>
          new Promise((res) => {
            server.closeAllConnections?.();
            server.close(() => res());
          }),
      });
    });
  });
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

class FakePgClient extends EventEmitter {
  constructor() {
    super();
    this.queries = [];
    this.connected = false;
    this.ended = false;
    this.failConnect = false;
    this.failKeepalive = false;
    this.eventsOrder = [];
  }

  async connect() {
    this.eventsOrder.push({
      hasError: this.listenerCount("error") > 0,
      hasEnd: this.listenerCount("end") > 0,
      hasNotification: this.listenerCount("notification") > 0,
    });
    if (this.failConnect) {
      const err = new Error("connect failed secret_pw_never_log");
      err.code = "08006";
      throw err;
    }
    this.connected = true;
  }

  async query(text) {
    this.queries.push(text);
    if (text === "SELECT 1" && this.failKeepalive) {
      const err = new Error("keepalive failed");
      err.code = "57P01";
      throw err;
    }
    return { rows: [] };
  }

  async end() {
    this.ended = true;
    this.connected = false;
  }
}

describe("@driftguard/collector config validation", () => {
  it("loads valid loopback and non-loopback TLS configs without leaking secrets", () => {
    const local = makeBaseConfig();
    assert.equal(local.baselineDb.ssl, false);
    assert.equal(local.migrationId, MIGRATION_ID);
    assert.deepEqual(local.channels, ["driftguard_mutations"]);

    const remote = loadCollectorConfig({
      baselineDatabaseUrl: "postgresql://u:p@db-base.internal:5433/orders?sslmode=verify-full",
      candidateDatabaseUrl: "postgresql://u:p@db-cand.internal/orders?sslmode=require",
      ingestUrl: "https://cp.internal/v1/ingest/correlation",
      migrationId: MIGRATION_ID.toUpperCase(),
      hmacKeyId: HMAC_KEY_ID,
      hmacSecret: HMAC_SECRET,
      channels: ["driftguard_mutations", "orders_audit"],
    });
    assert.deepEqual(remote.baselineDb.ssl, { rejectUnauthorized: true });
    assert.deepEqual(remote.candidateDb?.ssl, { rejectUnauthorized: true });
    assert.equal(remote.candidateDb?.port, 5432);
    assert.equal(remote.migrationId, MIGRATION_ID);
  });

  it("rejects identical normalized (host, port, database) unless allowSameDatabaseForTests is true", () => {
    assert.throws(
      () =>
        loadCollectorConfig({
          baselineDatabaseUrl: "postgres://u1:p1@localhost/orders",
          candidateDatabaseUrl: "postgres://u2:p2@LOCALHOST.:5432/orders",
          ingestUrl: "http://127.0.0.1:3000/v1/ingest/correlation",
          migrationId: MIGRATION_ID,
          hmacKeyId: HMAC_KEY_ID,
          hmacSecret: HMAC_SECRET,
        }),
      CollectorConfigError,
    );

    const allowed = loadCollectorConfig({
      baselineDatabaseUrl: "postgres://u1:p1@localhost/orders",
      candidateDatabaseUrl: "postgres://u2:p2@localhost:5432/orders",
      ingestUrl: "http://127.0.0.1:3000/v1/ingest/correlation",
      migrationId: MIGRATION_ID,
      hmacKeyId: HMAC_KEY_ID,
      hmacSecret: HMAC_SECRET,
      allowSameDatabaseForTests: true,
    });
    assert.equal(allowed.allowSameDatabaseForTests, true);

    // Loopback aliases (localhost vs 127.0.0.1 vs [::1]) must collapse for same-DB check.
    for (const [baseHost, candHost] of [
      ["localhost", "127.0.0.1"],
      ["127.0.0.1", "[::1]"],
      ["localhost", "[0:0:0:0:0:0:0:1]"],
    ]) {
      assert.throws(
        () =>
          loadCollectorConfig({
            baselineDatabaseUrl: `postgres://u1:p1@${baseHost}:5432/orders`,
            candidateDatabaseUrl: `postgres://u2:p2@${candHost}:5432/orders`,
            ingestUrl: "http://127.0.0.1:3000/v1/ingest/correlation",
            migrationId: MIGRATION_ID,
            hmacKeyId: HMAC_KEY_ID,
            hmacSecret: HMAC_SECRET,
          }),
        CollectorConfigError,
        `expected same-DB rejection for ${baseHost} vs ${candHost}`,
      );
    }
  });

  it("rejects TLS downgrade sslmodes on non-loopback DB URLs and sslmode=no-verify everywhere", () => {
    for (const mode of ["disable", "allow", "prefer", "no-verify"]) {
      assert.throws(
        () =>
          loadCollectorConfig({
            baselineDatabaseUrl: `postgres://u:super_secret_pw@db.example.com:5432/app?sslmode=${mode}`,
            ingestUrl: "http://127.0.0.1:3000/v1/ingest/correlation",
            migrationId: MIGRATION_ID,
            hmacKeyId: HMAC_KEY_ID,
            hmacSecret: HMAC_SECRET,
          }),
        (err) => {
          assert.ok(err instanceof CollectorConfigError);
          assert.equal(err.message.includes("super_secret_pw"), false);
          return true;
        },
      );
    }

    assert.throws(
      () =>
        loadCollectorConfig({
          baselineDatabaseUrl: "postgres://u:p@127.0.0.1:5432/app?sslmode=no-verify",
          ingestUrl: "http://127.0.0.1:3000/v1/ingest/correlation",
          migrationId: MIGRATION_ID,
          hmacKeyId: HMAC_KEY_ID,
          hmacSecret: HMAC_SECRET,
        }),
      CollectorConfigError,
    );
  });

  it("enforces SSRF checks on ingestUrl", () => {
    const blockedUrls = [
      "http://example.com/v1/ingest/correlation",
      "http://169.254.169.254/latest/meta-data/",
      "http://169.254.170.2/v2/credentials",
      "http://100.100.100.200/latest/",
      "https://metadata.google.internal/v1/ingest",
      "https://metadata.goog/v1/ingest",
      "http://0.0.0.0:3000/v1/ingest/correlation",
      "http://[::]/v1/ingest/correlation",
      "http://[::ffff:127.0.0.1]:3000/v1/ingest/correlation",
      "https://[::ffff:169.254.169.254]/v1/ingest/correlation",
      "https://[fd00:ec2::254]/v1/ingest/correlation",
      "https://[fe80::1]/v1/ingest/correlation",
      "http://user:pass@127.0.0.1:3000/v1/ingest/correlation",
      "http://@127.0.0.1:3000/v1/ingest/correlation",
      "http://127.0.0.1:3000/v1/ingest/correlation?foo=bar",
      "http://127.0.0.1:3000/v1/ingest/correlation#frag",
      "ftp://127.0.0.1:3000/v1/ingest/correlation",
    ];
    for (const ingestUrl of blockedUrls) {
      assert.throws(
        () => makeBaseConfig({ ingestUrl }),
        CollectorConfigError,
        `expected SSRF block for ${ingestUrl}`,
      );
    }
  });

  it("validates channels allowlist and env loader", () => {
    assert.throws(() => makeBaseConfig({ channels: [] }), CollectorConfigError);
    assert.throws(() => makeBaseConfig({ channels: ["BadUpper"] }), CollectorConfigError);
    assert.throws(() => makeBaseConfig({ channels: ["a; DROP TABLE x"] }), CollectorConfigError);
    assert.throws(() => makeBaseConfig({ channels: ["__proto__"] }), CollectorConfigError);
    assert.throws(
      () => makeBaseConfig({ channels: ["driftguard_mutations", "driftguard_mutations"] }),
      CollectorConfigError,
    );
    assert.throws(() => makeBaseConfig({ hmacSecret: "too-short" }), CollectorConfigError);
    assert.throws(() => makeBaseConfig({ hmacSecret: " ".repeat(24) }), CollectorConfigError);
    assert.throws(
      () => makeBaseConfig({ baselineDatabaseUrl: "postgres://u:p@127.0.0.1:5432/db/extra" }),
      CollectorConfigError,
    );
    assert.throws(
      () => makeBaseConfig({ baselineDatabaseUrl: "postgres://u:p@127.0.0.1:5432/db%2Fextra" }),
      CollectorConfigError,
    );
    assert.throws(
      () => makeBaseConfig({ baselineDatabaseUrl: "postgres://u:p@127.0.0.1:5432/%20%20" }),
      CollectorConfigError,
    );

    const fromEnv = loadCollectorConfigFromEnv({
      DRIFTGUARD_BASELINE_DATABASE_URL: "postgres://u:p@127.0.0.1:5432/base",
      DRIFTGUARD_INGEST_URL: "http://127.0.0.1:3000/v1/ingest/correlation",
      DRIFTGUARD_MIGRATION_ID: MIGRATION_ID,
      DRIFTGUARD_HMAC_KEY_ID: HMAC_KEY_ID,
      DRIFTGUARD_HMAC_SECRET: HMAC_SECRET,
      DRIFTGUARD_COLLECTOR_CHANNELS: "driftguard_mutations, orders_events",
      DRIFTGUARD_COLLECTOR_BATCH_SIZE: "25",
      DRIFTGUARD_COLLECTOR_RECONNECT_GRACE_MS: "2500",
    });
    assert.deepEqual(fromEnv.channels, ["driftguard_mutations", "orders_events"]);
    assert.equal(fromEnv.batchSize, 25);
    assert.equal(fromEnv.reconnectGraceMs, 2500);
    assert.throws(() => makeBaseConfig({ reconnectGraceMs: -1 }), CollectorConfigError);
    assert.throws(() => makeBaseConfig({ reconnectGraceMs: 60_001 }), CollectorConfigError);
  });
});

describe("@driftguard/collector payload parsing & event key", () => {
  it("accepts exact 7-key payload, strips columnCount, and produces deterministic eventKey", () => {
    const raw = JSON.stringify(makeValidNotify());
    const parsed = parseNotifyPayload(
      "driftguard_mutations",
      raw,
      "baseline",
      ALLOWED_CHANNELS,
      MIGRATION_ID,
    );
    assert.equal(parsed.ok, true);
    if (parsed.ok) {
      assert.equal("columnCount" in parsed.value, false);
      assert.equal(parsed.value.runtimeSide, "baseline");
      const k1 = computeMutationEventKey(MIGRATION_ID.toUpperCase(), parsed.value);
      const k2 = computeMutationEventKey(MIGRATION_ID.toLowerCase(), parsed.value);
      assert.match(k1, /^sha256:[0-9a-f]{64}$/);
      assert.equal(k1, k2);
    }
  });

  it("rejects unlisted channel, oversized payload, NUL/surrogates, bad JSON, extra keys, proto-pollution, and spoofed runtimeSide", () => {
    const validRaw = JSON.stringify(makeValidNotify());

    assert.deepEqual(
      parseNotifyPayload("other_channel", validRaw, "baseline", ALLOWED_CHANNELS, MIGRATION_ID),
      { ok: false, reasonCode: "UNLISTED_CHANNEL" },
    );

    assert.deepEqual(
      parseNotifyPayload(
        "driftguard_mutations",
        "x".repeat(8000),
        "baseline",
        ALLOWED_CHANNELS,
        MIGRATION_ID,
      ),
      { ok: false, reasonCode: "PAYLOAD_TOO_LARGE" },
    );

    assert.deepEqual(
      parseNotifyPayload(
        "driftguard_mutations",
        JSON.stringify(makeValidNotify({ tableName: "public.orders\u0000" })),
        "baseline",
        ALLOWED_CHANNELS,
        MIGRATION_ID,
      ),
      { ok: false, reasonCode: "INVALID_ENCODING" },
    );

    assert.deepEqual(
      parseNotifyPayload(
        "driftguard_mutations",
        `{"tableName":"public.orders\ud800"}`,
        "baseline",
        ALLOWED_CHANNELS,
        MIGRATION_ID,
      ),
      { ok: false, reasonCode: "INVALID_ENCODING" },
    );

    assert.deepEqual(
      parseNotifyPayload(
        "driftguard_mutations",
        "{bad",
        "baseline",
        ALLOWED_CHANNELS,
        MIGRATION_ID,
      ),
      { ok: false, reasonCode: "INVALID_JSON" },
    );

    assert.deepEqual(
      parseNotifyPayload(
        "driftguard_mutations",
        `{"__proto__":{"a":1},"tableName":"public.orders","operation":"INSERT","runtimeSide":"baseline","traceKey":"${TRACE_KEY}","rowFingerprint":"${FP_A}","columnCount":1,"occurredAt":"2026-12-31T14:00:00.000Z"}`,
        "baseline",
        ALLOWED_CHANNELS,
        MIGRATION_ID,
      ),
      { ok: false, reasonCode: "PROTOTYPE_POLLUTION" },
    );

    assert.deepEqual(
      parseNotifyPayload(
        "driftguard_mutations",
        JSON.stringify({ ...makeValidNotify(), extra: true }),
        "baseline",
        ALLOWED_CHANNELS,
        MIGRATION_ID,
      ),
      { ok: false, reasonCode: "INVALID_KEYS" },
    );

    const missingKey = makeValidNotify();
    delete missingKey.columnCount;
    assert.deepEqual(
      parseNotifyPayload(
        "driftguard_mutations",
        JSON.stringify(missingKey),
        "baseline",
        ALLOWED_CHANNELS,
        MIGRATION_ID,
      ),
      { ok: false, reasonCode: "INVALID_KEYS" },
    );

    assert.deepEqual(
      parseNotifyPayload(
        "driftguard_mutations",
        JSON.stringify(makeValidNotify({ columnCount: 0 })),
        "baseline",
        ALLOWED_CHANNELS,
        MIGRATION_ID,
      ),
      { ok: false, reasonCode: "INVALID_FIELD" },
    );

    assert.deepEqual(
      parseNotifyPayload(
        "driftguard_mutations",
        JSON.stringify(makeValidNotify({ columnCount: 1025 })),
        "baseline",
        ALLOWED_CHANNELS,
        MIGRATION_ID,
      ),
      { ok: false, reasonCode: "INVALID_FIELD" },
    );

    // Spoofed runtimeSide MUST be rejected and never coerced!
    assert.deepEqual(
      parseNotifyPayload(
        "driftguard_mutations",
        JSON.stringify(makeValidNotify({ runtimeSide: "candidate" })),
        "baseline",
        ALLOWED_CHANNELS,
        MIGRATION_ID,
      ),
      { ok: false, reasonCode: "RUNTIME_SIDE_MISMATCH" },
    );
  });

  it("logger never emits raw payload, traceKey, hmacSecret, DB URL, or raw PG error message", () => {
    const lines = [];
    const logger = new CollectorLogger((line) => lines.push(line));
    logger.emit({
      level: "warn",
      event: "pg_reconnecting",
      migrationId: MIGRATION_ID,
      side: "baseline",
      channel: "BAD;CHANNEL",
      reasonCode: "PG_CLIENT_ERROR",
      pgCode: "57P01",
      reconnectCount: 1,
      nonDurableGapPossible: true,
      // Attempt to sneak extra forbidden properties at runtime
      traceKey: TRACE_KEY,
      hmacSecret: HMAC_SECRET,
      databaseUrl: "postgres://user:secret_pw@host/db",
      payload: '{"secret":"value"}',
    });
    assert.equal(lines.length, 1);
    const line = lines[0];
    assert.equal(line.includes(TRACE_KEY), false);
    assert.equal(line.includes(HMAC_SECRET), false);
    assert.equal(line.includes("secret_pw"), false);
    assert.equal(line.includes("BAD;CHANNEL"), false);
    assert.equal(line.includes("nonDurableGapPossible"), true);
  });
});

describe("@driftguard/collector ingest sink", () => {
  it("regenerates HMAC timestamp on retry (429/503 -> 202), refuses 3xx, skips retry on 4xx, and enforces queue bounds", async () => {
    const receivedRequests = [];
    let attemptNum = 0;
    let clockMs = 1_700_000_000_000;

    const server = await startStubServer(async (req, res) => {
      const body = await readBody(req);
      attemptNum += 1;
      const verified = verifyHmacHeaders(
        req.headers,
        body,
        (kid) => (kid === HMAC_KEY_ID ? HMAC_SECRET : undefined),
        { nowSeconds: Math.floor(clockMs / 1000) },
      );
      receivedRequests.push({
        ts: req.headers["x-driftguard-timestamp"],
        sig: req.headers["x-driftguard-signature"],
        verified: verified.ok,
        parsed: JSON.parse(body.toString("utf8")),
      });

      if (attemptNum === 1) {
        clockMs += 2_000;
        res.writeHead(429, { "Content-Type": "application/json" });
        res.end('{"errorCode":"RATE_LIMITED"}');
        return;
      }
      if (attemptNum === 2) {
        clockMs += 3_000;
        res.writeHead(503, { "Content-Type": "application/json" });
        res.end('{"errorCode":"INTERNAL_ERROR"}');
        return;
      }
      res.writeHead(202, { "Content-Type": "application/json" });
      res.end('{"acceptedMutations":1}');
    });

    try {
      const logs = [];
      const logger = new CollectorLogger((l) => logs.push(l));
      const cfg = makeBaseConfig({
        ingestUrl: server.url,
        batchSize: 5,
        maxQueuedEvents: 2,
        retryMaxAttempts: 3,
        flushIntervalMs: 60_000,
      });
      const sink = new CollectorIngestSink(cfg, {
        logger,
        nowMs: () => clockMs,
        random: () => 0.1,
      });

      const evt = (fp) => ({
        migrationId: MIGRATION_ID,
        traceKey: TRACE_KEY,
        runtimeSide: "baseline",
        tableName: "public.orders",
        operation: "INSERT",
        rowFingerprint: fp,
        lagMs: 0,
        driftAgainstBaseline: false,
        occurredAt: "2026-12-31T14:00:00.000Z",
      });

      assert.equal(sink.enqueue(evt(FP_A)), true);
      assert.equal(sink.enqueue(evt(FP_B)), true);
      // Queue full (maxQueuedEvents: 2) -> drop_newest!
      assert.equal(sink.enqueue(evt(FP_A)), false);

      await sink.flush();
      await sink.close(2_000);

      assert.equal(receivedRequests.length, 3);
      assert.equal(receivedRequests[0].verified, true);
      assert.equal(receivedRequests[1].verified, true);
      assert.equal(receivedRequests[2].verified, true);
      assert.notEqual(receivedRequests[0].ts, receivedRequests[1].ts);
      assert.notEqual(receivedRequests[1].ts, receivedRequests[2].ts);
      assert.notEqual(receivedRequests[0].sig, receivedRequests[1].sig);

      const snap = sink.snapshot();
      assert.equal(snap.exportedBatches, 1);
      assert.equal(snap.exportedEvents, 2);
      assert.equal(snap.droppedQueueFull, 1);
      assert.equal(snap.retryAttempts, 2);
    } finally {
      await server.close();
    }
  });

  it("does not retry 3xx redirects or 400/401/403/413/415/422 client errors", async () => {
    for (const statusCode of [302, 400, 401, 403, 413, 415, 422]) {
      let hits = 0;
      const server = await startStubServer(async (req, res) => {
        await readBody(req);
        hits += 1;
        if (statusCode === 302) {
          res.writeHead(302, { Location: "http://127.0.0.1:1/evil" });
          res.end();
          return;
        }
        res.writeHead(statusCode, { "Content-Type": "application/json" });
        res.end("{}");
      });

      try {
        const cfg = makeBaseConfig({
          ingestUrl: server.url,
          retryMaxAttempts: 4,
          flushIntervalMs: 60_000,
        });
        const sink = new CollectorIngestSink(cfg, { logger: new CollectorLogger(() => {}) });
        sink.enqueue({
          migrationId: MIGRATION_ID,
          traceKey: TRACE_KEY,
          runtimeSide: "baseline",
          tableName: "public.orders",
          operation: "INSERT",
          rowFingerprint: FP_A,
          lagMs: 0,
          driftAgainstBaseline: false,
          occurredAt: "2026-12-31T14:00:00.000Z",
        });
        await sink.flush();
        await sink.close(1_000);
        assert.equal(hits, 1, `status ${statusCode} must not be retried`);
        assert.equal(sink.snapshot().exportErrors, 1);
      } finally {
        await server.close();
      }
    }
  });

  it("aborts slow HTTP requests on flushTimeoutMs and retries", async () => {
    let hits = 0;
    const server = await startStubServer(async (req, res) => {
      await readBody(req);
      hits += 1;
      if (hits === 1) {
        // Hang past timeout
        setTimeout(() => {
          if (!res.writableEnded) {
            res.writeHead(202);
            res.end();
          }
        }, 500).unref();
        return;
      }
      res.writeHead(202);
      res.end('{"acceptedMutations":1}');
    });

    try {
      const cfg = makeBaseConfig({
        ingestUrl: server.url,
        flushTimeoutMs: 120,
        retryMaxAttempts: 2,
        flushIntervalMs: 60_000,
      });
      const sink = new CollectorIngestSink(cfg, {
        logger: new CollectorLogger(() => {}),
        random: () => 0,
      });
      sink.enqueue({
        migrationId: MIGRATION_ID,
        traceKey: TRACE_KEY,
        runtimeSide: "baseline",
        tableName: "public.orders",
        operation: "INSERT",
        rowFingerprint: FP_A,
        lagMs: 0,
        driftAgainstBaseline: false,
        occurredAt: "2026-12-31T14:00:00.000Z",
      });
      await sink.flush();
      await sink.close(1_000);
      assert.equal(hits, 2);
      assert.equal(sink.snapshot().exportedEvents, 1);
    } finally {
      await server.close();
    }
  });
});

describe("@driftguard/collector daemon lifecycle (fake PG client)", () => {
  it("attaches listeners before connect, quotes LISTEN, periodically flushes correlator, reconnects on disconnect, and stops cleanly", async () => {
    const clients = [];
    const logs = [];
    const logger = new CollectorLogger((l) => logs.push(JSON.parse(l)));
    const server = await startStubServer(async (req, res) => {
      await readBody(req);
      res.writeHead(202, { "Content-Type": "application/json" });
      res.end("{}");
    });

    try {
      const cfg = makeBaseConfig({
        ingestUrl: server.url,
        channels: ["driftguard_mutations", "orders_mutations"],
        correlatorTtlMs: 120,
        reconnectInitialMs: 50,
        reconnectMaxMs: 100,
        reconnectGraceMs: 0,
        flushIntervalMs: 100,
        keepaliveIntervalMs: 60_000,
      });
      const collector = createCollector(cfg, {
        logger,
        random: () => 0,
        clientFactory: () => {
          const c = new FakePgClient();
          clients.push(c);
          return c;
        },
      });

      await collector.start();
      assert.equal(clients.length, 1);
      assert.deepEqual(clients[0].eventsOrder[0], {
        hasError: true,
        hasEnd: true,
        hasNotification: true,
      });
      assert.deepEqual(clients[0].queries, [
        'LISTEN "driftguard_mutations"',
        'LISTEN "orders_mutations"',
      ]);

      // Unlisted channel -> dropped
      clients[0].emit("notification", {
        channel: "unlisted_chan",
        payload: JSON.stringify(makeValidNotify()),
      });

      // Spoofed runtimeSide -> rejected
      clients[0].emit("notification", {
        channel: "driftguard_mutations",
        payload: JSON.stringify(makeValidNotify({ runtimeSide: "candidate" })),
      });

      // Valid baseline event -> waits in correlator, then periodic sweep flushes to sink!
      clients[0].emit("notification", {
        channel: "driftguard_mutations",
        payload: JSON.stringify(makeValidNotify()),
      });

      await new Promise((r) => setTimeout(r, 350));
      await collector.flushNow();

      let metrics = collector.getMetrics();
      assert.equal(metrics.droppedUnlistedChannel, 1);
      assert.equal(metrics.runtimeSideSpoofRejected, 1);
      assert.equal(metrics.correlatorFlushed, 1);
      assert.equal(metrics.sink.exportedEvents, 1);

      // Force disconnect -> reconnects cleanly and logs nonDurableGapPossible: true
      clients[0].emit("error", new Error("connection lost"));
      clients[0].emit("end");
      await new Promise((r) => setTimeout(r, 220));

      assert.ok(clients.length >= 2);
      metrics = collector.getMetrics();
      assert.equal(metrics.reconnectCount, 1);
      assert.equal(metrics.baselineConnected, true);
      assert.equal(
        logs.some((l) => l.event === "pg_listening" && l.channelCount === 2 && !("batchSize" in l)),
        true,
      );
      assert.equal(
        logs.some((l) => l.event === "pg_reconnecting" && l.nonDurableGapPossible === true),
        true,
      );

      // Emit another valid mutation and verify stop() flushes correlator + UNLISTEN + end()
      clients[clients.length - 1].emit("notification", {
        channel: "orders_mutations",
        payload: JSON.stringify(makeValidNotify({ rowFingerprint: FP_B })),
      });

      await collector.stop();
      const lastClient = clients[clients.length - 1];
      assert.equal(lastClient.ended, true);
      assert.equal(lastClient.queries.includes('UNLISTEN "driftguard_mutations"'), true);
      assert.equal(lastClient.queries.includes('UNLISTEN "orders_mutations"'), true);

      const finalMetrics = collector.getMetrics();
      assert.equal(finalMetrics.correlatorFlushed, 2);
      assert.equal(finalMetrics.sink.exportedEvents, 2);
    } finally {
      await server.close();
    }
  });

  it("schedules reconnect and recovers if error/end fires while connect() or LISTEN is in flight and resolves cleanly", async () => {
    for (const raceStage of ["connect", "listen"]) {
      const clients = [];
      const logs = [];
      const logger = new CollectorLogger((l) => logs.push(JSON.parse(l)));
      const server = await startStubServer(async (req, res) => {
        await readBody(req);
        res.writeHead(202, { "Content-Type": "application/json" });
        res.end("{}");
      });

      try {
        let attempt = 0;
        const cfg = makeBaseConfig({
          ingestUrl: server.url,
          channels: ["driftguard_mutations"],
          reconnectInitialMs: 50,
          reconnectMaxMs: 80,
          keepaliveIntervalMs: 60_000,
        });

        const collector = createCollector(cfg, {
          logger,
          random: () => 0,
          clientFactory: () => {
            attempt += 1;
            const currentAttempt = attempt;
            const c = new FakePgClient();
            if (currentAttempt === 1 && raceStage === "connect") {
              c.connect = async () => {
                c.emit("error", new Error("transient disconnect mid-connect"));
                c.emit("end");
                await new Promise((r) => setTimeout(r, 15));
                // Resolves cleanly despite error/end having fired!
                c.connected = true;
              };
            } else if (currentAttempt === 1 && raceStage === "listen") {
              c.query = async (text) => {
                c.queries.push(text);
                if (text.startsWith("LISTEN ")) {
                  c.emit("end");
                  await new Promise((r) => setTimeout(r, 15));
                }
                return { rows: [] };
              };
            }
            clients.push(c);
            return c;
          },
        });

        await collector.start();
        await new Promise((r) => setTimeout(r, 200));

        const metrics = collector.getMetrics();
        assert.ok(
          clients.length >= 2,
          `expected reconnect client after mid-${raceStage} disconnect`,
        );
        assert.ok(
          metrics.reconnectCount >= 1,
          `expected reconnectCount >= 1 after mid-${raceStage} disconnect, got ${metrics.reconnectCount}`,
        );
        assert.equal(
          metrics.baselineConnected,
          true,
          `expected baselineConnected === true after mid-${raceStage} recovery`,
        );
        assert.equal(clients[0].ended, true);
        await collector.stop();
      } finally {
        await server.close();
      }
    }
  });

  it("suppresses single-sided unmatched drift during reconnectGraceMs while still emitting verified two-sided mismatches, then resumes after grace expires", async () => {
    const receivedBatches = [];
    const logs = [];
    const logger = new CollectorLogger((l) => logs.push(JSON.parse(l)));
    const baselineClients = [];
    const candidateClients = [];
    let clockMs = 1_000_000;

    const server = await startStubServer(async (req, res) => {
      const body = await readBody(req);
      receivedBatches.push(JSON.parse(body.toString("utf8")));
      res.writeHead(202, { "Content-Type": "application/json" });
      res.end("{}");
    });

    try {
      const cfg = makeBaseConfig({
        candidateDatabaseUrl: "postgres://reader:secret_pw@127.0.0.1:5433/candidate_db",
        ingestUrl: server.url,
        correlatorTtlMs: 60,
        reconnectInitialMs: 50,
        reconnectMaxMs: 80,
        reconnectGraceMs: 5_000,
        flushIntervalMs: 60_000,
        keepaliveIntervalMs: 60_000,
      });

      const collector = createCollector(cfg, {
        logger,
        nowMs: () => clockMs,
        random: () => 0,
        clientFactory: (pgCfg) => {
          const c = new FakePgClient();
          if (pgCfg.port === 5432) {
            baselineClients.push(c);
          } else {
            candidateClients.push(c);
          }
          return c;
        },
      });

      await collector.start();
      assert.equal(baselineClients.length, 1);
      assert.equal(candidateClients.length, 1);

      // Simulate disconnect + reconnect on candidate side -> opens 5s grace window.
      candidateClients[0].emit("error", new Error("network blip"));
      candidateClients[0].emit("end");
      await new Promise((r) => setTimeout(r, 150));
      assert.ok(candidateClients.length >= 2);
      assert.equal(collector.getMetrics().reconnectCount, 1);
      assert.equal(collector.getMetrics().candidateConnected, true);

      // Inside reconnect grace window:
      // (a) Single-sided unmatched baseline event -> MUST be suppressed (no false rollback).
      baselineClients[0].emit("notification", {
        channel: "driftguard_mutations",
        payload: JSON.stringify(
          makeValidNotify({
            traceKey: "00-grace-unmatched-0000000000000001-01",
            rowFingerprint: FP_A,
          }),
        ),
      });

      // (b) Verified two-sided mismatch -> MUST STILL emit with driftAgainstBaseline: true!
      baselineClients[0].emit("notification", {
        channel: "driftguard_mutations",
        payload: JSON.stringify(
          makeValidNotify({
            traceKey: "00-grace-mismatch-00000000000000001-01",
            runtimeSide: "baseline",
            rowFingerprint: FP_A,
          }),
        ),
      });
      candidateClients[candidateClients.length - 1].emit("notification", {
        channel: "driftguard_mutations",
        payload: JSON.stringify(
          makeValidNotify({
            traceKey: "00-grace-mismatch-00000000000000001-01",
            runtimeSide: "candidate",
            rowFingerprint: FP_B,
          }),
        ),
      });

      clockMs += 60;
      await collector.flushNow();

      const midMetrics = collector.getMetrics();
      assert.equal(midMetrics.suppressedReconnectGraceDrift, 1);
      assert.equal(
        logs.some((l) => l.event === "correlator_unmatched_during_reconnect_grace"),
        true,
      );

      const midEvents = receivedBatches.flatMap((b) => b.orphanMutations ?? []);
      const graceUnmatched = midEvents.find(
        (e) => e.traceKey === "00-grace-unmatched-0000000000000001-01",
      );
      assert.ok(
        graceUnmatched,
        "outage-overlapped unmatched event must be emitted as reconnect_degraded HOLD signal",
      );
      assert.equal(graceUnmatched.driftAgainstBaseline, false);
      assert.equal(graceUnmatched.correlationStatus, "reconnect_degraded");
      const mismatchCand = midEvents.find(
        (e) =>
          e.traceKey === "00-grace-mismatch-00000000000000001-01" && e.runtimeSide === "candidate",
      );
      assert.ok(mismatchCand, "verified two-sided mismatch must still emit during grace window");
      assert.equal(mismatchCand.driftAgainstBaseline, true);
      assert.equal(mismatchCand.correlationStatus, "mismatch");

      // Advance clock past reconnectGraceMs -> unmatched events resume emitting drift.
      clockMs += 5_001;
      baselineClients[0].emit("notification", {
        channel: "driftguard_mutations",
        payload: JSON.stringify(
          makeValidNotify({
            traceKey: "00-after-grace-unmatched-00000001-01",
            rowFingerprint: FP_A,
          }),
        ),
      });

      clockMs += 60;
      await collector.flushNow();

      const afterEvents = receivedBatches.flatMap((b) => b.orphanMutations ?? []);
      const postGrace = afterEvents.find(
        (e) => e.traceKey === "00-after-grace-unmatched-00000001-01",
      );
      assert.ok(postGrace, "unmatched event after grace expires must emit");
      assert.equal(postGrace.driftAgainstBaseline, true);
      assert.equal(postGrace.correlationStatus, "unmatched");
      assert.equal(collector.getMetrics().suppressedReconnectGraceDrift, 1);

      await collector.stop();
    } finally {
      await server.close();
    }
  });

  it("checks wait-period overlap (not expiry time) when reconnectGraceMs === correlatorTtlMs", async () => {
    const receivedBatches = [];
    const baselineClients = [];
    const candidateClients = [];
    const graceAndTtlMs = 200;
    let clockMs = 1_000_000;

    const server = await startStubServer(async (req, res) => {
      const body = await readBody(req);
      receivedBatches.push(JSON.parse(body.toString("utf8")));
      res.writeHead(202, { "Content-Type": "application/json" });
      res.end("{}");
    });

    try {
      const cfg = makeBaseConfig({
        candidateDatabaseUrl: "postgres://reader:secret_pw@127.0.0.1:5433/candidate_db",
        ingestUrl: server.url,
        correlatorTtlMs: graceAndTtlMs,
        reconnectInitialMs: 50,
        reconnectMaxMs: 50,
        reconnectGraceMs: graceAndTtlMs,
        flushIntervalMs: 60_000,
        keepaliveIntervalMs: 60_000,
      });

      const collector = createCollector(cfg, {
        logger: new CollectorLogger(() => {}),
        nowMs: () => clockMs,
        random: () => 0,
        clientFactory: (pgCfg) => {
          const c = new FakePgClient();
          if (pgCfg.port === 5432) {
            baselineClients.push(c);
          } else {
            candidateClients.push(c);
          }
          return c;
        },
      });

      await collector.start();
      const emitBaseline = (traceKey) => {
        baselineClients[0].emit("notification", {
          channel: "driftguard_mutations",
          payload: JSON.stringify(makeValidNotify({ traceKey, rowFingerprint: FP_A })),
        });
      };

      // 0) Pre-outage clean event: arrives t=0, expires t=200 before disconnect at t=300 -> drift.
      emitBaseline("00-pre-outage-clean-0000000000001-01");
      clockMs += graceAndTtlMs;
      await collector.flushNow();

      // 1) Pre-reconnect event: arrives t=250, disconnect at t=300 overlaps wait [250, 450].
      clockMs += 50; // +250
      emitBaseline("00-pre-reconnect-overlap-0000001-01");

      // Disconnect candidate at t=300 (outage starts at +300).
      clockMs += 50; // +300
      candidateClients[0].emit("error", new Error("drop"));
      candidateClients[0].emit("end");

      // 2) During-outage arrival at +310 (candidate still down).
      clockMs += 10; // +310
      emitBaseline("00-during-outage-overlap-0000001-01");

      // Wait for real reconnect timer (~20ms with random=0) -> recovered at +350, grace ends +550.
      clockMs += 40; // +350
      await new Promise((r) => setTimeout(r, 80));
      assert.equal(collector.getMetrics().candidateConnected, true);
      assert.equal(collector.getMetrics().reconnectCount, 1);

      // 3) Post-reconnect arrival INSIDE grace window at +400 (grace ends +550).
      // Because graceMs === correlatorTtlMs (200ms), this event expires at +600 (AFTER grace closes!),
      // yet its wait period [400, 600] overlapped the outage/grace interval [300, 550].
      clockMs += 50; // +400
      emitBaseline("00-post-reconnect-grace-00000001-01");

      // Advance to +605: past BOTH grace end (+550) and TTL expiry (+600).
      clockMs += 205; // +605
      await collector.flushNow();

      // 4) Clean post-grace arrival at +605 -> expires at +805 (no overlap with [300, 550]) -> drift.
      emitBaseline("00-clean-post-grace-0000000000001-01");
      clockMs += graceAndTtlMs; // +805
      await collector.flushNow();

      await collector.stop();

      const events = receivedBatches.flatMap((b) => b.orphanMutations ?? []);
      const findEvent = (traceKey) => events.find((e) => e.traceKey === traceKey);

      const preOutage = findEvent("00-pre-outage-clean-0000000000001-01");
      assert.ok(preOutage);
      assert.equal(preOutage.driftAgainstBaseline, true);
      assert.equal(preOutage.correlationStatus, "unmatched");

      const preReconnect = findEvent("00-pre-reconnect-overlap-0000001-01");
      assert.ok(preReconnect);
      assert.equal(preReconnect.driftAgainstBaseline, false);
      assert.equal(preReconnect.correlationStatus, "reconnect_degraded");

      const duringOutage = findEvent("00-during-outage-overlap-0000001-01");
      assert.ok(duringOutage);
      assert.equal(duringOutage.driftAgainstBaseline, false);
      assert.equal(duringOutage.correlationStatus, "reconnect_degraded");

      const postReconnectInsideGrace = findEvent("00-post-reconnect-grace-00000001-01");
      assert.ok(postReconnectInsideGrace);
      assert.equal(postReconnectInsideGrace.driftAgainstBaseline, false);
      assert.equal(postReconnectInsideGrace.correlationStatus, "reconnect_degraded");

      const cleanPostGrace = findEvent("00-clean-post-grace-0000000000001-01");
      assert.ok(cleanPostGrace);
      assert.equal(cleanPostGrace.driftAgainstBaseline, true);
      assert.equal(cleanPostGrace.correlationStatus, "unmatched");

      assert.equal(collector.getMetrics().suppressedReconnectGraceDrift, 3);
    } finally {
      await server.close();
    }
  });
});
