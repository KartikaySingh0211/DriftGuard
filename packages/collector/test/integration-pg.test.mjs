import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { REDACTION_VERSION, computeHmacSignature } from "@driftguard/contracts";
import { createControlPlaneApp } from "@driftguard/control-plane";
import pg from "pg";

import { createCollector, loadCollectorConfig } from "../dist/index.js";

const { Pool } = pg;
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");

const SCHEMA_0001_PATH = path.join(REPO_ROOT, "db/migrations/0001_initial_schema.sql");
const SCHEMA_0002_PATH = path.join(REPO_ROOT, "db/migrations/0002_mutation_event_idempotency.sql");
const SCHEMA_0003_PATH = path.join(REPO_ROOT, "db/migrations/0003_gate_p99_breached_column.sql");
const SCHEMA_0004_PATH = path.join(
  REPO_ROOT,
  "db/migrations/0004_mutation_event_correlation_status.sql",
);
const TRIGGER_HOOK_PATH = path.join(REPO_ROOT, "db/hooks/row_fingerprint_emitter.sql");

const CONTAINER_NAME = "dg-collector-pg";
const PG_SUPER_USER = "postgres";
const PG_SUPER_PASS = "dg_coll_super_pw_local";
const PG_DB_NAME = "driftguard_collector_test";
const WRITER_ROLE = "driftguard_writer";
const WRITER_PASS = "dg_coll_writer_pw_local";

const MIGRATION_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const HMAC_KEY = "dg_collector_int_key";
const HMAC_SECRET = "collector-integration-hmac-secret-012345";

function docker(args, options = {}) {
  return execFileSync("docker", args, {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    ...options,
  }).trim();
}

function tryRemoveContainer() {
  try {
    docker(["rm", "-f", CONTAINER_NAME]);
  } catch {
    // Container may not exist.
  }
}

async function waitForPostgresReady(adminUrl, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  let lastErr;
  while (Date.now() < deadline) {
    const client = new pg.Client({
      connectionString: adminUrl,
      connectionTimeoutMillis: 2_000,
    });
    try {
      await client.connect();
      await client.query("SELECT 1");
      await client.end();
      return;
    } catch (err) {
      lastErr = err;
      try {
        await client.end();
      } catch {
        // Ignore close error.
      }
      await new Promise((r) => setTimeout(r, 250));
    }
  }
  throw new Error(`Timed out waiting for PostgreSQL: ${String(lastErr)}`);
}

async function waitForCondition(fn, timeoutMs = 10_000, intervalMs = 50) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await fn()) {
      return;
    }
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error(`Timed out waiting for condition after ${timeoutMs}ms`);
}

function signHeaders(rawBodyBuf) {
  const ts = String(Math.floor(Date.now() / 1000));
  const sig = computeHmacSignature(HMAC_SECRET, ts, HMAC_KEY, rawBodyBuf);
  return {
    "content-type": "application/json",
    "x-driftguard-key-id": HMAC_KEY,
    "x-driftguard-timestamp": ts,
    "x-driftguard-signature": sig,
  };
}

async function emitOrderWrite(pool, { id, status, totalCents, traceKey, runtimeSide, update }) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT pg_catalog.set_config('driftguard.trace_key', $1, true)", [
      traceKey,
    ]);
    await client.query("SELECT pg_catalog.set_config('driftguard.runtime_side', $1, true)", [
      runtimeSide,
    ]);
    if (update) {
      await client.query(
        "UPDATE public.orders_fixture SET status = $2, total_cents = $3 WHERE id = $1",
        [id, status, totalCents],
      );
    } else {
      await client.query(
        "INSERT INTO public.orders_fixture (id, status, total_cents) VALUES ($1, $2, $3)",
        [id, status, totalCents],
      );
    }
    await client.query("COMMIT");
  } catch (err) {
    await client.query("ROLLBACK");
    throw err;
  } finally {
    client.release();
  }
}

describe("Collector PostgreSQL 16 integration (LISTEN/NOTIFY + control-plane)", () => {
  let adminPool;
  let adminUrl;
  let writerUrl;
  let cpHandle;
  let cpIngestUrl;
  let collector;

  before(async () => {
    tryRemoveContainer();

    docker([
      "run",
      "-d",
      "--rm",
      "--name",
      CONTAINER_NAME,
      "-e",
      `POSTGRES_USER=${PG_SUPER_USER}`,
      "-e",
      `POSTGRES_PASSWORD=${PG_SUPER_PASS}`,
      "-e",
      `POSTGRES_DB=${PG_DB_NAME}`,
      "-p",
      "127.0.0.1::5432",
      "postgres:16-alpine",
    ]);

    const portOutput = docker(["port", CONTAINER_NAME, "5432/tcp"]);
    const portMatch = /:(\d+)\s*$/.exec(portOutput.split(/\r?\n/)[0] ?? "");
    assert.ok(portMatch, `Could not parse mapped PG port from: ${portOutput}`);
    const pgPort = Number(portMatch[1]);

    adminUrl = `postgresql://${PG_SUPER_USER}:${PG_SUPER_PASS}@127.0.0.1:${pgPort}/${PG_DB_NAME}`;
    writerUrl = `postgresql://${WRITER_ROLE}:${WRITER_PASS}@127.0.0.1:${pgPort}/${PG_DB_NAME}`;
    await waitForPostgresReady(adminUrl);

    adminPool = new Pool({ connectionString: adminUrl, max: 6 });

    const schema0001 = await readFile(SCHEMA_0001_PATH, "utf8");
    const schema0002 = await readFile(SCHEMA_0002_PATH, "utf8");
    const schema0003 = await readFile(SCHEMA_0003_PATH, "utf8");
    const schema0004 = await readFile(SCHEMA_0004_PATH, "utf8");
    const triggerHook = await readFile(TRIGGER_HOOK_PATH, "utf8");

    await adminPool.query(schema0001);
    await adminPool.query(schema0002);
    await adminPool.query(schema0003);
    await adminPool.query(schema0004);
    await adminPool.query(triggerHook);

    // Fixture table wired to the real row_fingerprint_emitter trigger.
    await adminPool.query(`
      CREATE TABLE public.orders_fixture (
        id INT PRIMARY KEY,
        status TEXT NOT NULL,
        total_cents INT NOT NULL
      );
      CREATE TRIGGER trg_orders_fixture_dg
        AFTER INSERT OR UPDATE OR DELETE ON public.orders_fixture
        FOR EACH ROW
        EXECUTE FUNCTION public.driftguard_emit_row_fingerprint('id', 'status', 'total_cents');
    `);

    await adminPool.query(
      `INSERT INTO migrations (id, name, slug, status, baseline_service, candidate_service)
       VALUES ($1, 'Collector Int Test', 'collector-int-test', 'shadow', 'orders-v1', 'orders-v2')`,
      [MIGRATION_A],
    );

    await adminPool.query(`
      CREATE ROLE ${WRITER_ROLE} NOINHERIT LOGIN PASSWORD '${WRITER_PASS}';
      GRANT USAGE ON SCHEMA public TO ${WRITER_ROLE};
      GRANT SELECT, INSERT, UPDATE ON migrations TO ${WRITER_ROLE};
      GRANT SELECT, INSERT ON cutover_policies TO ${WRITER_ROLE};
      GRANT SELECT, INSERT, UPDATE ON traffic_traces TO ${WRITER_ROLE};
      GRANT SELECT, INSERT, UPDATE ON db_mutation_events TO ${WRITER_ROLE};
      GRANT SELECT, INSERT ON gate_evaluations TO ${WRITER_ROLE};
      REVOKE UPDATE, DELETE, TRUNCATE ON gate_evaluations FROM ${WRITER_ROLE};
    `);

    cpHandle = await createControlPlaneApp({
      databaseUrl: writerUrl,
      host: "127.0.0.1",
      port: 0,
      hmacKeys: [
        {
          keyId: HMAC_KEY,
          secret: HMAC_SECRET,
          migrationIds: [MIGRATION_A],
        },
      ],
    });
    const addr = await cpHandle.listen();
    cpIngestUrl = `${addr.url}/v1/ingest/correlation`;

    const collectorConfig = loadCollectorConfig({
      baselineDatabaseUrl: adminUrl,
      ingestUrl: cpIngestUrl,
      migrationId: MIGRATION_A,
      hmacKeyId: HMAC_KEY,
      hmacSecret: HMAC_SECRET,
      channels: ["driftguard_mutations"],
      correlatorTtlMs: 250,
      flushIntervalMs: 100,
      reconnectInitialMs: 100,
      reconnectMaxMs: 300,
      // Single-sided baseline-only test fixture has no candidate peer; disable
      // reconnect grace suppression so post-reconnect notifications flush immediately.
      reconnectGraceMs: 0,
      keepaliveIntervalMs: 5_000,
      shutdownTimeoutMs: 3_000,
    });
    collector = createCollector(collectorConfig);
    await collector.start();
    assert.equal(collector.getMetrics().baselineConnected, true);
  });

  after(async () => {
    try {
      await collector?.stop();
    } catch {
      // Ignore cleanup errors.
    }
    try {
      await cpHandle?.close();
    } catch {
      // Ignore cleanup errors.
    }
    try {
      await adminPool?.end();
    } catch {
      // Ignore cleanup errors.
    }
    tryRemoveContainer();
  });

  it("1+2. trigger INSERT/UPDATE -> pg_notify -> orphan persisted -> late HTTP trace backfills trace_id without clobbering parity/body", async () => {
    const traceKey = "00-collector-ooo-trace-00000000000000001-01";
    await emitOrderWrite(adminPool, {
      id: 101,
      status: "created",
      totalCents: 1500,
      traceKey,
      runtimeSide: "baseline",
      update: false,
    });
    await emitOrderWrite(adminPool, {
      id: 101,
      status: "paid",
      totalCents: 1500,
      traceKey,
      runtimeSide: "baseline",
      update: true,
    });

    await waitForCondition(async () => {
      const res = await adminPool.query(
        `SELECT COUNT(*)::int AS cnt FROM db_mutation_events WHERE migration_id = $1 AND trace_key = $2`,
        [MIGRATION_A, traceKey],
      );
      return res.rows[0].cnt === 2;
    });

    const beforeTrace = await adminPool.query(
      `SELECT trace_id, event_key, operation, drift_against_baseline
       FROM db_mutation_events
       WHERE migration_id = $1 AND trace_key = $2
       ORDER BY occurred_at ASC`,
      [MIGRATION_A, traceKey],
    );
    assert.equal(beforeTrace.rows.length, 2);
    assert.equal(beforeTrace.rows[0].trace_id, null);
    assert.equal(beforeTrace.rows[1].trace_id, null);
    assert.match(beforeTrace.rows[0].event_key, /^sha256:[0-9a-f]{64}$/);
    assert.match(beforeTrace.rows[1].event_key, /^sha256:[0-9a-f]{64}$/);

    // Now send the HTTP trace later -> must backfill trace_id and preserve HTTP status/body/parity.
    const bodyBuf = Buffer.from(
      JSON.stringify({
        migrationId: MIGRATION_A,
        batchId: "batch-ooo-trace-01",
        traces: [
          {
            traceKey,
            routePattern: "POST /v1/orders",
            httpMethod: "POST",
            mode: "shadow",
            sideEffectMode: "isolated",
            capturedAt: "2026-12-31T14:00:00.000Z",
            baseline: { status: 201, latencyMs: 12, body: { id: 101, status: "paid" } },
            candidate: { status: 201, latencyMs: 14, body: { id: 101, status: "paid" } },
            redactionApplied: true,
            redactionVersion: REDACTION_VERSION,
            redactedFieldCount: 0,
          },
        ],
      }),
      "utf8",
    );
    const resp = await fetch(cpIngestUrl, {
      method: "POST",
      headers: signHeaders(bodyBuf),
      body: bodyBuf,
    });
    assert.equal(resp.status, 202);

    const traceRow = await adminPool.query(
      `SELECT id, baseline_status, candidate_status, parity_status, baseline_body, drift_detected
       FROM traffic_traces WHERE migration_id = $1 AND trace_key = $2`,
      [MIGRATION_A, traceKey],
    );
    assert.equal(traceRow.rows.length, 1);
    assert.equal(traceRow.rows[0].baseline_status, 201);
    assert.equal(traceRow.rows[0].candidate_status, 201);
    assert.equal(traceRow.rows[0].parity_status, "match");
    assert.deepEqual(traceRow.rows[0].baseline_body, { id: 101, status: "paid" });
    assert.equal(traceRow.rows[0].drift_detected, true); // Monotonic backfill from unmatched orphan drift

    const afterTrace = await adminPool.query(
      `SELECT trace_id FROM db_mutation_events WHERE migration_id = $1 AND trace_key = $2`,
      [MIGRATION_A, traceKey],
    );
    assert.equal(afterTrace.rows[0].trace_id, traceRow.rows[0].id);
    assert.equal(afterTrace.rows[1].trace_id, traceRow.rows[0].id);
  });

  it("3. in-order: HTTP trace arrives first, collector mutation arrives after -> links trace_id and monotonically sets drift_detected=true", async () => {
    const traceKey = "00-collector-inorder-00000000000000002-01";
    const bodyBuf = Buffer.from(
      JSON.stringify({
        migrationId: MIGRATION_A,
        batchId: "batch-inorder-trace-01",
        traces: [
          {
            traceKey,
            routePattern: "POST /v1/orders",
            httpMethod: "POST",
            mode: "shadow",
            sideEffectMode: "isolated",
            capturedAt: "2026-12-31T14:01:00.000Z",
            baseline: { status: 200, latencyMs: 10, body: { ok: true } },
            candidate: { status: 200, latencyMs: 11, body: { ok: true } },
            redactionApplied: true,
            redactionVersion: REDACTION_VERSION,
            redactedFieldCount: 0,
          },
        ],
      }),
      "utf8",
    );
    const resp = await fetch(cpIngestUrl, {
      method: "POST",
      headers: signHeaders(bodyBuf),
      body: bodyBuf,
    });
    assert.equal(resp.status, 202);

    await emitOrderWrite(adminPool, {
      id: 202,
      status: "confirmed",
      totalCents: 2500,
      traceKey,
      runtimeSide: "baseline",
      update: false,
    });

    await waitForCondition(async () => {
      const res = await adminPool.query(
        `SELECT m.trace_id, t.id AS expected_trace_id, t.drift_detected, t.parity_status, t.baseline_status
         FROM db_mutation_events m
         JOIN traffic_traces t ON t.id = m.trace_id
         WHERE m.migration_id = $1 AND m.trace_key = $2`,
        [MIGRATION_A, traceKey],
      );
      return res.rows.length === 1 && res.rows[0].drift_detected === true;
    });

    const check = await adminPool.query(
      `SELECT parity_status, baseline_status, candidate_status, drift_detected
       FROM traffic_traces WHERE migration_id = $1 AND trace_key = $2`,
      [MIGRATION_A, traceKey],
    );
    assert.equal(check.rows[0].parity_status, "match");
    assert.equal(check.rows[0].baseline_status, 200);
    assert.equal(check.rows[0].candidate_status, 200);
    assert.equal(check.rows[0].drift_detected, true);
  });

  it("4. duplicate/retry orphanMutations batch deduplicates with zero row doubling and monotonic drift upgrade", async () => {
    const traceKey = "00-collector-dedup-0000000000000000003-01";
    const eventKey = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const fp = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    const sendOrphan = async (drift) => {
      const buf = Buffer.from(
        JSON.stringify({
          migrationId: MIGRATION_A,
          batchId: "batch-dedup-orphan",
          orphanMutations: [
            {
              eventKey,
              traceKey,
              runtimeSide: "baseline",
              tableName: "public.orders_fixture",
              operation: "INSERT",
              rowFingerprint: fp,
              lagMs: 5,
              driftAgainstBaseline: drift,
              occurredAt: "2026-12-31T14:02:00.000Z",
            },
          ],
        }),
        "utf8",
      );
      const r = await fetch(cpIngestUrl, {
        method: "POST",
        headers: signHeaders(buf),
        body: buf,
      });
      assert.equal(r.status, 202);
      return r.json();
    };

    const first = await sendOrphan(false);
    assert.equal(first.acceptedMutations, 1);
    assert.equal(first.deduplicatedMutations, 0);

    // Upgrade drift false -> true monotonically without duplicating row.
    const second = await sendOrphan(true);
    assert.equal(second.acceptedMutations, 0);
    assert.equal(second.deduplicatedMutations, 1);

    // Replay with drift=false must NOT downgrade true -> false.
    const third = await sendOrphan(false);
    assert.equal(third.acceptedMutations, 0);
    assert.equal(third.deduplicatedMutations, 1);

    const rows = await adminPool.query(
      `SELECT drift_against_baseline FROM db_mutation_events WHERE migration_id = $1 AND event_key = $2`,
      [MIGRATION_A, eventKey],
    );
    assert.equal(rows.rows.length, 1);
    assert.equal(rows.rows[0].drift_against_baseline, true);
  });

  it("5+6. rejects spoofed runtimeSide payload and drops unlisted channel notifications", async () => {
    const beforeSpoof = collector.getMetrics().runtimeSideSpoofRejected;
    const spoofTraceKey = "00-collector-spoof-0000000000000000004-01";

    // Baseline DB emits a spoofed runtimeSide = 'candidate' payload.
    await emitOrderWrite(adminPool, {
      id: 303,
      status: "spoofed",
      totalCents: 999,
      traceKey: spoofTraceKey,
      runtimeSide: "candidate",
      update: false,
    });

    await waitForCondition(() => collector.getMetrics().runtimeSideSpoofRejected > beforeSpoof);

    // Emit on unlisted channel directly via pg_notify.
    await adminPool.query(`SELECT pg_notify('unlisted_dg_channel', '{"ignored":true}')`);
    await new Promise((r) => setTimeout(r, 200));

    const spoofRows = await adminPool.query(
      `SELECT COUNT(*)::int AS cnt FROM db_mutation_events WHERE migration_id = $1 AND trace_key = $2`,
      [MIGRATION_A, spoofTraceKey],
    );
    assert.equal(spoofRows.rows[0].cnt, 0);
  });

  it("7. reconnects automatically after pg_terminate_backend and resumes receiving notifications", async () => {
    const beforeReconnect = collector.getMetrics().reconnectCount;

    const pidRes = await adminPool.query(
      `SELECT pid FROM pg_stat_activity WHERE application_name = 'driftguard-collector' AND pid <> pg_backend_pid()`,
    );
    assert.ok(pidRes.rows.length >= 1, "expected collector backend session");
    for (const row of pidRes.rows) {
      await adminPool.query(`SELECT pg_terminate_backend($1)`, [row.pid]);
    }

    await waitForCondition(
      () =>
        collector.getMetrics().reconnectCount > beforeReconnect &&
        collector.getMetrics().baselineConnected === true,
      10_000,
    );

    const traceKey = "00-collector-reconnect-00000000000005-01";
    await emitOrderWrite(adminPool, {
      id: 404,
      status: "after_reconnect",
      totalCents: 4040,
      traceKey,
      runtimeSide: "baseline",
      update: false,
    });

    await waitForCondition(async () => {
      const res = await adminPool.query(
        `SELECT COUNT(*)::int AS cnt FROM db_mutation_events WHERE migration_id = $1 AND trace_key = $2`,
        [MIGRATION_A, traceKey],
      );
      return res.rows[0].cnt === 1;
    });
  });

  it("8. graceful stop() flushes remaining correlator orphans and drains sink cleanly", async () => {
    const traceKey = "00-collector-shutdown-000000000000006-01";
    await emitOrderWrite(adminPool, {
      id: 505,
      status: "flushed_on_stop",
      totalCents: 5050,
      traceKey,
      runtimeSide: "baseline",
      update: false,
    });

    // Brief wait so pg_notify lands in correlator before TTL expires, then stop() immediately.
    await new Promise((r) => setTimeout(r, 80));
    await collector.stop();

    const rows = await adminPool.query(
      `SELECT COUNT(*)::int AS cnt FROM db_mutation_events WHERE migration_id = $1 AND trace_key = $2`,
      [MIGRATION_A, traceKey],
    );
    assert.equal(rows.rows[0].cnt, 1);
    assert.equal(collector.getMetrics().sink.exportErrors, 0);
  });
});
