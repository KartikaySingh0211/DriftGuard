import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { PGlite } from "@electric-sql/pglite";
import { ROW_FINGERPRINT_PATTERN } from "@driftguard/contracts";
import { DbMutationCorrelator, computeRowFingerprint } from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");
const HOOK_SQL_PATH = path.join(REPO_ROOT, "db/hooks/row_fingerprint_emitter.sql");
const MIG_ID = "5b7c8b8e-4c6e-4d5e-9d1a-1234567890ab";

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitForNotifications(arr, expectedCount, timeoutMs = 2000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (arr.length >= expectedCount) return;
    await sleep(10);
  }
}

describe("PostgreSQL row_fingerprint_emitter trigger hook (PGlite)", () => {
  let db;
  let unlisten;
  let notifications = [];

  before(async () => {
    db = new PGlite();
    const hookSql = await readFile(HOOK_SQL_PATH, "utf8");
    await db.exec(hookSql);

    await db.exec(`
      CREATE TABLE public.orders (
        id      INTEGER PRIMARY KEY,
        status  TEXT,
        total   NUMERIC(12,2),
        paid    BOOLEAN,
        note    TEXT,
        meta    JSONB,
        email   TEXT
      );

      CREATE TRIGGER trg_orders_driftguard_fingerprint
        AFTER INSERT OR UPDATE OR DELETE ON public.orders
        FOR EACH ROW
        EXECUTE FUNCTION public.driftguard_emit_row_fingerprint(
          'id',
          'status',
          'total',
          'paid',
          'meta'
        );
    `);

    unlisten = await db.listen("driftguard_mutations", (payload) => {
      notifications.push(payload);
    });
  });

  after(async () => {
    if (unlisten) {
      await unlisten();
    }
    if (db) {
      await db.close();
    }
  });

  async function runWithGucs(traceKey, runtimeSide, sqlFn) {
    await db.exec("BEGIN");
    try {
      await db.query("SELECT pg_catalog.set_config('driftguard.trace_key', $1, true)", [traceKey]);
      await db.query("SELECT pg_catalog.set_config('driftguard.runtime_side', $1, true)", [
        runtimeSide,
      ]);
      await sqlFn();
      await db.exec("COMMIT");
    } catch (err) {
      await db.exec("ROLLBACK");
      throw err;
    }
  }

  it("matches @driftguard/emitter computeRowFingerprint() byte-for-byte across INSERT, UPDATE, DELETE, NULLs, booleans, decimals, unicode/escapes, and nested jsonb", async () => {
    notifications = [];
    const includeColumns = ["id", "status", "total", "paid", "meta"];
    const piiEmail = "alice.secret@example.org";

    // Case 1: INSERT standard row (numeric 200.00 -> 200)
    const trace1 = "dg-pg-parity-insert-01";
    const meta1 = { z: 1, a: [true, null, { d: "x", b: 2 }] };
    await runWithGucs(trace1, "baseline", async () => {
      await db.query(
        "INSERT INTO public.orders (id, status, total, paid, note, meta, email) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7)",
        [1, "created", "200.00", true, "excluded note", JSON.stringify(meta1), piiEmail],
      );
    });

    // Case 2: UPDATE with decimal 123.50 -> 123.5, false, unicode/quotes/backslashes/newlines
    const trace2 = "dg-pg-parity-update-02";
    const trickyStatus = 'café "quoted" \\slash\nnewline\t✓';
    const meta2 = { k2: [0, -5, "line1\nline2", 'a"b\\c'], k1: { inner: "日本語" } };
    await runWithGucs(trace2, "candidate", async () => {
      await db.query(
        "UPDATE public.orders SET status = $2, total = $3, paid = $4, meta = $5::jsonb WHERE id = $1",
        [1, trickyStatus, "123.50", false, JSON.stringify(meta2)],
      );
    });

    // Case 3: DELETE (uses OLD row)
    const trace3 = "dg-pg-parity-delete-03";
    await runWithGucs(trace3, "baseline", async () => {
      await db.query("DELETE FROM public.orders WHERE id = $1", [1]);
    });

    // Case 4: NULLs across nullable allowlisted columns
    const trace4 = "dg-pg-parity-nulls-04";
    await runWithGucs(trace4, "baseline", async () => {
      await db.query(
        "INSERT INTO public.orders (id, status, total, paid, note, meta, email) VALUES ($1, NULL, NULL, NULL, NULL, NULL, $2)",
        [2, piiEmail],
      );
    });

    // Case 5: Zero and negative integer
    const trace5 = "dg-pg-parity-zero-05";
    await runWithGucs(trace5, "baseline", async () => {
      await db.query(
        "INSERT INTO public.orders (id, status, total, paid, note, meta, email) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7)",
        [-42, "", "0.00", false, "", "[]", piiEmail],
      );
    });

    await waitForNotifications(notifications, 5);
    assert.equal(notifications.length, 5);

    const expectedCases = [
      {
        traceKey: trace1,
        operation: "INSERT",
        runtimeSide: "baseline",
        row: { id: 1, status: "created", total: 200, paid: true, meta: meta1 },
      },
      {
        traceKey: trace2,
        operation: "UPDATE",
        runtimeSide: "candidate",
        row: { id: 1, status: trickyStatus, total: 123.5, paid: false, meta: meta2 },
      },
      {
        traceKey: trace3,
        operation: "DELETE",
        runtimeSide: "baseline",
        row: { id: 1, status: trickyStatus, total: 123.5, paid: false, meta: meta2 },
      },
      {
        traceKey: trace4,
        operation: "INSERT",
        runtimeSide: "baseline",
        row: { id: 2, status: null, total: null, paid: null, meta: null },
      },
      {
        traceKey: trace5,
        operation: "INSERT",
        runtimeSide: "baseline",
        row: { id: -42, status: "", total: 0, paid: false, meta: [] },
      },
    ];

    const correlator = new DbMutationCorrelator({ ttlMs: 10_000 });
    for (let i = 0; i < expectedCases.length; i += 1) {
      const rawPayload = notifications[i];
      const parsed = JSON.parse(rawPayload);
      const expected = expectedCases[i];
      const jsFp = computeRowFingerprint(expected.row, { includeColumns });

      assert.equal(parsed.tableName, "public.orders");
      assert.equal(parsed.operation, expected.operation);
      assert.equal(parsed.runtimeSide, expected.runtimeSide);
      assert.equal(parsed.traceKey, expected.traceKey);
      assert.equal(parsed.columnCount, includeColumns.length);
      assert.match(parsed.rowFingerprint, ROW_FINGERPRINT_PATTERN);
      assert.equal(
        parsed.rowFingerprint,
        jsFp.rowFingerprint,
        `Byte parity mismatch for case ${i + 1} (${expected.traceKey})`,
      );
      assert.equal(rawPayload.includes(piiEmail), false);
      assert.equal(Buffer.byteLength(rawPayload, "utf8") < 8000, true);

      // Payload feeds directly into DbMutationCorrelator cleanly
      const ing = correlator.ingest({ migrationId: MIG_ID, ...parsed });
      assert.equal(ing.accepted, true);
    }
  });

  it("never emits excluded 20 KiB PII/note sentinels and keeps payload under 8000 bytes", async () => {
    notifications = [];
    const hugeEmailSentinel = `SENTINEL_EMAIL_${"X".repeat(20_480)}`;
    const hugeNoteSentinel = `SENTINEL_NOTE_${"Y".repeat(20_480)}`;

    await runWithGucs("dg-pg-pii-excl-0001", "baseline", async () => {
      await db.query(
        "INSERT INTO public.orders (id, status, total, paid, note, meta, email) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7)",
        [
          100,
          "ok",
          "99.95",
          true,
          hugeNoteSentinel,
          JSON.stringify({ tier: "gold" }),
          hugeEmailSentinel,
        ],
      );
    });

    await waitForNotifications(notifications, 1);
    assert.equal(notifications.length, 1);

    const payload = notifications[0];
    assert.equal(Buffer.byteLength(payload, "utf8") < 8000, true);
    assert.equal(payload.includes("SENTINEL_EMAIL_"), false);
    assert.equal(payload.includes("SENTINEL_NOTE_"), false);
    assert.equal(payload.includes("XXXXXXXX"), false);
    assert.equal(payload.includes("YYYYYYYY"), false);

    const parsed = JSON.parse(payload);
    const jsFp = computeRowFingerprint(
      { id: 100, status: "ok", total: 99.95, paid: true, meta: { tier: "gold" } },
      { includeColumns: ["id", "status", "total", "paid", "meta"] },
    );
    assert.equal(parsed.rowFingerprint, jsFp.rowFingerprint);
  });

  it("is a silent no-op (zero pg_notify, zero SQL error) when GUCs are unset or malformed", async () => {
    notifications = [];

    // Unset GUCs
    await db.query(
      "INSERT INTO public.orders (id, status, total, paid, note, meta, email) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7)",
      [200, "no-guc", "1.00", false, "n", "{}", "no-guc@example.org"],
    );

    // trace_key too short
    await runWithGucs("short", "baseline", async () => {
      await db.query(
        "INSERT INTO public.orders (id, status, total, paid, note, meta, email) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7)",
        [201, "short-key", "1.00", false, "n", "{}", "short@example.org"],
      );
    });

    // trace_key with invalid chars (space)
    await runWithGucs("invalid trace key with spaces", "baseline", async () => {
      await db.query(
        "INSERT INTO public.orders (id, status, total, paid, note, meta, email) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7)",
        [202, "bad-key", "1.00", false, "n", "{}", "bad@example.org"],
      );
    });

    // runtime_side = 'admin'
    await runWithGucs("dg-pg-bad-side-0001", "admin", async () => {
      await db.query(
        "INSERT INTO public.orders (id, status, total, paid, note, meta, email) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7)",
        [203, "bad-side", "1.00", false, "n", "{}", "badside@example.org"],
      );
    });

    await sleep(100);
    assert.equal(notifications.length, 0);
  });

  it("emits zero pg_notify when a transaction with valid GUCs rolls back", async () => {
    notifications = [];

    await db.exec("BEGIN");
    await db.query("SELECT pg_catalog.set_config('driftguard.trace_key', $1, true)", [
      "dg-pg-rollback-0001",
    ]);
    await db.query("SELECT pg_catalog.set_config('driftguard.runtime_side', $1, true)", [
      "baseline",
    ]);
    await db.query(
      "INSERT INTO public.orders (id, status, total, paid, note, meta, email) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7)",
      [300, "rolled-back", "50.00", true, "n", "{}", "rb@example.org"],
    );
    await db.exec("ROLLBACK");

    await sleep(100);
    assert.equal(notifications.length, 0);
  });

  it("emits zero pg_notify for a BEFORE trigger attachment", async () => {
    notifications = [];
    await db.exec(`
      CREATE TABLE public.orders_before_test (
        id INTEGER PRIMARY KEY,
        status TEXT
      );
      CREATE TRIGGER trg_orders_before_noop
        BEFORE INSERT ON public.orders_before_test
        FOR EACH ROW
        EXECUTE FUNCTION public.driftguard_emit_row_fingerprint('id', 'status');
    `);

    await runWithGucs("dg-pg-before-noop-01", "baseline", async () => {
      await db.query("INSERT INTO public.orders_before_test (id, status) VALUES (1, 'ok')");
    });

    const rowCheck = await db.query(
      "SELECT id, status FROM public.orders_before_test WHERE id = 1",
    );
    assert.deepEqual(rowCheck.rows, [{ id: 1, status: "ok" }]);
    await sleep(100);
    assert.equal(notifications.length, 0);
  });

  it("exits early cleanly with zero SQL error and zero pg_notify on a 5001-element JSONB array", async () => {
    notifications = [];
    const bigArrayJson = JSON.stringify(Array.from({ length: 5001 }, (_, i) => i));

    await runWithGucs("dg-pg-big-array-001", "baseline", async () => {
      await db.query(
        "INSERT INTO public.orders (id, status, total, paid, note, meta, email) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7)",
        [5001, "big-array", "1.00", false, "n", bigArrayJson, "big@example.org"],
      );
    });

    const rowCheck = await db.query(
      "SELECT jsonb_array_length(meta) AS len FROM public.orders WHERE id = 5001",
    );
    assert.equal(rowCheck.rows[0].len, 5001);
    await sleep(100);
    assert.equal(notifications.length, 0);
  });
});
