import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { PGlite } from "@electric-sql/pglite";
import { validateIngestionBatch } from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");

const UP_SQL_PATH = path.join(REPO_ROOT, "db/migrations/0001_initial_schema.sql");
const DOWN_SQL_PATH = path.join(REPO_ROOT, "db/migrations/0001_initial_schema.down.sql");
const SEED_SQL_PATH = path.join(REPO_ROOT, "db/seeds/001_sample_migration.sql");

const MIGRATION_A_ID = "5b7c8b8e-4c6e-4d5e-9d1a-1234567890ab";
const POLICY_A_ID = "9a1c2d3e-4f5a-4b6c-8d7e-000000000001";
const TRACE_A_ID = "11111111-1111-4111-8111-000000000001";

const MIGRATION_B_ID = "aaaaaaaa-aaaa-4aaa-8aaa-000000000002";
const POLICY_B_ID = "bbbbbbbb-bbbb-4bbb-8bbb-000000000002";
const TRACE_B_ID = "cccccccc-cccc-4ccc-8ccc-000000000002";

const VALID_FP = "sha256:037bf39a0add00dc5a17793c84c064eaac26e0ff4c10ef989722c86f6a02c37a";

async function expectPgError(fn, expectedCodeOrPattern, label) {
  let failed = false;
  try {
    await fn();
  } catch (err) {
    failed = true;
    if (typeof expectedCodeOrPattern === "string") {
      assert.equal(
        err?.code,
        expectedCodeOrPattern,
        `${label}: expected PG error code ${expectedCodeOrPattern}, got ${err?.code} (${err?.message})`,
      );
    } else if (expectedCodeOrPattern instanceof RegExp) {
      assert.match(
        `${err?.code ?? ""} ${err?.message ?? ""}`,
        expectedCodeOrPattern,
        `${label}: error did not match ${expectedCodeOrPattern}: ${err?.message}`,
      );
    }
  }
  assert.equal(failed, true, `${label}: expected PostgreSQL to reject the operation`);
}

async function getRowCounts(db) {
  const tables = [
    "schema_migrations",
    "migrations",
    "cutover_policies",
    "traffic_traces",
    "db_mutation_events",
    "gate_evaluations",
  ];
  const counts = {};
  for (const table of tables) {
    const res = await db.query(`SELECT COUNT(*)::int AS cnt FROM ${table}`);
    counts[table] = res.rows[0].cnt;
  }
  return counts;
}

describe("PostgreSQL schema migration 0001_initial_schema.sql (PGlite WASM)", () => {
  let db;
  let upSql;
  let downSql;
  let seedSql;

  before(async () => {
    upSql = await readFile(UP_SQL_PATH, "utf8");
    downSql = await readFile(DOWN_SQL_PATH, "utf8");
    seedSql = await readFile(SEED_SQL_PATH, "utf8");
    db = new PGlite();
  });

  after(async () => {
    if (db) {
      await db.close();
    }
  });

  it("applies cleanly and creates all expected tables, indexes, and NO broad GIN indexes", async () => {
    await db.exec(upSql);

    const tablesRes = await db.query(`
      SELECT tablename
      FROM pg_tables
      WHERE schemaname = 'public'
      ORDER BY tablename
    `);
    const tables = tablesRes.rows.map((r) => r.tablename);
    assert.deepEqual(tables, [
      "cutover_policies",
      "db_mutation_events",
      "gate_evaluations",
      "migrations",
      "schema_migrations",
      "traffic_traces",
    ]);

    const versionRes = await db.query(
      `SELECT version FROM schema_migrations WHERE version = '0001_initial_schema'`,
    );
    assert.equal(versionRes.rows.length, 1);

    // Ensure privacy-sensitive raw columns do not exist on traffic_traces.
    const colsRes = await db.query(`
      SELECT column_name
      FROM information_schema.columns
      WHERE table_schema = 'public' AND table_name = 'traffic_traces'
    `);
    const colNames = new Set(colsRes.rows.map((r) => r.column_name));
    for (const forbidden of ["authorization", "cookie", "raw_url", "query_string", "raw_body"]) {
      assert.equal(
        colNames.has(forbidden),
        false,
        `traffic_traces must not contain forbidden raw column '${forbidden}'`,
      );
    }

    // Verify all targeted B-tree/partial indexes exist.
    const idxRes = await db.query(`
      SELECT indexname, tablename, indexdef
      FROM pg_indexes
      WHERE schemaname = 'public'
      ORDER BY indexname
    `);
    const idxMap = new Map(idxRes.rows.map((r) => [r.indexname, r]));

    const expectedIndexes = [
      "idx_traffic_traces_migration_captured_at",
      "idx_traffic_traces_migration_mismatch",
      "idx_traffic_traces_migration_drift_captured",
      "idx_db_mutation_events_migration_trace_side",
      "idx_db_mutation_events_migration_drift_occurred",
      "idx_db_mutation_events_migration_trace_id",
      "idx_gate_evaluations_migration_evaluated_at",
    ];
    for (const name of expectedIndexes) {
      assert.equal(idxMap.has(name), true, `Missing expected index: ${name}`);
    }

    // Confirm NO broad GIN index exists anywhere on preview/diff JSONB columns.
    for (const row of idxRes.rows) {
      const defLower = row.indexdef.toLowerCase();
      if (defLower.includes("using gin")) {
        assert.equal(
          defLower.includes("baseline_body") ||
            defLower.includes("candidate_body") ||
            defLower.includes("diff_summary"),
          false,
          `Forbidden GIN index found: ${row.indexname} -> ${row.indexdef}`,
        );
      }
      if (row.tablename === "traffic_traces") {
        assert.equal(
          defLower.includes("using gin"),
          false,
          `Unexpected GIN index on traffic_traces: ${row.indexname}`,
        );
      }
    }

    // Confirm partial predicates exist on the expected partial indexes.
    assert.match(
      idxMap.get("idx_traffic_traces_migration_mismatch").indexdef,
      /WHERE.*parity_status\s*=\s*'mismatch'/i,
    );
    assert.match(
      idxMap.get("idx_traffic_traces_migration_drift_captured").indexdef,
      /WHERE.*drift_detected\s*=\s*true/i,
    );
    assert.match(
      idxMap.get("idx_db_mutation_events_migration_drift_occurred").indexdef,
      /WHERE.*drift_against_baseline\s*=\s*true/i,
    );
    assert.match(
      idxMap.get("idx_db_mutation_events_migration_trace_id").indexdef,
      /WHERE.*trace_id\s+IS\s+NOT\s+NULL/i,
    );
  });

  it("applies seed idempotently (second apply leaves row counts unchanged)", async () => {
    await db.exec(seedSql);
    const firstCounts = await getRowCounts(db);
    assert.deepEqual(firstCounts, {
      schema_migrations: 1,
      migrations: 1,
      cutover_policies: 1,
      traffic_traces: 2,
      db_mutation_events: 3,
      gate_evaluations: 1,
    });

    await db.exec(seedSql);
    const secondCounts = await getRowCounts(db);
    assert.deepEqual(secondCounts, firstCounts);
  });

  it("accepts out-of-order db_mutation_events with trace_id IS NULL and retrieves by (migration_id, trace_key)", async () => {
    const outOfOrderKey = "00-abcd1234abcd1234abcd1234abcd1234-0000111122223333-01";
    await db.query(
      `
      INSERT INTO db_mutation_events (
        migration_id, trace_id, trace_key, runtime_side,
        table_name, operation, row_fingerprint, lag_ms, drift_against_baseline
      ) VALUES ($1, NULL, $2, 'candidate', 'public.orders', 'UPDATE', $3, 15, true)
      `,
      [MIGRATION_A_ID, outOfOrderKey, VALID_FP],
    );

    const res = await db.query(
      `
      SELECT trace_id, trace_key, runtime_side, table_name, operation, drift_against_baseline
      FROM db_mutation_events
      WHERE migration_id = $1 AND trace_key = $2
      `,
      [MIGRATION_A_ID, outOfOrderKey],
    );
    assert.equal(res.rows.length, 1);
    assert.equal(res.rows[0].trace_id, null);
    assert.equal(res.rows[0].trace_key, outOfOrderKey);
    assert.equal(res.rows[0].runtime_side, "candidate");
    assert.equal(res.rows[0].table_name, "public.orders");
    assert.equal(res.rows[0].operation, "UPDATE");
    assert.equal(res.rows[0].drift_against_baseline, true);
  });

  it("enforces all negative schema constraints, composite FKs, append-only triggers, and ON DELETE RESTRICT", async () => {
    // Seed a second migration B with its own policy and trace for cross-migration FK tests.
    await db.query(
      `
      INSERT INTO migrations (id, name, slug, baseline_service, candidate_service)
      VALUES ($1, 'Migration B', 'migration-b', 'svc-b-old', 'svc-b-new')
      `,
      [MIGRATION_B_ID],
    );
    await db.query(
      `
      INSERT INTO cutover_policies (
        id, migration_id, version, min_sample_size, window_seconds,
        min_parity_rate, hard_parity_floor, max_error_rate_delta, max_p99_ratio,
        max_db_drift_events, created_by
      ) VALUES ($1, $2, 1, 50, 120, 0.9900, 0.9500, 0.0100, 1.50, 0, 'tester')
      `,
      [POLICY_B_ID, MIGRATION_B_ID],
    );
    await db.query(
      `
      INSERT INTO traffic_traces (
        id, migration_id, batch_id, trace_key, route_pattern, http_method,
        mode, side_effect_mode, captured_at, redaction_applied, redaction_version
      ) VALUES (
        $1, $2, 'batch-b-1', '00-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-1111111111111111-01',
        'GET /v1/items', 'GET', 'shadow', 'isolated', '2026-12-31T14:00:00Z', true, '1.0.0'
      )
      `,
      [TRACE_B_ID, MIGRATION_B_ID],
    );

    // 1. Cross-migration FK in gate_evaluations (policy B with migration A)
    await expectPgError(
      () =>
        db.query(
          `
          INSERT INTO gate_evaluations (
            migration_id, policy_id, window_start, window_end, sample_count,
            parity_rate, error_rate_delta, db_drift_count, decision, reason
          ) VALUES (
            $1, $2, '2026-12-31T13:55:00Z', '2026-12-31T14:00:00Z', 10,
            1.0000, 0.0000, 0, 'PASS', 'cross-migration policy test'
          )
          `,
          [MIGRATION_A_ID, POLICY_B_ID],
        ),
      "23503",
      "cross-migration FK in gate_evaluations",
    );

    // 2. Cross-migration FK in db_mutation_events (trace B with migration A)
    await expectPgError(
      () =>
        db.query(
          `
          INSERT INTO db_mutation_events (
            migration_id, trace_id, trace_key, runtime_side, table_name,
            operation, row_fingerprint
          ) VALUES (
            $1, $2, '00-crossfk0000000000000000000000000-0000000000000001-01',
            'baseline', 'orders', 'INSERT', $3
          )
          `,
          [MIGRATION_A_ID, TRACE_B_ID, VALID_FP],
        ),
      "23503",
      "cross-migration FK in db_mutation_events",
    );

    // 3. traffic_traces with mode='shadow' and side_effect_mode='live_canary'
    await expectPgError(
      () =>
        db.query(
          `
          INSERT INTO traffic_traces (
            migration_id, batch_id, trace_key, route_pattern, http_method,
            mode, side_effect_mode, captured_at, redaction_applied, redaction_version
          ) VALUES (
            $1, 'batch-neg-1', '00-shadowlive0000000000000000000000-0000000000000001-01',
            'POST /v1/orders', 'POST', 'shadow', 'live_canary',
            '2026-12-31T14:00:00Z', true, '1.0.0'
          )
          `,
          [MIGRATION_A_ID],
        ),
      "23514",
      "shadow + live_canary forbidden",
    );

    // 4. traffic_traces with redaction_applied=false
    await expectPgError(
      () =>
        db.query(
          `
          INSERT INTO traffic_traces (
            migration_id, batch_id, trace_key, route_pattern, http_method,
            mode, side_effect_mode, captured_at, redaction_applied, redaction_version
          ) VALUES (
            $1, 'batch-neg-2', '00-unredacted0000000000000000000000-0000000000000001-01',
            'GET /v1/orders', 'GET', 'shadow', 'isolated',
            '2026-12-31T14:00:00Z', false, '1.0.0'
          )
          `,
          [MIGRATION_A_ID],
        ),
      "23514",
      "redaction_applied=false forbidden",
    );

    // 5. traffic_traces with route_pattern containing ?token=secret, #frag, CR, LF
    const badRoutes = [
      ["query string", "GET /v1/orders?token=secret"],
      ["fragment", "GET /v1/orders#frag"],
      ["carriage return", "GET /v1/orders\rfoo"],
      ["line feed", "GET /v1/orders\nfoo"],
    ];
    for (let i = 0; i < badRoutes.length; i += 1) {
      const [label, badRoute] = badRoutes[i];
      await expectPgError(
        () =>
          db.query(
            `
            INSERT INTO traffic_traces (
              migration_id, batch_id, trace_key, route_pattern, http_method,
              mode, side_effect_mode, captured_at, redaction_applied, redaction_version
            ) VALUES (
              $1, 'batch-neg-route', $2, $3, 'GET', 'shadow', 'isolated',
              '2026-12-31T14:00:00Z', true, '1.0.0'
            )
            `,
            [
              MIGRATION_A_ID,
              `00-badroute00000000000000000000000${i}-0000000000000001-01`,
              badRoute,
            ],
          ),
        "23514",
        `route_pattern with ${label}`,
      );
    }

    // 6. Oversized baseline_body (> 65536 bytes)
    const oversizedBody = JSON.stringify({ data: "x".repeat(66_000) });
    await expectPgError(
      () =>
        db.query(
          `
          INSERT INTO traffic_traces (
            migration_id, batch_id, trace_key, route_pattern, http_method,
            mode, side_effect_mode, captured_at, baseline_body,
            redaction_applied, redaction_version
          ) VALUES (
            $1, 'batch-neg-size', '00-bigbaseline000000000000000000000-0000000000000001-01',
            'GET /v1/orders', 'GET', 'shadow', 'isolated',
            '2026-12-31T14:00:00Z', $2::jsonb, true, '1.0.0'
          )
          `,
          [MIGRATION_A_ID, oversizedBody],
        ),
      "23514",
      "oversized baseline_body (> 65536 bytes)",
    );

    // 7. Oversized candidate_body (> 65536 bytes)
    await expectPgError(
      () =>
        db.query(
          `
          INSERT INTO traffic_traces (
            migration_id, batch_id, trace_key, route_pattern, http_method,
            mode, side_effect_mode, captured_at, candidate_body,
            redaction_applied, redaction_version
          ) VALUES (
            $1, 'batch-neg-size', '00-bigcandidate00000000000000000000-0000000000000001-01',
            'GET /v1/orders', 'GET', 'shadow', 'isolated',
            '2026-12-31T14:00:00Z', $2::jsonb, true, '1.0.0'
          )
          `,
          [MIGRATION_A_ID, oversizedBody],
        ),
      "23514",
      "oversized candidate_body (> 65536 bytes)",
    );

    // 8. Oversized captured_headers (> 4096 bytes)
    const oversizedHeaders = JSON.stringify({ "x-request-id": "h".repeat(4200) });
    await expectPgError(
      () =>
        db.query(
          `
          INSERT INTO traffic_traces (
            migration_id, batch_id, trace_key, route_pattern, http_method,
            mode, side_effect_mode, captured_at, captured_headers,
            redaction_applied, redaction_version
          ) VALUES (
            $1, 'batch-neg-hdr', '00-bighdr00000000000000000000000000-0000000000000001-01',
            'GET /v1/orders', 'GET', 'shadow', 'isolated',
            '2026-12-31T14:00:00Z', $2::jsonb, true, '1.0.0'
          )
          `,
          [MIGRATION_A_ID, oversizedHeaders],
        ),
      "23514",
      "oversized captured_headers (> 4096 bytes)",
    );

    // 9. db_mutation_events with truncated or uppercase row_fingerprint
    const badFingerprints = [
      ["truncated", "sha256:037bf39a"],
      ["uppercase", `sha256:${"A".repeat(64)}`],
      ["missing prefix", "0".repeat(64)],
    ];
    for (const [label, fp] of badFingerprints) {
      await expectPgError(
        () =>
          db.query(
            `
            INSERT INTO db_mutation_events (
              migration_id, trace_id, trace_key, runtime_side,
              table_name, operation, row_fingerprint
            ) VALUES (
              $1, $2, '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
              'baseline', 'orders', 'INSERT', $3
            )
            `,
            [MIGRATION_A_ID, TRACE_A_ID, fp],
          ),
        "23514",
        `db_mutation_events ${label} row_fingerprint`,
      );
    }

    // 10. gate_evaluations with is_override=true and missing actor or short reason (< 10 chars)
    const badOverrides = [
      ["missing actor", null, "approved after incident review"],
      ["blank actor", "   ", "approved after incident review"],
      ["missing reason", "oncall-alice", null],
      ["short reason (9 chars)", "oncall-alice", "too short"],
      ["padded short reason", "oncall-alice", "   short   "],
    ];
    for (const [label, actor, reason] of badOverrides) {
      await expectPgError(
        () =>
          db.query(
            `
            INSERT INTO gate_evaluations (
              migration_id, policy_id, window_start, window_end, sample_count,
              parity_rate, error_rate_delta, db_drift_count, decision, reason,
              is_override, override_actor, override_reason
            ) VALUES (
              $1, $2, '2026-12-31T13:55:00Z', '2026-12-31T14:00:00Z', 100,
              0.9900, 0.0000, 0, 'PASS', 'manual override test',
              true, $3, $4
            )
            `,
            [MIGRATION_A_ID, POLICY_A_ID, actor, reason],
          ),
        "23514",
        `gate_evaluations override with ${label}`,
      );
    }

    // Valid override succeeds.
    await db.query(
      `
      INSERT INTO gate_evaluations (
        migration_id, policy_id, window_start, window_end, sample_count,
        parity_rate, error_rate_delta, db_drift_count, decision, reason,
        is_override, override_actor, override_reason
      ) VALUES (
        $1, $2, '2026-12-31T13:55:00Z', '2026-12-31T14:00:00Z', 100,
        0.9900, 0.0000, 0, 'PASS', 'valid override test',
        true, 'oncall-alice', 'Approved per INC-2026-1234 after manual audit'
      )
      `,
      [MIGRATION_A_ID, POLICY_A_ID],
    );

    // 11. gate_evaluations append-only trigger blocks both UPDATE and DELETE.
    await expectPgError(
      () =>
        db.query(`UPDATE gate_evaluations SET decision = 'PASS' WHERE migration_id = $1`, [
          MIGRATION_A_ID,
        ]),
      "23001",
      "gate_evaluations UPDATE blocked by append-only trigger",
    );
    await expectPgError(
      () => db.query(`DELETE FROM gate_evaluations WHERE migration_id = $1`, [MIGRATION_A_ID]),
      "23001",
      "gate_evaluations DELETE blocked by append-only trigger",
    );

    // 12. ON DELETE RESTRICT prevents deleting a migration with dependent rows.
    await expectPgError(
      () => db.query(`DELETE FROM migrations WHERE id = $1`, [MIGRATION_A_ID]),
      "23503",
      "ON DELETE RESTRICT on migrations with dependent rows",
    );
    await expectPgError(
      () => db.query(`DELETE FROM migrations WHERE id = $1`, [MIGRATION_B_ID]),
      "23503",
      "ON DELETE RESTRICT on migrations B with dependent rows",
    );

    // 13. set_updated_at trigger executes cleanly on migrations UPDATE.
    const beforeUpd = await db.query(`SELECT updated_at FROM migrations WHERE id = $1`, [
      MIGRATION_A_ID,
    ]);
    await db.query(`UPDATE migrations SET shadow_percent = 30 WHERE id = $1`, [MIGRATION_A_ID]);
    const afterUpd = await db.query(
      `SELECT shadow_percent, updated_at FROM migrations WHERE id = $1`,
      [MIGRATION_A_ID],
    );
    assert.equal(afterUpd.rows[0].shadow_percent, 30);
    assert.notEqual(
      new Date(afterUpd.rows[0].updated_at).getTime(),
      new Date(beforeUpd.rows[0].updated_at).getTime(),
      "set_updated_at trigger should update updated_at timestamp",
    );
  });

  it("tears down cleanly with 0001_initial_schema.down.sql leaving zero tables/functions and re-applies cleanly", async () => {
    await db.exec(downSql);

    const tablesRes = await db.query(`
      SELECT tablename FROM pg_tables WHERE schemaname = 'public'
    `);
    assert.deepEqual(tablesRes.rows, []);

    const funcsRes = await db.query(`
      SELECT p.proname
      FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
      WHERE n.nspname = 'public'
        AND p.proname IN ('set_updated_at', 'prevent_gate_evaluation_mutation')
    `);
    assert.deepEqual(funcsRes.rows, []);

    // Re-apply cleanly from empty database.
    await db.exec(upSql);
    await db.exec(seedSql);
    const counts = await getRowCounts(db);
    assert.equal(counts.migrations, 1);
    assert.equal(counts.traffic_traces, 2);
    assert.equal(counts.db_mutation_events, 3);
    assert.equal(counts.gate_evaluations, 1);
  });

  it("enforces Phase 1.1 fix regression constraints (blank route, array headers, mismatched trace_key FK, TRUNCATE, override bounds, PG jsonb round-trip)", async () => {
    // 1. traffic_traces whitespace-only route_pattern rejected (23514)
    await expectPgError(
      () =>
        db.query(
          `
          INSERT INTO traffic_traces (
            migration_id, batch_id, trace_key, route_pattern, http_method,
            mode, side_effect_mode, captured_at, redaction_applied, redaction_version
          ) VALUES (
            $1, 'batch-reg-1', '00-blankroute0000000000000000000000-0000000000000001-01',
            '   ', 'GET', 'shadow', 'isolated', '2026-12-31T14:00:00Z', true, '1.0.0'
          )
          `,
          [MIGRATION_A_ID],
        ),
      "23514",
      "whitespace-only route_pattern rejected",
    );

    // 2. traffic_traces non-object captured_headers (JSON array []) rejected (23514)
    await expectPgError(
      () =>
        db.query(
          `
          INSERT INTO traffic_traces (
            migration_id, batch_id, trace_key, route_pattern, http_method,
            mode, side_effect_mode, captured_at, captured_headers,
            redaction_applied, redaction_version
          ) VALUES (
            $1, 'batch-reg-2', '00-arrheaders0000000000000000000000-0000000000000001-01',
            'GET /v1/orders', 'GET', 'shadow', 'isolated', '2026-12-31T14:00:00Z',
            '[]'::jsonb, true, '1.0.0'
          )
          `,
          [MIGRATION_A_ID],
        ),
      "23514",
      "non-object captured_headers rejected",
    );

    // 3. db_mutation_events mismatched (trace_id, trace_key) rejected (23503)
    await expectPgError(
      () =>
        db.query(
          `
          INSERT INTO db_mutation_events (
            migration_id, trace_id, trace_key, runtime_side,
            table_name, operation, row_fingerprint
          ) VALUES (
            $1, $2, '00-mismatchedkey0000000000000000000-0000000000000001-01',
            'baseline', 'orders', 'INSERT', $3
          )
          `,
          [MIGRATION_A_ID, TRACE_A_ID, VALID_FP],
        ),
      "23503",
      "db_mutation_events mismatched (trace_id, trace_key) rejected",
    );

    // 4. gate_evaluations is_override=false with non-null override_actor / override_reason rejected (23514)
    await expectPgError(
      () =>
        db.query(
          `
          INSERT INTO gate_evaluations (
            migration_id, policy_id, window_start, window_end, sample_count,
            parity_rate, error_rate_delta, db_drift_count, decision, reason,
            is_override, override_actor, override_reason
          ) VALUES (
            $1, $2, '2026-12-31T13:55:00Z', '2026-12-31T14:00:00Z', 10,
            1.0000, 0.0000, 0, 'PASS', 'non-override with actor',
            false, 'alice', NULL
          )
          `,
          [MIGRATION_A_ID, POLICY_A_ID],
        ),
      "23514",
      "is_override=false with override_actor rejected",
    );

    await expectPgError(
      () =>
        db.query(
          `
          INSERT INTO gate_evaluations (
            migration_id, policy_id, window_start, window_end, sample_count,
            parity_rate, error_rate_delta, db_drift_count, decision, reason,
            is_override, override_actor, override_reason
          ) VALUES (
            $1, $2, '2026-12-31T13:55:00Z', '2026-12-31T14:00:00Z', 10,
            1.0000, 0.0000, 0, 'PASS', 'non-override with reason',
            false, NULL, 'some stray override reason text'
          )
          `,
          [MIGRATION_A_ID, POLICY_A_ID],
        ),
      "23514",
      "is_override=false with override_reason rejected",
    );

    // 5. gate_evaluations override_reason > 1000 chars or containing control chars rejected (23514)
    await expectPgError(
      () =>
        db.query(
          `
          INSERT INTO gate_evaluations (
            migration_id, policy_id, window_start, window_end, sample_count,
            parity_rate, error_rate_delta, db_drift_count, decision, reason,
            is_override, override_actor, override_reason
          ) VALUES (
            $1, $2, '2026-12-31T13:55:00Z', '2026-12-31T14:00:00Z', 10,
            1.0000, 0.0000, 0, 'PASS', 'override reason too long',
            true, 'oncall-alice', $3
          )
          `,
          [MIGRATION_A_ID, POLICY_A_ID, "a".repeat(1001)],
        ),
      "23514",
      "override_reason > 1000 chars rejected",
    );

    await expectPgError(
      () =>
        db.query(
          `
          INSERT INTO gate_evaluations (
            migration_id, policy_id, window_start, window_end, sample_count,
            parity_rate, error_rate_delta, db_drift_count, decision, reason,
            is_override, override_actor, override_reason
          ) VALUES (
            $1, $2, '2026-12-31T13:55:00Z', '2026-12-31T14:00:00Z', 10,
            1.0000, 0.0000, 0, 'PASS', 'override reason with ctrl char',
            true, 'oncall-alice', 'Valid override\nwith newline'
          )
          `,
          [MIGRATION_A_ID, POLICY_A_ID],
        ),
      "23514",
      "override_reason with control char rejected",
    );

    // 6. gate_evaluations TRUNCATE blocked by trg_gate_evaluations_no_truncate (23001)
    await expectPgError(
      () => db.exec(`TRUNCATE TABLE gate_evaluations`),
      "23001",
      "gate_evaluations TRUNCATE blocked by trigger",
    );

    // 7. End-to-end PG round-trip: dense baseline_body accepted by validateIngestionBatch inserts cleanly.
    const denseBody = {};
    for (let i = 0; i < 60; i += 1) {
      denseBody[`k${String(i).padStart(2, "0")}`] = Array.from({ length: 300 }, (_, j) => j % 10);
    }
    const batch = {
      migrationId: MIGRATION_A_ID,
      batchId: "batch-roundtrip-dense",
      traces: [
        {
          traceKey: "00-roundtripdense000000000000000000-0000000000000001-01",
          routePattern: "POST /v1/dense",
          httpMethod: "POST",
          mode: "shadow",
          sideEffectMode: "isolated",
          capturedAt: "2026-12-31T14:05:00Z",
          baseline: { status: 200, latencyMs: 12, body: denseBody },
          redactionApplied: true,
          redactionVersion: "1.0.0",
          redactedFieldCount: 0,
        },
      ],
    };
    const validated = validateIngestionBatch(batch, "req-roundtrip-dense");
    assert.equal(validated.ok, true, `Expected dense batch near 65536 PG bytes to pass validator`);
    const trace = validated.value.traces[0];
    const insertRes = await db.query(
      `
      INSERT INTO traffic_traces (
        migration_id, batch_id, trace_key, route_pattern, http_method,
        mode, side_effect_mode, captured_at, baseline_body,
        redaction_applied, redaction_version
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10, $11)
      RETURNING octet_length(baseline_body::text) AS pg_bytes
      `,
      [
        validated.value.migrationId,
        validated.value.batchId,
        trace.traceKey,
        trace.routePattern,
        trace.httpMethod,
        trace.mode,
        trace.sideEffectMode,
        trace.capturedAt,
        JSON.stringify(trace.baseline.body),
        trace.redactionApplied,
        trace.redactionVersion,
      ],
    );
    assert.equal(insertRes.rows[0].pg_bytes <= 65_536, true);
    assert.equal(insertRes.rows[0].pg_bytes > 50_000, true);
  });

  it("applies and rolls back 0002_mutation_event_idempotency.sql idempotently", async () => {
    const up0002 = await readFile(
      path.join(REPO_ROOT, "db/migrations/0002_mutation_event_idempotency.sql"),
      "utf8",
    );
    const down0002 = await readFile(
      path.join(REPO_ROOT, "db/migrations/0002_mutation_event_idempotency.down.sql"),
      "utf8",
    );

    await db.exec(up0002);
    // Idempotent re-apply
    await db.exec(up0002);

    const verRes = await db.query(
      `SELECT version FROM schema_migrations WHERE version = '0002_mutation_event_idempotency'`,
    );
    assert.equal(verRes.rows.length, 1);

    const eventKey = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const orphanKey = "00-idempotency-key-0000000000000000001-01";

    await db.query(
      `INSERT INTO db_mutation_events (
        migration_id, trace_id, trace_key, event_key, runtime_side,
        table_name, operation, row_fingerprint
      ) VALUES ($1, NULL, $2, $3, 'baseline', 'public.orders', 'INSERT', $4)`,
      [MIGRATION_A_ID, orphanKey, eventKey, VALID_FP],
    );

    // Duplicate (migration_id, event_key) rejected (23505)
    await expectPgError(
      () =>
        db.query(
          `INSERT INTO db_mutation_events (
            migration_id, trace_id, trace_key, event_key, runtime_side,
            table_name, operation, row_fingerprint
          ) VALUES ($1, NULL, $2, $3, 'baseline', 'public.orders', 'INSERT', $4)`,
          [MIGRATION_A_ID, orphanKey, eventKey, VALID_FP],
        ),
      "23505",
      "duplicate (migration_id, event_key) rejected",
    );

    // Invalid event_key format rejected (23514)
    await expectPgError(
      () =>
        db.query(
          `INSERT INTO db_mutation_events (
            migration_id, trace_id, trace_key, event_key, runtime_side,
            table_name, operation, row_fingerprint
          ) VALUES ($1, NULL, $2, 'not-a-sha256', 'baseline', 'public.orders', 'INSERT', $3)`,
          [MIGRATION_A_ID, orphanKey, VALID_FP],
        ),
      "23514",
      "invalid event_key CHECK rejected",
    );

    // Multiple NULL event_key rows allowed
    await db.query(
      `INSERT INTO db_mutation_events (
        migration_id, trace_id, trace_key, event_key, runtime_side,
        table_name, operation, row_fingerprint
      ) VALUES ($1, NULL, $2, NULL, 'baseline', 'public.orders', 'UPDATE', $3),
               ($1, NULL, $2, NULL, 'baseline', 'public.orders', 'UPDATE', $3)`,
      [MIGRATION_A_ID, orphanKey, VALID_FP],
    );

    await db.exec(down0002);
    const colRes = await db.query(
      `SELECT column_name
       FROM information_schema.columns
       WHERE table_schema = 'public' AND table_name = 'db_mutation_events' AND column_name = 'event_key'`,
    );
    assert.equal(colRes.rows.length, 0);
  });

  it("applies and rolls back 0003_gate_p99_breached_column.sql idempotently while keeping append-only triggers active", async () => {
    const up0003 = await readFile(
      path.join(REPO_ROOT, "db/migrations/0003_gate_p99_breached_column.sql"),
      "utf8",
    );
    const down0003 = await readFile(
      path.join(REPO_ROOT, "db/migrations/0003_gate_p99_breached_column.down.sql"),
      "utf8",
    );

    await db.exec(up0003);
    // Idempotent re-apply
    await db.exec(up0003);

    const verRes = await db.query(
      `SELECT version FROM schema_migrations WHERE version = '0003_gate_p99_breached_column'`,
    );
    assert.equal(verRes.rows.length, 1);

    // Existing rows default to p99_breached = false
    const existingRes = await db.query(`SELECT p99_breached FROM gate_evaluations`);
    assert.ok(existingRes.rows.length >= 1);
    assert.equal(
      existingRes.rows.every((r) => r.p99_breached === false),
      true,
    );

    // Explicit p99_breached = true persists cleanly
    const insRes = await db.query(
      `INSERT INTO gate_evaluations (
        migration_id, policy_id, window_start, window_end, sample_count,
        parity_rate, error_rate_delta, p99_ratio, p99_breached, db_drift_count,
        decision, reason
      ) VALUES (
        $1, $2, '2026-12-31T14:10:00Z', '2026-12-31T14:15:00Z', 50,
        1.0000, 0.0000, 2.100, true, 0,
        'PASS', 'p99_spike_watch: test'
      )
      RETURNING id, p99_breached`,
      [MIGRATION_A_ID, POLICY_A_ID],
    );
    assert.equal(insRes.rows[0].p99_breached, true);
    const insertedId = insRes.rows[0].id;

    // Append-only triggers MUST remain intact after ALTER TABLE ADD COLUMN
    await expectPgError(
      () =>
        db.query(`UPDATE gate_evaluations SET p99_breached = false WHERE id = $1`, [insertedId]),
      "23001",
      "gate_evaluations UPDATE still blocked after 0003 migration",
    );
    await expectPgError(
      () => db.query(`DELETE FROM gate_evaluations WHERE id = $1`, [insertedId]),
      "23001",
      "gate_evaluations DELETE still blocked after 0003 migration",
    );
    await expectPgError(
      () => db.exec(`TRUNCATE TABLE gate_evaluations`),
      "23001",
      "gate_evaluations TRUNCATE still blocked after 0003 migration",
    );

    // Down migration removes column and version row cleanly
    await db.exec(down0003);
    const colRes = await db.query(
      `SELECT column_name
       FROM information_schema.columns
       WHERE table_schema = 'public' AND table_name = 'gate_evaluations' AND column_name = 'p99_breached'`,
    );
    assert.equal(colRes.rows.length, 0);
    const verAfterDown = await db.query(
      `SELECT version FROM schema_migrations WHERE version = '0003_gate_p99_breached_column'`,
    );
    assert.equal(verAfterDown.rows.length, 0);
  });

  it("applies and rolls back 0004_mutation_event_correlation_status.sql idempotently with CHECK enforcement", async () => {
    const up0004 = await readFile(
      path.join(REPO_ROOT, "db/migrations/0004_mutation_event_correlation_status.sql"),
      "utf8",
    );
    const down0004 = await readFile(
      path.join(REPO_ROOT, "db/migrations/0004_mutation_event_correlation_status.down.sql"),
      "utf8",
    );

    await db.exec(up0004);
    await db.exec(up0004);

    const verRes = await db.query(
      `SELECT version FROM schema_migrations WHERE version = '0004_mutation_event_correlation_status'`,
    );
    assert.equal(verRes.rows.length, 1);

    const okRes = await db.query(
      `INSERT INTO db_mutation_events (
        migration_id, trace_key, runtime_side, table_name, operation,
        row_fingerprint, drift_against_baseline, correlation_status
      ) VALUES (
        $1, '00-0004-hold-test-00000000000001-01', 'baseline', 'public.orders', 'INSERT',
        'sha256:${"a".repeat(64)}', false, 'reconnect_degraded'
      ) RETURNING correlation_status`,
      [MIGRATION_A_ID],
    );
    assert.equal(okRes.rows[0].correlation_status, "reconnect_degraded");

    await expectPgError(
      () =>
        db.query(
          `INSERT INTO db_mutation_events (
            migration_id, trace_key, runtime_side, table_name, operation,
            row_fingerprint, drift_against_baseline, correlation_status
          ) VALUES (
            $1, '00-0004-bad-test-000000000000001-01', 'baseline', 'public.orders', 'INSERT',
            'sha256:${"b".repeat(64)}', false, 'invalid_status'
          )`,
          [MIGRATION_A_ID],
        ),
      "23514",
      "invalid correlation_status must be rejected by CHECK constraint",
    );

    await db.exec(down0004);
    const colRes = await db.query(
      `SELECT column_name
       FROM information_schema.columns
       WHERE table_schema = 'public' AND table_name = 'db_mutation_events' AND column_name = 'correlation_status'`,
    );
    assert.equal(colRes.rows.length, 0);
  });
});
