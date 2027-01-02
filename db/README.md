# DriftGuard Database Schema & Migrations

This directory contains versioned PostgreSQL migrations, deterministic redacted sample seed fixtures, and opt-in row fingerprint trigger hooks for DriftGuard.

## Layout

- `migrations/0001_initial_schema.sql` — Creates `schema_migrations`, `migrations`, `cutover_policies`, `traffic_traces`, `db_mutation_events`, `gate_evaluations`, triggers, constraints, and targeted B-tree/partial indexes.
- `migrations/0001_initial_schema.down.sql` — Reverse-order teardown for disposable/development environments only.
- `migrations/0002_mutation_event_idempotency.sql` — Additive migration extending `db_mutation_events` with nullable `event_key TEXT CHECK (event_key IS NULL OR event_key ~ '^sha256:[0-9a-f]{64}$')` and partial unique index `uq_db_mutation_events_migration_event_key` on `(migration_id, event_key) WHERE event_key IS NOT NULL`.
- `migrations/0002_mutation_event_idempotency.down.sql` — Reverts `uq_db_mutation_events_migration_event_key`, drops `event_key`, and deletes `'0002_mutation_event_idempotency'` from `schema_migrations`.
- `migrations/0003_gate_p99_breached_column.sql` — Additive migration adding `p99_breached BOOLEAN NOT NULL DEFAULT false` to `gate_evaluations` so consecutive-window latency gating reads typed state instead of parsing `reason` text ([ADR-0013](../docs/adr/0013-gate-p99-column-multiset-matching-and-reconnect-grace.md)).
- `migrations/0003_gate_p99_breached_column.down.sql` — Drops `p99_breached` from `gate_evaluations` and deletes `'0003_gate_p99_breached_column'` from `schema_migrations`.
- `migrations/0004_mutation_event_correlation_status.sql` — Additive migration adding nullable `correlation_status TEXT CHECK (correlation_status IS NULL OR correlation_status IN ('matched', 'mismatch', 'unmatched', 'overflow_duplicate', 'reconnect_degraded'))` to `db_mutation_events` so collector outage/reconnect overlaps persist as explicit `HOLD` signals instead of being dropped or causing false `ROLLBACK`s ([ADR-0013](../docs/adr/0013-gate-p99-column-multiset-matching-and-reconnect-grace.md)).
- `migrations/0004_mutation_event_correlation_status.down.sql` — Drops `correlation_status` from `db_mutation_events` and deletes `'0004_mutation_event_correlation_status'` from `schema_migrations`.
- `seeds/001_sample_migration.sql` — Idempotent, fully redacted fixture dataset (including an out-of-order DB mutation event with `trace_id = NULL` and valid full 64-hex SHA-256 row fingerprints).
- `hooks/row_fingerprint_emitter.sql` — **Opt-in** PostgreSQL 13+ trigger hook (`driftguard_emit_row_fingerprint()`) emitting metadata-only `pg_notify` row fingerprint events (NOT automatically applied by `0001_initial_schema.sql`).

## PostgreSQL Compatibility

- Requires **PostgreSQL 13+** (uses built-in `gen_random_uuid()`, no extension required).
- Compatible with embedded PostgreSQL WASM (`@electric-sql/pglite`) used for local contract/migration verification when Docker/`psql` are unavailable.
- Deployment boundary (v1): single-tenant self-hosted. All child tables are scoped by `migration_id` and linked via composite foreign keys to prevent cross-migration references.

## Applying & Rolling Back Migrations

Using `psql`:

```bash
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/migrations/0001_initial_schema.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/migrations/0002_mutation_event_idempotency.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/migrations/0003_gate_p99_breached_column.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/migrations/0004_mutation_event_correlation_status.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/seeds/001_sample_migration.sql
```

> **Production lock note (`0002_mutation_event_idempotency.sql`):** This migration runs inside `BEGIN ... COMMIT` and executes `CREATE UNIQUE INDEX IF NOT EXISTS uq_db_mutation_events_migration_event_key` (non-concurrent), which acquires a `SHARE` lock blocking concurrent writes (`INSERT`/`UPDATE`/`DELETE`) to `db_mutation_events` for the duration of index creation on large existing tables. Schedule accordingly or apply during a low-write window. In production rollback scenarios, prefer leaving the nullable `event_key` column unused (inline `trace.dbMutations` rows set `event_key IS NULL`).

Rollback (disposable/development databases ONLY):

```bash
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/migrations/0004_mutation_event_correlation_status.down.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/migrations/0003_gate_p99_breached_column.down.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/migrations/0002_mutation_event_idempotency.down.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/migrations/0001_initial_schema.down.sql
```

## Role Separation & Append-Only Audit Safety

`0001_initial_schema.sql` installs a `BEFORE UPDATE OR DELETE` trigger on `gate_evaluations` that rejects mutations unconditionally. For defense in depth in deployed environments, also provision separate roles using the commented grant block at the end of `0001_initial_schema.sql`:

- `driftguard_migrator`: schema migrations only.
- `driftguard_writer`: runtime control plane (`SELECT, INSERT` only on `gate_evaluations`; `UPDATE, DELETE, TRUNCATE` revoked).
- `driftguard_reader`: read-only console/reporting access.

## Key Constraints & Storage Notes

- Preview bodies (`baseline_body`, `candidate_body`) are capped at `octet_length(col::text) <= 65536` bytes. Note that PostgreSQL's `jsonb::text` canonical output inserts single spaces after `:` and `,`, so callers should account for formatting overhead when approaching the 64 KiB cap.
- `captured_headers` is capped at `4096` bytes; `diff_summary` is capped at `16384` bytes.
- No broad GIN indexes are placed on preview JSONB bodies to bound write amplification and disk usage.
- No raw `Authorization`, `Cookie`, `raw_url`, `query_string`, or `raw_body` columns exist anywhere in the schema.

## Opt-In Row Fingerprint Trigger Hook (`hooks/row_fingerprint_emitter.sql`)

`db/hooks/row_fingerprint_emitter.sql` defines `driftguard_emit_row_fingerprint()` (PostgreSQL 13+, uses built-in `pg_catalog.sha256()` and `pg_catalog.trim_scale()`). It is **opt-in** and is **not** installed by `0001_initial_schema.sql`.

- **Installation schema:** `CREATE OR REPLACE FUNCTION driftguard_emit_row_fingerprint()` installs into the caller's current `search_path` schema (for example, run `SET search_path = public;` first if you want it placed in `public`).
- **Safety properties:** Runs as `SECURITY INVOKER` with `SET search_path = pg_catalog, pg_temp`, zero dynamic SQL, zero `SQLERRM` emission, and an iterative `COLLATE "C"` JSONB canonicalizer matching `@driftguard/emitter` byte-for-byte for standard SQL types. Fast-path silent no-op runs before entering the `EXCEPTION` block when correlation GUCs are unset/blank (zero subtransaction XID burn for non-DriftGuard writes).

### Trigger Attachment Example

```sql
CREATE TRIGGER trg_orders_driftguard_fingerprint
    AFTER INSERT OR UPDATE OR DELETE ON public.orders
    FOR EACH ROW
    EXECUTE FUNCTION public.driftguard_emit_row_fingerprint(
        'id',
        'status',
        'total_cents',
        'currency'
    );
```

### Mandatory Transaction-Local GUCs & Security Rules

1. **Always scope GUCs to the transaction** via `SET LOCAL` or `set_config(..., ..., true)` — never leave correlation GUCs set at session scope across pooled connections:
   ```sql
   SELECT pg_catalog.set_config('driftguard.trace_key', $1, true);
   SELECT pg_catalog.set_config('driftguard.runtime_side', 'baseline', true);
   -- Optional notification channel override (default: 'driftguard_mutations'):
   SELECT pg_catalog.set_config('driftguard.notify_channel', 'my_dg_channel', true);
   ```
2. **Bind `runtimeSide` to the authenticated DB connection source:** [`@driftguard/collector`](../packages/collector/src/index.ts) derives `runtimeSide` from the authenticated database connection (baseline DB vs. candidate DB) and rejects & drops any notification whose `driftguard.runtime_side` disagrees.
3. **Never pass HMAC secrets in GUCs** (GUCs may appear in logs, diagnostics, or `pg_stat_activity`).
4. **Unkeyed SHA-256 PII warning:** PostgreSQL emits an **unkeyed** `sha256:...` digest. NEVER include PII, secrets, or low-entropy sensitive columns in `TG_ARGV` because unkeyed digests are vulnerable to offline dictionary/rainbow-table reversal. Allowlisted column identifiers must match `^[A-Za-z_][A-Za-z0-9_]{0,62}$`.
5. **Known JS ↔ PG edge cases:** Extreme float exponents (e.g., `1e-7`) format as fixed decimals via `trim_scale()` in PostgreSQL vs. exponential notation in JS `String(num)`, and `timestamptz`/`date` values format with `+00:00` via `to_jsonb()` vs. `Z` in JS `toISOString()`.

### `pg_notify` Payload Shape (`< 8,000` UTF-8 bytes, zero raw values)

```json
{
  "tableName": "public.orders",
  "operation": "INSERT",
  "runtimeSide": "baseline",
  "traceKey": "dg-00000000-0000-4000-8000-000000000001",
  "rowFingerprint": "sha256:037bf39a0add00dc5a17793c84c064eaac26e0ff4c10ef989722c86f6a02c37a",
  "columnCount": 4,
  "occurredAt": "2027-01-01T12:00:00.123Z"
}
```

### Disabling / Removing the Hook

Unset or omit `driftguard.trace_key` / `driftguard.runtime_side` for an immediate silent no-op, or run `DROP TRIGGER <trigger_name> ON <schema>.<table>;` (and optionally `DROP FUNCTION driftguard_emit_row_fingerprint();`). Business tables are unaffected.

## Live PostgreSQL Verification

Verified against both embedded PostgreSQL WASM (`@electric-sql/pglite`) and a live ephemeral **`PostgreSQL 16.16` (`postgres:16-alpine`) Docker** instance:

- Applied `db/migrations/0001_initial_schema.sql`, `0002_mutation_event_idempotency.sql`, and `0003_gate_p99_breached_column.sql` cleanly (`pglite` contract tests plus live PG16 integration suites for `@driftguard/control-plane` `21/21` and `@driftguard/collector` `6/6`).
- Verified `db/seeds/001_sample_migration.sql` is idempotent across repeated runs.
- Verified least-privilege role grants (`driftguard_migrator`, `driftguard_writer`, `driftguard_reader`), including permission denials for `driftguard_writer` and `driftguard_reader` on restricted actions.
- Verified superuser append-only `gate_evaluations` triggers deny mutations (`UPDATE`, `DELETE`, `TRUNCATE`).
- Verified `db/hooks/row_fingerprint_emitter.sql` exact `PG == JS` `sha256:...` parity on `INSERT`, `UPDATE`, and `DELETE`, plus silent no-op behavior on rollback, `BEFORE` triggers, invalid GUCs, and `5001`-element arrays.
- Verified clean `db/migrations/0001_initial_schema.down.sql` teardown leaving `0` tables/functions, with the ephemeral container removed afterward.
