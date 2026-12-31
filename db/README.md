# DriftGuard Database Schema & Migrations

This directory contains versioned PostgreSQL migrations and deterministic, redacted sample seed fixtures for DriftGuard Phase 1.1.

## Layout

- `migrations/0001_initial_schema.sql` — Creates `schema_migrations`, `migrations`, `cutover_policies`, `traffic_traces`, `db_mutation_events`, `gate_evaluations`, triggers, constraints, and targeted B-tree/partial indexes.
- `migrations/0001_initial_schema.down.sql` — Reverse-order teardown for disposable/development environments only.
- `seeds/001_sample_migration.sql` — Idempotent, fully redacted fixture dataset (including an out-of-order DB mutation event with `trace_id = NULL` and valid full 64-hex SHA-256 row fingerprints).

## PostgreSQL Compatibility

- Requires **PostgreSQL 13+** (uses built-in `gen_random_uuid()`, no extension required).
- Compatible with embedded PostgreSQL WASM (`@electric-sql/pglite`) used for local contract/migration verification when Docker/`psql` are unavailable.
- Deployment boundary (v1): single-tenant self-hosted. All child tables are scoped by `migration_id` and linked via composite foreign keys to prevent cross-migration references.

## Applying & Rolling Back Migrations

Using `psql`:

```bash
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/migrations/0001_initial_schema.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/seeds/001_sample_migration.sql
```

Rollback (disposable/development databases ONLY):

```bash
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
