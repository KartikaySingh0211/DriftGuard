# DriftGuard System Architecture

## High-Level Diagram

```text
                        +-----------------------------------+
                        |       Next.js Control UI          |
                        |  Splits | Diffs | Drift | Gates   |
                        +-----------------+-----------------+
                                          ^
                                          | REST / SSE
                        +-----------------v-----------------+
                        |      NestJS Control Plane         |
                        |  Ingest | Correlator | Gate FSM   |
                        +---+-------------------+-----------+
                            |                   |
           Persist/Query    |                   | Policy / Rollback
                            v                   v
                    +-------+-------+   +---------+---------+
                    |  PostgreSQL   |   |  Migration Proxy  |
                    | Traces/Drift/ |   | (Tee + Guardrail) |
                    +-------+-------+   +----+---------+----+
                            ^                |         |
       Mutation events      |       Baseline |         | Shadow / Canary
     (row fingerprint)      |       (sync)   |         | (async / gated)
                            |                v         v
                        +---+----------------+---------+----+
                        |  Baseline (Python)   Candidate (Rust) |
                        +-----------------------------------+
```

## Data Storage & Scoping Boundary

Implemented in [`db/migrations/0001_initial_schema.sql`](../db/migrations/0001_initial_schema.sql) (PostgreSQL 13+, built-in `gen_random_uuid()`, single-tenant self-hosted v1; see [ADR-0002](adr/0002-data-schema-ingestion-and-redaction-contracts.md)).

### Core Tables

| Table | Role | Key Constraints & Guarantees |
| :--- | :--- | :--- |
| `schema_migrations` | Tracks applied migration versions | Primary key `version` (1..64 chars); optional lowercase 64-hex `checksum_sha256`. |
| `migrations` | Root scope (`id` / `migration_id`) | Unique kebab-case `slug`, status enum (`draft`, `shadow`, `canary`, `paused`, `rolled_back`, `completed`), `shadow_percent`/`canary_percent` (`0..100`), `allow_live_writes` default `false`, `trg_migrations_updated_at` trigger. |
| `cutover_policies` | Immutable versioned policy snapshots | `UNIQUE (migration_id, version)`, `UNIQUE (migration_id, id)`, `hard_parity_floor <= min_parity_rate`, `max_p99_ratio >= 1.00`, `window_seconds` `10..86400`, `ON DELETE RESTRICT` to `migrations`. |
| `traffic_traces` | Correlated, redacted request/response previews | No raw `Authorization`, `Cookie`, `raw_url`, `query_string`, or `raw_body` columns. `CHECK (redaction_applied = true)`, `CHECK (NOT (mode = 'shadow' AND side_effect_mode = 'live_canary'))`, `UNIQUE (migration_id, trace_key)`, `UNIQUE (migration_id, id)`, `UNIQUE (migration_id, id, trace_key)`. Preview caps: `baseline_body`/`candidate_body` `<= 65,536` bytes, `diff_summary` `<= 16,384` bytes, `captured_headers` JSON object `<= 4,096` bytes (`octet_length(col::text)`). |
| `db_mutation_events` | Row-fingerprint mutation events | Required `migration_id`, `trace_key`, `runtime_side`, `table_name`, `operation`, and full SHA-256 `row_fingerprint` (`^sha256:[0-9a-f]{64}$`). Nullable `trace_id` with composite FK `(migration_id, trace_id, trace_key) REFERENCES traffic_traces(migration_id, id, trace_key) ON DELETE RESTRICT` (default `MATCH SIMPLE`) supports out-of-order ingestion while blocking cross-migration/cross-trace linkage when populated. |
| `gate_evaluations` | Append-only cutover gate decisions & manual overrides | Composite FK `(migration_id, policy_id) REFERENCES cutover_policies(migration_id, id) ON DELETE RESTRICT`. Strictly append-only via `trg_gate_evaluations_append_only` (`BEFORE UPDATE OR DELETE`) and `trg_gate_evaluations_no_truncate` (`BEFORE TRUNCATE`). `chk_gate_evaluations_override_fields` enforces null override fields when `is_override = false` and non-blank `override_actor` (`1..128`) + `override_reason` (`10..1000`) when `true`. |

### Cross-Migration Isolation & Indexing

- **Composite `(migration_id, ...)` isolation:** Every child table carries `migration_id NOT NULL` referencing `migrations(id) ON DELETE RESTRICT`, and inter-child relationships (`cutover_policies` → `gate_evaluations`, `traffic_traces` → `db_mutation_events`) use composite foreign keys that forbid linking rows across migrations.
- **Targeted B-tree & partial indexes only (no GIN on preview JSONB bodies):**
  - `idx_traffic_traces_migration_captured_at` on `(migration_id, captured_at DESC)`
  - `idx_traffic_traces_migration_mismatch` partial index `WHERE parity_status = 'mismatch'`
  - `idx_traffic_traces_migration_drift_captured` partial index `WHERE drift_detected = true`
  - `idx_db_mutation_events_migration_trace_side` on `(migration_id, trace_key, runtime_side)`
  - `idx_db_mutation_events_migration_drift_occurred` partial index `WHERE drift_against_baseline = true`
  - `idx_db_mutation_events_migration_trace_id` partial index `WHERE trace_id IS NOT NULL`
  - `idx_gate_evaluations_migration_evaluated_at` on `(migration_id, evaluated_at DESC)`
- **Least-privilege role separation (reference grants in `0001_initial_schema.sql`):** `driftguard_migrator` (DDL), `driftguard_writer` (runtime DML with `UPDATE`, `DELETE`, `TRUNCATE` revoked on `gate_evaluations`), and `driftguard_reader` (read-only). Live server role-grant testing is scheduled for Phases 2–3.

## Redaction & Contract Boundary

All shared payload contracts, fail-closed PII/secret redaction, and HMAC-SHA256 verification live in the zero-runtime-dependency package [`packages/contracts/`](../packages/contracts/src/index.ts):

- **Trust boundary:** Untrusted traffic payloads, headers, URLs, and query strings are scrubbed **before** leaving the data plane / entering ingestion storage using `Object.create(null)` cloning, linear-time scanners, allowlist-first header sanitization, bounded recursion/shape limits, and fail-closed `"[REDACTED:<CATEGORY>]"` markers (zero raw fallback).
- **Contract enforcement:** [`packages/contracts/src/validator.ts`](../packages/contracts/src/validator.ts) and [`packages/contracts/schemas/ingest-correlation.schema.json`](../packages/contracts/schemas/ingest-correlation.schema.json) enforce `additionalProperties: false`, prototype-pollution rejection, `redactionApplied === true`, `shadow` + `live_canary` prohibition, PostgreSQL `jsonb::text` byte-length parity (`estimatePgJsonbByteLength`), strict HMAC-over-Bearer precedence, and non-echoing safe error envelopes.
- Full wire contract and marker reference: [`docs/api-contracts.md`](api-contracts.md).
- Database migration usage and layout: [`db/README.md`](../db/README.md).

## Semantic Diff & Replay Boundary

Deterministic comparison and regression replay live in the workspace package [`packages/diff/`](../packages/diff/src/index.ts) (`@driftguard/diff`), which depends solely on `@driftguard/contracts` (zero external runtime dependencies; see [ADR-0003](adr/0003-semantic-diff-and-replay-engine.md)):

- **Placement in data flow:** `@driftguard/diff` sits between raw baseline/candidate response capture (+ optional `dbMutations` drift signals) and persistence/reporting. Its output `diffSummary` conforms to PostgreSQL's `<= 16,384`-byte `jsonb::text` cap (`estimatePgJsonbByteLength`) and passes `validateIngestionBatch` cleanly.
- **Exact-value-first, context-aware redaction:** Comparisons execute on exact values *before* redaction so mutated secrets/PII are still flagged as `mismatch` and non-finite values (`NaN`, `Infinity`, `-Infinity`) are never coerced to `null`. Sensitive subtrees (via `isSensitiveJsonKey`) emit `"[REDACTED]"` on both sides with zero leakage; non-sensitive previews scrub secrets/PII *before* truncation, followed by a defense-in-depth `redactJsonValue` pass.
- **Anti-suppression volatile-path guard:** A hand-written linear-time allowlist parser strips only explicitly permitted volatile fields and refuses to suppress root, all-wildcard, prototype-pollution, or normalized `PROTECTED_DIFF_KEYS` segments at both parse time and runtime.
- **Fail-closed traversal bounds:** Separate baseline/candidate ancestor `WeakSet`s, shared `maxNodes` budgets, single-sided subtree safety scans, and capped Kuhn bipartite matching (`maxUnorderedArrayLength <= 100`) ensure cycles, DAGs, limit breaches, prototype pollution, and throwing getters always fail closed to `parityStatus: "error"`, `driftDetected: true`.
- **Deterministic CLI replay:** `driftguard-replay` loads validated JSON fixture sets (such as [`fixtures/replay/core-cases.json`](../fixtures/replay/core-cases.json)) with strict size/depth/node caps, fatal UTF-8 decoding, symlink rejection, and atomic `O_CREAT|O_EXCL` report writes, feeding the regression workflow referenced in [`docs/runbooks/rollback-and-drift.md`](runbooks/rollback-and-drift.md).
