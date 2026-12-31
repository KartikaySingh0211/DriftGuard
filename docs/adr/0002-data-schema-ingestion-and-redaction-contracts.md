# ADR-0002: Data Schema, Ingestion Contract, and Fail-Closed Redaction Architecture

- **Date:** 2026-12-31
- **Status:** Accepted
- **Owner:** Repository Maintainer

## Context & Problem
DriftGuard Phase 1.1 establishes the storage schema, batched correlation ingestion contract, and PII/secret redaction library before any proxy or API server is built. The design must satisfy strict zero-downtime, data-integrity, and security requirements:

- Correlate baseline responses, candidate responses, and asynchronous database mutation fingerprints under a shared correlation key without losing out-of-order events.
- Enforce hard safety invariants at both the validator and database layers: no `shadow` traffic with `side_effect_mode = 'live_canary'`, `redaction_applied = true` on every persisted trace, and append-only audit history for cutover gate evaluations.
- Prevent secrets, credentials, payment cards, and PII from ever reaching PostgreSQL, logs, or stored diffs, failing closed on malformed, oversized, or adversarial inputs.
- Bound JSONB storage and index write amplification so high-volume trace capture cannot cause unbounded row bloat or memory exhaustion.
- Keep the initial deployment boundary honest and maintainable as a single-tenant, self-hosted v1 product.

## Options Considered

### 1. Database Engine
1. **Option A — SQLite**
   - *Pros:* Zero-service embedded file, minimal local setup.
   - *Cons / Why rejected:* Weaker parity for `JSONB`, strict `CHECK` regexes, concurrent multi-writer workloads, role separation (`GRANT`/`REVOKE`), and composite foreign-key constraints needed by the control plane.
2. **Option B — MongoDB / Document Store**
   - *Pros:* Flexible nested trace documents without relational schema migrations.
   - *Cons / Why rejected:* Lacks native relational composite foreign keys, `ON DELETE RESTRICT` integrity guarantees, and database-enforced append-only triggers for `gate_evaluations`.
3. **Option C — PostgreSQL 13+ (Chosen)**
   - *Pros:* Built-in `gen_random_uuid()`, strong `JSONB` with `octet_length(col::text)` checks, native POSIX regex `CHECK` constraints, composite foreign keys, PL/pgSQL append-only triggers, partial B-tree indexes, and least-privilege role separation (`driftguard_migrator`, `driftguard_writer`, `driftguard_reader`).
   - *Cons:* Requires managing a PostgreSQL server in deployed environments (mitigated locally by embedded `@electric-sql/pglite` WASM for contract/migration tests).

### 2. Scoping & Cross-Migration Isolation
1. **Option A — Premature `tenant_id` / Row-Level Security (RLS) Multi-Tenancy**
   - *Pros:* Ready for future SaaS multi-tenancy from day one.
   - *Cons / Why rejected:* Adds schema, query, and test complexity without an implemented tenant auth layer or RLS policies yet, risking a false sense of tenant isolation.
2. **Option B — Global IDs and Single-Column Foreign Keys**
   - *Pros:* Fewer `UNIQUE` constraints and shorter FK definitions.
   - *Cons / Why rejected:* Permits accidental cross-migration linkage (e.g., attaching a `db_mutation_events` row or `gate_evaluations` record to a trace/policy belonging to a different migration).
3. **Option C — Single-Tenant v1 with Mandatory `migration_id` + Composite FKs (Chosen)**
   - *Pros:* Keeps v1 focused on self-hosted single-tenant operation while enforcing strict cross-migration isolation at the storage layer via `UNIQUE (migration_id, id)` on `cutover_policies` and `traffic_traces`, `UNIQUE (migration_id, id, trace_key)` on `traffic_traces`, and matching composite foreign keys with `ON DELETE RESTRICT`.
   - *Cons:* Future multi-tenant SaaS support will require an explicit additive migration introducing `tenant_id`, RLS policies, and auth scoping.

### 3. Out-of-Order Database Mutation Events
1. **Option A — `trace_id NOT NULL` on `db_mutation_events`**
   - *Pros:* Guarantees every mutation row immediately links to a `traffic_traces` primary key.
   - *Cons / Why rejected:* Forces ingestion to drop, buffer indefinitely, or retry DB mutation events that arrive before their correlated HTTP trace batch.
2. **Option B — Omit the Foreign Key to `traffic_traces`**
   - *Pros:* Simple writes regardless of arrival order.
   - *Cons / Why rejected:* Allows silent cross-migration or cross-trace corruption if a writer links a mutation to the wrong `trace_id` or `trace_key`.
3. **Option C — Nullable `trace_id` + Required `trace_key` + Composite FK `MATCH SIMPLE` (Chosen)**
   - *Pros:* Accepts out-of-order DB mutation events (`trace_id IS NULL`) queryable via `(migration_id, trace_key, runtime_side)`, while guaranteeing that whenever `trace_id` is populated, `(migration_id, trace_id, trace_key)` matches the exact parent row in `traffic_traces` (PostgreSQL default `MATCH SIMPLE`).
   - *Cons:* Phase 3.1's correlation pipeline must backfill `trace_id` when the matching trace arrives and reconcile orphaned mutation events.

### 4. JSONB Storage & Indexing
1. **Option A — Unbounded JSONB Columns + Broad GIN Indexes**
   - *Pros:* Preserves arbitrarily large payloads and supports ad-hoc deep JSON path queries.
   - *Cons / Why rejected:* Severe write amplification, index bloat, memory/storage DoS risk from oversized payloads, and higher cost for trace retention.
2. **Option B — Capped Preview JSONB with `jsonb::text` Parity Estimator + Targeted B-Tree/Partial Indexes (Chosen)**
   - *Pros:* Hard-caps `baseline_body` and `candidate_body` at `65,536` bytes (64 KiB), `diff_summary` at `16,384` bytes (16 KiB), and `captured_headers` at `4,096` bytes (4 KiB). `estimatePgJsonbByteLength()` accounts for PostgreSQL's canonical `": "` and `", "` spacing outside string literals so client/validator checks agree with `octet_length(col::text)` `CHECK` constraints. Only targeted B-tree and partial indexes are created (no broad GIN index on preview bodies).
   - *Cons:* Large responses are truncated/replaced with `"[REDACTED:OVERSIZED]"`; deep arbitrary JSON-key searches are not indexed in v1.

### 5. Redaction Strategy
1. **Option A — Third-Party Redaction Libraries**
   - *Pros:* Faster initial wiring with community pattern lists.
   - *Cons / Why rejected:* Expands runtime supply-chain surface and rarely guarantees fail-closed error handling, `Object.create(null)` prototype-safe cloning, linear-time scanning, and PostgreSQL `jsonb::text` byte-cap parity.
2. **Option B — Regex-Only Redaction or Partial Truncation / Last-4 Masking**
   - *Pros:* Smaller implementation; partial values aid ad-hoc debugging.
   - *Cons / Why rejected:* Nested-quantifier regexes expose ReDoS risk on adversarial payloads, and partial masks/hashes/lengths leak secret material.
3. **Option C — Zero-Dependency, Fail-Closed Redactor (Chosen)**
   - *Pros:* Uses `Object.create(null)` clones and blocks `__proto__`, `constructor`, and `prototype` keys; strictly linear-time scanners (including character-index parsers for PEM/PGP private key blocks and credentialed URLs); Luhn-validated payment card detection with uniform-separator checks; allowlist-first HTTP header capture with denylist override; PGP (`-----BEGIN PGP PRIVATE KEY BLOCK-----`) and PEM (`-----BEGIN ... PRIVATE KEY-----`) handling including truncated blocks; credentialed URL scrubbing supporting `user:pass@host`, empty-username `:pass@host`, and token-only `token@host` authorities; and deterministic `"[REDACTED:<CATEGORY>]"` markers with zero raw fallback, zero hashes/last-4, and bounded depth (`16`), keys (`100`), array length (`200`), and post-redaction bytes.
   - *Cons:* Requires maintaining pattern lists and regression tests directly in `@driftguard/contracts`.

### 6. `"tokens"` Key-Matching Trade-Off
1. **Option A — Add `"tokens"` to `DENIED_JSON_KEY_WORDS` (Substring / Word Match)**
   - *Pros:* Immediately catches any compound key containing the plural word `tokens`.
   - *Cons / Why rejected:* Collapses benign plural telemetry fields (such as `promptTokens`, `completionTokens`, `totalTokens`) and wrapper objects containing nested structures before deep inspection.
2. **Option B — Exact Normalized Match in `DENIED_JSON_KEYS` Only (Chosen)**
   - *Pros:* Exact key `"tokens"` (normalized) is still redacted immediately, while benign plural telemetry like `promptTokens`/`totalTokens` survives and wrapper objects (e.g., `nestedTokens`) are deep-walked so every sensitive child key and value pattern is still scrubbed.
   - *Cons:* A hypothetical non-standard compound key like `backupTokens` holding an unrecognized plain secret string without a matching token prefix could bypass key-based redaction. Mitigated by deep-walking children through value scanners and planning operator-configurable extra deny-keys for Phases 2–3.

### 7. Dev/Test Dependencies
1. **Option A — Require Docker / Local PostgreSQL Daemon for All Contract Tests**
   - *Pros:* Exercises a live networked server on every run.
   - *Cons / Why rejected:* Blocks local contract verification in lightweight environments where Docker or `psql` is unavailable.
2. **Option B — Mock SQL Calls Without Executing DDL**
   - *Pros:* Fast unit tests with zero database dependencies.
   - *Cons / Why rejected:* Cannot prove PostgreSQL regex `CHECK` constraints, composite FKs, `MATCH SIMPLE` behavior, or `BEFORE UPDATE OR DELETE` / `BEFORE TRUNCATE` triggers actually work.
3. **Option C — Zero Runtime Dependencies in `@driftguard/contracts` + Dev-Only `typescript`, `@types/node`, and `@electric-sql/pglite` (Chosen)**
   - *Pros:* Keeps `@driftguard/contracts` free of runtime dependencies while running real PostgreSQL DDL, seeds, constraint tests, triggers, and teardown against embedded PostgreSQL WASM (`@electric-sql/pglite`).
   - *Cons:* WASM PGlite does not replace live networked PostgreSQL verification for role `GRANT`/`REVOKE` enforcement, concurrent writers, and locking semantics, which remain required in Phases 2–3.

### 8. Correlation Key Design
1. **Option A — Require Raw UUIDv4 Only**
   - *Pros:* Compact 16-byte fixed storage type.
   - *Cons / Why rejected:* Incompatible with W3C `traceparent` headers and existing distributed tracing IDs emitted by upstream services.
2. **Option B — Free-Form Unrestricted Text**
   - *Pros:* Accepts any upstream identifier.
   - *Cons / Why rejected:* Risk of control characters, query/fragment injection, excessive key/index size, and poor deduplication determinism.
3. **Option C — `(migration_id, trace_key)` Supporting W3C `traceparent`-Style Strings (Chosen)**
   - *Pros:* Matches `^[A-Za-z0-9._:-]{16,128}$`, cleanly accommodates W3C `traceparent` (e.g., `00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01`) and custom prefixed trace keys, and enforces uniqueness per migration via `UNIQUE (migration_id, trace_key)`.
   - *Cons:* Slightly larger index entries than UUIDv4 in exchange for direct interoperability with distributed tracing headers.

## Decision & Trade-Offs
We adopt **PostgreSQL 13+**, **single-tenant `migration_id` composite scoping**, **nullable `trace_id` out-of-order DB events with `MATCH SIMPLE` composite FK**, **capped JSONB previews with PG `jsonb::text` byte estimation and targeted B-tree/partial indexes**, **zero-dependency fail-closed redaction**, **exact-only `"tokens"` key matching**, **dev-only `@electric-sql/pglite` verification**, and **`(migration_id, trace_key)` correlation keys**.

Artifacts implementing this decision:
- [`db/migrations/0001_initial_schema.sql`](../../db/migrations/0001_initial_schema.sql) and [`db/migrations/0001_initial_schema.down.sql`](../../db/migrations/0001_initial_schema.down.sql)
- [`db/seeds/001_sample_migration.sql`](../../db/seeds/001_sample_migration.sql)
- [`packages/contracts/`](../../packages/contracts/) (`constants.ts`, `types.ts`, `redactor.ts`, `validator.ts`, `schemas/ingest-correlation.schema.json`)
- [`docs/api-contracts.md`](../api-contracts.md)

**Accepted trade-offs:**
- Preview payloads over 64 KiB (16 KiB diff, 4 KiB headers) are replaced/truncated rather than stored in full.
- Single-tenant v1 defers SaaS multi-tenancy until authentication and RLS exist.
- Contract tests currently validate SQL behavior on embedded PostgreSQL WASM (`@electric-sql/pglite`) rather than a live networked PostgreSQL server.
- Compound plural `*Tokens` keys are not word-matched by default to protect benign LLM/telemetry metrics and nested wrapper inspection.

**Explicitly out of scope (mapped to Phases 2–3):**
- HTTP ingestion server, routing, and Bearer-token verification middleware (Phase 3.1).
- Per-key rate limiting (`429`) and HTTP decompression-bomb enforcement (Phase 3.1).
- Trace/event retention policies, partitioning, and cold archival TTLs (Phase 3.1).
- Live networked PostgreSQL role-grant execution (`driftguard_migrator`, `driftguard_writer`, `driftguard_reader`), concurrency, and lock-contention testing (Phases 2–3).
- Server-side defense-in-depth re-redaction on ingestion write paths (Phase 3.1).
- Operator-configurable extra deny-key lists (including optional plural `*Tokens` matching) (Phases 2–3).
- Multi-tenant `tenant_id` columns and Row-Level Security (RLS) policies (future post-v1).

## Rollback / Mitigation
- **Disposable / development databases:** Run [`db/migrations/0001_initial_schema.down.sql`](../../db/migrations/0001_initial_schema.down.sql) to drop triggers, tables (`gate_evaluations`, `db_mutation_events`, `traffic_traces`, `cutover_policies`, `migrations`, `schema_migrations`), and helper functions cleanly.
- **Production / environments with audit history:** Never run `0001_initial_schema.down.sql` or destructive `DROP TABLE` statements without a verified backup. Apply forward-fix SQL migrations (e.g., `0002_<slug>.sql`) to evolve constraints, add indexes, or adjust policies while preserving `gate_evaluations` audit history.
- **Redaction & ingestion contract evolution:** Bump `REDACTION_VERSION` (currently `"1.0.0"`) whenever redaction rules change materially so persisted traces remain traceable to the rule set applied at capture time. Breaking contract or schema changes require a new superseding ADR before merging.
