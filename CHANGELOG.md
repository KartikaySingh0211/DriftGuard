# Changelog

All notable changes to **DriftGuard** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Sub-Phase 1.1 — Data, Ingestion & Redaction Contracts:**
  - PostgreSQL 13+ initial schema migration [`db/migrations/0001_initial_schema.sql`](./db/migrations/0001_initial_schema.sql) defining `schema_migrations`, `migrations`, `cutover_policies`, `traffic_traces`, `db_mutation_events`, and append-only `gate_evaluations` (`UPDATE`/`DELETE`/`TRUNCATE` triggers), composite `(migration_id, ...)` foreign-key isolation, out-of-order nullable `trace_id` correlation, capped preview JSONB columns, targeted B-tree/partial indexes, and reference least-privilege role grants.
  - Disposable/development rollback script [`db/migrations/0001_initial_schema.down.sql`](./db/migrations/0001_initial_schema.down.sql), idempotent redacted seed [`db/seeds/001_sample_migration.sql`](./db/seeds/001_sample_migration.sql), and migration guide [`db/README.md`](./db/README.md).
  - Zero-runtime-dependency `@driftguard/contracts` workspace package ([`packages/contracts/`](./packages/contracts/)) providing constants, TypeScript DB/API/error contracts, fail-closed PII/secret redactor (with `Object.create(null)` cloning, linear-time PEM/PGP and credentialed-URL scanners, Luhn card check, allowlist-first headers, and PostgreSQL `jsonb::text` byte-length estimator), strict ingestion validator, and HMAC-SHA256 verification helpers with strict HMAC-over-Bearer precedence.
  - Draft 2020-12 JSON Schema [`packages/contracts/schemas/ingest-correlation.schema.json`](./packages/contracts/schemas/ingest-correlation.schema.json) and fixtures (`fixtures/ingestion/valid-batch.json`, `fixtures/ingestion/unredacted-sample.json`).
  - 41 automated contract, redactor, validator/auth, JSON Schema, and embedded PostgreSQL WASM (`@electric-sql/pglite`) migration tests across 11 suites.
  - ADR documenting schema, ingestion, redaction, `"tokens"` trade-off, and dependency decisions in [`docs/adr/0002-data-schema-ingestion-and-redaction-contracts.md`](./docs/adr/0002-data-schema-ingestion-and-redaction-contracts.md).
- Git branching, Conventional Commits, PR sign-off, and SemVer release workflow in [`docs/git-workflow.md`](./docs/git-workflow.md).
- Auto-populated pull request checklist in [`.github/pull_request_template.md`](./.github/pull_request_template.md).
- Repository `.gitignore` excluding secrets, environment files, dependencies, build artifacts, coverage outputs, and temporary database files.
- Initial architecture and planning documentation (`README.md`, `docs/roadmap.md`, `docs/architecture.md`, `docs/api-contracts.md`, `docs/adr/0000-template.md`, `docs/runbooks/rollback-and-drift.md`).
- ADR recording Git workflow, branching model, PR gates, and SemVer policy in [`docs/adr/0001-git-workflow-and-versioning.md`](./docs/adr/0001-git-workflow-and-versioning.md).

### Changed
- Expanded [`docs/api-contracts.md`](./docs/api-contracts.md) with complete `POST /v1/ingest/correlation` auth, payload limits, safety invariants, redaction markers, safe error envelopes, and closed JSON request example matching `fixtures/ingestion/valid-batch.json`.
- Updated [`docs/architecture.md`](./docs/architecture.md) with closed ASCII diagram code fence, Data Storage & Scoping Boundary, and Redaction & Contract Boundary sections.
- Updated [`README.md`](./README.md) with Sub-Phase 1.1 status, workspace layout, reproducible verification results, ADR-0002 index entry, and checked-off Sub-Phase 1.1 roadmap milestone.

## Planned Release Milestones

- **`v0.1.0`** — Phase 1 complete: Contracts, Schema & Replay Harness.
- **`v0.2.0`** — Phase 2 complete: Shadow Proxy & Side-Effect Guard.
- **`v0.3.0`** — Phase 3 complete: Control Plane & Gate Engine.
- **`v0.4.0`** — Phase 4 complete: Cutover Console & Demo Benchmark.
- **`v1.0.0`** — Release-ready, documented, benchmarked DriftGuard.
