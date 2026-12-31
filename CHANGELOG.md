# Changelog

All notable changes to **DriftGuard** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Sub-Phase 2.1 — Non-Blocking Tee & Timeout Isolation:**
  - `@driftguard/proxy` workspace package ([`packages/proxy/`](./packages/proxy/)) using only Node.js built-ins and `@driftguard/contracts` (zero external runtime dependencies): separate baseline and candidate keep-alive `http.Agent`/`https.Agent` pools, synchronous baseline streaming with drain backpressure, deterministic SHA-256 `% 100` bucketing, safe write-path defaults (`POST`/`PUT`/`PATCH`/`DELETE` baseline-only unless explicitly opted in), and graceful `SIGTERM`/`SIGINT` shutdown.
  - Item-and-byte-bounded `ShadowQueue` (`maxShadowQueueSize: 1000`, `maxShadowQueueBytes: 8 MiB` shared with `activeShadowCaptureBytes`, `maxInFlightShadow: 64`, `maxQueueWaitMs: 500` ms, `drop_newest` default / optional `drop_oldest`, zero retries), hard candidate timeout via `AbortController` + timer + `destroy()` teardown, and bounded JSON response preview capture (`maxCandidateResponseBytes: 64 KiB`, skipping compressed bodies).
  - Pre-egress fail-closed redaction (`sanitizeRoutePattern`, `sanitizeHeaders`, `redactJsonValue`) feeding `BoundedTraceSink` (`maxSinkQueueSize: 500`, `maxSinkQueueBytes: 8 MiB`, `2 MiB` dynamic batch split, HMAC-SHA256 signing to `POST /v1/ingest/correlation`, `https:` enforced for non-loopback `ingestUrl`, zero retries).
  - Hardened inbound/outbound guards: HTTP/0.9 rejection, strict origin-form targets, raw `req.rawHeaders` smuggling inspection (duplicate `Host`, conflicting `Content-Length`, ambiguous `Transfer-Encoding` + `Content-Length`), RFC 9110 static + dynamic hop-by-hop stripping, unconditional inbound `X-DriftGuard-*` stripping (injecting `x-driftguard-trace-key`), and unconditional cloud-metadata / link-local SSRF blocking (including trailing DNS dots, zone IDs, IPv4-mapped IPv6, and expanded `fd00:ec2::254`).
  - Separate admin server listener (default `127.0.0.1:9090`) serving `GET /healthz`, `GET /metrics` (low-cardinality Prometheus text and JSON), `GET /policy`, and atomic `PUT /policy` (5 mutable fields, immutable safety flags, `X-DriftGuard-Actor` NDJSON audit log, duplicate `Authorization` rejection, SHA-256 + `timingSafeEqual` bearer check, fail-closed non-loopback `adminToken` requirement).
  - `driftguard-proxy` CLI ([`packages/proxy/src/cli.ts`](./packages/proxy/src/cli.ts)) with JSON `--config` loader, `DRIFTGUARD_*` environment variables, CLI flag overrides, and scrubbed stderr errors.
  - Reproducible 6-scenario fault-injection benchmark [`packages/proxy/scripts/fault-injection.mjs`](./packages/proxy/scripts/fault-injection.mjs) (`healthy`, `hang`, `slow_drip`, `http_500_spike`, `reset_socket`, `oversized_body`) and 42 automated proxy tests across [`packages/proxy/test/`](./packages/proxy/test/).
  - ADR documenting proxy architecture choices, Envoy/NGINX and gateway-only alternatives, trade-offs, and rollback in [`docs/adr/0004-non-blocking-shadow-proxy-architecture.md`](./docs/adr/0004-non-blocking-shadow-proxy-architecture.md).
  - Operator runbook covering CLI flags, env vars, production checklist, Admin API, tuning bounds, benchmarking, troubleshooting, and emergency halt in [`docs/runbooks/proxy-deployment-and-tuning.md`](./docs/runbooks/proxy-deployment-and-tuning.md).
  - Updated [`docs/api-contracts.md`](./docs/api-contracts.md), [`docs/architecture.md`](./docs/architecture.md), and [`README.md`](./README.md) with Proxy Admin API specs, data-plane isolation boundary, Phase 2.1 verification results, fault-injection benchmark table, ADR-0004, and checked-off Sub-Phase 2.1.

### Changed
- Updated root `package.json` `build` and `typecheck` scripts to build/check `@driftguard/contracts`, `@driftguard/diff`, and `@driftguard/proxy` in dependency order, and added `benchmark:proxy`.

## [0.1.0] - 2026-12-31

Phase 1 release — **Contracts, Schema & Replay Harness** (Sub-Phases 1.1 & 1.2).

### Added
- **Sub-Phase 1.2 — Semantic Diff & Deterministic Replay Engine:**
  - `@driftguard/diff` workspace package ([`packages/diff/`](./packages/diff/)) implementing deterministic semantic JSON diffing (`diffJsonValues`, `compareResponses`, `normalizeDiffConfig`), UTF-16 code-unit key sorting, overflow-safe `epsilon` / `relativeEpsilon` tolerances, explicit `nanPolicy`, `treatMissingAsNull`, non-finite preview tags (`[NON_FINITE:NaN]`, `[NON_FINITE:Infinity]`, `[NON_FINITE:-Infinity]`), `dbMutations` drift override, and bounded PostgreSQL `jsonb::text` diff summaries (`<= 16,384` bytes).
  - Hand-written linear-time volatile-path parser (`paths.ts`) with `[0..199]` array index support, `[*]`, `*`, prototype-pollution rejection, and parse-time + runtime anti-suppression guard over normalized `PROTECTED_DIFF_KEYS`.
  - Direct-index fast pass + Kuhn augmenting-path bipartite matching for `ignoreArrayOrder: true` capped at `maxUnorderedArrayLength <= 100`, plus separate baseline/candidate ancestor `WeakSet`s, shared `maxNodes` budget (`50,000`), and iterative single-sided subtree safety scans.
  - `driftguard-replay` CLI ([`packages/diff/src/cli.ts`](./packages/diff/src/cli.ts)) with `--fixtures`, `--format text|json`, `--out` (atomic `O_CREAT|O_EXCL` mode `0o600` + `renameSync`), `--help`, exit codes `0`/`1`/`2`, `5 MiB` / `1,000` case / `64` depth / `100,000` node safety caps, fatal UTF-8 decoding, and scrubbed error output.
  - Core regression fixture suite [`fixtures/replay/core-cases.json`](./fixtures/replay/core-cases.json) (18 cases) and 41 passing automated diff, volatile-path, property-style, and CLI tests across 7 suites (1 skipped on Windows due to `EPERM` symlink-creation privilege restriction).
  - ADR documenting semantic diff, redaction timing, volatile-path parsing, Kuhn matching, cycle/DAG safety, protected keys, and contract refinements in [`docs/adr/0003-semantic-diff-and-replay-engine.md`](./docs/adr/0003-semantic-diff-and-replay-engine.md).
- **Sub-Phase 1.1 — Data, Ingestion & Redaction Contracts:**
  - PostgreSQL 13+ initial schema migration [`db/migrations/0001_initial_schema.sql`](./db/migrations/0001_initial_schema.sql) defining `schema_migrations`, `migrations`, `cutover_policies`, `traffic_traces`, `db_mutation_events`, and append-only `gate_evaluations` (`UPDATE`/`DELETE`/`TRUNCATE` triggers), composite `(migration_id, ...)` foreign-key isolation, out-of-order nullable `trace_id` correlation, capped preview JSONB columns, targeted B-tree/partial indexes, and reference least-privilege role grants.
  - Disposable/development rollback script [`db/migrations/0001_initial_schema.down.sql`](./db/migrations/0001_initial_schema.down.sql), idempotent redacted seed [`db/seeds/001_sample_migration.sql`](./db/seeds/001_sample_migration.sql), and migration guide [`db/README.md`](./db/README.md).
  - Zero-runtime-dependency `@driftguard/contracts` workspace package ([`packages/contracts/`](./packages/contracts/)) providing constants, TypeScript DB/API/error contracts, fail-closed PII/secret redactor (with `Object.create(null)` cloning, linear-time PEM/PGP and credentialed-URL scanners, Luhn card check, allowlist-first headers, and PostgreSQL `jsonb::text` byte-length estimator), strict ingestion validator, and HMAC-SHA256 verification helpers with strict HMAC-over-Bearer precedence.
  - Draft 2020-12 JSON Schema [`packages/contracts/schemas/ingest-correlation.schema.json`](./packages/contracts/schemas/ingest-correlation.schema.json) and fixtures (`fixtures/ingestion/valid-batch.json`, `fixtures/ingestion/unredacted-sample.json`).
  - 41 automated contract, redactor, validator/auth, JSON Schema, and embedded PostgreSQL WASM (`@electric-sql/pglite`) migration tests across 11 suites (expanded to 43 passing tests with Sub-Phase 1.2 redactor regressions).
  - ADR documenting schema, ingestion, redaction, `"tokens"` trade-off, and dependency decisions in [`docs/adr/0002-data-schema-ingestion-and-redaction-contracts.md`](./docs/adr/0002-data-schema-ingestion-and-redaction-contracts.md).
- Git branching, Conventional Commits, PR sign-off, and SemVer release workflow in [`docs/git-workflow.md`](./docs/git-workflow.md).
- Auto-populated pull request checklist in [`.github/pull_request_template.md`](./.github/pull_request_template.md).
- Repository `.gitignore` excluding secrets, environment files, dependencies, build artifacts, coverage outputs, and temporary database files.
- Initial architecture and planning documentation (`README.md`, `docs/roadmap.md`, `docs/architecture.md`, `docs/api-contracts.md`, `docs/adr/0000-template.md`, `docs/runbooks/rollback-and-drift.md`).
- ADR recording Git workflow, branching model, PR gates, and SemVer policy in [`docs/adr/0001-git-workflow-and-versioning.md`](./docs/adr/0001-git-workflow-and-versioning.md).

### Changed
- Exported `isSensitiveJsonKey` and `CONTROL_CHAR_GLOBAL_PATTERN` (`[\x00-\x1F\x7F-\x9F]+`, replaced with `" "` instead of `""` so control-char-split secrets cannot reassemble) from `@driftguard/contracts`, and tightened `AUTH_SCHEME_PATTERN` with `(?<![A-Za-z0-9])` to scrub underscore-prefixed `_Bearer` / `_Basic` schemes.
- Made root `package.json` `build` and `typecheck` scripts run explicitly in dependency order (`@driftguard/contracts` before `@driftguard/diff`).
- Updated [`docs/api-contracts.md`](./docs/api-contracts.md), [`docs/architecture.md`](./docs/architecture.md), [`docs/runbooks/rollback-and-drift.md`](./docs/runbooks/rollback-and-drift.md), and [`README.md`](./README.md) with `diffSummary`, `DiffConfig`, volatile-path syntax, `driftguard-replay` CLI contracts, Phase 1.2 verification results, ADR-0003, and checked-off Sub-Phase 1.2.
- Expanded [`docs/api-contracts.md`](./docs/api-contracts.md) with complete `POST /v1/ingest/correlation` auth, payload limits, safety invariants, redaction markers, safe error envelopes, and closed JSON request example matching `fixtures/ingestion/valid-batch.json`.
- Updated [`docs/architecture.md`](./docs/architecture.md) with closed ASCII diagram code fence, Data Storage & Scoping Boundary, and Redaction & Contract Boundary sections.
- Updated [`README.md`](./README.md) with Sub-Phase 1.1 status, workspace layout, reproducible verification results, ADR-0002 index entry, and checked-off Sub-Phase 1.1 roadmap milestone.

## Planned Release Milestones

- **`v0.1.0`** *(released 2026-12-31)* — Phase 1 complete: Contracts, Schema & Replay Harness.
- **`v0.2.0`** — Phase 2 complete: Shadow Proxy & Side-Effect Guard.
- **`v0.3.0`** — Phase 3 complete: Control Plane & Gate Engine.
- **`v0.4.0`** — Phase 4 complete: Cutover Console & Demo Benchmark.
- **`v1.0.0`** — Release-ready, documented, benchmarked DriftGuard.
