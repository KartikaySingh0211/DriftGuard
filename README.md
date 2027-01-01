# DriftGuard — Zero-Downtime Migration Control Plane

**DriftGuard** is a self-hostable control plane and verification layer for **phased, zero-downtime language and runtime migrations** (for example, migrating services or hot paths from Python or Node.js to Rust). Instead of relying solely on aggregate HTTP metrics or ad-hoc SQL checks, it correlates mirrored request/response pairs with database mutation fingerprints on a shared `trace_key`, computes deterministic semantic diffs, and evaluates sliding-window `PASS`, `HOLD`, and `ROLLBACK` cutover gates with immutable audit logs.

[![Status](https://img.shields.io/badge/Status-v1.1.0%20%28Collector%20Released%29-brightgreen)](docs/roadmap.md)
[![Console](https://img.shields.io/badge/%40driftguard%2Fconsole-Next.js%2016%20%2B%20BFF-000000?logo=next.js&logoColor=white)](apps/console/package.json)
[![Control Plane](https://img.shields.io/badge/%40driftguard%2Fcontrol--plane-NestJS%20%2B%20PostgreSQL-E0234E?logo=nestjs&logoColor=white)](apps/control-plane/src/index.ts)
[![Contracts](https://img.shields.io/badge/%40driftguard%2Fcontracts-TypeScript%20%28Zero%20Runtime%20Deps%29-3178C6?logo=typescript&logoColor=white)](packages/contracts/src/index.ts)
[![Emitter](https://img.shields.io/badge/%40driftguard%2Femitter-Row%20Fingerprint%20%26%20Correlator-3178C6?logo=typescript&logoColor=white)](packages/emitter/src/index.ts)
[![Diff](https://img.shields.io/badge/%40driftguard%2Fdiff-Semantic%20Diff%20%26%20Replay%20CLI-3178C6?logo=typescript&logoColor=white)](packages/diff/src/index.ts)
[![Proxy](https://img.shields.io/badge/%40driftguard%2Fproxy-Non--Blocking%20Shadow%20Proxy-3178C6?logo=typescript&logoColor=white)](packages/proxy/src/index.ts)
[![Database](https://img.shields.io/badge/Database-PostgreSQL%2013%2B-4169E1?logo=postgresql&logoColor=white)](db/migrations/0001_initial_schema.sql)
[![Next.js](https://img.shields.io/badge/UI-Next.js%2016.5.3%20App%20Router-black?logo=next.js&logoColor=white)](apps/console/package.json)
[![Tailwind CSS](https://img.shields.io/badge/Styling-Tailwind%20CSS%204.3.5-06B6D4?logo=tailwindcss&logoColor=white)](apps/console/package.json)
[![Sample Targets](https://img.shields.io/badge/Sample%20Targets-Python%20%E2%86%92%20Rust-3776AB?logo=python&logoColor=white)](examples/orders-python/server.py)
[![ADR Policy](https://img.shields.io/badge/ADRs-Mandatory-blue)](docs/adr/0000-template.md)
[![Versioning](https://img.shields.io/badge/Versioning-SemVer-informational)](docs/git-workflow.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

---

> [!NOTE]
> **Project Status (`v1.1.0` — Live `LISTEN/NOTIFY` Collector Released):** DriftGuard includes Phases 1–4 plus the **7th workspace `@driftguard/collector`** (`driftguard-collector` live PostgreSQL `LISTEN/NOTIFY` daemon), optional `orphanMutations` support on `POST /v1/ingest/correlation`, and [`db/migrations/0002_mutation_event_idempotency.sql`](db/migrations/0002_mutation_event_idempotency.sql) (see [ADR-0012](docs/adr/0012-listen-notify-collector.md)), alongside the end-to-end Python-to-Rust demo harness `scripts/demo-e2e.mjs`, MIT `LICENSE`, ESLint/Prettier, and GitHub Actions CI. Deferred post-`v1.1.0`: production SSO/RBAC.

---

## 💡 Why DriftGuard?

Rewriting latency-critical services or hot paths across runtimes (such as Python or Node.js to Rust) introduces high-blast-radius failure modes that conventional blue/green deploys and aggregate metrics miss:

- **Silent Behavioral Drift:** A candidate runtime can return HTTP `200`/`201` with subtle rounding differences, null-handling bugs, or schema mismatches that break downstream consumers without triggering 5xx alerts.
- **Hidden Database Mutations:** Comparing HTTP payloads alone misses subtle database write divergence — wrong column values, missing inserts, ordering bugs, or duplicate side effects during dual execution.
- **Shadow Traffic Risk:** Naive traffic mirroring blocks or allocates unbounded memory when the candidate hangs, turning a shadow experiment into a baseline outage or proxy OOM.
- **Uncontrolled Non-Idempotent Writes:** Mirroring `POST`, `PUT`, `PATCH`, or `DELETE` directly to live state causes duplicate orders, double charges, or corrupted rows unless isolated and gated by default.
- **Metric-Only Rollback Blind Spots:** Fast p99 latency on the candidate means nothing if database drift or error rates spike; cutover decisions need hard, auditable, drift-first gates.

DriftGuard is designed to solve these problems together through **non-blocking bounded shadowing**, **write-path isolation**, **`trace_key`-correlated row fingerprinting**, **deterministic semantic diffs**, and a **sliding-window `PASS` / `HOLD` / `ROLLBACK` gate FSM** with immutable audit logs.

---

## Why DriftGuard vs. Alternatives

For the full engineering comparison matrix (semantic parity, DB mutation drift, non-idempotent write safety, baseline isolation, drift-first gating/audit, redaction before persistence, and operational footprint), see **[`docs/benchmarks/README.md` — Why DriftGuard vs. Alternatives](docs/benchmarks/README.md#why-driftguard-vs-alternatives)**:

- **vs. generic traffic shadowing (e.g., Envoy mirror only):** Envoy mirrors traffic safely but does not bundle fail-closed redaction, semantic diffing, `trace_key`-to-DB mutation correlation, or a drift-first cutover gate FSM with immutable audit logs.
- **vs. blue/green deploys + aggregate APM alerts:** Aggregate 5xx and latency dashboards miss silent HTTP `200` rounding/schema drift and hidden database column mismatches until after live user writes land.
- **vs. ad-hoc manual diff scripts:** One-off scripts rarely enforce cycle/budget bounds, anti-suppression volatile-path guards, pre-persistence redaction, or automated rollback webhooks.

---

## ⚡ Core Capabilities (Implemented vs. Planned)

1. **Correlated Ingestion Contract, Schema, Redactor & Control-Plane API (`Phase 1.1` & `Phase 3.1` — Implemented)**:
   PostgreSQL 13+ migration (`schema_migrations`, `migrations`, `cutover_policies`, `traffic_traces`, `db_mutation_events`, `gate_evaluations`), Draft 2020-12 JSON Schema, zero-dependency fail-closed PII/secret redactor, strict validator, and native ESM NestJS + Express 5 + `pg` control plane (`@driftguard/control-plane`) implementing `POST /v1/ingest/correlation` (`202`, savepoint partial-failure isolation, first-write-wins idempotency, server-side diff & re-redaction, out-of-order orphan backfill, monotonic `drift_detected`), `GET /v1/healthz`, and scoped `/v1/migrations*` read endpoints with strict HMAC-over-Bearer / SHA-256 Bearer auth and bounded rate limiting (`429`).
2. **Deterministic Semantic Diff & Replay Engine (`Phase 1.2` — Implemented)**:
   Strips allowlisted volatile paths (with anti-suppression protection for status, error, financial, and audit keys), compares floats within absolute/relative `epsilon` tolerances, enforces context-aware redaction *after* exact comparison, bounds summaries to PostgreSQL's `16,384`-byte `jsonb::text` limit, handles unordered arrays via Kuhn bipartite matching (`<= 100`), and ships the reproducible `driftguard-replay` CLI runner.
3. **Non-Blocking Shadow Proxy & Write-Path Isolation (`Phase 2.1` & `Phase 2.2` — Implemented)**:
   Serves baseline traffic synchronously via streaming backpressure while mirroring shadow traffic asynchronously using separate keep-alive `Agent` pools, byte-and-item-bounded `ShadowQueue` (`drop_newest` default), hard candidate timeouts, SSRF/request-smuggling guards, separate loopback admin listener (`GET /healthz`, `GET /metrics`, `GET/PUT /policy`), and pre-egress redaction into `BoundedTraceSink`. Non-idempotent writes (`POST`, `PUT`, `PATCH`, `DELETE`) default to baseline-only; opting in (`allowNonIdempotentShadow: true` with non-live `sideEffectMode`) enforces strict `rawHeaders` `Idempotency-Key` validation, bounded ephemeral HMAC-SHA256 TTL deduplication, candidate-only isolation headers, and unconditional fail-closed method-override blocking.
4. **Row Fingerprint Correlation for Database Writes (`Phase 2.2` + `@driftguard/collector` on `develop`)**:
   Provides `@driftguard/emitter` (`computeRowFingerprint`, `DbMutationCorrelator`, `BoundedMutationEmitter`) and the opt-in PostgreSQL 13+ hook `db/hooks/row_fingerprint_emitter.sql` to emit metadata-only `rowFingerprint` (`^sha256:[0-9a-f]{64}$`) events with cross-runtime JS ↔ PG canonical parity and out-of-order correlation on `(migrationId, traceKey, tableName, operation)`. `@driftguard/collector` (`driftguard-collector`) listens on authenticated baseline/candidate PostgreSQL connections, verifies `runtimeSide` provenance, and ingests deduplicated `orphanMutations` batches (see [ADR-0012](docs/adr/0012-listen-notify-collector.md)).
5. **Sliding-Window Cutover Gate FSM & Audit Trail (`Phase 3.2` — Implemented)**:
   Evaluates `parity_rate`, `p99_ratio`, `error_rate_delta`, and `db_drift_count` over sliding windows with minimum-sample guards to prevent low-traffic flapping while immediately rolling back hard DB drift (`db_drift_count > max_db_drift_events`) even below `min_sample_size`. Includes 64-bit `pg_advisory_xact_lock` serialization, append-only `cutover_policies` and `gate_evaluations`, bound actors and redacted override reasons, atomic rollback resets, principal action scopes, opt-in `GateWorkerService`, and post-commit SSRF-hardened proxy rollback webhooks.
6. **Operator Cutover Console (`Phase 4.1` — Implemented) & Reproducible Demo Proof (`Phase 4.2` — Implemented)**:
   Next.js `16.5.3` App Router + Tailwind CSS `4.3.5` operator console (`@driftguard/console`) with a hardened same-origin BFF (zero browser Bearer tokens, per-request nonce CSP via `src/proxy.ts`, in-handler CSRF, direct `node:http`/`node:https` transport, single-flight bounded polling, and explicit rollback/override/`allowLiveWrites` confirmations), plus the one-command Python-to-Rust end-to-end demo and benchmark harness (`npm run demo` / `make demo` → [`docs/benchmarks/phase-4.2-e2e-results.json`](docs/benchmarks/phase-4.2-e2e-results.json)).

---

## 🏗️ Architecture & Data Flow

```mermaid
flowchart TD
    subgraph Operator["Operator Layer"]
        Console["Next.js Control UI<br/>Splits | Diffs | Drift | Gates"]
    end

    subgraph ControlPlane["Control Plane Layer"]
        API["NestJS Control Plane<br/>Ingest | Correlator | Gate FSM"]
        DB[("PostgreSQL 13+<br/>migrations | cutover_policies<br/>traffic_traces | db_mutation_events<br/>gate_evaluations")]
    end

    subgraph DataPlane["Data Plane Layer"]
        Proxy["Migration Proxy<br/>Non-Blocking Tee + Write Guardrail"]
        Baseline["Baseline Service<br/>(Python — sync)"]
        Candidate["Candidate Service<br/>(Rust — async / gated)"]
    end

    Console <-->|"REST (HTTP Polling)"| API
    API <-->|"Persist / Query"| DB
    API -->|"Policy / Rollback"| Proxy

    Proxy -->|"Sync (Protected)"| Baseline
    Proxy -.->|"Async Shadow / Gated Canary<br/>(Bounded Queue + Hard Timeout)"| Candidate

    Baseline -->|"Mutation Events<br/>(row_fingerprint + trace_key)"| DB
    Candidate -->|"Mutation Events<br/>(row_fingerprint + trace_key)"| DB
```

For storage boundaries, composite foreign-key isolation, indexing, and redaction boundaries, see [`docs/architecture.md`](docs/architecture.md) and [ADR-0002](docs/adr/0002-data-schema-ingestion-and-redaction-contracts.md).

---

## 📦 Repository Layout

```text
.github/
  pull_request_template.md  # Auto-populated PR checklist (ADR, docs, safety, review sign-offs)
.gitignore                  # Excludes secrets, dependencies, build outputs, temp DB files
CHANGELOG.md                # Keep a Changelog release history (SemVer)
Makefile                    # Convenience target (`make demo` -> `npm run demo`)
README.md                   # Project overview, architecture, docs index & status
package.json                # npm workspaces root scripts (build, typecheck, test, demo)
package-lock.json           # Locked dev/test dependency graph
scripts/
  demo-e2e.mjs              # One-command Phase 4.2 end-to-end benchmark harness (shell: false)
examples/
  orders-python/
    server.py               # Synthetic stdlib Python baseline fixture (non-production)
  orders-rust/
    .dockerignore
    Cargo.toml              # Zero external crates (`[dependencies]` empty)
    Dockerfile              # Multi-stage rust:1.86-alpine -> alpine:3.21, USER 10001:10001
    src/main.rs             # Synthetic Rust candidate fixture with startup ORDERS_FAULT_MODE
db/
  README.md                 # Migration application, rollback, role-separation & hook guide
  hooks/
    row_fingerprint_emitter.sql   # Opt-in PostgreSQL 13+ row fingerprint pg_notify trigger hook
  migrations/
    0001_initial_schema.sql       # PostgreSQL 13+ initial schema, constraints, triggers & indexes
    0001_initial_schema.down.sql  # Reverse-order teardown (disposable/dev environments only)
    0002_mutation_event_idempotency.sql      # Additive event_key + partial unique index
    0002_mutation_event_idempotency.down.sql # Rollback for 0002_mutation_event_idempotency.sql
  seeds/
    001_sample_migration.sql      # Idempotent, fully redacted sample dataset
fixtures/
  ingestion/
    valid-batch.json              # Canonical redacted POST /v1/ingest/correlation fixture
    unredacted-sample.json        # Synthetic fake secret/PII fixture for redactor tests
  replay/
    core-cases.json               # 18 deterministic semantic diff regression cases
apps/
  console/                  # @driftguard/console (Next.js 16.5.3 App Router + Tailwind CSS 4.3.5 + BFF)
    .env.example            # Server-only runtime env var template (never NEXT_PUBLIC_*)
    next.config.mjs         # poweredByHeader: false, baseline security headers
    package.json
    tsconfig.json
    tsconfig.lib.json       # Standalone CommonJS build for unit tests (types, validation, transport)
    src/
      proxy.ts              # Per-request CSPRNG CSP nonces & baseline headers
      app/
        layout.tsx          # Dynamic root layout reading x-nonce
        page.tsx            # Migrations overview dashboard
        migrations/[id]/page.tsx # Tabbed migration detail, traces, policies & gate timeline
        api/                # 11 hardened BFF route files (excludes ingest & proxy Admin /policy)
      components/           # Overview, detail tabs, ErrorBanner, ConfirmDialog & ActionDialogs
      lib/
        types.ts            # Browser-safe domain contracts
        validation.ts       # Browser-safe CSRF, SSRF, query, body & JSON safety validators
        upstream-transport.ts # Direct node:http/https client (agent: false, no redirects, bounded)
        api-client.ts       # Browser fetch wrapper sending X-Console-Action: 1
        server/             # server-only config, route guards & upstream client
    test/
      security-and-validation.test.mjs # Validation, SSRF, CSRF & upstream transport unit tests
      bundle-check.test.mjs # Verifies zero server markers/env names in .next/static/
  control-plane/            # @driftguard/control-plane (NestJS + Express 5 + pg, native ESM)
    package.json
    tsconfig.json
    src/
      index.ts              # Public exports
      main.ts               # Production entrypoint & SIGTERM/SIGINT draining
      bootstrap.ts          # createControlPlaneApp (bodyParser: false, timeouts, security headers)
      app.module.ts         # Dynamic NestJS module with explicit @Inject(...) tokens
      config.ts             # Fail-closed config loader (SHA-256 Bearer hashes, HMAC keys, bounds)
      auth.service.ts       # Strict HMAC-over-Bearer, SHA-256 constant-time Bearer & scope checks
      rate-limiter.ts       # Bounded fixed-window limiter (pre-auth IP / post-auth principal)
      http-utils.ts         # rawHeaders, pre-parse guards, chunked 413 FIN half-close, UTF-8/query checks
      errors.ts             # ControlPlaneHttpError, SafeExceptionFilter & security headers
      logger.ts             # Allowlisted, redacted NDJSON logger (5-char PG SQLSTATE only)
      database.service.ts   # pg.Pool, withTransaction (client.release(true)), single-flight /v1/healthz
      correlation.repository.ts  # Parameterized SQL, server diff/re-redaction, SAVEPOINTs & orphan backfill
      gate-evaluator.ts     # Pure deterministic drift-first sliding-window gate FSM
      gate.service.ts       # Advisory-locked policy, gate eval, rollback & override service
      gate-worker.service.ts # Opt-in single-flight periodic gate evaluation worker
      rollback-webhook.ts   # Post-commit SSRF-hardened proxy rollback webhook client
      control-plane.controller.ts # Ingest, health, read, policy, gate, rollback & override routes
    test/
      unit.test.mjs         # Config, HTTP utils, rate limiter & auth unit tests
      gate-fsm.test.mjs     # Gate FSM, worker, webhook SSRF & scope unit tests
      integration-pg.test.mjs # Live PostgreSQL 16 ingest/correlation tests as driftguard_writer (12/12)
      integration-gate-pg.test.mjs # Live PostgreSQL 16 gate/rollback/concurrency tests as driftguard_writer (9/9)
packages/
  collector/                # @driftguard/collector (live PG LISTEN/NOTIFY daemon)
    package.json
    tsconfig.json
    src/
      index.ts              # Public exports
      cli.ts                # driftguard-collector CLI entrypoint & SIGINT/SIGTERM drain
      config.ts             # Fail-closed env/config loader (TLS, same-DB guard, SSRF, allowlist)
      payload.ts            # Strict < 8000 B pg_notify parser, runtimeSide check & eventKey SHA-256
      ingest-sink.ts        # Bounded HMAC batch sink (<= 1.9 MiB, <= 500, fresh timestamp per retry)
      collector.ts          # Dual-side LISTEN/NOTIFY daemon, keepalive, reconnect & flushExpired sweep
      logger.ts             # Allowlisted counter-only NDJSON logger
    test/
      unit.test.mjs         # Config, parser, sink & reconnect unit tests (13/13)
      integration-pg.test.mjs # Live PostgreSQL 16 LISTEN/NOTIFY + reconnect tests (6/6)
  contracts/                # @driftguard/contracts (zero runtime dependencies)
    package.json
    tsconfig.json
    schemas/
      ingest-correlation.schema.json  # Draft 2020-12 JSON Schema
    src/
      index.ts              # Public exports
      constants.ts          # Limits, regexes, enums, allowlists, denylists, markers
      types.ts              # DB row models, ingestion envelopes, safe error & auth types
      redactor.ts           # Fail-closed PII/secret redactor & PG jsonb::text estimator
      validator.ts          # Contract validator & HMAC-SHA256 verification helpers
    test/
      json-schema.test.mjs
      redactor.test.mjs
      schema-migration.test.mjs
      validator-auth.test.mjs
  diff/                     # @driftguard/diff (depends only on @driftguard/contracts)
    package.json
    tsconfig.json
    src/
      index.ts              # Public exports
      types.ts              # DiffConfig, BoundedDiffSummary, replay & error contracts
      paths.ts              # Linear-time volatile-path parser & anti-suppression guard
      diff.ts               # Deterministic semantic diff engine & Kuhn array matcher
      replay.ts             # Safe fixture loader, runner, formatter & atomic writer
      cli.ts                # driftguard-replay CLI entrypoint (exit codes 0/1/2)
    test/
      diff.test.mjs
      paths.test.mjs
      replay-cli.test.mjs
  emitter/                  # @driftguard/emitter (depends only on @driftguard/contracts)
    package.json
    tsconfig.json
    src/
      index.ts              # Public exports
      types.ts              # Fingerprint, correlator, emitter & config types
      validation.ts         # Shared validateMutationBase reusing @driftguard/contracts
      fingerprint.ts        # Allowlist-only canonical SHA-256 / HMAC-SHA256 row fingerprinting
      correlator.ts         # Migration-scoped bounded correlator with O(1) sentinel retention
      emitter.ts            # Bounded, zero-throw, metadata-only mutation emitter
    test/
      correlator-emitter.test.mjs
      fingerprint.test.mjs
      pg-trigger-hook.test.mjs
  proxy/                    # @driftguard/proxy (depends only on @driftguard/contracts)
    package.json
    tsconfig.json
    scripts/
      fault-injection.mjs   # 6-scenario load & fault-injection isolation benchmark
    src/
      index.ts              # Public exports
      types.ts              # Proxy config, metrics, policy, sink & fault code types
      config.ts             # Strict validation, SSRF/metadata blocking & policy patching
      http-utils.ts         # Smuggling defense, hop-by-hop stripping & SHA-256 bucketing
      logger.ts             # Allowlisted, redacted NDJSON structured logger
      metrics.ts            # Low-cardinality counters & Prometheus text formatter
      shadow-queue.ts       # Item+byte bounded queue, stale shedding & drop policies
      trace-sink.ts         # Bounded HMAC-SHA256 batch sink (2 MiB dynamic split)
      write-guard.ts        # Raw-header idempotency guard, method-override & HMAC TTL cache
      proxy.ts              # Two-server proxy + separate admin server runtime
      cli.ts                # driftguard-proxy CLI entrypoint (exit codes 0/1/2)
    test/
      config-utils.test.mjs
      proxy-integration.test.mjs
      shadow-queue-sink.test.mjs
      write-guard.test.mjs
docs/
  roadmap.md                # 4 phases / 8 sub-phases, expected outcomes & execution plan
  architecture.md           # High-level architecture, storage, redaction, diff, proxy & write-path boundaries
  api-contracts.md          # Complete ingestion, diffSummary, replay CLI, proxy Admin API & pg_notify contracts
  git-workflow.md           # Branching, Conventional Commits, PR gates & SemVer tags
  benchmarks/
    README.md               # Benchmark summary, methodology & "Why DriftGuard vs. Alternatives"
    phase-4.2-e2e-results.json # Sanitized machine-readable output from `npm run demo`
  adr/
    0000-template.md        # Mandatory ADR template
    0001-git-workflow-and-versioning.md
    0002-data-schema-ingestion-and-redaction-contracts.md
    0003-semantic-diff-and-replay-engine.md
    0004-non-blocking-shadow-proxy-architecture.md
    0005-write-path-isolation-and-row-fingerprint-emitter.md
    0006-batched-ingestion-and-correlation-pipeline.md
    0007-sliding-window-gate-fsm-and-rollback-audit.md
    0008-operator-console-bff-and-ui-architecture.md
    0009-e2e-migration-benchmark-and-demo-harness.md
    0010-github-actions-ci-workflow.md
    0011-license-linting-formatting-and-ci-v5.md
    0012-listen-notify-collector.md
  runbooks/
    proxy-deployment-and-tuning.md  # Proxy CLI, tuning, admin API & troubleshooting SOP
    rollback-and-drift.md   # Operator SOP for HOLD / ROLLBACK & DB drift incidents
```

---

## 🚀 Tech Stack & Getting Started

| Layer | Technology | Current Status |
| :--- | :--- | :--- |
| **Contracts, Redactor & Validator** | TypeScript (`@driftguard/contracts`, zero runtime deps) | Implemented (`Phase 1.1`, hardened in `1.2` & `2.2`) |
| **Row Fingerprint Emitter & Correlator** | TypeScript (`@driftguard/emitter`) + PostgreSQL 13+ hook + `@driftguard/collector` | Emitter & hook implemented (`Phase 2.2`); live `LISTEN/NOTIFY` collector daemon implemented on `develop` |
| **Semantic Diff & Replay CLI** | TypeScript (`@driftguard/diff`, `driftguard-replay`) | Implemented (`Phase 1.2`) |
| **Database Schema** | PostgreSQL 13+ (`db/migrations/0001_initial_schema.sql`) | Implemented (`Phase 1.1`); verified on `@electric-sql/pglite` WASM & live `PostgreSQL 16.16` Docker |
| **Frontend / Operator UI** | Next.js `16.5.3` (App Router, Turbopack), React `19.2.9`, Tailwind CSS `4.3.5` (`@driftguard/console`) | Implemented (`Phase 4.1`) |
| **Control Plane API & Gate Worker** | NestJS 11 + Express 5 + `pg`, TypeScript (`@driftguard/control-plane`) | Implemented (`Phase 3.1` + `Phase 3.2`) |
| **Data Plane / Proxy** | TypeScript (`@driftguard/proxy`, `driftguard-proxy`) | Implemented (`Phase 2.1` + `Phase 2.2` write-path isolation) |
| **Sample Migration Target** | Python stdlib baseline + zero-crate Dockerized Rust candidate + E2E harness (`scripts/demo-e2e.mjs`) | Implemented (`Phase 4.2`, synthetic fixtures only) |

### Local Setup (Requires Node.js `>=20.0.0`)

```bash
# 1. Clone the repository
git clone https://github.com/KartikaySingh0211/DriftGuard.git
cd DriftGuard

# 2. Install workspace dev/test dependencies
npm install

# 3. Build all 7 workspaces (contracts -> emitter -> diff -> proxy -> collector -> control-plane -> console)
#    (v1.0.0 release tag covers the 6 workspaces excluding collector)
npm run build

# 4. Typecheck, lint, format-check, and run all workspace tests
npm run typecheck
npm run lint
npm run format:check
npm test

# 4b. Run live PostgreSQL 16 integration tests (requires Docker or PostgreSQL)
npm run test:integration --workspace=@driftguard/control-plane
npm run test:integration --workspace=@driftguard/collector

# 5. Run the deterministic replay fixture CLI
npx driftguard-replay --fixtures fixtures/replay/core-cases.json --format text

# 6. Run the non-blocking proxy fault-injection benchmark
npm run benchmark:proxy

# 7. Start the proxy locally (safe baseline-only defaults, admin on 127.0.0.1:9090)
npx driftguard-proxy --baseline http://127.0.0.1:3001 --candidate http://127.0.0.1:3002

# 8. Start the operator console locally (server-only env vars; default http://127.0.0.1:3000)
#    Set DRIFTGUARD_CONTROL_PLANE_URL, DRIFTGUARD_CONTROL_PLANE_TOKEN (optional: DRIFTGUARD_CONSOLE_ORIGIN, DRIFTGUARD_CONTROL_PLANE_TIMEOUT_MS)
npm run start -w @driftguard/console
```

To apply the SQL schema and sample seed to a live PostgreSQL 13+ instance, see [`db/README.md`](db/README.md).

### One-Command End-to-End Demo (`npm run demo` / `make demo`)

Requires **Node.js `>=20.0.0`**, **Python 3**, and **Docker** (no local `rustc`/`cargo` needed). Runs ephemeral loopback-bound `postgres:16-alpine` (least-privilege `driftguard_writer`), `examples/orders-python/server.py`, hardened non-root Dockerized `examples/orders-rust/`, `@driftguard/proxy`, `@driftguard/control-plane`, and live `@driftguard/console` (`next start`), then writes sanitized output to [`docs/benchmarks/phase-4.2-e2e-results.json`](docs/benchmarks/phase-4.2-e2e-results.json) and tears everything down automatically:

```bash
npm run build && npm run demo
# or with GNU Make:
npm run build && make demo
```

Latest verified run (`2027-01-01T08:29:39.543Z` → `2027-01-01T08:29:57.858Z`, `18.3s`, exit `0`, **`result: "PASS"`** — full breakdown and methodology in [`docs/benchmarks/README.md`](docs/benchmarks/README.md)):

| Scenario | Reqs | Base Err | Parity Rate | DB Drift | Gate Decision | Key Verified Result |
| :--- | ---: | ---: | ---: | ---: | :--- | :--- |
| `healthy_parity` | 25 | 0 | 1 | 0 | `PASS` | `shadowIsolatedWrites: 10`, `sinkFlushed: 25`, `sinkDropped: 0`, baseline p99 `20.81` ms |
| `rounding_drift` | 20 | 0 | 0 | 0 | `ROLLBACK` | `migrationStatus: "rolled_back"`, `webhookStatus: "succeeded"`, proxy `0%`/`0%` |
| `http_500_spike` | 20 | 0 | 0 | 0 | `ROLLBACK` | `errorRateDelta: 1`, `webhookStatus: "succeeded"`, proxy `0%`/`0%` |
| `db_row_mismatch` | 5 | 0 | 1 (`httpParityRate`) | 1 | `ROLLBACK` | `evaluatedSampleCount: 6` `< 20`, real `hmac-sha256` fingerprint mismatch, proxy `0%`/`0%` |
| `candidate_hang` | 30 | 0 | — | — | — | `candidateHangMs: 2000`, `candidateTimeoutMs: 200`, `candidateTimedOut: 30`, baseline p99 `14.35` ms |

Live console verification in the same run: `homeStatus: 200`, `uniqueNonceCsp: true`, `healthStatus: 200`, `migrationsCount: 5`, `roundingDriftTraceCount: 20`, `dbDriftRollbackVisible: true`, `missingCsrfRollbackStatus: 403`.

> [!NOTE]
> `examples/orders-python/` and `examples/orders-rust/` are **synthetic benchmark fixtures only** (not production templates). Inside its container, `orders-rust` defaults `ORDERS_HOST` to `0.0.0.0`; always bind published ports to `127.0.0.1` (`-p 127.0.0.1:<port>:8082`).

---

## 📸 Operator Console Screenshots

Captured via headless Chromium (Playwright) against the live `@driftguard/console` (`next start`), `@driftguard/control-plane`, and ephemeral `postgres:16-alpine` (`0001` + `0002` migrations, least-privilege `driftguard_writer`):

### Healthy Shadow Run (`PASS`)
100% semantic parity across 25 matched traces (`GET` + isolated `POST`), zero database drift, and active `100%` shadow split:

![DriftGuard Console — Healthy PASS state](docs/assets/screenshots/console-healthy-pass.png)

### DB Mutation Drift Auto-Rollback (`ROLLBACK`)
Drift-first gating overrides `100%` HTTP parity below `min_sample_size = 20`: a single row-fingerprint mismatch (`1` drift across `2` mutation events) triggers an immediate atomic `ROLLBACK`, resetting traffic splits to `Baseline 100%`:

![DriftGuard Console — DB Row Mismatch ROLLBACK state](docs/assets/screenshots/console-drift-rollback.png)

### Correlated `trace_key` Semantic Diff & Row Fingerprint Inspector
Side-by-side redacted JSON payloads (`total: 199.99` vs. `200`), structured diff summary (`$.total` `value_mismatch`, `$.dbMutations[1]` `db_drift`), and correlated `INSERT public.orders` `sha256:...` mutation fingerprints:

![DriftGuard Console — Correlated trace_key diff and DB mutation fingerprints](docs/assets/screenshots/console-trace-diff.png)

---

## 🧪 Testing & Verification

> **Current `v1.1.0` verified outputs (includes `@driftguard/collector`):**
> - `npm run format:check`: exit `0`
> - `npm run lint`: exit `0` (`0` errors, `0` warnings)
> - `npm run build` & `npm run typecheck`: exit `0` across all **7 workspaces** (`contracts`, `emitter`, `diff`, `proxy`, `collector`, `control-plane`, `console`)
> - `npm test`: **`259 pass, 0 fail, 1 skip`** — `@driftguard/contracts`: `45/45`; `@driftguard/diff`: `41/41` (`1` Windows `EPERM` symlink skip); `@driftguard/emitter`: `27/27`; `@driftguard/proxy`: `63/63`; `@driftguard/collector`: `13/13`; `@driftguard/control-plane`: `46/46`; `@driftguard/console`: `24/24`
> - Live PostgreSQL 16 integration tests: `@driftguard/control-plane`: **`21/21`**; `@driftguard/collector`: **`6/6`** (real `0001_initial_schema.sql` + `0002_mutation_event_idempotency.sql` + `row_fingerprint_emitter.sql` trigger + `driftguard_writer` + reconnect after `pg_terminate_backend`)

Reproducible commands and verified outputs for the latest tagged release **`v1.0.0`** (verified on Node `v24.4.1`, Windows PowerShell, embedded PostgreSQL WASM via `@electric-sql/pglite`, and live ephemeral `PostgreSQL 16.16` via Docker `postgres:16-alpine`):

| Command | Result | Verified Output Summary |
| :--- | :--- | :--- |
| `npm audit --omit=dev` | Pass | `found 0 vulnerabilities` (following Next.js `16.5.3` upgrade resolving bundled `postcss` advisories) |
| `npm run build` | Pass | Exit `0` across all 6 workspaces (`contracts` → `emitter` → `diff` → `proxy` → `control-plane` → `console`; Next.js `16.5.3` Turbopack, 14 dynamic routes + `ƒ Proxy (Middleware)`) |
| `npm run typecheck` | Pass | Exit `0` across all 6 workspaces (`contracts`, `emitter`, `diff`, `proxy`, `control-plane`, `console`) |
| `npm test` | Pass | Exit `0` — `@driftguard/contracts`: `43/43`; `@driftguard/diff`: `41/41` + `1` Windows symlink `EPERM` skip; `@driftguard/emitter`: `27/27`; `@driftguard/proxy`: `63/63`; `@driftguard/console`: `24/24` (incl. `bundle-check.test.mjs` against `.next/static/`); `@driftguard/control-plane`: `46/46` [unit + FSM/webhook/worker] — **`244 pass, 0 fail, 1 skip`** |
| `npm run build && npm run demo` (`make demo`) | Pass | Exit `0` (`18.3s`) — **`result: "PASS"`** across all 5 Python-to-Rust scenarios (`healthy_parity`, `rounding_drift`, `http_500_spike`, `db_row_mismatch`, `candidate_hang`) + live `@driftguard/console` + control plane + PostgreSQL 16 (`driftguard_writer`); raw JSON at [`docs/benchmarks/phase-4.2-e2e-results.json`](docs/benchmarks/phase-4.2-e2e-results.json) |
| `orders-rust` negative HTTP checks | Pass | **`34/34`** checks passing against containerized `examples/orders-rust/` (malformed framing, invalid methods/paths, header/body bounds, strict JSON parsing, startup `ORDERS_FAULT_MODE`/`ORDERS_HANG_MS` bounds) |
| Live `next start` smoke test (disposable mock upstream on `127.0.0.1`) | Pass | **`29/29 PASS`** — unique per-request CSP nonces matching `11/11` (`/`) and `12/12` (`/migrations/<uuid>`) `<script>` tags, zero `'unsafe-eval'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cache-Control: no-store`, no `X-Powered-By`, zero CORS headers, zero `Cookie`/`X-DriftGuard-*` forwarding, `403` CSRF before bad-UUID `400` on all 4 mutating `POST` routes, `415`/`413` guards, `404` on `/api/ingest/correlation` and `/api/policy`, `302` → `502` without redirect following, and `Retry-After` forwarding |
| `npm run test:integration --workspace=@driftguard/control-plane` | Pass | Exit `0` — **`21 pass, 0 fail, 0 skipped`** (`8.08s`, live ephemeral Docker `postgres:16-alpine` running as least-privilege `driftguard_writer`: `12/12` ingest + `9/9` gate/rollback/concurrency, containers cleaned up; *Phase 3.2 run*) |
| `npx driftguard-replay --help` | Pass | Exit `0` (prints usage and exit-code reference; *Phase 1.2 run*) |
| `npx driftguard-replay --fixtures fixtures/replay/core-cases.json --format text` | Pass | Exit `0` — `Summary: 18/18 passed, 0 failed` (*Phase 1.2 run*) |
| `npm run benchmark:proxy` | Pass | Exit `0` — `p99GuardrailMs: 339.05`, `passed: true`, `0` baseline errors across all 6 fault scenarios *(Phase 2.1 run)* |

### Live Docker `PostgreSQL 16.16` (`postgres:16-alpine`) Verification

Executed against an ephemeral `postgres:16-alpine` (`PostgreSQL 16.16`) container (removed after teardown):
- **`0001_initial_schema.sql`:** Applied cleanly with all tables, constraints, composite FKs, triggers, and indexes.
- **`001_sample_migration.sql`:** Idempotent across repeated executions.
- **Least-privilege roles (`driftguard_migrator`, `driftguard_writer`, `driftguard_reader`):** Verified expected permission denials for `driftguard_writer` and `driftguard_reader` on restricted actions.
- **Superuser append-only `gate_evaluations` triggers:** Denied `UPDATE`, `DELETE`, and `TRUNCATE` even as superuser.
- **`db/hooks/row_fingerprint_emitter.sql` parity & guards:** Exact `PG == JS` `sha256:...` parity on `INSERT`, `UPDATE`, and `DELETE`; silent no-ops on transaction rollback, `BEFORE` triggers, invalid GUCs, and `5001`-element arrays.
- **`0001_initial_schema.down.sql` teardown:** Clean teardown leaving `0` tables/functions, and ephemeral container removed.

### Fault-Injection Benchmark (`npm run benchmark:proxy`)

Measured on Node `v24.4.1` (`requestsPerScenario: 200`, `concurrency: 20`, `candidateTimeoutMs: 120`, `maxShadowQueueSize: 64`, `maxInFlightShadow: 16`, `dropPolicy: "drop_newest"`, `p99GuardrailMs: 339.05`, `passed: true`):

| Scenario | Reqs | Concurrency | Base Err | Base p50 (ms) | Base p95 (ms) | Base p99 (ms) | Base Max (ms) | Shadow Started | Completed | TimedOut | Failed | Dropped | Skipped Oversized |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `healthy` | 200 | 20 | 0 | 25.28 | 42.8 | 57.81 | 58.35 | 200 | 200 | 0 | 0 | 0 | 0 |
| `hang` | 200 | 20 | 0 | 17.14 | 40.28 | 48.34 | 48.41 | 96 | 0 | 96 | 0 | 104 | 0 |
| `slow_drip` | 200 | 20 | 0 | 9.83 | 25.29 | 26.53 | 27.07 | 80 | 0 | 80 | 0 | 120 | 0 |
| `http_500_spike` | 200 | 20 | 0 | 15.53 | 30.02 | 31.12 | 31.42 | 200 | 200 | 0 | 0 | 0 | 0 |
| `reset_socket` | 200 | 20 | 0 | 24.9 | 30.55 | 31.43 | 31.46 | 200 | 0 | 0 | 200 | 0 | 0 |
| `oversized_body` | 200 | 20 | 0 | 40.44 | 51.05 | 51.74 | 52.75 | 200 | 0 | 0 | 200 | 0 | 200 |

`RSS: 57.19 MiB -> 111.31 MiB, delta +54.12 MiB` *(note: the fault-injecting candidate stub ran in the same Node process and generated `200 × 5 MiB` responses during `oversized_body`)*.

Notable measured test assertions within `npm test`:
- **ReDoS bounded-time scan:** `14.6056ms` across adversarial 10–20 KiB inputs (`< 500ms` budget).
- **Dense batch validation:** `26.0273ms` for a valid batch containing >10,000 mutation objects.
- **Byte-identical JSON replay:** `replay-cli.test.mjs` asserts repeated `--format json` runs on `fixtures/replay/core-cases.json` produce byte-identical output.
- **Windows symlink skip:** `rejects symlinks on both --fixtures and --out when OS permits creating symlinks` skipped on Windows due to `EPERM` symlink-creation privilege restriction (test runs actively where OS permits symlinks).

> **Verification caveats (through Phase 4.2):**
> - Core `npm test` stands at `244 pass, 0 fail, 1 skip` (Windows `EPERM` symlink test); `orders-rust` negative checks at `34/34`; live `next start` mock-upstream smoke at `29/29 PASS`; and `npm run demo` live E2E exited `0` (`18.3s`, `result: "PASS"`).
> - Deferred outside v1: Playwright browser-driven UI walkthroughs/screenshots, live `LISTEN/NOTIFY` collector daemon, production SSO/RBAC inside `@driftguard/console`, and ESLint/Prettier tooling.

Every test count, latency figure, parity rate, or drift metric placed in this README maps directly to a reproducible command, fixture, or test output.

---

## 🏛️ Engineering Decisions (ADRs)

Every feature, schema change, proxy rule, dependency, policy change, or architectural choice in DriftGuard requires an Architecture Decision Record authored from [`docs/adr/0000-template.md`](docs/adr/0000-template.md) capturing **Context & Problem**, **Options Considered** (including why rejected alternatives lost), **Decision & Trade-Offs**, and **Rollback / Mitigation**.

| Record | Focus | Status | Core Decision |
| :--- | :--- | :--- | :--- |
| **[ADR-0001](docs/adr/0001-git-workflow-and-versioning.md)** | Git Branching, PR Governance & SemVer Policy | Accepted | Protected `main` + `develop` + `phase/<number>-<slug>` + `feat/<phase.sub>-<slug>` branches, Conventional Commits, mandatory PR checklists, squash-and-merge features, and annotated SemVer tags. |
| **[ADR-0002](docs/adr/0002-data-schema-ingestion-and-redaction-contracts.md)** | Data Schema, Ingestion Contract & Fail-Closed Redaction | Accepted | PostgreSQL 13+, single-tenant `migration_id` composite FK isolation, out-of-order `trace_id` `MATCH SIMPLE` correlation, capped preview JSONB (`jsonb::text` byte parity) with targeted B-tree/partial indexes, zero-dependency fail-closed redactor, exact-only `"tokens"` key match, dev-only `@electric-sql/pglite`, and `(migration_id, trace_key)` keys. |
| **[ADR-0003](docs/adr/0003-semantic-diff-and-replay-engine.md)** | Deterministic Semantic Diff Engine & Replay CLI | Accepted | Normalized semantic diffing, exact-value-first diff before context-aware redaction, linear-time volatile-path parser with 14-key `PROTECTED_DIFF_KEYS` guard, Kuhn bipartite matching (`<= 100`), separate ancestor `WeakSet`s + `maxNodes` + single-sided safety scans, and shared `@driftguard/contracts` helper exports/hardening. |
| **[ADR-0004](docs/adr/0004-non-blocking-shadow-proxy-architecture.md)** | Non-Blocking Shadow Proxy Architecture & Timeout Isolation | Accepted | Custom zero-external-dependency Node.js proxy (`@driftguard/proxy`) with separate baseline/candidate `Agent` pools, separate loopback admin listener, item+byte bounded `ShadowQueue` (`drop_newest` default), streaming baseline + capped shadow tee, SSRF/smuggling guards, `https:` remote `ingestUrl`, SHA-256 integer bucketing, and pre-egress redaction. |
| **[ADR-0005](docs/adr/0005-write-path-isolation-and-row-fingerprint-emitter.md)** | Write-Path Isolation & Row Fingerprint Emitter | Accepted | Read-only/mocked/isolated proxy write guards (`rawHeaders` `Idempotency-Key` parsing, ephemeral HMAC-SHA256 TTL cache failing closed on `cache_full`, pre-transmit-only release, unconditional method-override block, candidate-only isolation headers), zero-dep `@driftguard/emitter` (`computeRowFingerprint`, `O(1)` sentinel `DbMutationCorrelator`, `BoundedMutationEmitter`), and opt-in `SECURITY INVOKER` `db/hooks/row_fingerprint_emitter.sql` trigger hook. |
| **[ADR-0006](docs/adr/0006-batched-ingestion-and-correlation-pipeline.md)** | Batched Ingestion & Correlation Pipeline | Accepted | HTTP batch `POST /v1/ingest/correlation` via native ESM NestJS + Express 5 (`bodyParser: false`) + `pg`, SHA-256 Bearer hashes, strict `hasAnyDriftGuardHeader` HMAC-only mode, `403`-before-`404`, chunked `413` TCP FIN half-close, `SAVEPOINT` isolation, first-write-wins + orphan backfill, monotonic `drift_detected`, bounded `429` limiter, TLS 1.2+ requirement, and `ON DELETE RESTRICT` + planned monthly partitioning. |
| **[ADR-0007](docs/adr/0007-sliding-window-gate-fsm-and-rollback-audit.md)** | Sliding-Window Gate FSM & Rollback Audit Trail | Accepted | Opt-in polling `GateWorkerService` (`intervalMs = 0` default), drift-first priority FSM (hard DB drift rolls back below `min_sample_size`, 2-consecutive-window p99 `HOLD`), 64-bit `pg_advisory_xact_lock`, append-only `cutover_policies`/`gate_evaluations`, atomic `migrations` rollback reset, scope-restricted credentials (`HMAC`: `ingest`/`read` only), bound/redacted overrides (`422` `PASS` over active `ROLLBACK`), `16 KiB` control body cap, and post-commit SSRF-hardened `RollbackWebhookClient`. |
| **[ADR-0008](docs/adr/0008-operator-console-bff-and-ui-architecture.md)** | Operator Console BFF Proxy & UI Architecture | Accepted | Next.js `16.5.3` App Router same-origin BFF (`@driftguard/console`), per-request CSPRNG CSP nonces via `src/proxy.ts` (zero `'unsafe-eval'` in prod), direct `node:http`/`node:https` upstream transport (`agent: false`, no redirects, `1 MiB`/`16 MiB` caps), in-handler CSRF (`Sec-Fetch-Site` + `Origin` + `X-Console-Action: 1` + `<= 16 KiB`), browser-safe `validation.ts`, single-flight bounded polling (`10s`/`5s` min), and explicit fail-closed confirmations. |
| **[ADR-0009](docs/adr/0009-e2e-migration-benchmark-and-demo-harness.md)** | End-to-End Migration Benchmark & Demo Harness | Accepted | Standalone Node.js `scripts/demo-e2e.mjs` (`npm run demo` / `make demo`, `shell: false`, CSPRNG ephemeral secrets), stdlib Python baseline + zero-crate hardened Dockerized Rust candidate (`rust:1.86-alpine` → `alpine:3.21`, non-root `USER 10001:10001`), startup-only `ORDERS_FAULT_MODE` allowlist (`ORDERS_HANG_MS <= 10000`), real `hmac-sha256` `db_row_mismatch` correlation, and live `@driftguard/console` + PostgreSQL 16 verification. |
| **[ADR-0010](docs/adr/0010-github-actions-ci-workflow.md)** | GitHub Actions CI Workflow | Accepted | Two parallel least-privilege jobs (`verify` and `integration-postgres16`) running on Node 24 (`permissions: contents: read`, `persist-credentials: false`, zero secrets): `npm audit --omit=dev --audit-level=high`, `build`, `typecheck`, `npm test`, fixture syntax checks, and live Docker `postgres:16-alpine` integration tests (`if: always()` cleanup). |
| **[ADR-0011](docs/adr/0011-license-linting-formatting-and-ci-v5.md)** | MIT License, ESLint/Prettier & `setup-node@v5` | Accepted | Root MIT `LICENSE`, flat-config `eslint.config.mjs` + `.prettierrc.json` (`devDependencies` only), `lint` and `format:check` enforced in CI, and `actions/setup-node@v5` eliminating Node 20 deprecation warnings. |
| **[ADR-0012](docs/adr/0012-listen-notify-collector.md)** | Live PostgreSQL `LISTEN/NOTIFY` Collector Daemon (`@driftguard/collector`) | Accepted | Separate authenticated baseline/candidate PG connections enforcing `runtimeSide` binding (reject & drop mismatches), `orphanMutations` + `0002_mutation_event_idempotency.sql` partial unique index (no placeholder traces), TLS + same-DB guard, channel allowlist + `< 8,000` B parser, bounded HMAC batch sink (`<= 1.9 MiB`, `<= 500`, fresh timestamp per retry), periodic `flushExpired()`, single-flight reconnect with `nonDurableGapPossible: true`, and graceful `stop()`. |

All ADRs (`ADR-0001` through `ADR-0012`) are accepted and linked above.

---

## 📚 Documentation & Operations Index

- 🗺️ **[docs/roadmap.md](docs/roadmap.md)** — Complete phase/sub-phase breakdown, expected outcomes, and execution sequence.
- 📐 **[docs/architecture.md](docs/architecture.md)** — System architecture diagram, storage scoping, indexing, and redaction boundaries.
- 🔌 **[docs/api-contracts.md](docs/api-contracts.md)** — Complete `POST /v1/ingest/correlation` contract, diff/replay specs, proxy Admin API, auth, limits, redaction markers, and error envelopes.
- 📊 **[docs/benchmarks/README.md](docs/benchmarks/README.md)** — Phase 4.2 benchmark results, methodology, raw JSON link ([`phase-4.2-e2e-results.json`](docs/benchmarks/phase-4.2-e2e-results.json)), and "Why DriftGuard vs. Alternatives" comparison.
- 🗄️ **[db/README.md](db/README.md)** — PostgreSQL migration, rollback, seed, and role-separation instructions.
- 🔀 **[docs/git-workflow.md](docs/git-workflow.md)** — Branching model, Conventional Commits, PR sign-off protocol, and SemVer release tagging.
- ⚙️ **[docs/runbooks/proxy-deployment-and-tuning.md](docs/runbooks/proxy-deployment-and-tuning.md)** — Operator guide for `driftguard-proxy` CLI flags, env vars, safe production checklist, Admin API, queue/pool tuning, benchmarking, and troubleshooting.
- 🚨 **[docs/runbooks/rollback-and-drift.md](docs/runbooks/rollback-and-drift.md)** — Operator SOP for `HOLD`/`ROLLBACK` triggers, trace correlation inspection, DB fingerprint debugging, and safe re-entry.
- 📝 **[CHANGELOG.md](CHANGELOG.md)** — Keep a Changelog release history and SemVer milestone map.
- ✅ **[.github/workflows/ci.yml](.github/workflows/ci.yml)** — GitHub Actions CI workflow (build, typecheck, unit/security/bundle tests, production audit, and PostgreSQL 16 integration tests).
- ✅ **[.github/pull_request_template.md](.github/pull_request_template.md)** — Mandatory PR checklist template.

---

## 🛡️ Non-Negotiable Safety & Security Invariants

Enforced across every sub-phase via automated tests, static checks, security reviews, documentation updates, and code review:

1. **Non-Blocking, Bounded Shadowing:** Mirroring must be asynchronous and bounded (hard timeouts, bounded queues, drop policies) so candidate stalls or crashes cannot degrade baseline responses or OOM the proxy.
2. **Safe Write-Path Defaults:** Non-idempotent writes (`POST`, `PUT`, `PATCH`, `DELETE`) must default to isolated/gated/dry-run handling unless explicitly approved for live canary execution.
3. **Redaction Before Persistence:** Secrets, tokens, and PII must be scrubbed/redacted *before* persistence, logging, or diff storage.
4. **Drift- & Error-First Gating:** Database drift and error-rate spikes strictly take priority over latency improvements during cutover gating.
5. **Service-to-Service Auth & Idempotency:** `POST /v1/ingest/correlation` enforces HMAC-SHA256 verification (`±300s` replay window, strict HMAC-over-Bearer precedence), bounded payload limits, truncated body previews, and `(migration_id, trace_key)` uniqueness.
6. **Zero Silent Stubs & Unlogged Rollbacks:** No fake metrics in production code, no bypassed auth/redaction stubs, and no unlogged rollback events.

---

## 🔀 Contributing & Git Workflow

All contributions follow [`docs/git-workflow.md`](docs/git-workflow.md):

- **Branches:** `main` (protected, PR-only), `develop` (integration), `phase/<number>-<slug>`, `feat/<phase.sub>-<slug>`, and supporting prefixes (`fix/`, `docs/`, `chore/`, `security/`, `test/`).
- **Commits:** Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`, `security:`).
- **PRs:** Auto-populated via [`.github/pull_request_template.md`](.github/pull_request_template.md) with roadmap link, mandatory ADR link, real verification output, safety checklist, and review sign-offs.
- **Releases:** Annotated SemVer tags (`v0.1.0`–`v1.0.0`, with `-alpha.N` / `-rc.N` pre-releases) pointing to verified `main` commits with matching [`CHANGELOG.md`](CHANGELOG.md) entries.

---

## ⚠️ Current Limitations & Transparency

1. **`v1.1.0` Released (Includes `@driftguard/collector`):** Ships the PostgreSQL schema (`0001` + `0002`), JSON Schema, redactor, validator, HMAC helpers, semantic diff engine, `driftguard-replay` CLI, `@driftguard/proxy`, `@driftguard/emitter`, `db/hooks/row_fingerprint_emitter.sql`, `@driftguard/collector` (non-durable `LISTEN/NOTIFY` gap semantics apply — see [ADR-0012](docs/adr/0012-listen-notify-collector.md)), `@driftguard/control-plane`, `@driftguard/console`, `scripts/demo-e2e.mjs`, MIT `LICENSE`, ESLint/Prettier, and GitHub Actions CI. Production multi-user SSO/RBAC remains a future follow-up.
2. **External TLS 1.2+ Termination:** Both `@driftguard/proxy` and `@driftguard/control-plane` listen on plain HTTP; terminate **TLS 1.2+** (or mTLS) at your outer ingress or load balancer — especially mandatory for control-plane `GET` reads where v1 HMAC signs `Buffer.alloc(0)` without method/path/query binding. Keep the proxy admin port on loopback or a private network.
3. **Proxy `allowLiveWrites` Immutability & Webhook Scope:** The control-plane rollback webhook (`PUT <origin>/policy`) zeroes `shadowPercent` and `canaryPercent` immediately, but `allowLiveWrites` is immutable on `@driftguard/proxy` and requires a proxy restart/reconfiguration to clear after a live-canary rollback. Residual SSRF risk (DNS rebinding, deprecated IPv4-compat/NAT64 IPv6 literals) should be mitigated with egress firewall rules restricting control-plane outbound access to the proxy admin network.
4. **PostgreSQL Verification Coverage:** Schema constraints, composite FKs, seeds, role grants (`driftguard_migrator`, `driftguard_writer`, `driftguard_reader`), append-only triggers (`UPDATE`/`DELETE`/`TRUNCATE`), `row_fingerprint_emitter.sql` `PG == JS` parity & no-op guards, control-plane end-to-end tests (`21/21` as `driftguard_writer`), collector live `LISTEN/NOTIFY` + reconnect tests (`6/6`), and teardown are verified against live ephemeral **`PostgreSQL 16.16` (`postgres:16-alpine`) Docker** (and schema/contract tests also pass on embedded `@electric-sql/pglite` WASM). Multi-replica distributed rate limiting / `IdempotencyGuard` sharing, automated monthly range partitioning/archival, `DELETE` trigger integration tests, and dual-DB collector PG16 integration tests remain pending later work.
5. **Linting / Formatting:** Enforced repo-wide via root ESLint (`eslint.config.mjs`) and Prettier (`.prettierrc.json`) — run `npm run lint` and `npm run format:check`.
6. **Visuals & Benchmark Scope:** Live `@driftguard/console` Playwright screenshots (above), proxy fault-injection benchmarks (`npm run benchmark:proxy`), live `next start` smoke tests (`29/29 PASS`), `orders-rust` negative HTTP checks (`34/34`), and the combined Python-to-Rust `npm run demo` run (`18.3s`, `result: "PASS"`) are published above and in [`docs/benchmarks/README.md`](docs/benchmarks/README.md). Distributed multi-host throughput benchmarks remain deferred.
7. **Repository Object Format:** The GitHub remote uses `sha256` Git object format (local repo matches with `--object-format=sha256`).
8. **License:** Licensed under the [MIT License](LICENSE).

---

## 🗺️ Roadmap & Release Milestones

Tracked in detail in [`docs/roadmap.md`](docs/roadmap.md) and [`CHANGELOG.md`](CHANGELOG.md):

- [x] **Pre-Phase Foundation** — Engineering standards, ADR template, `docs/git-workflow.md` ([ADR-0001](docs/adr/0001-git-workflow-and-versioning.md)), `.gitignore`, `.github/pull_request_template.md`, `CHANGELOG.md`.
- [x] **`v0.1.0` — Phase 1: Contracts, Schema & Replay Harness**
  - [x] Sub-Phase 1.1: Data, Ingestion & Redaction Contracts ([ADR-0002](docs/adr/0002-data-schema-ingestion-and-redaction-contracts.md))
  - [x] Sub-Phase 1.2: Semantic Diff & Deterministic Replay Engine ([ADR-0003](docs/adr/0003-semantic-diff-and-replay-engine.md))
- [x] **`v0.2.0` — Phase 2: Shadow Proxy & Side-Effect Guard (Data Plane)**
  - [x] Sub-Phase 2.1: Non-Blocking Tee & Timeout Isolation ([ADR-0004](docs/adr/0004-non-blocking-shadow-proxy-architecture.md))
  - [x] Sub-Phase 2.2: Write-Path Isolation & Row Fingerprint Emitter ([ADR-0005](docs/adr/0005-write-path-isolation-and-row-fingerprint-emitter.md))
- [x] **`v0.3.0` — Phase 3: Control Plane & Gate Engine (NestJS + PostgreSQL)**
  - [x] Sub-Phase 3.1: Batched Ingestion & Correlation Pipeline ([ADR-0006](docs/adr/0006-batched-ingestion-and-correlation-pipeline.md))
  - [x] Sub-Phase 3.2: Sliding-Window Gate FSM & Audit Trail ([ADR-0007](docs/adr/0007-sliding-window-gate-fsm-and-rollback-audit.md))
- [x] **`v0.4.0` — Phase 4: Cutover Console & Reproducible Proof (Next.js + Demo)**
  - [x] Sub-Phase 4.1: Operator Console UI ([ADR-0008](docs/adr/0008-operator-console-bff-and-ui-architecture.md))
  - [x] Sub-Phase 4.2: End-to-End Migration Benchmark & Release Package ([ADR-0009](docs/adr/0009-e2e-migration-benchmark-and-demo-harness.md))
- [x] **`v1.0.0` — Release-Ready DriftGuard** — Documented, linted, benchmarked, CI-verified milestone.
