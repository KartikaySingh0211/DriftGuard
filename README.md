# DriftGuard — Zero-Downtime Migration Control Plane

**DriftGuard** is a self-hostable control plane and verification layer for **phased, zero-downtime language and runtime migrations** (for example, migrating services or hot paths from Python or Node.js to Rust). Instead of relying solely on aggregate HTTP metrics or ad-hoc SQL checks, it correlates mirrored request/response pairs with database mutation fingerprints on a shared `trace_key`, computes deterministic semantic diffs, and evaluates sliding-window `PASS`, `HOLD`, and `ROLLBACK` cutover gates with immutable audit logs.

[![Status](https://img.shields.io/badge/Status-Phase%201%20(1.1%20%2B%201.2)%20Complete-yellow)](docs/roadmap.md)
[![Contracts](https://img.shields.io/badge/%40driftguard%2Fcontracts-TypeScript%20%28Zero%20Runtime%20Deps%29-3178C6?logo=typescript&logoColor=white)](packages/contracts/src/index.ts)
[![Diff](https://img.shields.io/badge/%40driftguard%2Fdiff-Semantic%20Diff%20%26%20Replay%20CLI-3178C6?logo=typescript&logoColor=white)](packages/diff/src/index.ts)
[![Database](https://img.shields.io/badge/Database-PostgreSQL%2013%2B-4169E1?logo=postgresql&logoColor=white)](db/migrations/0001_initial_schema.sql)
[![NestJS](https://img.shields.io/badge/Planned%20Control%20Plane-NestJS%20%2B%20TypeScript-E0234E?logo=nestjs&logoColor=white)](docs/architecture.md)
[![Next.js](https://img.shields.io/badge/Planned%20UI-Next.js%20App%20Router-black?logo=next.js&logoColor=white)](docs/architecture.md)
[![Tailwind CSS](https://img.shields.io/badge/Planned%20Styling-Tailwind%20CSS-06B6D4?logo=tailwindcss&logoColor=white)](docs/architecture.md)
[![Sample Targets](https://img.shields.io/badge/Sample%20Targets-Python%20%E2%86%92%20Rust-3776AB?logo=python&logoColor=white)](docs/roadmap.md)
[![ADR Policy](https://img.shields.io/badge/ADRs-Mandatory-blue)](docs/adr/0000-template.md)
[![Versioning](https://img.shields.io/badge/Versioning-SemVer-informational)](docs/git-workflow.md)

---

> [!NOTE]
> **Project Status (Phase 1 — Sub-Phases 1.1 + 1.2 Implemented):** DriftGuard now includes the **Phase 1.1 PostgreSQL schema migration, rollback/seed scripts, `@driftguard/contracts` package (zero runtime dependencies), fail-closed PII/secret redactor, ingestion validator, HMAC-SHA256 verification helpers, Draft 2020-12 JSON Schema, and 43 contract/schema tests**, plus the **Phase 1.2 `@driftguard/diff` deterministic semantic diff engine, `driftguard-replay` CLI, 18 core replay fixtures, and 41 passing diff/replay tests (1 Windows symlink skip)**. The `v0.1.0` tag on `main` awaits release PR merge. The shadow proxy (2.x), NestJS API server (3.x), Next.js console (4.1), and benchmark demo harness (4.2) have not been built yet.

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

## ⚡ Core Capabilities (Implemented vs. Planned)

1. **Correlated Ingestion Contract, Schema & Fail-Closed Redactor (`Phase 1.1` — Implemented; HTTP Server `Phase 3.1` — Planned)**:
   PostgreSQL 13+ migration (`schema_migrations`, `migrations`, `cutover_policies`, `traffic_traces`, `db_mutation_events`, `gate_evaluations`), Draft 2020-12 JSON Schema, zero-dependency fail-closed PII/secret redactor, strict validator, and HMAC-SHA256 verification helpers for `POST /v1/ingest/correlation`.
2. **Deterministic Semantic Diff & Replay Engine (`Phase 1.2` — Implemented)**:
   Strips allowlisted volatile paths (with anti-suppression protection for status, error, financial, and audit keys), compares floats within absolute/relative `epsilon` tolerances, enforces context-aware redaction *after* exact comparison, bounds summaries to PostgreSQL's `16,384`-byte `jsonb::text` limit, handles unordered arrays via Kuhn bipartite matching (`<= 100`), and ships the reproducible `driftguard-replay` CLI runner.
3. **Non-Blocking Shadow Proxy & Side-Effect Guard (`Phase 2.1` & `Phase 2.2` — Planned)**:
   Serves baseline traffic synchronously while mirroring shadow/canary traffic asynchronously with bounded queues, drop policies, and hard candidate timeouts. Non-idempotent writes (`POST`, `PUT`, `PATCH`, `DELETE`) default to isolated/gated/dry-run handling unless explicitly approved for live canary execution.
4. **Row Fingerprint Correlation for Database Writes (`Phase 2.2` — Planned)**:
   Emits `db_mutation_events` carrying `runtimeSide`, `tableName`, `operation`, `rowFingerprint` (`^sha256:[0-9a-f]{64}$`), `lagMs`, and `driftAgainstBaseline`, enabling direct side-by-side comparison of persisted mutations on the same `trace_key`.
5. **Sliding-Window Cutover Gate FSM & Audit Trail (`Phase 3.2` — Planned)**:
   Evaluates `parity_rate`, `p99_ratio`, `error_rate_delta`, and `db_drift_count` over sliding windows with minimum-sample guards to prevent low-traffic flapping. Database drift and error-rate spikes take strict priority over latency wins during `PASS`, `HOLD`, and `ROLLBACK` transitions.
6. **Operator Cutover Console & Reproducible Demo Proof (`Phase 4.1` & `Phase 4.2` — Planned)**:
   Next.js App Router operator UI for phase/split controls, semantic diff inspection, DB drift feeds, policy versions, and gate timelines — backed by a Python baseline vs. Rust candidate fault-injection demo harness.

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

    Console <-->|"REST / SSE"| API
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
README.md                   # Project overview, architecture, docs index & status
package.json                # npm workspaces root scripts (build, typecheck, test)
package-lock.json           # Locked dev/test dependency graph
db/
  README.md                 # Migration application, rollback & role-separation guide
  migrations/
    0001_initial_schema.sql       # PostgreSQL 13+ initial schema, constraints, triggers & indexes
    0001_initial_schema.down.sql  # Reverse-order teardown (disposable/dev environments only)
  seeds/
    001_sample_migration.sql      # Idempotent, fully redacted sample dataset
fixtures/
  ingestion/
    valid-batch.json              # Canonical redacted POST /v1/ingest/correlation fixture
    unredacted-sample.json        # Synthetic fake secret/PII fixture for redactor tests
  replay/
    core-cases.json               # 18 deterministic semantic diff regression cases
packages/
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
docs/
  roadmap.md                # 4 phases / 8 sub-phases, expected outcomes & execution plan
  architecture.md           # High-level architecture, storage, redaction & diff boundaries
  api-contracts.md          # Complete ingestion, diffSummary & replay CLI contracts
  git-workflow.md           # Branching, Conventional Commits, PR gates & SemVer tags
  adr/
    0000-template.md        # Mandatory ADR template
    0001-git-workflow-and-versioning.md
    0002-data-schema-ingestion-and-redaction-contracts.md
    0003-semantic-diff-and-replay-engine.md
  runbooks/
    rollback-and-drift.md   # Operator SOP for HOLD / ROLLBACK & DB drift incidents
```

---

## 🚀 Tech Stack & Getting Started

| Layer | Technology | Current Status |
| :--- | :--- | :--- |
| **Contracts, Redactor & Validator** | TypeScript (`@driftguard/contracts`, zero runtime deps) | Implemented (`Phase 1.1`, hardened in `1.2`) |
| **Semantic Diff & Replay CLI** | TypeScript (`@driftguard/diff`, `driftguard-replay`) | Implemented (`Phase 1.2`) |
| **Database Schema** | PostgreSQL 13+ (`db/migrations/0001_initial_schema.sql`) | Implemented (`Phase 1.1`); live server verification pending Phases 2–3 |
| **Frontend / Operator UI** | Next.js (App Router), Tailwind CSS | Planned (`Phase 4.1`) |
| **Control Plane API & Gate Worker** | NestJS, TypeScript | Planned (`Phase 3.1` – `3.2`) |
| **Data Plane / Proxy** | Lightweight reverse proxy (non-blocking tee + timeout isolation) | Planned (`Phase 2.1` – `2.2`) |
| **Sample Migration Target** | Python baseline + Rust candidate + Postgres mutation emitter | Planned (`Phase 4.2`) |

### Local Setup (Requires Node.js `>=20.0.0`)

```bash
# 1. Clone the repository
git clone https://github.com/KartikaySingh0211/DriftGuard.git
cd DriftGuard

# 2. Install workspace dev/test dependencies
npm install

# 3. Build (@driftguard/contracts then @driftguard/diff — run before typecheck on fresh checkouts)
npm run build

# 4. Typecheck and run contract, diff, replay, and embedded PostgreSQL WASM tests
npm run typecheck
npm test

# 5. Run the deterministic replay fixture CLI
npx driftguard-replay --fixtures fixtures/replay/core-cases.json --format text
```

To apply the SQL schema and sample seed to a live PostgreSQL 13+ instance, see [`db/README.md`](db/README.md).

> [!IMPORTANT]
> **One-Command Demo & Local Stack:** Full runtime Docker/Compose stacks and an automated demo harness (e.g., `make demo` or equivalent) will be documented here only after they are implemented and reproducibly verified in **Phases 2–4**.

---

## 🧪 Testing & Verification

Reproducible commands and verified outputs for **Phase 1 (Sub-Phases 1.1 + 1.2)** (verified on Node `v24.4.1`, Windows PowerShell, embedded PostgreSQL WASM via `@electric-sql/pglite`):

| Command | Result | Verified Output Summary |
| :--- | :--- | :--- |
| `npm install` | Pass | `0 vulnerabilities` (workspace links `@driftguard/contracts` and `@driftguard/diff`) |
| `npm run build` | Pass | Exit `0` (must run before `npm run typecheck` on fresh checkouts) |
| `npm run typecheck` | Pass | Exit `0` |
| `npm test` | Pass | Exit `0` — `@driftguard/contracts`: `tests 43 \| suites 11 \| pass 43 \| fail 0 \| skipped 0 \| duration_ms 1819.1818`; `@driftguard/diff`: `tests 42 \| suites 7 \| pass 41 \| fail 0 \| skipped 1 \| duration_ms 3066.886` |
| `npx driftguard-replay --help` | Pass | Exit `0` (prints usage and exit-code reference) |
| `npx driftguard-replay --fixtures fixtures/replay/core-cases.json --format text` | Pass | Exit `0` — `Summary: 18/18 passed, 0 failed` |

Notable measured test assertions within `npm test`:
- **ReDoS bounded-time scan:** `14.6056ms` across adversarial 10–20 KiB inputs (`< 500ms` budget).
- **Dense batch validation:** `26.0273ms` for a valid batch containing >10,000 mutation objects.
- **Byte-identical JSON replay:** `replay-cli.test.mjs` asserts repeated `--format json` runs on `fixtures/replay/core-cases.json` produce byte-identical output.
- **Windows symlink skip:** `rejects symlinks on both --fixtures and --out when OS permits creating symlinks` skipped on Windows due to `EPERM` symlink-creation privilege restriction (test runs actively where OS permits symlinks).

> **Verification caveats (Phase 1):**
> - Live networked PostgreSQL server and role-grant (`driftguard_migrator`, `driftguard_writer`, `driftguard_reader`) execution has **not** been run yet (Docker daemon stopped and `psql` not installed locally); schema constraints, composite FKs, seeds, triggers (`UPDATE`/`DELETE`/`TRUNCATE`), and teardown were verified against embedded PostgreSQL WASM (`@electric-sql/pglite`). Live server testing remains required in Phases 2–3.
> - ESLint and Prettier are not configured yet.

Planned verification gates for upcoming sub-phases per [`docs/roadmap.md`](docs/roadmap.md):

- **Phase 2.1:** Load, candidate-stall, timeout isolation, and bounded-queue OOM protection tests proving baseline p99 stays protected.
- **Phase 2.2:** Duplicate-write prevention and mutation-lag correlation integration tests.
- **Phase 3.1:** Duplicate batch, out-of-order DB event, partial failure, and concurrency/idempotency tests.
- **Phase 3.2:** Gate FSM threshold-edge, low-traffic anti-flapping, race-condition, and rollback trigger tests.
- **Phase 4.1:** UI component/E2E verification covering loading, error, and rollback states.
- **Phase 4.2:** Full fault-injection migration benchmark suite (rounding drift, 500 spike, row mismatch) linked to raw reproducible outputs.

Every test count, latency figure, parity rate, or drift metric placed in this README maps directly to a reproducible command, fixture, or test output.

---

## 🏛️ Engineering Decisions (ADRs)

Every feature, schema change, proxy rule, dependency, policy change, or architectural choice in DriftGuard requires an Architecture Decision Record authored from [`docs/adr/0000-template.md`](docs/adr/0000-template.md) capturing **Context & Problem**, **Options Considered** (including why rejected alternatives lost), **Decision & Trade-Offs**, and **Rollback / Mitigation**.

| Record | Focus | Status | Core Decision |
| :--- | :--- | :--- | :--- |
| **[ADR-0001](docs/adr/0001-git-workflow-and-versioning.md)** | Git Branching, PR Governance & SemVer Policy | Accepted | Protected `main` + `develop` + `phase/<number>-<slug>` + `feat/<phase.sub>-<slug>` branches, Conventional Commits, mandatory PR checklists, squash-and-merge features, and annotated SemVer tags. |
| **[ADR-0002](docs/adr/0002-data-schema-ingestion-and-redaction-contracts.md)** | Data Schema, Ingestion Contract & Fail-Closed Redaction | Accepted | PostgreSQL 13+, single-tenant `migration_id` composite FK isolation, out-of-order `trace_id` `MATCH SIMPLE` correlation, capped preview JSONB (`jsonb::text` byte parity) with targeted B-tree/partial indexes, zero-dependency fail-closed redactor, exact-only `"tokens"` key match, dev-only `@electric-sql/pglite`, and `(migration_id, trace_key)` keys. |
| **[ADR-0003](docs/adr/0003-semantic-diff-and-replay-engine.md)** | Deterministic Semantic Diff Engine & Replay CLI | Accepted | Normalized semantic diffing, exact-value-first diff before context-aware redaction, linear-time volatile-path parser with 14-key `PROTECTED_DIFF_KEYS` guard, Kuhn bipartite matching (`<= 100`), separate ancestor `WeakSet`s + `maxNodes` + single-sided safety scans, and shared `@driftguard/contracts` helper exports/hardening. |

Planned ADRs recorded in [`docs/roadmap.md`](docs/roadmap.md) include:
- Custom proxy vs. Envoy/NGINX sidecar vs. gateway-only routing (`Phase 2.1`)
- Dual-write shadowing vs. CDC-based verification vs. read-only/mocked mutation guards (`Phase 2.2`)
- HTTP batch ingestion vs. queue/stream and retention/archival strategy (`Phase 3.1`)
- Cron/polling evaluation vs. event-driven streaming gates and rollback thresholds (`Phase 3.2`)
- UI state/polling strategy and operator action confirmations (`Phase 4.1`)

---

## 📚 Documentation & Operations Index

- 🗺️ **[docs/roadmap.md](docs/roadmap.md)** — Complete phase/sub-phase breakdown, expected outcomes, and execution sequence.
- 📐 **[docs/architecture.md](docs/architecture.md)** — System architecture diagram, storage scoping, indexing, and redaction boundaries.
- 🔌 **[docs/api-contracts.md](docs/api-contracts.md)** — Complete `POST /v1/ingest/correlation` contract, auth, limits, redaction markers, and error envelopes.
- 🗄️ **[db/README.md](db/README.md)** — PostgreSQL migration, rollback, seed, and role-separation instructions.
- 🔀 **[docs/git-workflow.md](docs/git-workflow.md)** — Branching model, Conventional Commits, PR sign-off protocol, and SemVer release tagging.
- 🚨 **[docs/runbooks/rollback-and-drift.md](docs/runbooks/rollback-and-drift.md)** — Operator SOP for `HOLD`/`ROLLBACK` triggers, trace correlation inspection, DB fingerprint debugging, and safe re-entry.
- 📝 **[CHANGELOG.md](CHANGELOG.md)** — Keep a Changelog release history and SemVer milestone map.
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

1. **Contracts & Diff Engine Stage:** Phase 1 implements the PostgreSQL schema, JSON Schema, redactor, validator, HMAC helpers, semantic diff engine, `driftguard-replay` CLI, fixtures, and unit/contract tests. No proxy runtime, NestJS API server, or Next.js UI is deployed or runnable yet.
2. **Control-Plane Endpoints Pending:** `GET /v1/migrations`, `POST /v1/migrations/:id/rollback`, and `GET /v1/migrations/:id/traces` (referenced in [`docs/runbooks/rollback-and-drift.md`](docs/runbooks/rollback-and-drift.md)), as well as HTTP rate limiting (`429`), Bearer verification middleware, and decompression-bomb limits, are scheduled for Phases 3.1 / 3.2.
3. **Embedded PG Verification Only (So Far):** SQL tests currently run against `@electric-sql/pglite` WASM; live networked PostgreSQL server and role-grant testing remain pending Phases 2–3.
4. **Linting / Formatting:** ESLint and Prettier are not configured yet.
5. **Visuals & Benchmarks:** Screenshots, demo walkthrough recordings, and empirical latency/drift benchmark tables will be added only after reproducible runs exist in later phases (primarily `Phase 2.1` and `Phase 4.2`).
6. **Repository Object Format:** The GitHub remote uses `sha256` Git object format (local repo matches with `--object-format=sha256`).
7. **License:** No `LICENSE` file has been added to the repository yet.

---

## 🗺️ Roadmap & Release Milestones

Tracked in detail in [`docs/roadmap.md`](docs/roadmap.md) and [`CHANGELOG.md`](CHANGELOG.md):

- [x] **Pre-Phase Foundation** — Engineering standards, ADR template, `docs/git-workflow.md` ([ADR-0001](docs/adr/0001-git-workflow-and-versioning.md)), `.gitignore`, `.github/pull_request_template.md`, `CHANGELOG.md`.
- [ ] **`v0.1.0` — Phase 1: Contracts, Schema & Replay Harness** *(Sub-Phases 1.1 + 1.2 implemented; `v0.1.0` tag awaits merge to `main`)*
  - [x] Sub-Phase 1.1: Data, Ingestion & Redaction Contracts ([ADR-0002](docs/adr/0002-data-schema-ingestion-and-redaction-contracts.md))
  - [x] Sub-Phase 1.2: Semantic Diff & Deterministic Replay Engine ([ADR-0003](docs/adr/0003-semantic-diff-and-replay-engine.md))
- [ ] **`v0.2.0` — Phase 2: Shadow Proxy & Side-Effect Guard (Data Plane)**
  - [ ] Sub-Phase 2.1: Non-Blocking Tee & Timeout Isolation
  - [ ] Sub-Phase 2.2: Write-Path Isolation & Row Fingerprint Emitter
- [ ] **`v0.3.0` — Phase 3: Control Plane & Gate Engine (NestJS + PostgreSQL)**
  - [ ] Sub-Phase 3.1: Batched Ingestion & Correlation Pipeline
  - [ ] Sub-Phase 3.2: Sliding-Window Gate FSM & Audit Trail
- [ ] **`v0.4.0` — Phase 4: Cutover Console & Reproducible Proof (Next.js + Demo)**
  - [ ] Sub-Phase 4.1: Operator Console UI
  - [ ] Sub-Phase 4.2: End-to-End Migration Benchmark & Release Package
- [ ] **`v1.0.0` — Release-Ready DriftGuard** — Documented, benchmarked, release-verified milestone.
