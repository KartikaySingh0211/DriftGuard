# DriftGuard — Zero-Downtime Migration Control Plane

**DriftGuard** is a self-hostable control plane and verification layer for **phased, zero-downtime language and runtime migrations** (for example, migrating services or hot paths from Python or Node.js to Rust). Instead of relying solely on aggregate HTTP metrics or ad-hoc SQL checks, it correlates mirrored request/response pairs with database mutation fingerprints on a shared `trace_key`, computes deterministic semantic diffs, and evaluates sliding-window `PASS`, `HOLD`, and `ROLLBACK` cutover gates with immutable audit logs.

[![Status](https://img.shields.io/badge/Status-Pre--Alpha%20%28Phase%201%20Pending%29-orange)](docs/roadmap.md)
[![NestJS](https://img.shields.io/badge/Planned%20Control%20Plane-NestJS%20%2B%20TypeScript-E0234E?logo=nestjs&logoColor=white)](docs/architecture.md)
[![Next.js](https://img.shields.io/badge/Planned%20UI-Next.js%20App%20Router-black?logo=next.js&logoColor=white)](docs/architecture.md)
[![PostgreSQL](https://img.shields.io/badge/Planned%20Database-PostgreSQL-4169E1?logo=postgresql&logoColor=white)](docs/roadmap.md)
[![Tailwind CSS](https://img.shields.io/badge/Planned%20Styling-Tailwind%20CSS-06B6D4?logo=tailwindcss&logoColor=white)](docs/architecture.md)
[![Sample Targets](https://img.shields.io/badge/Sample%20Targets-Python%20%E2%86%92%20Rust-3776AB?logo=python&logoColor=white)](docs/roadmap.md)
[![ADR Policy](https://img.shields.io/badge/ADRs-Mandatory-blue)](docs/adr/0000-template.md)
[![Versioning](https://img.shields.io/badge/Versioning-SemVer-informational)](docs/git-workflow.md)

---

> [!NOTE]
> **Project Status (Pre-Implementation Baseline):** DriftGuard is currently at the **governance, architecture, and planning baseline**. Application code, SQL migrations, proxy runtime, NestJS API, Next.js console, automated tests, and benchmark artifacts have not been implemented yet. All technical details below reflect the planned architecture in [`docs/roadmap.md`](docs/roadmap.md) and [`docs/architecture.md`](docs/architecture.md), and will be updated with verified commands and outputs as each sub-phase passes sign-off.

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

## ⚡ Planned Core Capabilities

1. **Correlated Shadow & Canary Traffic Ingestion (`Phase 1.1` & `Phase 3.1`)**:
   Batched `POST /v1/ingest/correlation` payloads tie baseline responses, candidate responses, and database mutation events together on a shared `trace_key`. Duplicate `(migration_id, trace_key)` entries are safely upserted/ignored, and secrets/tokens/PII must be scrubbed before persistence.
2. **Deterministic Semantic Diff & Replay Engine (`Phase 1.2`)**:
   Strips configured volatile paths (such as timestamps), compares floats within an `epsilon` tolerance, generates bounded diff summaries, and handles edge cases (`NaN`/rounding, nulls, reordered keys, status mismatches) alongside a reproducible CLI fixture runner.
3. **Non-Blocking Shadow Proxy & Side-Effect Guard (`Phase 2.1` & `Phase 2.2`)**:
   Serves baseline traffic synchronously while mirroring shadow/canary traffic asynchronously with bounded queues, drop policies, and hard candidate timeouts. Non-idempotent writes (`POST`, `PUT`, `PATCH`, `DELETE`) default to isolated/gated/dry-run handling unless explicitly approved for live canary execution.
4. **Row Fingerprint Correlation for Database Writes (`Phase 2.2`)**:
   Emits `db_mutation_events` carrying `runtimeSide`, `tableName`, `operation`, `rowFingerprint` (e.g., `sha256:...`), `lagMs`, and `driftAgainstBaseline`, enabling direct side-by-side comparison of persisted mutations on the same `trace_key`.
5. **Sliding-Window Cutover Gate FSM & Audit Trail (`Phase 3.2`)**:
   Evaluates `parity_rate`, `p99_ratio`, `error_rate_delta`, and `db_drift_count` over sliding windows with minimum-sample guards to prevent low-traffic flapping. Database drift and error-rate spikes take strict priority over latency wins during `PASS`, `HOLD`, and `ROLLBACK` transitions.
6. **Operator Cutover Console & Reproducible Demo Proof (`Phase 4.1` & `Phase 4.2`)**:
   Next.js App Router operator UI for phase/split controls, semantic diff inspection, DB drift feeds, policy versions, and gate timelines — backed by a Python baseline vs. Rust candidate fault-injection demo harness.

---

## 🏗️ Planned Architecture & Data Flow

```mermaid
flowchart TD
    subgraph Operator["Operator Layer"]
        Console["Next.js Control UI<br/>Splits | Diffs | Drift | Gates"]
    end

    subgraph ControlPlane["Control Plane Layer"]
        API["NestJS Control Plane<br/>Ingest | Correlator | Gate FSM"]
        DB[("PostgreSQL<br/>migrations | cutover_policies<br/>traffic_traces | db_mutation_events<br/>gate_evaluations")]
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

For the source diagram and future architectural updates, see [`docs/architecture.md`](docs/architecture.md).

---

## 📦 Repository Layout

```text
.github/
  pull_request_template.md  # Auto-populated PR checklist (ADR, docs, safety, review sign-offs)
.gitignore                  # Excludes secrets, dependencies, build outputs, temp DB files
CHANGELOG.md                # Keep a Changelog release history (SemVer)
README.md                   # Project overview, architecture, docs index & status
docs/
  roadmap.md                # 4 phases / 8 sub-phases, expected outcomes & execution plan
  architecture.md           # High-level architecture, data flow & invariants
  api-contracts.md          # Ingestion payload contract (expanding across phases)
  git-workflow.md           # Branching, Conventional Commits, PR gates & SemVer tags
  adr/
    0000-template.md        # Mandatory ADR template
    0001-git-workflow-and-versioning.md
  runbooks/
    rollback-and-drift.md   # Operator SOP for HOLD / ROLLBACK & DB drift incidents
```

---

## 🚀 Planned Tech Stack & Getting Started

| Layer | Planned Technology | Current Status |
| :--- | :--- | :--- |
| **Frontend / Operator UI** | Next.js (App Router), Tailwind CSS | Planned (`Phase 4.1`) |
| **Control Plane API & Gate Worker** | NestJS, TypeScript | Planned (`Phase 3.1` – `3.2`) |
| **Database** | PostgreSQL | Schema planned (`Phase 1.1`) |
| **Data Plane / Proxy** | Lightweight reverse proxy (non-blocking tee + timeout isolation) | Planned (`Phase 2.1` – `2.2`) |
| **Sample Migration Target** | Python baseline + Rust candidate + Postgres mutation emitter | Planned (`Phase 4.2`) |

### Local Repository Setup (Available Now)

Application build, migration, and demo commands do not exist yet. To clone and inspect the repository baseline today:

```bash
# 1. Clone the repository
git clone https://github.com/KartikaySingh0211/DriftGuard.git
cd DriftGuard

# 2. Verify remotes, branches, and clean baseline
git remote -v
git branch -a
git status
```

> [!IMPORTANT]
> **One-Command Demo & Local Stack:** Setup scripts, Docker/database commands, and an automated demo harness (e.g., `make demo` or equivalent) will be documented here only after they are implemented and reproducibly verified in **Phase 1–4**.

---

## 🧪 Testing & Verification

No automated test suite exists yet because application code has not started. Planned verification gates per [`docs/roadmap.md`](docs/roadmap.md):

- **Phase 1.1:** SQL migration clean-apply, indexing, constraint safety, and ingestion/redaction contract tests.
- **Phase 1.2:** Deterministic semantic diff edge-case/property tests and CLI replay fixture runner exit-code checks.
- **Phase 2.1:** Load, candidate-stall, timeout isolation, and bounded-queue OOM protection tests proving baseline p99 stays protected.
- **Phase 2.2:** Duplicate-write prevention and mutation-lag correlation integration tests.
- **Phase 3.1:** Duplicate batch, out-of-order DB event, partial failure, and concurrency/idempotency tests.
- **Phase 3.2:** Gate FSM threshold-edge, low-traffic anti-flapping, race-condition, and rollback trigger tests.
- **Phase 4.1:** UI component/E2E verification covering loading, error, and rollback states.
- **Phase 4.2:** Full fault-injection migration benchmark suite (rounding drift, 500 spike, row mismatch) linked to raw reproducible outputs.

Every future test count, latency figure, parity rate, or drift metric placed in this README must map directly to a reproducible command, fixture, or test output.

---

## 🏛️ Engineering Decisions (ADRs)

Every feature, schema change, proxy rule, dependency, policy change, or architectural choice in DriftGuard requires an Architecture Decision Record authored from [`docs/adr/0000-template.md`](docs/adr/0000-template.md) capturing **Context & Problem**, **Options Considered** (including why rejected alternatives lost), **Decision & Trade-Offs**, and **Rollback / Mitigation**.

| Record | Focus | Status | Core Decision |
| :--- | :--- | :--- | :--- |
| **[ADR-0001](docs/adr/0001-git-workflow-and-versioning.md)** | Git Branching, PR Governance & SemVer Policy | Accepted | Protected `main` + `develop` + `phase/<number>-<slug>` + `feat/<phase.sub>-<slug>` branches, Conventional Commits, mandatory PR checklists, squash-and-merge features, and annotated SemVer tags. |

Planned ADRs recorded in [`docs/roadmap.md`](docs/roadmap.md) include:
- Database engine, JSONB/storage boundaries & `trace_key` design (`Phase 1.1`)
- Exact JSON diff vs. AST/structural diff vs. normalized semantic diff (`Phase 1.2`)
- Custom proxy vs. Envoy/NGINX sidecar vs. gateway-only routing (`Phase 2.1`)
- Dual-write shadowing vs. CDC-based verification vs. read-only/mocked mutation guards (`Phase 2.2`)
- HTTP batch ingestion vs. queue/stream and retention/archival strategy (`Phase 3.1`)
- Cron/polling evaluation vs. event-driven streaming gates and rollback thresholds (`Phase 3.2`)
- UI state/polling strategy and operator action confirmations (`Phase 4.1`)

---

## 📚 Documentation & Operations Index

- 🗺️ **[docs/roadmap.md](docs/roadmap.md)** — Complete phase/sub-phase breakdown, expected outcomes, and execution sequence.
- 📐 **[docs/architecture.md](docs/architecture.md)** — System architecture diagram and component boundaries.
- 🔌 **[docs/api-contracts.md](docs/api-contracts.md)** — `POST /v1/ingest/correlation` draft contract and payload example.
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
5. **Service-to-Service Auth & Idempotency:** Planned ingestion contract (`POST /v1/ingest/correlation`) requires HMAC signature or Bearer token authentication, bounded batch sizes, truncated body previews, and safe `(migration_id, trace_key)` deduplication.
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

1. **Pre-Implementation Stage:** Only repository governance, roadmap, initial architecture diagram, draft ingestion contract, rollback runbook, and Git workflow tooling are present today. No runtime services are deployed or runnable yet.
2. **Contract Gaps Being Tracked:** [`docs/api-contracts.md`](docs/api-contracts.md) currently shows a draft `POST /v1/ingest/correlation` payload example only (error shapes, payload size limits, redaction rules, and control endpoints referenced in [`docs/runbooks/rollback-and-drift.md`](docs/runbooks/rollback-and-drift.md) such as `GET /v1/migrations`, `POST /v1/migrations/:id/rollback`, and `GET /v1/migrations/:id/traces` will be formalized in Phase 1.1 and Phase 3.1).
3. **Visuals & Benchmarks:** Screenshots, demo walkthrough recordings, and empirical latency/drift benchmark tables will be added only after reproducible runs exist in later phases (primarily `Phase 2.1` and `Phase 4.2`).
4. **Repository Object Format:** The GitHub remote uses `sha256` Git object format (local repo matches with `--object-format=sha256`).
5. **License:** No `LICENSE` file has been added to the repository yet.

---

## 🗺️ Roadmap & Release Milestones

Tracked in detail in [`docs/roadmap.md`](docs/roadmap.md) and [`CHANGELOG.md`](CHANGELOG.md):

- [x] **Pre-Phase Foundation** — Engineering standards, ADR template, `docs/git-workflow.md` ([ADR-0001](docs/adr/0001-git-workflow-and-versioning.md)), `.gitignore`, `.github/pull_request_template.md`, `CHANGELOG.md`.
- [ ] **`v0.1.0` — Phase 1: Contracts, Schema & Replay Harness**
  - [ ] Sub-Phase 1.1: Data, Ingestion & Redaction Contracts
  - [ ] Sub-Phase 1.2: Semantic Diff & Deterministic Replay Engine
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
