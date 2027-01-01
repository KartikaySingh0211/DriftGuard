# DriftGuard — Zero-Downtime Migration Control Plane

**DriftGuard** is a self-hostable control plane for **safely migrating live backend services from one runtime or language to another** (for example, rewriting a Python or Node.js API in Rust). It sits in front of both versions of your service, copies traffic asynchronously to the new version ("candidate") without slowing down or breaking the live version ("baseline"), compares both HTTP responses and database writes on a shared `trace_key`, and automatically rolls traffic back if anything diverges.

[![Version](https://img.shields.io/badge/Version-v1.1.0-brightgreen)](CHANGELOG.md)
[![Console](https://img.shields.io/badge/%40driftguard%2Fconsole-Next.js%2016%20%2B%20BFF-000000?logo=next.js&logoColor=white)](apps/console/package.json)
[![Control Plane](https://img.shields.io/badge/%40driftguard%2Fcontrol--plane-NestJS%20%2B%20PostgreSQL-E0234E?logo=nestjs&logoColor=white)](apps/control-plane/src/index.ts)
[![Contracts](https://img.shields.io/badge/%40driftguard%2Fcontracts-TypeScript%20%28Zero%20Runtime%20Deps%29-3178C6?logo=typescript&logoColor=white)](packages/contracts/src/index.ts)
[![Emitter](https://img.shields.io/badge/%40driftguard%2Femitter-Row%20Fingerprint%20%26%20Correlator-3178C6?logo=typescript&logoColor=white)](packages/emitter/src/index.ts)
[![Collector](https://img.shields.io/badge/%40driftguard%2Fcollector-PG%20LISTEN%2FNOTIFY-4169E1?logo=postgresql&logoColor=white)](packages/collector/src/index.ts)
[![Diff](https://img.shields.io/badge/%40driftguard%2Fdiff-Semantic%20Diff%20%26%20Replay%20CLI-3178C6?logo=typescript&logoColor=white)](packages/diff/src/index.ts)
[![Proxy](https://img.shields.io/badge/%40driftguard%2Fproxy-Non--Blocking%20Shadow%20Proxy-3178C6?logo=typescript&logoColor=white)](packages/proxy/src/index.ts)
[![Database](https://img.shields.io/badge/Database-PostgreSQL%2013%2B-4169E1?logo=postgresql&logoColor=white)](db/migrations/0001_initial_schema.sql)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> **Demo Video / GIF (60–90s) — Recording Slot:** No recording is committed yet. To add a short walkthrough clip covering `npm run demo` → healthy `PASS` → `db_row_mismatch` auto-`ROLLBACK` → correlated trace diff inspection, save a sanitized GIF or MP4 at `docs/assets/demo/driftguard-demo.gif` (or `.mp4`, targeting `1280×720`, zero secrets or local paths visible) and embed it here:
>
> ```markdown
> ![DriftGuard 60–90s end-to-end demo](docs/assets/demo/driftguard-demo.gif)
> ```

---

## Decisions and lessons

DriftGuard is a zero-downtime migration control plane that mirrors live traffic asynchronously, correlates HTTP response parity with PostgreSQL row-fingerprint mutations, and automatically rolls traffic back on silent behavioral or database drift. It exists because standard blue/green deploys and aggregate 5xx/latency dashboards miss HTTP `200` rounding errors, wrong column writes, and shadow-traffic outages during runtime rewrites.

Two trade-offs shaped the architecture:
- **PostgreSQL `LISTEN/NOTIFY` + bounded `reconnectGraceMs` over WAL/Debezium CDC:** Keeps the self-hosted footprint to a single lightweight Node.js daemon (`@driftguard/collector`) with zero replication-slot disk risk or JVM/Kafka cluster, at the cost of non-durable notifications during disconnects. A `5,000` ms reconnect grace window (`DRIFTGUARD_COLLECTOR_RECONNECT_GRACE_MS`) suppresses single-sided disconnect noise while still firing immediate drift on verified two-sided mismatches.
- **Custom zero-dependency Node.js shadow proxy over Envoy or a Rust data plane:** Gives DriftGuard built-in raw-header smuggling guards, pre-egress PII redaction, and `Idempotency-Key` write isolation in one TypeScript monorepo. In our single-process loopback load run (`npm run benchmark:load`, `9,000` measured requests, `3,000` per mode at concurrency `25`), `0` errors/drops occurred and `proxied_baseline_only` added `+12.33` ms p99 (`throughputRatio: 0.455`) while `proxied_shadow_100` added `+23.57` ms p99 (`throughputRatio: 0.206`, `+103.12 MiB` shared-process RSS delta) — see [`docs/benchmarks/README.md`](docs/benchmarks/README.md) for the single-process contention caveat.

One real bug worth sharing: early Node 20 and Node 22 runs cancelled 3–4 timer-driven unit tests in `@driftguard/control-plane` (`gate-fsm.test.mjs`, `unit.test.mjs`) while Node 24 passed them all, because `.unref()`'d timers let the event loop exit before async assertions settled. Scoped `keepAlive` timers cleaned up in `finally` made all three LTS lines pass cleanly (`46/46 pass, 0 cancelled` on Node 20, 22, and 24).

**AI workflow:** DriftGuard was built with AI-assisted coding and review workflows backed by mandatory ADRs, automated unit and live PostgreSQL 16 integration tests, ESLint/Prettier checks, security verification, and explicit sign-off on every change.

---

## 💡 Why DriftGuard?

When you rewrite a live service in a new language or runtime, standard blue/green deploys and uptime dashboards miss the bugs that actually corrupt production data:

- **Silent Behavioral Drift:** The new service can return HTTP `200`/`201` with subtle rounding differences, missing fields, or `null`-handling bugs that break callers without raising 5xx errors.
- **Hidden Database Divergence:** Comparing JSON responses alone won't catch wrong column values, skipped inserts, or inconsistent writes inside PostgreSQL.
- **Shadow Traffic Risk:** Naive traffic mirroring blocks on slow candidate responses or buffers unbounded memory, turning a test into a live outage.
- **Duplicate Writes:** Mirroring `POST`, `PUT`, `PATCH`, or `DELETE` directly to live state creates duplicate orders or double charges unless write requests are isolated and deduplicated by default.
- **Latency-Only Rollback Blind Spots:** Faster p99 latency on the new service does not matter if database writes diverge or error rates climb.

For a concrete walkthrough (clearly labeled illustrative, zero fabricated business metrics), see **[`docs/case-studies/orders-pricing-migration.md`](docs/case-studies/orders-pricing-migration.md)** and the alternatives matrix in **[`docs/benchmarks/README.md`](docs/benchmarks/README.md#why-driftguard-vs-alternatives)**.

---

## ⚡ Core Capabilities

1. **Correlated Ingestion API & PostgreSQL Schema (`@driftguard/contracts`, `@driftguard/control-plane`)**:
   A NestJS + Express 5 + PostgreSQL API (`POST /v1/ingest/correlation`) that verifies requests with HMAC-SHA256 or SHA-256-hashed Bearer tokens, scrubs secrets and PII before storage, runs server-side semantic diffs, deduplicates repeated batches, links late-arriving database mutation events automatically via `trace_key`, and exposes scoped read/policy/gate endpoints.
2. **Deterministic Semantic Diff & Replay CLI (`@driftguard/diff`)**:
   Compares baseline vs. candidate JSON while ignoring explicitly allowlisted volatile fields (such as timestamps), never allowing status, error, or financial keys to be suppressed. Supports float `epsilon` tolerances, unordered array matching, size-bounded diff summaries, and the offline `driftguard-replay` fixture CLI.
3. **Non-Blocking Shadow Proxy & Write-Path Isolation (`@driftguard/proxy`)**:
   Serves live baseline traffic synchronously while copying shadow requests asynchronously with separate HTTP connection pools, bounded queues, hard candidate timeouts, SSRF/smuggling protections, and a separate loopback admin API (`GET /healthz`, `GET /metrics`, `GET/PUT /policy`). Non-idempotent writes (`POST`, `PUT`, `PATCH`, `DELETE`) stay baseline-only unless explicitly opted into isolated shadow mode with strict `Idempotency-Key` validation and method-override blocking.
4. **Database Row Fingerprint Correlation (`@driftguard/emitter`, `@driftguard/collector`)**:
   Computes metadata-only SHA-256 / HMAC-SHA256 fingerprints over allowlisted columns (no raw row data or PII) using either the TypeScript SDK or the opt-in PostgreSQL trigger hook (`db/hooks/row_fingerprint_emitter.sql`). `DbMutationCorrelator` uses order-independent exact-`rowFingerprint` multiset matching with explicit `CorrelationStatus` (`matched`, `mismatch`, `unmatched`, `overflow_duplicate`). The standalone `driftguard-collector` daemon listens on separate authenticated baseline/candidate PostgreSQL `LISTEN/NOTIFY` connections, enforces provenance, deduplicates retries via `event_key`, applies a configurable reconnect grace window, and batches `orphanMutations` back to the control plane.
5. **Sliding-Window Cutover Gate & Audit Trail (`@driftguard/control-plane`)**:
   Evaluates `parity_rate`, `error_rate_delta`, `p99_ratio` (persisting explicit `gate_evaluations.p99_breached`), and `db_drift_count` over sliding windows. Low-traffic windows hold to prevent flapping, while hard database drift triggers an immediate `ROLLBACK` even below minimum sample counts — resetting traffic splits atomically inside PostgreSQL, recording an append-only audit entry, and firing an SSRF-hardened rollback webhook to the proxy.
6. **Operator Cutover Console (`@driftguard/console`)**:
   A Next.js App Router + Tailwind CSS dashboard backed by a same-origin server-side proxy (BFF) so API tokens never reach the browser. Includes migration overview, trace/diff inspection, correlated DB mutation fingerprints, append-only policy versioning, gate timelines, bounded polling, per-request CSP nonces, CSRF checks, and explicit confirmation dialogs for rollbacks, overrides, and live writes.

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

See [`docs/architecture.md`](docs/architecture.md) for storage isolation, redaction boundaries, locking, and security invariants.

---

## 📦 Repository Layout

```text
.github/                    # GitHub Actions CI workflow & PR template
apps/
  console/                  # @driftguard/console — Next.js 16 Operator UI & server-side BFF
  control-plane/            # @driftguard/control-plane — NestJS + Express 5 + PostgreSQL API & gate engine
packages/
  collector/                # @driftguard/collector — PostgreSQL LISTEN/NOTIFY collector daemon
  contracts/                # @driftguard/contracts — shared types, JSON Schema, redactor & validator
  diff/                     # @driftguard/diff — semantic JSON diff engine & driftguard-replay CLI
  emitter/                  # @driftguard/emitter — row fingerprinting & multiset correlator SDK
  proxy/                    # @driftguard/proxy — non-blocking shadow proxy & write-path guard
db/
  migrations/               # Versioned PostgreSQL 13+ migrations (0001–0003 up/down SQL)
  hooks/                    # Opt-in row fingerprint pg_notify trigger hook
  seeds/                    # Idempotent, redacted sample dataset
examples/
  orders-python/            # Synthetic Python stdlib baseline service (demo only)
  orders-rust/              # Synthetic zero-crate Dockerized Rust candidate service (demo only)
fixtures/                   # Canonical ingestion & semantic diff replay test fixtures
scripts/                    # End-to-end demo orchestration (demo-e2e.mjs)
docs/
  adr/                      # Architecture Decision Records (ADR-0001 to ADR-0014)
  assets/screenshots/       # Captured Playwright screenshots of the operator console
  benchmarks/               # Verified e2e & load-overhead benchmark outputs and comparison matrix
  case-studies/             # Illustrative migration walkthrough (POST /v1/pricing/quote)
  runbooks/                 # Proxy deployment/tuning & rollback/drift operator runbooks
  verification.md           # Full verification command matrix, Node 20/22/24 & CI details
```

---

## 🚀 Getting Started

Requires **Node.js `>=20.0.0`** (tested on Node 20, 22, and 24).

```bash
# 1. Clone and install workspace dependencies
git clone https://github.com/KartikaySingh0211/DriftGuard.git
cd DriftGuard
npm install

# 2. Build all 7 workspaces in dependency order
npm run build

# 3. Verify types, lint, formatting, and unit tests
npm run typecheck
npm run lint
npm run format:check
npm test

# 4. Run live PostgreSQL 16 integration tests (requires Docker)
npm run test:integration --workspace=@driftguard/control-plane
npm run test:integration --workspace=@driftguard/collector

# 5. Try the offline replay CLI and proxy benchmarks
npm run replay -- --fixtures fixtures/replay/core-cases.json --format text
npm run benchmark:proxy
npm run benchmark:load
```

To apply SQL migrations manually to PostgreSQL, see [`db/README.md`](db/README.md). To start individual services locally:
- **Shadow proxy:** `npx driftguard-proxy --baseline http://127.0.0.1:3001 --candidate http://127.0.0.1:3002` (admin listener on `127.0.0.1:9090`)
- **Operator console:** set server-only `DRIFTGUARD_CONTROL_PLANE_URL` and `DRIFTGUARD_CONTROL_PLANE_TOKEN`, then run `npm run start -w @driftguard/console` (defaults to `http://127.0.0.1:3000`)

### One-Command End-to-End Demo (`npm run demo` / `make demo`)

Requires **Node.js `>=20.0.0`**, **Python 3**, and **Docker** (no local `rustc`/`cargo` needed). Spins up ephemeral loopback-bound `postgres:16-alpine` databases (control plane plus two isolated app DBs for `db_row_mismatch`), the Python baseline, the Dockerized Rust candidate, `@driftguard/proxy`, `@driftguard/collector`, `@driftguard/control-plane`, and `@driftguard/console`, runs 5 scenarios, writes [`docs/benchmarks/phase-4.2-e2e-results.json`](docs/benchmarks/phase-4.2-e2e-results.json), and tears everything down cleanly:

```bash
npm run build && npm run demo
# or:
npm run build && make demo
```

| Scenario | Requests | Baseline Errors | Gate Decision | Observed Behavior |
| :--- | ---: | ---: | :--- | :--- |
| `healthy_parity` | 25 | 0 | `PASS` | `100%` parity, `10` isolated writes, `0` DB drift, baseline p99 `14.41` ms |
| `rounding_drift` | 20 | 0 | `ROLLBACK` | Rounding mismatch detected; proxy reset to `0%`/`0%` via webhook |
| `http_500_spike` | 20 | 0 | `ROLLBACK` | Candidate error spike (`errorRateDelta: 1`); proxy reset to `0%`/`0%` |
| `db_row_mismatch` | 5 | 0 | `ROLLBACK` | `100%` HTTP parity overridden by live PG trigger + collector `pg-sha256-canonical-json` mismatch (`5 < 20` samples) |
| `candidate_hang` | 30 | 0 | — | `2000` ms hang cut at `200` ms timeout (`30/30`); baseline p99 `23.8` ms |

> [!NOTE]
> `examples/orders-python/` and `examples/orders-rust/` are **synthetic demo fixtures only** (not production templates). Always bind published container ports to `127.0.0.1` (`-p 127.0.0.1:<port>:8082`).

---

## 📸 Operator Console Screenshots

Captured via headless Chromium (Playwright) against live `@driftguard/console` (`next start`), `@driftguard/control-plane`, and ephemeral `postgres:16-alpine` (least-privilege `driftguard_writer`):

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

Headline results from reproducible commands (full matrix, per-workspace counts, Node 20/22/24 notes, security smoke checks, and CI job details live in **[`docs/verification.md`](docs/verification.md)**):

- **Unit & contract tests (`npm test`):** `264 pass, 0 fail, 0 cancelled, 1 skip` *(Windows symlink `EPERM` skip in `@driftguard/diff`)*
- **Live PostgreSQL 16 integration:** `control-plane` `21/21 pass`, `collector` `6/6 pass` *(least-privilege `driftguard_writer`, `0001`–`0003` migrations)*
- **End-to-end demo (`npm run demo`):** `result: "PASS"` in `22.149s` (5 scenarios + live dual-DB PG trigger/collector + live `next start` console checks)
- **Proxy benchmarks:** `benchmark:proxy` `0` baseline errors across 6 fault modes; `benchmark:load` `0` errors across `9,000` measured requests ([`docs/benchmarks/README.md`](docs/benchmarks/README.md))
- **Replay CLI & security:** `npx --no-install driftguard-replay` `18/18 passed`; `npm audit --omit=dev --audit-level=high` `0 vulnerabilities`

---

## 🏛️ Engineering Decisions (ADRs)

Every architectural, schema, dependency, and policy choice is recorded in `docs/adr/` using [`docs/adr/0000-template.md`](docs/adr/0000-template.md) (context, rejected alternatives, trade-offs, and rollback):

| Record | Focus | Status |
| :--- | :--- | :--- |
| **[ADR-0001](docs/adr/0001-git-workflow-and-versioning.md)** | Git Branching, PR Governance & SemVer Policy | Accepted |
| **[ADR-0002](docs/adr/0002-data-schema-ingestion-and-redaction-contracts.md)** | Data Schema, Ingestion Contract & Fail-Closed Redaction | Accepted |
| **[ADR-0003](docs/adr/0003-semantic-diff-and-replay-engine.md)** | Deterministic Semantic Diff Engine & Replay CLI | Accepted |
| **[ADR-0004](docs/adr/0004-non-blocking-shadow-proxy-architecture.md)** | Non-Blocking Shadow Proxy Architecture & Timeout Isolation | Accepted |
| **[ADR-0005](docs/adr/0005-write-path-isolation-and-row-fingerprint-emitter.md)** | Write-Path Isolation & Row Fingerprint Emitter | Accepted |
| **[ADR-0006](docs/adr/0006-batched-ingestion-and-correlation-pipeline.md)** | Batched Ingestion & Correlation Pipeline | Accepted |
| **[ADR-0007](docs/adr/0007-sliding-window-gate-fsm-and-rollback-audit.md)** | Sliding-Window Gate FSM & Rollback Audit Trail | Accepted |
| **[ADR-0008](docs/adr/0008-operator-console-bff-and-ui-architecture.md)** | Operator Console BFF Proxy & UI Architecture | Accepted |
| **[ADR-0009](docs/adr/0009-e2e-migration-benchmark-and-demo-harness.md)** | End-to-End Migration Benchmark & Demo Harness | Accepted |
| **[ADR-0010](docs/adr/0010-github-actions-ci-workflow.md)** | GitHub Actions CI Workflow | Accepted |
| **[ADR-0011](docs/adr/0011-license-linting-formatting-and-ci-v5.md)** | MIT License, ESLint/Prettier & `setup-node@v5` | Accepted |
| **[ADR-0012](docs/adr/0012-listen-notify-collector.md)** | Live PostgreSQL `LISTEN/NOTIFY` Collector Daemon (`@driftguard/collector`) | Accepted |
| **[ADR-0013](docs/adr/0013-gate-p99-column-multiset-matching-and-reconnect-grace.md)** | Explicit `p99_breached` Column, Multiset DB Matching, Reconnect Grace & Demo Fixes | Accepted |
| **[ADR-0014](docs/adr/0014-proxy-load-overhead-benchmark-and-docs-restructuring.md)** | Proxy Load-Overhead Benchmark & Documentation Restructuring | Accepted |

---

## 📚 Documentation & Operations Index

- 📐 **[docs/architecture.md](docs/architecture.md)** — System architecture, storage isolation, locking, and security boundaries.
- 🔌 **[docs/api-contracts.md](docs/api-contracts.md)** — Ingestion, diff/replay, proxy Admin API, control-plane, collector, and console BFF contracts.
- ✅ **[docs/verification.md](docs/verification.md)** — Full command matrix, per-workspace test counts, Node 20/22/24 compatibility, security smoke checks, and CI details.
- 📊 **[docs/benchmarks/README.md](docs/benchmarks/README.md)** — Proxy load-overhead results, end-to-end demo results, methodology, and alternatives comparison.
- 🧪 **[docs/case-studies/orders-pricing-migration.md](docs/case-studies/orders-pricing-migration.md)** — Illustrative engineering walkthrough of migrating `POST /v1/pricing/quote` (Python → Rust).
- 🗄️ **[db/README.md](db/README.md)** — PostgreSQL migrations (`0001`–`0003`), rollback scripts, seeds, roles, and trigger hook setup.
- 🔀 **[docs/git-workflow.md](docs/git-workflow.md)** — Branching model, Conventional Commits, PR checks, and SemVer tags.
- ⚙️ **[docs/runbooks/proxy-deployment-and-tuning.md](docs/runbooks/proxy-deployment-and-tuning.md)** — Deploying, tuning, and troubleshooting `driftguard-proxy`.
- 🚨 **[docs/runbooks/rollback-and-drift.md](docs/runbooks/rollback-and-drift.md)** — Handling `HOLD`/`ROLLBACK` alerts, DB drift debugging, and collector operations.
- 📝 **[CHANGELOG.md](CHANGELOG.md)** — Release history (SemVer).
- 🔁 **[.github/workflows/ci.yml](.github/workflows/ci.yml)** — CI workflow (lint, format, build, replay CLI, typecheck, unit tests, PG16 integration).

---

## 🛡️ Safety & Security Invariants

1. **Non-Blocking, Bounded Shadowing:** Traffic mirroring is asynchronous with bounded queues and hard timeouts so candidate stalls or crashes cannot slow down baseline responses or exhaust proxy memory.
2. **Safe Write-Path Defaults:** Non-idempotent requests (`POST`, `PUT`, `PATCH`, `DELETE`) default to baseline-only unless explicitly opted into isolated/mocked/dry-run shadow mode or live canary execution.
3. **Redaction Before Persistence:** Secrets, tokens, and PII are scrubbed *before* logging, diff storage, or persistence.
4. **Drift- & Error-First Gating:** Database write drift and error-rate spikes strictly override latency improvements during cutover gating.
5. **Authenticated, Idempotent Ingestion:** `POST /v1/ingest/correlation` verifies HMAC-SHA256 (`±300s` window, strict HMAC-over-Bearer precedence), enforces payload caps, and deduplicates traces and mutation events cleanly.
6. **No Silent Rollbacks or Fake Metrics:** Every automated or manual rollback is persisted in the append-only `gate_evaluations` audit log, and all metrics map to real measured outputs.

---

## 🔀 Contributing

Contributions follow [`docs/git-workflow.md`](docs/git-workflow.md) and use [`.github/pull_request_template.md`](.github/pull_request_template.md): branch from `develop`, use Conventional Commits, include an ADR for architectural or policy changes, and run `npm run lint && npm run format:check && npm run build && npm run typecheck && npm test` before opening a PR.

---

## ⚠️ Current Limitations

1. **External TLS 1.2+ Termination:** `@driftguard/proxy` and `@driftguard/control-plane` serve plain HTTP internally; terminate **TLS 1.2+** (or mTLS) at your ingress/load balancer and keep admin ports on loopback or a private network.
2. **Single-Operator Console:** `@driftguard/console` does not yet bundle multi-user SSO/RBAC; place it behind identity/network access control if exposed beyond loopback.
3. **Non-Durable `LISTEN/NOTIFY`:** PostgreSQL drops notifications emitted while `driftguard-collector` is disconnected (reconnects log `nonDurableGapPossible: true`, and `reconnectGraceMs` suppresses single-sided disconnect noise while keeping verified two-sided mismatches active).
4. **Proxy `allowLiveWrites` Immutability:** After a live-canary rollback, the proxy webhook zeroes `shadowPercent`/`canaryPercent` immediately, while clearing `allowLiveWrites` requires restarting/reconfiguring the proxy.
5. **Single-Node Rate Limit & Idempotency State:** Distributed multi-replica rate limiting, `IdempotencyGuard` sharing, automated monthly table partitioning, and multi-host throughput benchmarks are not yet built.
6. **Git Object Format:** The GitHub remote uses `sha256` Git object format (local clones must support SHA-256 Git).

---

## 📄 License

Licensed under the [MIT License](LICENSE).
