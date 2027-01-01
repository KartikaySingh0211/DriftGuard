# ADR-0009: End-to-End Migration Benchmark and Demo Harness

- **Date:** 2027-01-01
- **Status:** Accepted
- **Owner:** Repository Maintainer

## Context & Problem
DriftGuard Phases 1 through 4.1 deliver individual verified packages (`@driftguard/contracts`, `@driftguard/diff`, `@driftguard/emitter`, `@driftguard/proxy`, `@driftguard/control-plane`, and `@driftguard/console`) along with isolated unit tests, PostgreSQL integration tests, a proxy fault-injection benchmark, and a mock-upstream console smoke test.

Phase 4, Sub-Phase 4.2 requires a single reproducible, end-to-end migration proof that exercises **every layer together** — a real cross-runtime baseline-to-candidate rewrite (Python to Rust), `@driftguard/proxy`, `@driftguard/control-plane`, PostgreSQL 16 running as least-privilege `driftguard_writer`, post-commit proxy rollback webhooks, and live `@driftguard/console` (`next start`) — and publishes machine-readable, zero-secret results linked directly from documentation.

The benchmark and demo harness must satisfy strict engineering and security constraints:

- **Cross-runtime realism with minimal supply chain:** Demonstrate a real Python-to-Rust migration without pulling large web frameworks, external crates, or pip dependencies into the repository.
- **Portable execution without local Rust toolchains:** Contributors and operators running `npm run demo` or `make demo` should only need Node.js (`>=20.0.0`), Python 3, and Docker — not local `rustc`/`cargo` installations.
- **Fail-safe synthetic fault injection:** Fault modes must be deterministic and immutable per container lifecycle so stray HTTP requests cannot trigger hangs or errors remotely.
- **Real cryptographic drift correlation & least-privilege DB enforcement:** Database drift rollback proofs must use actual `@driftguard/emitter` `computeRowFingerprint` (`hmac-sha256`) divergence and real `POST /v1/ingest/correlation` HMAC-signed ingestion against PostgreSQL 16 running as `driftguard_writer`.
- **Zero persistent host state & zero hardcoded secrets:** Every run must generate ephemeral CSPRNG secrets, bind strictly to `127.0.0.1`, run containers hardened and non-root, and tear down cleanly on success, failure, or `SIGINT`/`SIGTERM`.

## Options Considered

### 1. Sample Migration Runtime Selection
1. **Option A — Python Stdlib Baseline (`examples/orders-python/server.py`) + Zero-Crate Rust Candidate (`examples/orders-rust/`) (Chosen)**
   - *Pros:* Zero third-party Python packages and zero external Rust crates (`[dependencies]` empty in `Cargo.toml`, built with `cargo build --release --offline`), giving minimal build surface, deterministic FNV-1a synthetic orders (`GET /v1/orders/:id`, `POST /v1/orders`, `GET /healthz`), exact cross-runtime parity in `healthy` mode, and crisp divergence under injected faults.
   - *Cons:* Custom minimal HTTP/1.1 parsers in both fixtures omit production features (TLS, chunked request bodies, connection keep-alive pooling) and are strictly scoped as non-production benchmark fixtures.
2. **Option B — Node.js-to-Node.js Mock Services**
   - *Pros:* Fast startup with zero Python or Docker build steps.
   - *Cons / Why rejected:* Fails to demonstrate DriftGuard's primary value proposition (cross-language/cross-runtime migration verification across different runtimes and numeric formatting semantics).
3. **Option C — Heavy Frameworks (Flask/FastAPI + Axum/Actix)**
   - *Pros:* Closer to full production microservice scaffolding.
   - *Cons / Why rejected:* Introduces dozens of transitive pip/Cargo dependencies, slows offline container builds, expands vulnerability maintenance surface, and blurs benchmark signal with framework boilerplate unrelated to DriftGuard's migration guarantees.

### 2. Candidate Build & Execution Environment
1. **Option A — Multi-Stage Hardened Docker Image (`rust:1.86-alpine` → `alpine:3.21`) (Chosen)**
   - *Pros:* Eliminates any requirement for local `rustc`/`cargo`. Final runtime image contains only the compiled binary (`chmod 0555 /usr/local/bin/orders-rust`) running as non-root `USER 10001:10001`. Harness launches each scenario container with `--rm`, `--security-opt=no-new-privileges:true`, `--cap-drop=ALL`, `--read-only`, `--tmpfs /tmp:rw,noexec,nosuid,size=16m`, `--memory=256m`, `--cpus=1`, `--pids-limit=128`, and explicit loopback publishing `-p 127.0.0.1:<port>:8082`.
   - *Cons:* Requires Docker to be installed and running; first run pulls base images and compiles the release binary (~seconds on subsequent cached runs).
2. **Option B — Require Local `rustc` / `cargo` on Host**
   - *Pros:* Avoids Docker image build overhead.
   - *Cons / Why rejected:* Breaks one-command reproducibility across heterogeneous developer machines (especially Windows/macOS/Linux setups without matching Rust toolchains) and removes container filesystem/capability/memory isolation for fault-injected runs.

### 3. Benchmark Orchestration & Lifecycle
1. **Option A — One-Command Node.js Harness (`scripts/demo-e2e.mjs`, `npm run demo`, `make demo`) (Chosen)**
   - *Pros:* Cross-platform orchestration (Linux, macOS, Windows) via `execFileSync`/`spawn` with `shell: false`; generates ephemeral 32-byte CSPRNG secrets (`randomBytes(32).toString("hex")`) for PostgreSQL superuser, `driftguard_writer`, Bearer operator token (hashed to SHA-256 for control plane), proxy admin token, emitter HMAC secret, and per-scenario HMAC keys; allocates free `127.0.0.1` ephemeral ports; enforces `try/finally` per-scenario teardown plus global `finally` and `SIGINT`/`SIGTERM` cleanup; applies `0001_initial_schema.sql` and creates least-privilege `driftguard_writer` (`UPDATE, DELETE, TRUNCATE` revoked on `gate_evaluations`); asserts every scenario invariant programmatically; scrubs registered secrets from output logs and refuses to write `docs/benchmarks/phase-4.2-e2e-results.json` if any ephemeral secret appears in serialized JSON.
   - *Cons:* Longer script (`scripts/demo-e2e.mjs`) compared to a declarative YAML file, and executes scenarios sequentially against one ephemeral PostgreSQL container rather than running 5 parallel stacks.
2. **Option B — Static `docker-compose.yml` Only**
   - *Pros:* Familiar declarative syntax for manual exploration.
   - *Cons / Why rejected:* Poor fit for ephemeral free-port allocation, per-scenario fault restarts, programmatic assertion gates, automated secret rotation/scrubbing, Windows/POSIX parity, and deterministic JSON benchmark report generation.
3. **Option C — Mocked In-Process Unit Tests**
   - *Pros:* Very fast CI execution without Docker or Python.
   - *Cons / Why rejected:* Cannot prove real TCP/HTTP proxy isolation against a hanging Dockerized Rust process, least-privilege PostgreSQL 16 role behavior, post-commit loopback webhook delivery, or production `next start` nonce-CSP and CSRF enforcement against a live control plane.

### 4. Synthetic Fault-Mode Injection Mechanism
1. **Option A — Startup-Only `ORDERS_FAULT_MODE` Allowlist + Bounded `ORDERS_HANG_MS` (Chosen)**
   - *Pros:* `examples/orders-rust/src/main.rs` parses `ORDERS_FAULT_MODE` once at startup against an exact 5-value allowlist (`healthy`, `rounding_drift`, `http_500_spike`, `db_row_mismatch`, `candidate_hang`), exiting non-zero on any unknown value. `ORDERS_HANG_MS` defaults to `2000` and is strictly bounded to `0..=10000` ms. Fault behavior is immutable for the container's lifetime and cannot be altered by client requests.
   - *Cons:* Switching fault modes requires starting a new ephemeral container per scenario (cheap and clean via `--rm`).
2. **Option B — HTTP Header or Query-Parameter Fault Triggers (e.g., `X-Inject-Fault`)**
   - *Pros:* Allows one long-lived candidate container across all scenarios.
   - *Cons / Why rejected:* Creates an undesirable remote fault-injection surface if a fixture container is ever accidentally exposed, and risks header stripping/forwarding interactions with `@driftguard/proxy` (which strips `X-DriftGuard-*` and normalizes request paths).

### 5. `db_row_mismatch` Correlation Proof Design
1. **Option A — 5 Live HTTP Requests (`httpParityRate: 1`) + 1 HMAC-Signed Correlated Trace Carrying Real `hmac-sha256` `computeRowFingerprint` Divergence (Chosen)**
   - *Pros:* Directly proves DriftGuard's core drift-first invariant under realistic low-traffic conditions: `5` live proxied HTTP requests return `100%` parity (`httpParityRate: 1`, `0` baseline errors), then `1` signed batch ingested via `POST /v1/ingest/correlation` carries baseline and candidate `orders` `INSERT` mutations fingerprinted with `@driftguard/emitter`'s `computeRowFingerprint` (`algorithm: "hmac-sha256"`, differing `total_cents`: `19998` vs. `19900`, `baselineCandidateFingerprintsMatch: false`). The gate evaluates `evaluatedSampleCount: 6` (strictly below `minSampleSizePolicy: 20`) and still triggers immediate `ROLLBACK` (`dbDriftCount: 1`, `webhookStatus: "succeeded"`, proxy `shadowPercent: 0, canaryPercent: 0`).
   - *Cons:* The database row mutation pair is synthesized via `@driftguard/emitter` and ingested through the signed API rather than produced by two live order-service PostgreSQL databases running triggers (because the live `LISTEN/NOTIFY` collector daemon is deferred).
2. **Option B — Full Dual-Database Write Stack Inside the Demo Harness**
   - *Pros:* Exercises SQL triggers directly during order creation.
   - *Cons / Why rejected:* Requires maintaining two additional PostgreSQL databases and a `LISTEN/NOTIFY` collector daemon that is intentionally deferred from v1 scope, obscuring the core benchmark without changing the gate FSM or fingerprint contract already verified separately by `pg-trigger-hook.test.mjs` and live `PostgreSQL 16.16` trigger tests.

## Decision & Trade-Offs
Adopt the **standalone Node.js end-to-end demo harness (`scripts/demo-e2e.mjs`, `npm run demo`, `make demo`)** orchestrating:
- `examples/orders-python/server.py` (stdlib baseline) and `examples/orders-rust/` (zero-crate multi-stage Dockerized Rust candidate, `rust:1.86-alpine` → `alpine:3.21`, non-root `USER 10001:10001`, hardened `docker run` flags).
- Startup-only `ORDERS_FAULT_MODE` allowlist with bounded `ORDERS_HANG_MS <= 10000`.
- Ephemeral `postgres:16-alpine` database running `@driftguard/control-plane` strictly as least-privilege `driftguard_writer`.
- Real `@driftguard/proxy`, post-commit rollback webhooks, `@driftguard/emitter` `hmac-sha256` fingerprinting for `db_row_mismatch`, and live production `@driftguard/console` (`next start`) verification covering unique per-request CSP nonces, `/api/health`, `/api/migrations`, drift traces (`redaction_applied === true`), `db_row_mismatch` `ROLLBACK` visibility, and `403` CSRF rejection.
- Sanitized machine-readable output at [`docs/benchmarks/phase-4.2-e2e-results.json`](../benchmarks/phase-4.2-e2e-results.json).

**Accepted trade-offs:**
- Scenarios run sequentially on a single host over loopback (`127.0.0.1`), so latency percentiles validate non-blocking timeout isolation rather than distributed multi-node throughput.
- `db_row_mismatch` injects a real `hmac-sha256` fingerprinted mutation pair via signed `POST /v1/ingest/correlation` rather than running dual live service databases.
- First execution requires Docker image download/build time for `rust:1.86-alpine`, `alpine:3.21`, and `postgres:16-alpine`.

**Explicitly out of scope:**
- `examples/orders-python/` and `examples/orders-rust/` are **synthetic benchmark fixtures ONLY** — they are not production service templates and must not be deployed to handle real traffic or PII.
- Inside its container, `orders-rust` defaults `ORDERS_HOST` to `0.0.0.0`; **never publish the Rust container port without an explicit `127.0.0.1` loopback bind** (e.g., `-p 127.0.0.1:<port>:8082`).
- Deferred outside Phase 4.2: Playwright browser-driven UI walkthroughs/screenshots, live PostgreSQL `LISTEN/NOTIFY` collector daemon, production multi-user SSO/RBAC inside `@driftguard/console`, and ESLint/Prettier tooling.

## Rollback / Mitigation
1. **Zero persistent host state:** `scripts/demo-e2e.mjs` runs every container with `--rm`, binds exclusively to ephemeral `127.0.0.1` ports, generates in-memory CSPRNG secrets, and executes `try/finally` plus `SIGINT`/`SIGTERM` cleanup. If interrupted forcefully (e.g., `SIGKILL`), remove leftover containers safely with `docker rm -f $(docker ps -aq --filter name=driftguard-demo-)` and optionally remove the local image tag via `docker rmi driftguard-demo-orders-rust:local`.
2. **Complete isolation from core packages:** Neither `@driftguard/contracts`, `@driftguard/diff`, `@driftguard/emitter`, `@driftguard/proxy`, `@driftguard/control-plane`, nor `@driftguard/console` imports anything from `examples/` or `scripts/demo-e2e.mjs`. Deleting `examples/`, `scripts/demo-e2e.mjs`, `Makefile`, and `docs/benchmarks/` leaves all 6 core workspaces unaffected.
3. **Secret-leak containment:** The harness tracks every generated secret, scrubs registered values from console logs and error messages, and aborts before writing `docs/benchmarks/phase-4.2-e2e-results.json` if any ephemeral secret appears in the serialized JSON report.
