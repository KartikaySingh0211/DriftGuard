# DriftGuard Roadmap: Phases, Sub-Phases, Expected Outcomes & Execution

## Phase 1: Contracts, Schema & Replay Harness

### Sub-Phase 1.1: Data, Ingestion & Redaction Contracts
- **Scope**: Define PostgreSQL tables (`migrations`, `cutover_policies`, `traffic_traces`, `db_mutation_events`, `gate_evaluations`), batched correlation ingestion payload, and PII/secret redaction rules.
- **Expected Outcomes**:
  - Versioned SQL migrations and seed/fixture scripts.
  - Documented ingestion API contract and validation schemas.
  - ADR covering database engine, JSONB/storage boundaries, and correlation-key design (including rejected alternatives).
- **Execution**:
  - Draft schema and DTO contracts -> add contract/migration tests -> verify indexing and constraint safety -> record ADR and API docs.

### Sub-Phase 1.2: Semantic Diff & Deterministic Replay Engine
- **Scope**: Implement volatile-path stripping, float `epsilon` comparison, bounded diff summaries, and a CLI replay runner against fixture sets.
- **Expected Outcomes**:
  - Deterministic diff library handling edge cases (NaN/rounding, nulls, reordered keys, status mismatches).
  - Reproducible fixture runner with pass/fail exit codes.
  - ADR comparing exact JSON diff, AST/structural diff, and normalized semantic diff.
- **Execution**:
  - Implement diff & normalization rules -> run edge-case and property tests -> audit complexity/error paths -> document rules and examples.

## Phase 2: Shadow Proxy & Side-Effect Guard (Data Plane)

### Sub-Phase 2.1: Non-Blocking Tee & Timeout Isolation
- **Scope**: Build a reverse proxy/collector that serves baseline traffic synchronously and mirrors shadow/canary traffic asynchronously with bounded queues and drop policies.
- **Expected Outcomes**:
  - Working proxy with configurable shadow/canary percentages and hard candidate timeouts.
  - Load/fault-injection report proving baseline p99 latency stays protected when the candidate hangs or errors.
  - ADR comparing custom proxy vs. Envoy/NGINX sidecar vs. gateway-only routing.
- **Execution**:
  - Implement proxy routing, timeouts, and bounded queues -> run latency/stall/OOM tests -> audit backpressure and resource cleanup -> document deployment and tuning guide.

### Sub-Phase 2.2: Write-Path Isolation & Row Fingerprint Emitter
- **Scope**: Add idempotency gating, isolated/dry-run handling for non-idempotent requests, and `row_fingerprint` correlation hooks for database writes.
- **Expected Outcomes**:
  - Zero duplicate side effects in integration tests during shadow mode.
  - Correlated `db_mutation_events` linked to `trace_key` with drift flags.
  - ADR comparing dual-write shadowing, CDC-based verification, and read-only/mocked mutation guards.
- **Execution**:
  - Implement write guards and fingerprint emitters -> run duplicate-write and lag tests -> review security/auth boundaries -> document safety guarantees.

## Phase 3: Control Plane & Gate Engine (NestJS + PostgreSQL)

### Sub-Phase 3.1: Batched Ingestion & Correlation Pipeline
- **Scope**: Build NestJS ingestion endpoints, HMAC/auth verification, idempotent batch upserts, and trace-to-DB drift correlation queries.
- **Expected Outcomes**:
  - Reliable batch ingestion with bounded payload limits and correlation indexes.
  - Integration tests covering duplicate batches, out-of-order DB events, and partial failures.
  - ADR covering ingestion transport (HTTP batch vs. queue/stream) and retention/archival strategy.
- **Execution**:
  - Implement modules, DTOs, auth, and repository queries -> execute concurrency/idempotency tests -> audit error handling -> publish API reference.

### Sub-Phase 3.2: Sliding-Window Gate FSM & Audit Trail
- **Scope**: Implement periodic window evaluation (`parity_rate`, `p99_ratio`, `error_rate_delta`, `db_drift_count`), minimum-sample guards, `PASS / HOLD / ROLLBACK` transitions, manual overrides, and immutable audit logs.
- **Expected Outcomes**:
  - Deterministic state-machine tests verifying no flapping on low traffic and immediate rollback on hard drift/error breaches.
  - Complete `gate_evaluations` history and rollback trigger hooks.
  - ADR comparing cron/polling evaluation vs. event-driven streaming gates and auto-rollback thresholds.
- **Execution**:
  - Build gate evaluator and rollback service -> test race conditions and threshold edges -> review locking/idempotency -> write operator rollback runbook.

## Phase 4: Cutover Console & Reproducible Proof (Next.js + Demo)

### Sub-Phase 4.1: Operator Console UI
- **Scope**: Build the Next.js control UI for migration phase/split controls, semantic diff inspection, DB drift feeds, policy versions, and gate timelines.
- **Expected Outcomes**:
  - End-to-end functional UI wired to NestJS APIs with clear loading/error/rollback states.
  - Component/E2E verification and operator screenshots/walkthrough.
  - ADR covering UI state/polling strategy and operator action confirmations.
- **Execution**:
  - Implement views and API clients -> verify user flows and edge states -> audit accessibility/types/linting -> document UI workflows.

### Sub-Phase 4.2: End-to-End Migration Benchmark & Release Package
- **Scope**: Create a sample baseline service (e.g., Python) and candidate port (e.g., Rust) with injected faults (rounding drift, 500 spike, row mismatch) plus a one-command demo harness.
- **Expected Outcomes**:
  - Reproducible demo script (`make demo` or equivalent) proving detection, correlation, and automatic rollback.
  - Benchmark summary table linked to raw outputs and a clear "Why this vs. alternatives" comparison.
  - Final ADR/doc audit and release sign-off.
- **Execution**:
  - Wire sample services and fault scripts -> run full scenario suite -> verify every claim in `README.md` -> finalize release docs.