# ADR-0013: Explicit `p99_breached` Column, Multiset DB Mutation Matching, Collector Reconnect Grace & Demo Truth Fixes

- **Date:** 2027-01-01
- **Status:** Accepted
- **Owner:** Repository Maintainer

## Context & Problem

Post-`v1.1.0` engineering audits surfaced four correctness, coupling, and reproducibility gaps across `@driftguard/control-plane`, `@driftguard/emitter`, `@driftguard/collector`, `@driftguard/diff`, and the end-to-end demo harness:

1. **String-parsed gate state:** `didPreviousEvaluationBreachP99()` in [`apps/control-plane/src/gate-evaluator.ts`](../../apps/control-plane/src/gate-evaluator.ts) inferred whether the prior evaluation breached `max_p99_ratio` by substring-matching `reason` text (`P99_BREACH_REASON_MARKER`, `P99_SPIKE_WATCH_MARKER`, `insufficient_samples:`) with a numeric fallback against `p99_ratio`. Any wording change to human-readable reasons could silently alter cutover gate decisions.
2. **Arrival-order DB mutation pairing:** `DbMutationCorrelator` in [`packages/emitter/src/correlator.ts`](../../packages/emitter/src/correlator.ts) matched `baseline` and `candidate` events in FIFO arrival order (`shift()`). If two rows were inserted under the same `(migrationId, traceKey, tableName, operation)` in opposite orders across runtimes, identical multisets produced false-positive mismatches and unnecessary `ROLLBACK` decisions.
3. **False rollbacks during non-durable collector reconnects:** Because PostgreSQL `LISTEN/NOTIFY` drops notifications emitted while a listener is disconnected, a transient disconnect could deliver only one side of a pair to `driftguard-collector`. Without a grace period, `correlator.flushExpired()` emitted that single-sided event as `driftAgainstBaseline: true`, risking false `ROLLBACK`s while hiding the real cause (a dropped notification stream rather than candidate divergence).
4. **Demo, CLI binary, and Node 20/22 test-timer gaps:**
   - Scenario 4 (`db_row_mismatch`) in [`scripts/demo-e2e.mjs`](../../scripts/demo-e2e.mjs) previously submitted a synthetic `computeRowFingerprint` (`hmac-sha256`) mutation over HTTP instead of exercising real PostgreSQL triggers + `@driftguard/collector`.
   - Built CLI binaries (`dist/cli.js`) in `@driftguard/diff`, `@driftguard/proxy`, and `@driftguard/collector` lacked cross-platform `0o755` executable mode, root `package.json` lacked an `npm run replay` script, and CI did not directly exercise `npx --no-install driftguard-replay`.
   - Three to four timer-driven tests in `@driftguard/control-plane` (`gate-fsm.test.mjs`, `unit.test.mjs`) relied on `.unref()`'d timers and were cancelled prematurely on Node 20 and Node 22 even though they passed on Node 24.

Constraints:
- Keep database migrations strictly additive and backward-compatible with `v1.1.0` rows.
- Preserve drift detection for verified two-sided fingerprint mismatches (emitted on TTL expiry / flush under timeout-bounded multiset matching) — never suppress real divergence.
- Maintain zero new external runtime dependencies and preserve all fail-closed safety invariants.

## Options Considered

### 1. Tracking Prior-Window p99 Breaches
- **Option A — Keep regex/substring parsing on `gate_evaluations.reason`**
  - *Pros:* Zero schema migration.
  - *Cons / Why rejected:* Couples FSM state transitions to formatted human prose; fragile against localization, formatting edits, or overridden `reason` strings.
- **Option B — Store breach state inside a JSON metadata blob**
  - *Pros:* Avoids adding a named column for future flags.
  - *Cons / Why rejected:* Loses explicit SQL typing, requires JSON parsing on hot gate queries, and violates the schema's typed-column convention for gate inputs/outputs.
- **Option C — Additive `gate_evaluations.p99_breached BOOLEAN NOT NULL DEFAULT false` (Chosen)**
  - *Pros:* Explicit typed column in [`db/migrations/0003_gate_p99_breached_column.sql`](../../db/migrations/0003_gate_p99_breached_column.sql), zero runtime string parsing, clean default for historical rows, and simple `previous?.p99Breached === true` check.
  - *Cons:* Requires applying one additive migration (`0003`).

### 2. Pairing Multiple Mutations per `(migrationId, traceKey, tableName, operation)`
- **Option A — Keep FIFO arrival-order matching**
  - *Pros:* Emits mismatches immediately when the first opposite-side row arrives.
  - *Cons / Why rejected:* Produces false-positive drift whenever concurrent or batched inserts commit in different orders between baseline and candidate runtimes.
- **Option B — Require an explicit primary-key field in `pg_notify` payloads**
  - *Pros:* Enables 1-to-1 primary-key pairing even before TTL expiry.
  - *Cons / Why rejected:* Leaks entity identifiers/PII risks into metadata-only `pg_notify` payloads, breaks tables with composite/surrogate keys generated differently per runtime, and alters the closed 7-key trigger contract.
- **Option C — Order-independent exact-`rowFingerprint` multiset matching with explicit `CorrelationStatus` (Chosen)**
  - *Pros:* Zero false positives on reordered identical writes; zero schema or payload contract change; emits explicit `correlationStatus` (`"matched"`, `"mismatch"`, `"unmatched"`, `"overflow_duplicate"`) so downstream consumers can distinguish verified two-sided mismatches from single-sided disconnects.
  - *Cons:* Confirmed two-sided mismatches wait until bucket TTL expiry (or `flushAll()`) before emitting because a matching peer could still arrive within the TTL window.

### 3. Handling Single-Sided Unmatched Events Around Collector Reconnects
- **Option A — Suppress all drift events during reconnect grace**
  - *Pros:* Eliminates reconnect-related false rollbacks completely.
  - *Cons / Why rejected:* Masks genuine two-sided fingerprint mismatches emitted on surviving/recovered notifications during the grace window.
- **Option B — Emit all unmatched events with `driftAgainstBaseline: true` regardless of reconnect state**
  - *Pros:* Never suppresses any potential gap.
  - *Cons / Why rejected:* Turns brief network blips or PostgreSQL failovers into false automated `ROLLBACK`s on healthy migrations.
- **Option C — Bounded `reconnectGraceMs` handling only `correlationStatus === "unmatched"` events while emitting `"mismatch"` on TTL expiry and `"overflow_duplicate"` on arrival (Chosen)**
  - *Pros:* Prevents false `ROLLBACK`s from disconnect-dropped single-sided notifications while still firing drift alerts for verified two-sided mismatches (timeout-bounded at `correlatorTtlMs`) and overflow duplicates (on arrival); surfaces overlap counts via `suppressedReconnectGraceDrift` and warn logs carrying `nonDurableGapPossible: true`.
  - *Cons:* Genuine single-sided missing writes whose waiting period overlaps a real disconnect/grace interval emit as `reconnect_degraded` (`HOLD`) rather than immediate `ROLLBACK`. Single-sided baseline-only collectors should set `reconnectGraceMs: 0` if they expect unmatched events to emit as drift.

### 4. End-to-End `db_row_mismatch` Verification Path
- **Option A — Keep synthetic HTTP-injected fingerprint trace**
  - *Pros:* Faster demo runtime; only one PostgreSQL container needed.
  - *Cons / Why rejected:* Leaves the live `row_fingerprint_emitter.sql` trigger + `@driftguard/collector` + `orphanMutations` path unexercised by `npm run demo`, weakening benchmark credibility.
- **Option B — Real dual-DB PostgreSQL triggers + live `@driftguard/collector` in `scripts/demo-e2e.mjs` (Chosen)**
  - *Pros:* Proves the real production path (`detectionPath: "pg_trigger_listen_notify_collector"`, `fingerprintAlgorithm: "pg-sha256-canonical-json"`, `correlatedDbMutationEvents: 2`) end to end against two isolated ephemeral app databases (`orders_baseline`, `orders_candidate`).
  - *Cons:* Slightly longer demo runtime (~`22.1s` vs. ~`18.3s`) due to provisioning two extra ephemeral `postgres:16-alpine` containers.

## Decision & Trade-Offs

1. **Additive schema migration [`db/migrations/0003_gate_p99_breached_column.sql`](../../db/migrations/0003_gate_p99_breached_column.sql) (and `.down.sql`):**
   - Adds `p99_breached BOOLEAN NOT NULL DEFAULT false` to `gate_evaluations` and records `'0003_gate_p99_breached_column'` in `schema_migrations`.
   - Adds optional `p99_breached?: boolean` to `GateEvaluationRow` in [`packages/contracts/src/types.ts`](../../packages/contracts/src/types.ts) for backward compatibility with existing fixtures/consumers.
   - Replaces string parsing in `didPreviousEvaluationBreachP99()` with `return previous?.p99Breached === true;`, persisting `p99Breached: sampleCount >= minSampleSize && p99Breached` on automatic evaluations and `false` on `insufficient_samples`, manual rollbacks, and manual overrides.
2. **Order-independent multiset matching in [`packages/emitter/src/correlator.ts`](../../packages/emitter/src/correlator.ts):**
   - On arrival, searches `oppositeSide` for an exact `rowFingerprint` match (`findIndex`). Exact matches emit immediately as `"matched"`.
   - On `flushExpired()`, `flushAll()`, or capacity eviction, leftover sorted baseline/candidate entries are paired positionally (guaranteed distinct fingerprints) as `"mismatch"` (`driftAgainstBaseline: true` on candidate, `false` on baseline); remaining single-sided items emit as `"unmatched"` (`driftAgainstBaseline: true`); extra rows after a completed pair or past `maxEventsPerKey` emit immediately as `"overflow_duplicate"` (`driftAgainstBaseline: true`).
   - Exports `CorrelationStatus` from `@driftguard/emitter` (`"matched" | "mismatch" | "unmatched" | "overflow_duplicate"`).
3. **Reconnect grace window in [`packages/collector/`](../../packages/collector/src/):**
   - Adds `reconnectGraceMs` (`DRIFTGUARD_COLLECTOR_RECONNECT_GRACE_MS`, default `5_000`, integer range `0..60_000`).
   - Activates on reconnect scheduling and on reconnect completion (`reconnectCount >= 1`), suppressing **only** events where `correlationStatus === "unmatched" && driftAgainstBaseline === true` inside `[nowMs, reconnectGraceUntilMs)`.
   - Tracks `suppressedReconnectGraceDrift` in `CollectorMetrics` and emits allowlisted NDJSON warning `correlator_unmatched_during_reconnect_grace` with `reasonCode: "RECONNECT_GRACE_SUPPRESSED"` and `nonDurableGapPossible: true`.
4. **Truth & reproducibility hardening:**
   - Wired dual ephemeral app databases (`orders_baseline`, `orders_candidate`) with `driftguard_emit_row_fingerprint(...)` triggers and live `@driftguard/collector` into `db_row_mismatch` in [`scripts/demo-e2e.mjs`](../../scripts/demo-e2e.mjs), regenerating [`docs/benchmarks/phase-4.2-e2e-results.json`](../benchmarks/phase-4.2-e2e-results.json).
   - Added cross-platform post-build `chmodSync('dist/cli.js', 0o755)` in `@driftguard/diff`, `@driftguard/proxy`, and `@driftguard/collector` `package.json` build scripts, added `"replay": "node packages/diff/dist/cli.js"` to root `package.json`, and added `Verify driftguard-replay CLI binary` (`npx --no-install driftguard-replay --fixtures fixtures/replay/core-cases.json --format text`) to [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml).
   - Added scoped `keepAlive` timers (cleared in `finally`) in [`apps/control-plane/test/gate-fsm.test.mjs`](../../apps/control-plane/test/gate-fsm.test.mjs) and [`apps/control-plane/test/unit.test.mjs`](../../apps/control-plane/test/unit.test.mjs) so Node 20 and Node 22 do not exit the event loop early during `.unref()`'d timer assertions (`46/46 pass, 0 cancelled` verified on Node 20, 22, and 24).

### Accepted Trade-Offs
- **Deferred mismatch emission until TTL expiry:** In exchange for eliminating false positives from reordered multi-row writes, verified two-sided fingerprint mismatches emit at `correlatorTtlMs` (or shutdown `flushAll()`) rather than on arrival of the first mismatched peer.
- **Single-sided collector configuration:** Deployments running a baseline-only collector (`candidateDatabaseUrl` unset) that intentionally want single-sided unmatched events emitted during reconnect recovery must configure `DRIFTGUARD_COLLECTOR_RECONNECT_GRACE_MS=0`.
- **Single-row DB mismatch grace blind spot:** A genuinely missing single-sided write occurring within `reconnectGraceMs` of a reconnect is suppressed and logged rather than triggering an immediate rollback.

### Explicitly Out of Scope
- Durable CDC / WAL logical decoding replay across collector disconnects (see [ADR-0012](0012-listen-notify-collector.md)).
- Backfilling historical `gate_evaluations.p99_breached` from old `reason` text (existing rows default safely to `false`).
- Changing the closed 7-key `pg_notify` trigger payload schema or adding raw primary keys to notifications.

## Rollback / Mitigation

1. **Revert `reconnectGraceMs` without restarting DB/control plane:** Set `DRIFTGUARD_COLLECTOR_RECONNECT_GRACE_MS=0` and restart `driftguard-collector` to disable suppression immediately.
2. **Rollback schema migration `0003`:**
   - In **production**, prefer leaving the additive `p99_breached BOOLEAN NOT NULL DEFAULT false` column in place — older code ignores extra columns on `SELECT` and inserts default to `false`.
   - In **disposable / development** databases, revert with:
     ```bash
     psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/migrations/0003_gate_p99_breached_column.down.sql
     ```
3. **Revert code changes safely:** Each concern (`db/migrations/0003`, `DbMutationCorrelator`, `reconnectGraceMs`, `demo-e2e.mjs`) is cleanly scoped and can be reverted via standard Git revert PR without affecting `traffic_traces` or `db_mutation_events` history.
4. **Operational containment:** Monitor `suppressedReconnectGraceDrift` alongside `reconnectCount`; investigate any sustained reconnect storm immediately rather than raising `reconnectGraceMs` to mask DB instability.

## Addendum (2027-01-02 — `fix/review-polish-5-items`)

1. **Wait-period overlap check & `reconnect_degraded` HOLD signal (replacing expiry-time suppression):**
   - *Bug fixed:* Because both `reconnectGraceMs` and `correlatorTtlMs` default to `5_000` ms, checking `nowMs() < reconnectGraceUntilMs` at TTL expiry let events arriving after reconnect expire *after* the grace window closed and still emit `driftAgainstBaseline: true`. Previously, suppressed unmatched events were also discarded silently.
   - *Fix:* `DbMutationCorrelator` now exposes `waitingSinceMs` (`bucket.createdAtMs`) on drained `"unmatched"` events and shares the collector's `nowMs` clock. `@driftguard/collector` tracks bounded per-side outage/reconnect intervals (`[outageStartMs, recoveredAtMs + reconnectGraceMs]`, capped at `64` finalized entries). Any unmatched event whose waiting period `[waitingSinceMs, currentMs]` overlaps an outage interval emits `driftAgainstBaseline: false, correlationStatus: "reconnect_degraded"` instead of being dropped. Migration [`db/migrations/0004_mutation_event_correlation_status.sql`](../../db/migrations/0004_mutation_event_correlation_status.sql) persists `correlation_status`, and `evaluateGateWindow()` transitions clean windows with `reconnect_degraded` events to **`HOLD`** (while hard DB drift, error-rate delta, and hard parity floor breaches still trigger `ROLLBACK`).
   - *Rollback:* Set `DRIFTGUARD_COLLECTOR_RECONNECT_GRACE_MS=0` or revert `0004` via `0004_mutation_event_correlation_status.down.sql` on disposable databases.
2. **Why timeout-bounded multiset mismatch emission was kept over cardinality fast-path:**
   - Emitting mismatches immediately upon reaching an assumed row count (`expectedCardinality`) would require knowing per-trace cardinality in advance and adding fields to the closed 7-key `pg_notify` payload. Keeping TTL-bounded emission for two-sided `"mismatch"` events is simpler, requires zero schema/trigger changes, and eliminates false positives on reordered multi-row inserts.
3. **Service-executed DB writes in `scripts/demo-e2e.mjs`:**
   - Removed the harness-driven `emitOrderInsert` SQL helper. Both [`examples/orders-python/server.py`](../../examples/orders-python/server.py) and [`examples/orders-rust/src/pg.rs`](../../examples/orders-rust/src/pg.rs) now implement zero-dependency, parameterized PostgreSQL v3 (`SCRAM-SHA-256`) inserts inside `POST /v1/orders` when `ORDERS_DB_HOST` is configured. In `db_row_mismatch`, Python writes `total_cents` and Rust writes `total_cents + 1` to separate isolated PostgreSQL 16 databases while returning identical HTTP `201` responses (`detectionPath: "service_db_write_pg_trigger_listen_notify_collector"`).
