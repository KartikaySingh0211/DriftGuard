# Case Study: Migrating `POST /v1/orders` (Python → Rust)

> **Scope & Transparency Note:** This is an **illustrative engineering walkthrough**, not a production customer report. It contains **zero fabricated business metrics, revenue figures, or customer anecdotes**. Every mechanism, failure mode, safeguard, and limitation described below maps directly to DriftGuard's implemented behavior and verified test/benchmark scenarios (`npm run demo`, `npm run benchmark:proxy`, `npm run benchmark:load`, and workspace unit/PG16 integration suites).

## Context

A team is rewriting a latency-sensitive orders endpoint — **`POST /v1/orders`** (and `GET /v1/orders/:id`) — from a Python service (baseline) to a Rust service (candidate). The endpoint calculates line-item totals and currency rounding, returns HTTP `200`/`201` JSON, and inserts an order row in PostgreSQL (`public.orders`).

Rewriting this endpoint carries three concrete risks that standard HTTP uptime dashboards miss:
- **Silent rounding drift:** Banker's rounding in Python vs. half-up rounding in Rust yields `199.99` vs. `200.00` while both versions return HTTP `200`/`201`.
- **Write amplification / duplicate rows:** Mirroring `POST` traffic blindly would insert duplicate order rows into live state.
- **Hidden database divergence:** Even if JSON responses match, a wrong integer-cents conversion inside PostgreSQL corrupts persisted order records.

## Rollout Sequence

1. **Contracts & schema setup:**
   - Apply migrations `0001_initial_schema.sql`, `0002_mutation_event_idempotency.sql`, `0003_gate_p99_breached_column.sql`, and `0004_mutation_event_correlation_status.sql` to the control-plane PostgreSQL 13+ database.
   - Attach the opt-in trigger [`db/hooks/row_fingerprint_emitter.sql`](../../db/hooks/row_fingerprint_emitter.sql) to `public.orders` in the isolated baseline and candidate databases using strictly non-PII allowlisted columns (`'order_id'`, `'sku'`, `'quantity'`, `'total_cents'`, `'status'`). Set `driftguard.trace_key` and `driftguard.runtime_side` strictly via transaction-local `set_config(..., ..., true)`.
   - Start `@driftguard/collector` pointing at distinct baseline and candidate PostgreSQL URLs (with `sslmode=verify-full` on non-loopback hosts), forwarding HMAC-signed `orphanMutations` batches to `@driftguard/control-plane`.
2. **Baseline-only proxy verification (`0%` shadow):**
   - Place `@driftguard/proxy` in front of `POST /v1/orders` with `allowNonIdempotentShadow: false` and `shadowPercent: 0`, confirming baseline responses pass cleanly and Admin API stays on loopback (`127.0.0.1:9090`).
3. **Append immutable `cutover_policies` & ramp isolated shadow (`5%` → `25%` → `100%`):**
   - Create an append-only policy version via `POST /v1/migrations/:id/policies` (e.g., `shadowPercent: 5`, `canaryPercent: 0`, `allowLiveWrites: false`, `minSampleSize: 20`, `windowSeconds: 300`, `minParityRate: 0.99`, `hardParityFloor: 0.95`, `maxErrorRateDelta: 0.01`, `maxP99Ratio: 2.0`, `maxDbDriftEvents: 0`).
   - Configure the proxy with `allowNonIdempotentShadow: true` and `sideEffectMode: "isolated"` (or `"dry_run"`). Every shadowed `POST` requires a single valid `Idempotency-Key` / `X-Idempotency-Key` header (no trimming, no duplicates, no method-override headers), reserves an ephemeral HMAC-SHA256 TTL slot in `IdempotencyGuard`, and sends `x-driftguard-side-effect-mode` (plus `x-driftguard-dry-run: true` when `dry_run`) **strictly to the candidate**.
   - Ramp `shadowPercent` via the proxy Admin API (`PUT /policy`) from `5%` → `25%` → `100%` as sliding-window evaluations record sustained `PASS` results.
4. **Controlled live-canary gating (after clean shadow):**
   - Only after sustained `PASS` evaluations with `db_drift_count = 0`, zero `p99_spike_watch` flags, and operator review of redacted traces, transition to `canary` (`shadowPercent: 0`, `allowLiveWrites: true` only after explicit approval and secondary confirmation in `@driftguard/console`).

## What the demo scenarios show

1. **Silent `0.01` rounding drift despite HTTP `200`/`201`:**
   - `@driftguard/diff` compares exact values before preview redaction and refuses to suppress protected keys (`total`, `amount`, `balance`, `currency`, `status`, `error`, `driftDetected`, `parityStatus`, `rowFingerprint`, `redactionApplied`) even under wildcard volatile-path rules.
   - Verified by the `rounding_drift` scenario in [`docs/benchmarks/phase-4.2-e2e-results.json`](../benchmarks/phase-4.2-e2e-results.json): `20/20` baseline responses succeeded (`baselineErrors: 0`), `parityRate` dropped to `0`, the gate FSM committed `ROLLBACK`, and the post-commit webhook zeroed `shadowPercent` and `canaryPercent` on the proxy.
2. **Candidate hang & timeout isolation:**
   - If the Rust candidate stalls, `ShadowQueue` bounds pending items and bytes (`maxShadowQueueSize: 1000`, `maxShadowQueueBytes: 8 MiB`, `maxInFlightShadow: 64`, `drop_newest`), and hard `AbortController` + `destroy()` timeouts (`candidateTimeoutMs: 200` ms in `npm run demo`) sever hung sockets without affecting baseline connection pools.
   - Verified by the `candidate_hang` scenario: `30/30` candidate hangs (`2000` ms) timed out cleanly at `200` ms with `0` baseline errors.
3. **Sub-sample DB row-fingerprint mismatch:**
   - When HTTP payloads match `100%` (`httpParityRate: 1`) on low traffic (`5` requests: `4` `GET` + `1` isolated `POST`, `< minSampleSize: 20`), both Python baseline and Rust candidate write directly to their own `public.orders` PostgreSQL databases, where Rust writes `total_cents + 1`.
   - `@driftguard/collector` detects the distinct `pg-sha256-canonical-json` row fingerprints after TTL expiry (timeout-bounded matching), posts HMAC-signed `orphanMutations` (never clobbering `traffic_traces` HTTP columns), and DriftGuard's drift-first gate priority triggers `ROLLBACK` even below `min_sample_size`.
   - Verified by the `db_row_mismatch` scenario (`detectionPath: "service_db_write_pg_trigger_listen_notify_collector"`, `correlatedDbMutationEvents: 2`, `evaluatedSampleCount: 5`, `dbDriftCount: 1`, `gateDecision: "ROLLBACK"`, `webhookStatus: "succeeded"`).
4. **Zero false positives on reordered multi-row inserts:**
   - If multiple rows are written to `public.orders` in different orders across Python and Rust under the same `(migrationId, traceKey, tableName, operation)`, `DbMutationCorrelator`'s exact-`rowFingerprint` multiset matching pairs identical fingerprints regardless of arrival order instead of firing FIFO false mismatches (verified by unit tests in `packages/emitter/test/correlator-emitter.test.mjs`).
5. **Transient single-window latency noise vs. sustained regression:**
   - A single cold-start window breaching `max_p99_ratio` records `PASS` (`p99_spike_watch`) with `gate_evaluations.p99_breached = true`. Only two consecutive non-`insufficient_samples` breaching windows transition to `HOLD`, eliminating flaky rollbacks from brief GC/JIT spikes while avoiding fragile reason-string parsing.

## What DriftGuard Missed / Still Requires Human Checks

1. **Non-durable `LISTEN/NOTIFY` disconnects:**
   - PostgreSQL drops notifications emitted while `driftguard-collector` is disconnected. Rather than discarding unmatched events or false-rolling back, `reconnectGraceMs` (`5_000` ms default) checks whether an unmatched event's waiting period overlapped an outage/reconnect window and emits `correlationStatus: "reconnect_degraded"` (`driftAgainstBaseline: false`) so the control plane **HOLDs** the gate explicitly. Operators **must** still inspect `pg_reconnecting` logs (`nonDurableGapPossible: true`) and `suppressedReconnectGraceDrift` before promoting a gate after any DB failover or network partition.
2. **PostgreSQL ↔ JavaScript canonicalization edge cases:**
   - `trim_scale()` formats extreme floats (e.g., `1e-7`) as fixed decimals in PostgreSQL vs. exponential notation in JS `String(num)`, and `to_jsonb()` formats `timestamptz`/`date` with `+00:00` vs. `Z` in JS `toISOString()`. If comparing fingerprints computed in JS against PG triggers, avoid raw float/timestamp columns or normalize them explicitly before hashing.
3. **Unkeyed trigger SHA-256 on low-entropy columns:**
   - `driftguard_emit_row_fingerprint()` emits an **unkeyed** `sha256:...` digest. Including predictable or sensitive columns (customer email, postal code, tax ID) exposes them to offline dictionary reversal. Human schema review of `TG_ARGV` allowlists is mandatory.
4. **Proxy `allowLiveWrites` immutability after live-canary rollback:**
   - The post-commit rollback webhook immediately sets `shadowPercent: 0` and `canaryPercent: 0`, but clearing `allowLiveWrites` requires restarting/reconfiguring `@driftguard/proxy`.
5. **Shared business-logic bugs present in both versions:**
   - Parity verification proves Rust matches Python — not that Python's order math satisfies product requirements. Tax-rate updates, contract regressions, and domain invariants still require independent unit tests and business sign-off.
6. **External TLS 1.2+ and operator SSO/RBAC:**
   - `@driftguard/proxy`, `@driftguard/control-plane`, and `@driftguard/console` do not terminate public TLS or implement multi-user OIDC/RBAC internally. Ingress TLS 1.2+ and identity/network gating remain operator responsibilities.

## Lessons Learned

1. **Separate HTTP parity from database mutation drift:** `200 OK` parity alone is insufficient; correlating metadata-only row fingerprints catches silent persistence bugs below `min_sample_size`.
2. **Prefer explicit typed state over prose parsing:** Replacing reason-string checks with `gate_evaluations.p99_breached` and `db_mutation_events.correlation_status` removed silent FSM coupling and ambiguity.
3. **Design correlation for real database concurrency:** Order-independent multiset matching and explicit `CorrelationStatus` (`"matched"`, `"mismatch"`, `"unmatched"`, `"overflow_duplicate"`, `"reconnect_degraded"`) prevent concurrent insert ordering and transient disconnects from looking identical to real corruption.
4. **Reproduce before re-entering rollout:** Lock every caught rounding or formatting bug as a sanitized fixture under `fixtures/replay/` and run `npm run replay` in CI before re-enabling shadow or canary traffic.
5. **Treat proxy overhead numbers honestly:** Single-process loopback runs ([`docs/benchmarks/proxy-load-overhead.json`](../benchmarks/proxy-load-overhead.json)) confirm zero errors and clean queue draining, not multi-host production capacity. Run load tests in your target topology before setting final autoscaling targets.

## Related Documents

- [Benchmarks & Load-Overhead Results](../benchmarks/README.md)
- [Verification Reference](../verification.md)
- [Runbook: Rollback & Database Drift Response](../runbooks/rollback-and-drift.md)
- [ADR-0012: Live PostgreSQL `LISTEN/NOTIFY` Collector](../adr/0012-listen-notify-collector.md)
- [ADR-0013: `p99_breached` Column, Multiset Matching & Reconnect Grace](../adr/0013-gate-p99-column-multiset-matching-and-reconnect-grace.md)
