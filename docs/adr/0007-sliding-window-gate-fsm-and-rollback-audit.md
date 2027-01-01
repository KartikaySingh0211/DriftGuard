# ADR-0007: Sliding-Window Gate FSM, Concurrency Locking, and Rollback Audit Trail

- **Date:** 2027-01-01
- **Status:** Accepted
- **Owner:** Repository Maintainer

## Context & Problem
DriftGuard Phase 3, Sub-Phase 3.2 extends [`@driftguard/control-plane`](../../apps/control-plane/src/index.ts) with cutover policy versioning, sliding-window automated gate evaluation (`PASS` / `HOLD` / `ROLLBACK`), atomic rollback execution, manual overrides, and outbound proxy rollback webhooks.

The gate engine and audit trail must satisfy strict safety, concurrency, and security requirements:

- **Drift- and error-first gating without low-traffic flapping:** Automated evaluations must immediately trigger `ROLLBACK` on hard database drift or error-rate breaches — even when sample volume is below `min_sample_size` — while holding (`HOLD`) on insufficient samples instead of oscillating during quiet traffic windows, and avoiding false rollbacks on isolated single-window p99 latency spikes.
- **Race-free policy versioning & rollback transitions:** Concurrent policy writes, periodic evaluations, manual rollbacks, and manual overrides targeting the same migration must serialize cleanly without deadlocks, duplicate policy versions, or stale state overwrites.
- **Immutable auditability & actor binding:** Every policy snapshot (`cutover_policies`) and evaluation/override record (`gate_evaluations`) must remain strictly append-only, bind operator identity to authenticated credentials (preventing spoofing of the reserved `"auto-gate"` identifier), and redact sensitive text before persistence or logging.
- **Least-privilege credential separation:** Ingestion/read HMAC keys used by edge proxies must not gain control-plane mutation rights (`policy_write`, `gate_evaluate`, `rollback`, `override`).
- **SSRF-safe post-commit proxy rollback signaling:** Rollback hooks targeting the proxy Admin API (`PUT <origin>/policy`) must fire strictly *after* database commit, never block or revert committed audit state on webhook failure, and block cloud metadata/link-local SSRF targets and redirects.

## Options Considered

### 1. Gate Evaluation Model
1. **Option A — Cron / Polling Sliding-Window Evaluation (`GateWorkerService`, default opt-in `intervalMs = 0`) (Chosen)**
   - *Pros:* Uses existing PostgreSQL indexed windows (`idx_traffic_traces_migration_captured_at`, `idx_db_mutation_events_migration_drift_occurred`, `idx_gate_evaluations_migration_evaluated_at`); deterministic, reproducible window queries (`[window_start, window_end)`) that work identically for on-demand `POST /v1/migrations/:id/gates/evaluate` and periodic sweeps; disabled by default (`DRIFTGUARD_GATE_EVAL_INTERVAL_MS=0`) with bounded opt-in interval (`10,000..300,000` ms) and single-flight non-overlapping execution; zero additional stream infrastructure to deploy or operate.
   - *Cons:* Detection latency equals up to one evaluation interval (plus query/webhook time) when automated polling is enabled; repeated overlapping windows can re-observe the same event until it ages out of `window_seconds`.
2. **Option B — Event-Driven Streaming Gates (per-trace / Kafka / Flink)**
   - *Pros:* Sub-second breach reaction on continuous traffic streams; natural tumbling/sliding window operators inside a stream processor.
   - *Cons / Why rejected:* Substantially higher operational footprint (broker/stream cluster, checkpoint storage, rebalancing, dead-letter handling) violating DriftGuard's lightweight, self-hostable v1 baseline; out-of-order DB mutation events arriving after parent HTTP traces introduce watermarking/late-arrival complexity; evaluating per-trace without durable window snapshots increases flapping risk.

### 2. Auto-Rollback Thresholds & Priority Order
1. **Option A — Drift-First Deterministic Priority FSM (`evaluateGateWindow`) (Chosen)**
   - Evaluated strictly in order (pure function in [`apps/control-plane/src/gate-evaluator.ts`](../../apps/control-plane/src/gate-evaluator.ts) with zero I/O, zero `Date.now()`, zero `Math.random()`):
     1. **Hard DB drift** (`db_drift_count > max_db_drift_events`) → immediate **`ROLLBACK`** even when `sample_count < min_sample_size` or `sample_count = 0`. `db_drift_count` counts `db_mutation_events` rows with `drift_against_baseline = true` (including orphan `trace_id IS NULL` rows) plus `unmatched_trace_drift_count` (traces in the window with `parity_status = 'match' AND drift_detected = true` lacking a matching `db_mutation_events` row with `drift_against_baseline = true` inside the same window).
     2. **Anti-flapping guard** (`sample_count < min_sample_size`) → **`HOLD`** (`insufficient_samples: ...`).
     3. **Error-rate delta breach** (`error_rate_delta > max_error_rate_delta`, where `error_rate_delta = max(0, candidateErrorRate - baselineErrorRate)` for HTTP `>= 500`) → **`ROLLBACK`**.
     4. **Hard parity floor breach** (`parity_rate < hard_parity_floor`) → **`ROLLBACK`**.
     5. **Soft parity threshold** (`parity_rate < min_parity_rate`) → **`HOLD`**.
     6. **Two-consecutive-window p99 breach** (`p99_ratio > max_p99_ratio`, or `baseline_p99_ms` missing/`<= 0` with `candidate_p99_ms > 0`): if the previous non-override evaluation breached p99 (ignoring `insufficient_samples:` windows), returns **`HOLD`** (`p99_ratio > max_p99_ratio for 2 consecutive windows; ...`); on the first breaching window, returns **`PASS`** tagged with `p99_spike_watch`.
     7. **Otherwise** → **`PASS`** (`all gate thresholds passed; ...`).
   - *Pros:* Guarantees data-integrity and error-rate regressions override latency wins; prevents low-traffic flapping; prevents transient GC/cold-start p99 spikes from causing unnecessary rollbacks or holds; produces sanitized, deterministic audit reasons formatted for `NUMERIC(5,4)` and `NUMERIC(8,3)` columns.
   - *Cons:* Two-window p99 holds delay latency mitigation by one window, and `HOLD` does not automatically reduce traffic splits without operator or policy action.
2. **Option B — Latency-First Gating or Single-Window p99 Auto-Rollback**
   - *Pros:* Reacts immediately to tail-latency regressions; simpler single-window stateless check.
   - *Cons / Why rejected:* Violates DriftGuard's non-negotiable safety invariant that database drift and error-rate spikes take strict priority over latency improvements; single-window p99 spikes frequently occur during JIT warm-up, cache misses, or noisy-neighbor events and cause disruptive false rollbacks.

### 3. Key Sub-Decisions & Rejected Alternatives
1. **Per-Migration Serialization (`pg_advisory_xact_lock(hashtextextended($1, 0))`)**
   - *Rejected — Session-level `pg_advisory_lock` or 32-bit `hashtext`:* Session locks risk leaking across pooled `pg.Pool` connections on error/disconnect; 32-bit `hashtext` carries a materially higher hash-collision rate across migration UUIDs.
   - *Chosen — Transaction-scoped 64-bit advisory lock namespaced `driftguard:gate:<uuid>`:* Acquired strictly *before* row-level `migrations` locks (`FOR UPDATE` for evaluations/rollbacks/overrides, `FOR SHARE` for policy inserts), guaranteeing deadlock-free serialization and automatic release on commit or rollback.
2. **Principal Action Scopes (`PRINCIPAL_SCOPES`)**
   - *Rejected — Treating every valid credential as full-admin for all routes:* Allows a compromised edge-proxy HMAC ingestion key to write policies, trigger rollbacks, or record manual overrides.
   - *Chosen — Explicit scope enforcement (`403` before `404`):* Six scopes (`ingest`, `read`, `gate_evaluate`, `policy_write`, `rollback`, `override`). `DEFAULT_HMAC_SCOPES = ["ingest", "read"]`, and HMAC keys are **hard-restricted** to `["ingest", "read"]` (rejecting mutation scopes at config load). `DEFAULT_BEARER_SCOPES = ["read", "gate_evaluate", "policy_write", "rollback", "override"]`.
3. **Bound Audit Actors, Redacted Reasons & UTF-16-Safe Truncation**
   - *Rejected — Trusting client-supplied actor strings or slicing strings with raw `.slice()`:* Allows impersonating `"auto-gate"` or another operator, leaking secrets in `override_reason`, or splitting UTF-16 surrogate pairs before PostgreSQL inserts.
   - *Chosen — `authService.bindActor`, `sanitizeOverrideReason`, and `safeUtf16Slice`:* Derives `created_by` and `override_actor` from the authenticated principal (`<principalId>` or `<principalId> (<scrubbedLabel>)`, max `128` chars), explicitly rejects `"auto-gate"` labels (`400 INVALID_PAYLOAD`), enforces `10..1000` char control-char-free redacted `override_reason` values, and slices strictly on valid UTF-16 code-point boundaries.
4. **Post-Commit SSRF-Hardened `RollbackWebhookClient`**
   - *Rejected — Calling the proxy webhook inside the DB transaction, retrying on failure, allowing redirects, or reading a link-local bypass env var:* Network stalls inside a transaction hold row/advisory locks open; retries delay response and risk cascading failures; `3xx` redirects or unblocked metadata IPs create SSRF exposure.
   - *Chosen — Direct `node:http`/`node:https` post-commit client (`agent: false`, zero retries):* Fires strictly after transaction commit to `PUT <validatedOrigin>/policy` with `{"shadowPercent":0,"canaryPercent":0}`, sending `X-DriftGuard-Actor: gate-engine`, `X-DriftGuard-Migration-Id`, and `X-DriftGuard-Evaluation-Id` (plus optional `Authorization: Bearer <token>`). Blocks metadata hostnames (`metadata.google.internal`, `metadata.goog`), metadata IPv4 (`169.254.169.254`, `169.254.170.2`, **`169.254.170.23`** EKS Pod Identity, `100.100.100.200`), AWS IPv6 IMDS (`fd00:ec2::254`), IPv4-mapped IPv6 (`::ffff:0:0/96`), unspecified ranges (`0.0.0.0/8`, `::`), and link-local ranges (`169.254.0.0/16`, `fe80::/10`). Non-loopback URLs require `https:` and `proxyAdminToken`. Response reading caps at `4,096` bytes (`MAX_WEBHOOK_RESPONSE_BYTES`), treating `3xx`, truncated bodies, incomplete responses (`!res.complete`), timeouts, and transport errors strictly as `"failed"`. No environment variable bypass exists for link-local blocking (`allowLinkLocalWebhookForTests` is accepted only programmatically in tests, never from `process.env`).
5. **Atomic Rollback State Reset**
   - *Rejected — Updating only `status` or `canary_percent` during rollback:* Leaves `shadow_percent` or `allow_live_writes` enabled in database state after an emergency rollback.
   - *Chosen — Single atomic `UPDATE migrations`:* Every automated, manual, or override `ROLLBACK` commits `status = 'rolled_back', shadow_percent = 0, canary_percent = 0, allow_live_writes = false, updated_at = now()` in the same transaction as the `gate_evaluations` insert.
6. **Manual Override Guard Against Active Rollback**
   - *Rejected — Allowing `decision: "PASS"` override directly over a `rolled_back` migration or active `ROLLBACK` evaluation:* Masks an unresolved hard failure in gate history without fixing root cause or stepping through shadow verification.
   - *Chosen — Reject with `422 POLICY_VIOLATION`:* `manualOverride` rejects `decision === "PASS"` when `migration.status === "rolled_back"` or the latest `gate_evaluations` row (override or automated) has `decision === "ROLLBACK"`.
7. **Control Write Payload Limit & Zero New Runtime Dependencies**
   - *Rejected — Reusing the `2 MiB` ingestion cap on policy/gate/override endpoints or adding cron/HTTP libraries:* Control payloads are tiny JSON objects, and extra runtime dependencies widen supply-chain and maintenance surface.
   - *Chosen — `MAX_CONTROL_BODY_BYTES = 16_384` (`16 KiB`) + zero new runtime dependencies:* Built strictly on existing NestJS, `pg`, `@driftguard/contracts`, and Node.js built-ins (`node:http`, `node:https`, `node:perf_hooks`, `setInterval`).

## Decision & Trade-Offs
We adopt **Option A (polling sliding-window gate evaluation via `GateWorkerService`, opt-in with `intervalMs = 0` default)** paired with the **drift-first priority FSM (`evaluateGateWindow`)**, **64-bit `pg_advisory_xact_lock` serialization**, **append-only `cutover_policies`/`gate_evaluations` writes**, **atomic `migrations` rollback reset**, **scope-restricted credentials**, and a **post-commit SSRF-hardened `RollbackWebhookClient`**.

Artifacts implementing this decision:
- [`apps/control-plane/src/gate-evaluator.ts`](../../apps/control-plane/src/gate-evaluator.ts)
- [`apps/control-plane/src/gate.service.ts`](../../apps/control-plane/src/gate.service.ts)
- [`apps/control-plane/src/gate-worker.service.ts`](../../apps/control-plane/src/gate-worker.service.ts)
- [`apps/control-plane/src/rollback-webhook.ts`](../../apps/control-plane/src/rollback-webhook.ts)
- Updated [`config.ts`](../../apps/control-plane/src/config.ts), [`auth.service.ts`](../../apps/control-plane/src/auth.service.ts), [`control-plane.controller.ts`](../../apps/control-plane/src/control-plane.controller.ts), [`logger.ts`](../../apps/control-plane/src/logger.ts), [`app.module.ts`](../../apps/control-plane/src/app.module.ts), and [`index.ts`](../../apps/control-plane/src/index.ts)
- Unit/FSM/webhook/worker tests ([`apps/control-plane/test/gate-fsm.test.mjs`](../../apps/control-plane/test/gate-fsm.test.mjs)) and live PostgreSQL 16 concurrency/rollback tests ([`apps/control-plane/test/integration-gate-pg.test.mjs`](../../apps/control-plane/test/integration-gate-pg.test.mjs))

**Accepted trade-offs & residual risks:**
- **Proxy `allowLiveWrites` immutability:** On `@driftguard/proxy`, `PUT /policy` immediately zeroes `shadowPercent` and `canaryPercent` (halting candidate/canary traffic), but `allowLiveWrites` is an immutable startup field and requires a proxy restart/reconfiguration to clear in memory after a live-canary rollback.
- **Residual SSRF surface:** URL validation is static at startup (no DNS pinning/rebinding defense against compromised DNS responses) and does not specifically parse deprecated IPv4-compatible IPv6 (`::a.b.c.d`) or NAT64 (`64:ff9b::/96`) literals. Deployments should restrict outbound egress from the control plane to the proxy admin network at the firewall/network-policy layer.
- **Free-text secret scrubbing limit:** `redactStringValue` scrubs known token prefixes, JWTs, auth schemes, PEM blocks, emails, phones, SSNs, Luhn cards, and credentialed URLs, but arbitrary free-text `key=value` secret patterns in `override_reason` or `label` are not matched automatically. Operators must never paste secrets into audit reasons or labels.
- **App-layer policy cross-column checks:** Cross-column constraints (`shadowPercent + canaryPercent <= 100`, `!(allowLiveWrites && shadowPercent > 0)`, and `maxP99Ratio <= 9999.99`) are enforced in `validateCreatePolicyInput` (`422 POLICY_VIOLATION`) to keep [`db/migrations/0001_initial_schema.sql`](../../db/migrations/0001_initial_schema.sql) unchanged.
- **Non-superuser DB role assumption:** `gate_evaluations` immutability triggers (`UPDATE`, `DELETE`, `TRUNCATE`) plus least-privilege `driftguard_writer` grants assume the control plane does not connect as a PostgreSQL superuser.
- **Manual promotion only:** Creating a new policy via `POST /v1/migrations/:id/policies` is strictly append-only and intentionally does **not** mutate `migrations` (`status`, `shadow_percent`, `canary_percent`, `allow_live_writes`).
- **Explicitly out of scope (pending later phases):**
  - Operator console UI (`Phase 4.1`) and end-to-end Python-vs.-Rust demo harness (`Phase 4.2`).
  - Live `LISTEN/NOTIFY` collector daemon and automated monthly range partitioning/archival (future ops phase).
  - ESLint and Prettier setup.

## Rollback / Mitigation
- **Disable periodic gate evaluation immediately:** Set `DRIFTGUARD_GATE_EVAL_INTERVAL_MS=0` (default) and restart `@driftguard/control-plane`. On-demand endpoints and manual rollback remain available.
- **Disable outbound webhook signaling without losing authoritative DB rollback:** Unset `DRIFTGUARD_PROXY_ADMIN_URL` and restart; rollbacks continue committing atomically to `migrations` and `gate_evaluations` with `webhookStatus: "skipped"`. Operators can apply `PUT /policy` directly against the proxy Admin API if needed.
- **Schema backward compatibility:** [`db/migrations/0001_initial_schema.sql`](../../db/migrations/0001_initial_schema.sql) is **unchanged** by Sub-Phase 3.2; no down-migration or database rollback is needed when reverting the control-plane image.
- **Code rollback:** Revert the Sub-Phase 3.2 squash commit on a `fix/` branch via `git revert <commit>`, re-run `npm run build`, `npm run typecheck`, `npm test`, and `npm run test:integration --workspace=@driftguard/control-plane`.
