# DriftGuard Runbook: Rollback & Database Drift Response

## Purpose
Standard operating procedure for diagnosing, containing, and recovering from automated or manual `HOLD` / `ROLLBACK` gate events during a phased migration using `@driftguard/control-plane` and `@driftguard/proxy`.

## Gate Evaluation Priority & Severity Triggers
`evaluateGateWindow` in [`apps/control-plane/src/gate-evaluator.ts`](../../apps/control-plane/src/gate-evaluator.ts) evaluates each sliding window strictly in priority order (drift and errors always override latency):

1. **`ROLLBACK` — Hard DB Drift (highest priority, ignores `min_sample_size`):**
   - `db_drift_count > max_db_drift_events` triggers immediate `ROLLBACK` **even when `sample_count < min_sample_size` or `sample_count === 0`**.
   - `db_drift_count` sums `db_mutation_events` rows with `drift_against_baseline = true` (including out-of-order orphan rows where `trace_id IS NULL`) plus `unmatched_trace_drift_count` (traces with `parity_status = 'match' AND drift_detected = true` lacking a matching `db_mutation_events` drift row in the same window).
2. **`HOLD` — Anti-Flapping Low-Traffic Guard:**
   - `sample_count < min_sample_size` → `HOLD` (`insufficient_samples: ...`).
3. **`ROLLBACK` — Error-Rate Spike:**
   - `error_rate_delta > max_error_rate_delta`, where `error_rate_delta = max(0, candidateErrorRate - baselineErrorRate)` for HTTP status `>= 500`.
4. **`ROLLBACK` — Hard Parity Floor:**
   - `parity_rate < hard_parity_floor`.
5. **`HOLD` — Soft Parity Threshold:**
   - `parity_rate < min_parity_rate` (at or above `hard_parity_floor`).
6. **`HOLD` — Sustained Tail-Latency Regression (2 Consecutive Windows):**
   - `p99_ratio > max_p99_ratio` (or `baseline_p99_ms` missing/`<= 0` while `candidate_p99_ms > 0`) for **2 consecutive non-`insufficient_samples` windows** → `HOLD` (`p99_ratio > max_p99_ratio for 2 consecutive windows`).
   - A **single** breaching window returns `PASS` tagged with `p99_spike_watch` to prevent false alarms from transient GC/cold-start spikes.
7. **`PASS`:** All thresholds satisfied.

## Prerequisites & Auth
- Operator mutation endpoints (`POST /v1/migrations/:id/rollback`, `POST /v1/migrations/:id/gates/override`, `POST /v1/migrations/:id/policies`, `POST /v1/migrations/:id/gates/evaluate`) require a **Bearer token** with the appropriate scope (`rollback`, `override`, `policy_write`, or `gate_evaluate`) and access to `<migration_id>`. HMAC keys are restricted strictly to `["ingest", "read"]`.
- Never place tokens in query strings or cookies, and never paste secrets or tokens into `reason` or `label` fields.

## Immediate Actions

### 1. Confirm or Trigger Rollback
Check current migration status and traffic splits:

```bash
curl -fsS -H "Authorization: Bearer $DRIFTGUARD_TOKEN" \
  "https://<control-plane>/v1/migrations/<migration_id>"
```

If `status` is not `rolled_back` (or `shadow_percent > 0` / `canary_percent > 0` / `allow_live_writes` is `true`), trigger an immediate manual rollback:

```bash
curl -fsS -X POST \
  -H "Authorization: Bearer $DRIFTGUARD_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"reason":"Emergency rollback triggered after parity mismatch alert","label":"oncall-primary"}' \
  "https://<control-plane>/v1/migrations/<migration_id>/rollback"
```

- `reason` is required (`10..1,000` characters, no control characters) and is scrubbed before persistence.
- `label` is optional and bound to your authenticated principal (`<principalId> (<scrubbedLabel>)`). The literal label `"auto-gate"` is reserved for automated evaluations and rejected (`400`).
- Inside one transaction, PostgreSQL appends an immutable `gate_evaluations` row (`decision = 'ROLLBACK'`, `is_override = true`) and atomically resets `migrations` to `status = 'rolled_back', shadow_percent = 0, canary_percent = 0, allow_live_writes = false`.

> **Warning — Proxy `allowLiveWrites` immutability:** The rollback webhook (`PUT <origin>/policy` with `{"shadowPercent":0,"canaryPercent":0}`) immediately stops shadow and canary traffic on `@driftguard/proxy`. However, `allowLiveWrites` is an immutable startup flag on the proxy. After rolling back a **live-canary** migration, **restart or reconfigure the proxy** with `allowLiveWrites: false` before re-enabling any traffic.

### 2. Inspect Gate Evaluation History
Review recent automated decisions, overrides, and policy versions:

```bash
curl -fsS -H "Authorization: Bearer $DRIFTGUARD_TOKEN" \
  "https://<control-plane>/v1/migrations/<migration_id>/gates?limit=25&offset=0"
```

Note that `POST /v1/migrations/:id/gates/override` rejects `{"decision":"PASS", ...}` with `422 POLICY_VIOLATION` while `migrations.status === 'rolled_back'` or the latest evaluation is `ROLLBACK`. Do not attempt to bypass rollback state via override.

### 3. Inspect Divergent Traces & DB Mutation Fingerprints
List mismatched or drift-flagged traces:

```bash
curl -fsS -H "Authorization: Bearer $DRIFTGUARD_TOKEN" \
  "https://<control-plane>/v1/migrations/<migration_id>/traces?parityStatus=mismatch&driftDetected=true&limit=25"
```

Inspect correlated database mutations for a specific `trace_key`:

```bash
curl -fsS -H "Authorization: Bearer $DRIFTGUARD_TOKEN" \
  "https://<control-plane>/v1/migrations/<migration_id>/traces/<trace_key>/mutations"
```

Compare `row_fingerprint` (`sha256:...`), `operation`, `table_name`, `lag_ms`, and `drift_against_baseline` between `baseline` and `candidate` rows on the same `trace_key` to isolate rounding, schema, null-handling, or ordering bugs.

## Diagnosing `webhookStatus: "failed"`
When the control plane commits a `ROLLBACK`, it calls `PUT <DRIFTGUARD_PROXY_ADMIN_URL>/policy` strictly **after commit** (zero retries, bounded timeout `DRIFTGUARD_PROXY_WEBHOOK_TIMEOUT_MS`, default `2,500` ms). A failed webhook **never** reverts the committed PostgreSQL rollback.

1. **Correlate structured logs** emitted by `@driftguard/control-plane` (`event: "gate_rollback_triggered"`):
   - Record `evaluationId`, `migrationId`, `webhookStatus`, and `webhookHttpStatus` (if received).
   - The proxy receives the same `X-DriftGuard-Migration-Id` and `X-DriftGuard-Evaluation-Id` headers plus `X-DriftGuard-Actor: gate-engine`.
2. **Interpret failure mode:**
   - `webhookHttpStatus` absent: TCP connect failure, DNS failure, TLS error, or timeout (`> DRIFTGUARD_PROXY_WEBHOOK_TIMEOUT_MS`). Check proxy admin listener health (`GET <admin>/healthz`) and network egress rules.
   - `webhookHttpStatus` in `300..399`: Redirects are blocked strictly as `"failed"`. Verify `DRIFTGUARD_PROXY_ADMIN_URL` points directly to the proxy admin origin (`http(s)://host:port`, no sub-path or redirector).
   - `webhookHttpStatus: 401` / `403`: Token mismatch. Verify `DRIFTGUARD_PROXY_ADMIN_TOKEN` matches the proxy's `adminToken`.
   - `webhookHttpStatus: 5xx`: Proxy admin error while applying policy update; inspect proxy logs for `policy_updated` or error events.
   - `webhookHttpStatus: 200` marked `"failed"`: Response exceeded `4,096` bytes (`MAX_WEBHOOK_RESPONSE_BYTES`) or closed incomplete (`!res.complete`). Confirm `DRIFTGUARD_PROXY_ADMIN_URL` targets the actual DriftGuard proxy Admin API, not another service.
3. **Contain manually on the proxy** if `webhookStatus` is `"failed"` or `"skipped"`:
   ```bash
   curl -fsS -X PUT \
     -H "Authorization: Bearer $PROXY_ADMIN_TOKEN" \
     -H "Content-Type: application/json" \
     -H "X-DriftGuard-Actor: ops-manual-containment" \
     -d '{"shadowPercent":0,"canaryPercent":0}' \
     "http://127.0.0.1:9090/policy"
   ```
   Verify `GET http://127.0.0.1:9090/policy` returns `"shadowPercent": 0, "canaryPercent": 0`.

## Concurrency & Advisory Locking Behavior
- Policy creation (`FOR SHARE`) and gate evaluation / manual rollback / manual override (`FOR UPDATE`) acquire a transaction-scoped 64-bit PostgreSQL advisory lock (`pg_advisory_xact_lock(hashtextextended('driftguard:gate:<uuid>', 0))`) **before** locking the `migrations` row.
- Concurrent requests targeting the same migration serialize cleanly and never deadlock; lock waits are bounded by `DRIFTGUARD_DB_LOCK_TIMEOUT_MS` (default `2,000` ms).
- Creating a policy (`POST /v1/migrations/:id/policies`) is strictly append-only and **never** changes `migrations.status`, `shadow_percent`, `canary_percent`, or `allow_live_writes`.
- To pause automated background sweeps during incident debugging without stopping the API, set `DRIFTGUARD_GATE_EVAL_INTERVAL_MS=0` and restart `@driftguard/control-plane`.

## Recovery & Re-Entry Checklist
1. **Reproduce & lock regression:** Fix the divergence in the candidate runtime and add the sanitized failing payload as a regression fixture executed with:
   ```bash
   npx driftguard-replay --fixtures fixtures/replay/core-cases.json --format text
   ```
2. **Clear proxy live-write flag (if applicable):** If the rollback involved a live canary, restart `@driftguard/proxy` with `allowLiveWrites: false`.
3. **Verify clean shadow run:** Record an updated shadow policy version via `POST /v1/migrations/:id/policies` (remembering it does not mutate `migrations` automatically), re-enable controlled shadow traffic via authorized operator/DB promotion and proxy `PUT /policy`, and confirm zero DB drift events.
4. **Confirm sustained `PASS` windows:** Trigger or wait for `N` consecutive `PASS` evaluations from `POST /v1/migrations/:id/gates/evaluate` (verified via `GET /v1/migrations/:id/gates`) with `sample_count >= min_sample_size` and no `p99_spike_watch` before re-entering canary rollout.
5. **Log recovery explicitly:** Record an explicit policy promotion snapshot and audit trail entry before raising `canary_percent`.
