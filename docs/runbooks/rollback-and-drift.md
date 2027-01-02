# DriftGuard Runbook: Rollback & Database Drift Response

## Purpose
Standard operating procedure for diagnosing, containing, and recovering from automated or manual `HOLD` / `ROLLBACK` gate events during a phased migration using `@driftguard/control-plane` and `@driftguard/proxy`.

> **Tip — Rehearsing Rollback Drills Locally:** To practice `rounding_drift`, `http_500_spike`, `db_row_mismatch` (sub-threshold drift-first rollback), and `candidate_hang` containment end to end against ephemeral PostgreSQL 16, proxy, control plane, and console instances without touching real environments, run `npm run build && npm run demo` (or `make demo`). Expected assertions and sanitized reference output are documented in [`docs/benchmarks/README.md`](../benchmarks/README.md).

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
   - `p99_ratio > max_p99_ratio` (or `baseline_p99_ms` missing/`<= 0` while `candidate_p99_ms > 0`) for **2 consecutive non-`insufficient_samples` windows** (tracked via explicit `gate_evaluations.p99_breached`, [`0003_gate_p99_breached_column.sql`](../../db/migrations/0003_gate_p99_breached_column.sql)) → `HOLD` (`p99_ratio > max_p99_ratio for 2 consecutive windows`).
   - A **single** breaching window returns `PASS` tagged with `p99_spike_watch` and `p99_breached = true` to prevent false alarms from transient GC/cold-start spikes. `insufficient_samples`, manual rollbacks, and manual overrides persist `p99_breached = false`.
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
   npm run replay -- --fixtures fixtures/replay/core-cases.json --format text
   # or, via compiled CLI binary:
   npx --no-install driftguard-replay --fixtures fixtures/replay/core-cases.json --format text
   ```
2. **Clear proxy live-write flag (if applicable):** If the rollback involved a live canary, restart `@driftguard/proxy` with `allowLiveWrites: false`.
3. **Verify clean shadow run:** Record an updated shadow policy version via `POST /v1/migrations/:id/policies` (remembering it does not mutate `migrations` automatically), re-enable controlled shadow traffic via authorized operator/DB promotion and proxy `PUT /policy`, and confirm zero DB drift events.
4. **Confirm sustained `PASS` windows:** Trigger or wait for `N` consecutive `PASS` evaluations from `POST /v1/migrations/:id/gates/evaluate` (verified via `GET /v1/migrations/:id/gates`) with `sample_count >= min_sample_size` and no `p99_spike_watch` before re-entering canary rollout.
5. **Log recovery explicitly:** Record an explicit policy promotion snapshot and audit trail entry before raising `canary_percent`.

## Operator Console Workflow & Troubleshooting (`@driftguard/console`)

The self-hostable Next.js 16 Operator Console ([`apps/console/`](../../apps/console/package.json)) provides a same-origin BFF UI for monitoring migrations, inspecting correlated diffs/DB mutations, appending policies, triggering gate evaluations, and executing rollbacks/overrides without exposing control-plane Bearer tokens to browsers.

### Starting Locally
```bash
# 1. Build all workspaces including @driftguard/console
npm run build -w @driftguard/console

# 2. Export server-only runtime environment variables (never prefix with NEXT_PUBLIC_)
export DRIFTGUARD_CONTROL_PLANE_URL="http://127.0.0.1:4000"
export DRIFTGUARD_CONTROL_PLANE_TOKEN="<control-plane-bearer-token>"
# Optional overrides:
# export DRIFTGUARD_CONSOLE_ORIGIN="https://console.example.internal"
# export DRIFTGUARD_CONTROL_PLANE_TIMEOUT_MS="8000"

# 3. Start production server (default: http://127.0.0.1:3000)
npm run start -w @driftguard/console
```

- **Read-only observation mode:** To let operators inspect dashboards, diffs, and timelines safely without mutation authority, supply a Bearer token configured with `scopes: ["read"]` in `@driftguard/control-plane`. Every mutating dialog (`Evaluate`, `Append Policy`, `Override`, `Rollback`) fails closed with `403 FORBIDDEN`.
- **Network boundary:** When exposed beyond loopback (`127.0.0.1`), terminate **TLS 1.2+** and place `@driftguard/console` behind an identity/network access gateway (OIDC proxy, VPN, or mTLS ingress). Set `DRIFTGUARD_CONSOLE_ORIGIN` to the exact `https://` browser origin(s).

### Using Operator Action Dialogs Safely
- **Emergency Rollback (`EmergencyRollbackDialog`):** Shows exact atomic side effects (`status = 'rolled_back'`, `shadow_percent = 0`, `canary_percent = 0`, `allow_live_writes = false`, best-effort post-commit proxy webhook with zero retries). Requires a `10..1,000`-character `reason` (scrubbed before persistence), rejects reserved label `"auto-gate"`, and requires typing `ROLLBACK` verbatim. After commit, check the returned `webhookStatus` (`succeeded` / `failed` / `skipped`) badge; if `"failed"`, follow [Diagnosing `webhookStatus: "failed"`](#diagnosing-webhookstatus-failed) above.
- **Manual Gate Override (`ManualOverrideDialog`):** Requires explicit acknowledgement checkbox and `10..1,000`-character `reason`. The `PASS` button is disabled (fail closed) whenever `migrations.status === 'rolled_back'`, the latest gate decision is `ROLLBACK`, **or** `gateFetchFailed` is `true` (latest gate state could not be loaded — refresh or inspect the **Gate Timeline** tab first).
- **Evaluate Gate (`EvaluateGateDialog`):** Submits an on-demand `POST /api/migrations/:id/gates/evaluate` with optional strict ISO-8601 `windowStart`/`windowEnd` bounds.
- **Policies (`PoliciesTab`):** Appends a new versioned snapshot to `cutover_policies` without modifying live `migrations` traffic splits or `allow_live_writes`. Enabling `allowLiveWrites` requires `shadowPercent = 0` and triggers a secondary confirmation dialog.

### Quick Troubleshooting

| Symptom / HTTP Code | Likely Cause | Operator Action |
| :--- | :--- | :--- |
| `503 CONFIG_ERROR` | Missing or invalid `DRIFTGUARD_CONTROL_PLANE_URL`, `DRIFTGUARD_CONTROL_PLANE_TOKEN` (`16..512` chars, no whitespace/control chars), `DRIFTGUARD_CONSOLE_ORIGIN`, or `DRIFTGUARD_CONTROL_PLANE_TIMEOUT_MS` (`1000..30000`). | Check server env vars (do not prefix with `NEXT_PUBLIC_`). Confirm non-loopback URLs use `https://`, origins have no sub-path/query/fragment/userinfo, and metadata/link-local IPs are not used. Restart `@driftguard/console`. |
| `403 FORBIDDEN` on `POST` (even with invalid UUID) | CSRF check failed: missing/mismatched `Origin` header, cross-site `Sec-Fetch-Site`, or missing `X-Console-Action: 1`. | If accessed via reverse proxy or custom domain, set `DRIFTGUARD_CONSOLE_ORIGIN` to the exact `https://host[:port]` origin (comma-separated for multiple origins). For CLI testing, include both `-H "Origin: ..."` and `-H "X-Console-Action: 1"`. |
| `403 FORBIDDEN` from control plane (polling halts) | Configured Bearer token lacks `"read"` or action scope (`policy_write`, `gate_evaluate`, `rollback`, `override`), or lacks access to `<migration_id>`. | Verify token scopes and `migrationIds` in `@driftguard/control-plane` `DRIFTGUARD_BEARER_TOKEN_HASHES_JSON`. Note that the Overview page intentionally stops polling on `401`/`403`. |
| `429 RATE_LIMITED` + `Retry-After` | Control-plane pre-auth IP or post-auth principal fixed-window limit hit. | Overview polling automatically backs off for at least the clamped `Retry-After` interval (`min 5s`, max `3,600s` header clamp). Reduce concurrent operator tabs or increase poll interval. |
| `415 UNSUPPORTED_MEDIA_TYPE` / `413 PAYLOAD_TOO_LARGE` | Missing/non-JSON `Content-Type`, non-`identity` `Content-Encoding`, or `POST` body `> 16,384` bytes. | Ensure callers send `Content-Type: application/json`, omit compression, and keep `reason`/`label` within documented bounds. |
| `502 UPSTREAM_ERROR` / `504 UPSTREAM_TIMEOUT` | Control plane returned a `3xx` redirect (blocked), truncated/incomplete response, body over `1 MiB` (`16 MiB` for `/traces`), malformed JSON, non-`SafeErrorEnvelope` error, or exceeded `DRIFTGUARD_CONTROL_PLANE_TIMEOUT_MS`. | Point `DRIFTGUARD_CONTROL_PLANE_URL` directly at `@driftguard/control-plane` (no redirecting load balancer). Check control-plane `GET /v1/healthz` and logs; narrow `/traces` pagination `limit` if oversized. |
| `PASS` button disabled in Override dialog | `status === 'rolled_back'`, latest evaluation is `ROLLBACK`, or `gateFetchFailed` is active. | Confirm the migration is healthy and the latest gate evaluation loaded cleanly in **Gate Timeline**; never override active rollbacks to `PASS`. |

## Collector Operations & Troubleshooting (`driftguard-collector`)

The live PostgreSQL `LISTEN/NOTIFY` collector daemon ([`packages/collector/`](../../packages/collector/src/index.ts), binary `driftguard-collector`; see [ADR-0012](../adr/0012-listen-notify-collector.md)) consumes metadata-only `pg_notify` events from [`db/hooks/row_fingerprint_emitter.sql`](../../db/hooks/row_fingerprint_emitter.sql) and forwards them as HMAC-SHA256-signed `orphanMutations` batches to `@driftguard/control-plane`.

### 1. Apply Migrations `0002`, `0003`, and `0004`
Apply [`db/migrations/0002_mutation_event_idempotency.sql`](../../db/migrations/0002_mutation_event_idempotency.sql), [`db/migrations/0003_gate_p99_breached_column.sql`](../../db/migrations/0003_gate_p99_breached_column.sql), and [`db/migrations/0004_mutation_event_correlation_status.sql`](../../db/migrations/0004_mutation_event_correlation_status.sql) to the control-plane database before starting `driftguard-collector` (note: `CREATE UNIQUE INDEX` takes a share lock on existing large `db_mutation_events` tables; see [`db/README.md`](../../db/README.md)):

```bash
psql "$CONTROL_PLANE_DATABASE_URL" -v ON_ERROR_STOP=1 \
  -f db/migrations/0002_mutation_event_idempotency.sql
psql "$CONTROL_PLANE_DATABASE_URL" -v ON_ERROR_STOP=1 \
  -f db/migrations/0003_gate_p99_breached_column.sql
psql "$CONTROL_PLANE_DATABASE_URL" -v ON_ERROR_STOP=1 \
  -f db/migrations/0004_mutation_event_correlation_status.sql
```

Ensure `db/hooks/row_fingerprint_emitter.sql` and triggers are attached to the target tables in your baseline and candidate databases.

### 2. Run the Daemon
Build `@driftguard/collector` and supply the required environment variables (full reference in [`docs/api-contracts.md`](../api-contracts.md#collector-daemon-driftguardcollector)):

```bash
npm run build --workspace=@driftguard/collector

export DRIFTGUARD_BASELINE_DATABASE_URL="postgresql://<user>:<pw>@<baseline-host>:5432/<db>?sslmode=verify-full"
# Optional candidate database (must differ from baseline normalized host/port/db):
# export DRIFTGUARD_CANDIDATE_DATABASE_URL="postgresql://<user>:<pw>@<candidate-host>:5432/<db>?sslmode=verify-full"
export DRIFTGUARD_COLLECTOR_CHANNELS="driftguard_mutations"
export DRIFTGUARD_INGEST_URL="https://<control-plane>/v1/ingest/correlation"
export DRIFTGUARD_MIGRATION_ID="<migration-uuid>"
export DRIFTGUARD_HMAC_KEY_ID="<hmac-key-id>"
export DRIFTGUARD_HMAC_SECRET="<hmac-secret-16-to-512-chars>"

npx driftguard-collector
```

Stop the daemon cleanly with `SIGTERM` or `SIGINT`. It stops timers/reconnects, issues best-effort `UNLISTEN`, ends PostgreSQL connections, flushes remaining correlator buckets (`correlator.flushAll()`), and drains the sink within `DRIFTGUARD_COLLECTOR_SHUTDOWN_TIMEOUT_MS` (default `5000` ms). Stopping the collector does **not** interrupt proxy traffic or control-plane `traces` ingestion.

### 3. Verify `db_mutation_events` Linkage
Confirm out-of-band events are landing with valid `event_key` values and linking cleanly to `traffic_traces`:

```sql
SELECT trace_key,
       event_key,
       runtime_side,
       table_name,
       operation,
       trace_id IS NOT NULL AS linked_to_trace,
       drift_against_baseline,
       occurred_at
FROM db_mutation_events
WHERE migration_id = '<migration-uuid>'
  AND event_key IS NOT NULL
ORDER BY occurred_at DESC
LIMIT 25;
```

- Rows with `linked_to_trace = false` (`trace_id IS NULL`) are out-of-order orphan mutations awaiting their matching HTTP trace (they are automatically backfilled when the trace arrives and still count toward `db_drift_count` in gate evaluations when `drift_against_baseline = true`).
- Confirm the corresponding `traffic_traces` row retains its original HTTP `baseline_status`, `candidate_status`, `parity_status`, and redacted bodies while `drift_detected` upgrades monotonically to `true` when mutation drift is recorded.

### 4. Interpreting Logs, Counters & Startup Errors

All logs are counter-only NDJSON emitted to stdout/stderr with zero raw payloads, `traceKey`, database URLs, credentials, or HMAC secrets.

| Event / Metric / Error | Likely Cause | Operator Action |
| :--- | :--- | :--- |
| `runtimeSideSpoofRejected` > 0 (`notify_payload_rejected`, `reasonCode: "RUNTIME_SIDE_MISMATCH"`) | A `pg_notify` payload carried a `runtimeSide` disagreeing with its authenticated PostgreSQL connection (e.g., baseline DB emitted `"candidate"`). | Audit `set_config('driftguard.runtime_side', ..., true)` in the application/pool for that DB side. Do **not** disable provenance checking; events remain dropped until fixed. |
| `pg_reconnecting` with `nonDurableGapPossible: true` | PostgreSQL listener disconnected, timed out on `SELECT 1` keepalive, or failed initial connect (`reasonCode`, optional 5-char `pgCode`). | Check DB availability, network/TLS, and `pg_stat_activity` (`application_name = 'driftguard-collector'`). Because `LISTEN/NOTIFY` is **non-durable**, treat the disconnect window as potentially missing out-of-band mutation events before advancing a cutover gate. |
| `correlator_unmatched_during_reconnect_grace` (`suppressedReconnectGraceDrift` > 0, `reasonCode: "RECONNECT_DEGRADED_HOLD"`) | A single-sided `correlationStatus === "unmatched"` mutation event's **waiting period** overlapped a collector disconnect/reconnect interval (`[outageStartMs, recoveredAtMs + DRIFTGUARD_COLLECTOR_RECONNECT_GRACE_MS]`). The collector emits `driftAgainstBaseline: false, correlationStatus: "reconnect_degraded"` so the control plane **HOLDs** rather than silently dropping or false-rolling back. | Inspect `reconnectCount`, `pg_reconnecting`, and PostgreSQL connectivity before advancing a gate. Verified two-sided `"mismatch"` events still emit as drift on TTL expiry (timeout-bounded matching), and `"overflow_duplicate"` emits on arrival. If running a single-sided baseline-only collector that expects unmatched events to emit as drift, set `DRIFTGUARD_COLLECTOR_RECONNECT_GRACE_MS=0`. |
| `droppedQueueFull` > 0 | Notification burst or slow/unavailable control plane filled `maxQueuedEvents` (`5000`) or `maxQueuedBytes` (`8 MiB`) under `drop_newest`. | Check `@driftguard/control-plane` health (`GET /v1/healthz`), HTTP `429`/`5xx` logs (`sink_batch_failed`), and network latency. Increase `DRIFTGUARD_COLLECTOR_MAX_QUEUED_EVENTS` / `DRIFTGUARD_COLLECTOR_MAX_QUEUED_BYTES` or `DRIFTGUARD_COLLECTOR_MAX_IN_FLIGHT_BATCHES` if sustained burst capacity is required. |
| `sink_batch_unexpected_error` (`reasonCode: "SINK_UNEXPECTED_ERROR"`) | Unexpected exception while dispatching or retrying a batch in `CollectorIngestSink`. | Inspect collector stderr/stdout around the timestamp, verify `DRIFTGUARD_INGEST_URL` and control-plane stability, and compare `sinkExportErrors` on `collector_stopped` to quantify dropped items. |
| `collector_shutdown_failed` (`reasonCode: "SHUTDOWN_FAILED"`) | `collector.stop()` rejected during `SIGINT`/`SIGTERM` draining. | Check control-plane reachability during shutdown and consider raising `DRIFTGUARD_COLLECTOR_SHUTDOWN_TIMEOUT_MS` (up to `60000` ms) if large queues need longer drain time. Process exits with code `1`. |
| Startup `collector_fatal`: `sslmode=... rejected` / `insecure sslmode=no-verify` | Non-loopback DB URL requested plaintext/downgrade TLS (`disable`, `allow`, `prefer`, or `no-verify`), or loopback URL requested `no-verify`. | Configure valid TLS on PostgreSQL and use `sslmode=require`, `sslmode=verify-ca`, or `sslmode=verify-full` (non-loopback connections enforce `ssl: { rejectUnauthorized: true }`). |
| Startup `collector_fatal`: `candidateDatabaseUrl must not resolve to the same (host, port, database)` | Baseline and candidate URLs target the same normalized database (loopback aliases `localhost`, `127.*`, `::1` are canonicalized together). | Point `DRIFTGUARD_BASELINE_DATABASE_URL` and `DRIFTGUARD_CANDIDATE_DATABASE_URL` to distinct baseline and candidate databases (or omit `DRIFTGUARD_CANDIDATE_DATABASE_URL` for single-side listening). |
| `collector_fatal`: `ingestUrl must use https:` / metadata/link-local error | `DRIFTGUARD_INGEST_URL` used plain `http://` for a non-loopback host, included userinfo/query/fragment, or targeted a blocked metadata/link-local/unspecified/IPv4-mapped IPv6 address. | Use `https://` for non-loopback control-plane hosts and remove query/fragment/userinfo components from `DRIFTGUARD_INGEST_URL`. |
| `notify_payload_rejected` (`UNLISTED_CHANNEL`, `PAYLOAD_TOO_LARGE`, `INVALID_KEYS`, etc.) | Notification arrived on a channel outside `DRIFTGUARD_COLLECTOR_CHANNELS`, exceeded `< 8,000` bytes, or did not match the closed 7-key trigger payload. | Verify `driftguard.notify_channel` matches `DRIFTGUARD_COLLECTOR_CHANNELS` and confirm emitters use `db/hooks/row_fingerprint_emitter.sql`. |
