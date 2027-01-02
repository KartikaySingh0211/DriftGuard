# DriftGuard Benchmarks

This directory stores reproducible, sanitized benchmark outputs and methodology notes for DriftGuard.

## Proxy Overhead Load Benchmark (`npm run benchmark:load`, `9,000` Measured Requests)

- **Raw sanitized output:** [`proxy-load-overhead.json`](./proxy-load-overhead.json) (`schemaVersion: "1.0.0"`, `benchmark: "proxy-load-overhead"`, `scope: "single_process_loopback"`, `passed: true`, `failures: []`)
- **Reproducible command:**
  ```bash
  npm run build && npm run benchmark:load
  ```
- **Execution window:** `2027-01-01T16:55:00.739Z` → `2027-01-01T16:55:06.102Z`
- **Recorded environment:** Node.js `v24.4.1`, `win32` / `x64`, `cpuCount: 12`
- **Load configuration:** `requestsPerMode: 3000`, `warmupPerMode: 300`, `concurrency: 25`, `candidateDelayMs: 0`, `responsePayloadBytes: 275`, real `@driftguard/proxy` defaults (`dropPolicy: "drop_newest"`, `candidateTimeoutMs: 250`, `maxShadowQueueSize: 1000`, `maxShadowQueueBytes: 8388608`, `maxInFlightShadow: 64`, `maxQueueWaitMs: 500`), real pre-egress redaction, and constant-time HMAC-SHA256 ingest verification.

### Mode Results Summary

All values below are copied verbatim from [`proxy-load-overhead.json`](./proxy-load-overhead.json) (nearest-rank latency percentiles):

| Mode | Requests | Errors | Duration (ms) | RPS | min (ms) | p50 (ms) | p95 (ms) | p99 (ms) | max (ms) | RSS Start (MiB) | RSS End (MiB) | RSS Delta (MiB) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `direct_baseline` | 3000 | 0 | 566.19 | 5298.58 | 2.13 | 4.52 | 6.95 | 8.36 | 10.1 | 59.96 | 61.13 | 1.16 |
| `proxied_baseline_only` | 3000 | 0 | 1245.58 | 2408.51 | 6.24 | 9.57 | 16.17 | 20.69 | 25.26 | 66.39 | 70.62 | 4.23 |
| `proxied_shadow_100` | 3000 | 0 | 2742.66 | 1093.83 | 16.92 | 22.4 | 29.24 | 31.93 | 34.91 | 92.13 | 195.25 | 103.12 |

### Overhead Deltas vs. `direct_baseline`

| Comparison | `p50DeltaMs` | `p95DeltaMs` | `p99DeltaMs` | `p99DeltaPct` | `throughputRatio` |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `proxiedBaselineOnlyVsDirect` | `5.05` | `9.22` | `12.33` | `147.49%` | `0.455` |
| `proxiedShadow100VsDirect` | `17.88` | `22.29` | `23.57` | `281.94%` | `0.206` |

### `proxied_shadow_100` Shadow, Sink & Ingest Verification

- **Clean drain:** `drainedCleanly: true` (after up to `4000` ms settle wait)
- **Shadow queue:** `enqueued: 3000`, `started: 3000`, `completed: 3000`, `timedOut: 0`, `failed: 0`, `droppedNewest: 0`, `droppedOldest: 0`, `droppedStale: 0`, `droppedConcurrency: 0`, `skippedOversized: 0`
- **Trace sink:** `enqueued: 3000`, `flushed: 3000`, `dropped: 0`, `exportErrors: 0`
- **Mock ingest verifier:** `batchesReceived: 62`, `tracesReceived: 3000`, `bytesReceived: 3079012`, `totalRedactedFields: 9000`, `invalidHmacBatches: 0`, `invalidPayloadBatches: 0`, `unredactedTraces: 0`

> **Single-process loopback caveat & RSS note:** All five components (load client agent, baseline HTTP server, candidate HTTP server, mock HMAC ingest server, and active `@driftguard/proxy` instance) run inside **one shared Node.js process** over loopback (`127.0.0.1`). Because they contend on a single event loop and heap, absolute latency deltas and throughput ratios overstate per-proxy overhead compared to multi-host deployments, and the `+103.12 MiB` RSS delta (`92.13 MiB` → `195.25 MiB`) reflects the combined heap/buffers of all actors plus queued shadow/ingest batches captured immediately at request completion before GC. Treat this benchmark as a **correctness, zero-drop, and relative overhead baseline** — run dedicated multi-host load tests before sizing production capacity. See [ADR-0014](../adr/0014-proxy-load-overhead-benchmark-and-docs-restructuring.md).

## Phase 4.2 End-to-End Migration Benchmark

- **Raw sanitized output:** [`phase-4.2-e2e-results.json`](./phase-4.2-e2e-results.json) (`schemaVersion: "1.0.0"`, `benchmark: "phase-4.2-e2e-migration"`, `result: "PASS"`)
- **Reproducible command:**
  ```bash
  npm run build && npm run demo
  # or, with GNU Make:
  npm run build && make demo
  ```
- **Execution window:** `2027-01-02T10:34:00.850Z` → `2027-01-02T10:34:24.945Z` (`24.095s` total)
- **Recorded environment:**
  - Node.js `v24.4.1` (`win32` / `x64`)
  - Database: `postgres:16-alpine` (accessed strictly as least-privilege `driftguard_writer`)
  - Baseline service: `orders-python` (stdlib HTTP server, [`examples/orders-python/server.py`](../../examples/orders-python/server.py))
  - Candidate service: `orders-rust` (Docker `alpine:3.21`, non-root `USER 10001:10001`, [`examples/orders-rust/`](../../examples/orders-rust/))
- **Policy baseline (`DEFAULT_POLICY`):** `shadowPercent: 100`, `canaryPercent: 0`, `allowLiveWrites: false`, `minSampleSize: 20`, `windowSeconds: 300`, `minParityRate: 0.99`, `hardParityFloor: 0.95`, `maxErrorRateDelta: 0.01`, `maxP99Ratio: 2.0`, `maxDbDriftEvents: 0`.

### Scenario Results Summary

All values below are copied verbatim from [`phase-4.2-e2e-results.json`](./phase-4.2-e2e-results.json):

| Scenario | `faultMode` | Reqs Sent | Base Err | Sink Flushed / Dropped | Parity Rate | Error Rate Delta | DB Drift Count | Gate Decision | Migration Status | Webhook Status | Proxy Policy After Rollback | Key Measured Details |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- | :--- | :--- | :--- | :--- |
| `healthy_parity` | `healthy` | 25 | 0 | 25 / 0 | 1 | 0 | 0 | `PASS` | `shadow` | — | — | `shadowIsolatedWrites: 10`; baseline latency (ms): min `3.15`, p50 `4.75`, p95 `15.89`, p99 `19.85`, max `19.85` |
| `rounding_drift` | `rounding_drift` | 20 | 0 | 20 / 0 | 0 | 0 | 0 | `ROLLBACK` | `rolled_back` | `succeeded` | `shadowPercent: 0`, `canaryPercent: 0` | Semantic diff caught rounded totals despite HTTP `200`/`201` responses |
| `http_500_spike` | `http_500_spike` | 20 | 0 | 20 / 0 | 0 | 1 | 0 | `ROLLBACK` | `rolled_back` | `succeeded` | `shadowPercent: 0`, `canaryPercent: 0` | 100% candidate 500s contained with `0` baseline errors |
| `db_row_mismatch` | `db_row_mismatch` | 5 | 0 | 5 / 0 | 1 (`httpParityRate`) | — | 1 | `ROLLBACK` | `rolled_back` | `succeeded` | `shadowPercent: 0`, `canaryPercent: 0` | `detectionPath: "service_db_write_pg_trigger_listen_notify_collector"`, `httpRequestsSent: 5`, `correlatedDbMutationEvents: 2`, `evaluatedSampleCount: 5` `< minSampleSizePolicy: 20`; `fingerprintAlgorithm: "pg-sha256-canonical-json"`, `baselineCandidateFingerprintsMatch: false`, `collectorMetrics`: `received: 2`, `exportedEvents: 2`, `droppedQueueFull: 0`, `droppedInvalidPayload: 0`, `runtimeSideSpoofRejected: 0`, `exportErrors: 0` |
| `candidate_hang` | `candidate_hang` | 30 | 0 | 30 / 0 | — | — | — | — | — | — | — | `candidateHangMs: 2000`, `candidateTimeoutMs: 200`, `concurrency: 5`; baseline latency (ms): min `12.04`, p50 `13.49`, p95 `14.68`, p99 `15.54`, max `15.54`; `candidateTimedOut: 30`, `candidateFailed: 0`, `shadowDroppedNewest: 0`, `shadowDroppedConcurrency: 0` |

### Live `@driftguard/console` + Control Plane + PostgreSQL 16 Verification

Verified in the same benchmark run against live `next start` (`NODE_ENV=production`), `@driftguard/control-plane`, and PostgreSQL 16 (`driftguard_writer`):

| Check Key | Value | Meaning |
| :--- | :--- | :--- |
| `homeStatus` | `200` | Overview page (`GET /`) served cleanly |
| `uniqueNonceCsp` | `true` | Distinct per-request CSPRNG CSP nonce across consecutive requests |
| `healthStatus` | `200` | `GET /api/health` returned healthy status |
| `migrationsCount` | `5` | All 5 scenario migrations visible via BFF `/api/migrations` |
| `roundingDriftTraceCount` | `20` | All 20 `rounding_drift` traces returned with `redaction_applied = true` |
| `dbDriftRollbackVisible` | `true` | `db_row_mismatch` `ROLLBACK` evaluation visible via `/api/migrations/:id/gates` |
| `missingCsrfRollbackStatus` | `403` | Mutating `POST /api/migrations/:id/rollback` without CSRF headers rejected fail closed |

### Environment & Fixture Scope Notes

- **Synthetic loopback workload:** All scenarios execute against synthetic order payloads with zero PII on single-host loopback (`127.0.0.1`). Latency numbers demonstrate non-blocking timeout isolation (`candidate_hang` baseline p99 `15.54` ms vs. `candidateHangMs: 2000` ms and `candidateTimeoutMs: 200` ms) — they are **not** multi-host production throughput claims.
- **Real dual-DB service write + trigger + collector DB drift path:** In `db_row_mismatch`, `4` `GET` and `1` isolated `POST /v1/orders` request flow live through `@driftguard/proxy` (`httpParityRate: 1`). Both `orders-python` and `orders-rust` execute parameterized PostgreSQL v3 (`SCRAM-SHA-256`) `INSERT`s directly into their own isolated ephemeral PostgreSQL 16 databases (`orders_baseline`, `orders_candidate`; Rust writes `total_cents + 1`), firing [`db/hooks/row_fingerprint_emitter.sql`](../../db/hooks/row_fingerprint_emitter.sql) triggers (`fingerprintAlgorithm: "pg-sha256-canonical-json"`) consumed live by `@driftguard/collector` (`detectionPath: "service_db_write_pg_trigger_listen_notify_collector"`, `correlatedDbMutationEvents: 2`, `exportedEvents: 2`, `exportErrors: 0`) and posted as HMAC-signed `orphanMutations` to `POST /v1/ingest/correlation`.
- **Non-production fixtures:** [`examples/orders-python/`](../../examples/orders-python/) and [`examples/orders-rust/`](../../examples/orders-rust/) are benchmark fixtures only. See [ADR-0009](../adr/0009-e2e-migration-benchmark-and-demo-harness.md) and [ADR-0013](../adr/0013-gate-p99-column-multiset-matching-and-reconnect-grace.md).

## Why DriftGuard vs. Alternatives

| Dimension | DriftGuard | Generic Traffic Shadowing (e.g., Envoy Mirror Only) | Blue/Green Deploys + Aggregate APM Alerts | Ad-Hoc Manual Diff Scripts |
| :--- | :--- | :--- | :--- | :--- |
| **Semantic Response Parity** | Deterministic diffing (`@driftguard/diff`) with allowlisted volatile paths, float `epsilon` tolerances, anti-suppression guard, and bounded `jsonb::text` summaries. | Mirrors bytes only; requires separate capture, parsing, and comparison tooling. | Monitors aggregate HTTP status codes and latency; misses silent HTTP `200` payload or rounding drift. | Fragile one-off scripts; typically lack cycle/budget bounds, unordered array matching, or regression fixture replay. |
| **Database Mutation Drift** | Correlates `row_fingerprint` (`sha256:` / `hmac-sha256`) mutations to HTTP traces on `(migration_id, trace_key)`; confirmed two-sided mismatches emit on TTL expiry (timeout-bounded matching) and hard DB drift triggers `ROLLBACK` even below `min_sample_size`. | No awareness of database writes or row-level divergence. | Sees database errors/CPU/latency only after cutover writes land; misses silent column mismatches. | Requires manual SQL snapshots and joins after the fact without continuous gating. |
| **Non-Idempotent Write Safety** | Default baseline-only; opt-in shadow requires non-live `sideEffectMode`, raw-header `Idempotency-Key`, ephemeral HMAC TTL deduplication, method-override blocking, and candidate-only isolation headers. | Mirrors writes indiscriminately unless custom route filters/Lua/Wasm scripts are maintained. | Cuts live traffic directly to the new version; rollbacks must deal with already-committed writes. | Depends on offline staging copies rather than guarded live-traffic mirroring. |
| **Baseline Isolation & Backpressure** | Item-and-byte-bounded `ShadowQueue`, separate upstream pools, hard candidate timeout, `drop_newest` default, and pre-egress redaction (verified: `0` baseline errors during `2000ms` hangs and 100% 500 spikes). | Strong mirroring isolation when properly configured, but provides no built-in payload redaction or semantic diff ingestion pipeline. | No shadow execution; bad candidate versions impact live user requests immediately until rollback completes. | Replaying captured logs avoids inline latency risk but lags real traffic patterns and misses live interactions. |
| **Automated Drift-First Gating & Audit** | Append-only `cutover_policies` and `gate_evaluations` with 64-bit advisory locks, drift-first FSM (`PASS` / `HOLD` / `ROLLBACK`), atomic DB reset, and SSRF-hardened proxy rollback webhook. | No cutover gate FSM, policy versioning, or immutable evaluation audit trail. | Alerting triggers human investigation or latency/error-based rollbacks; no correlated trace-to-DB rollback audit trail. | Manual human judgment with no standardized `HOLD`/`ROLLBACK` history or replayable policy snapshots. |
| **Redaction Before Persistence** | Zero-dependency fail-closed redactor (`@driftguard/contracts`) plus server-side re-redaction before PostgreSQL persistence and bounded NDJSON logs. | Requires external filters/log scrubbers to avoid leaking tokens/PII in captured mirrors. | Depends on each app's APM SDK scrubbing configuration. | Frequently dumps raw production responses/secrets into local files or notebooks. |
| **Operational Footprint** | Self-hostable monorepo (PostgreSQL 13+, Node.js `>=20`); no external message broker required for v1. | Low proxy footprint alone, but higher integration effort once diffing, redaction, storage, and gating are added separately. | Reuses existing deploy/APM stack; lowest initial setup if silent semantic/DB drift is acceptable. | Minimal startup cost, high ongoing maintenance and incident risk. |

## Related Documents

- [Verification Reference](../verification.md)
- [Case Study: Migrating `POST /v1/pricing/quote` (Python → Rust)](../case-studies/orders-pricing-migration.md)
- [ADR-0009: End-to-End Migration Benchmark and Demo Harness](../adr/0009-e2e-migration-benchmark-and-demo-harness.md)
- [ADR-0013: Explicit `p99_breached` Column, Multiset Matching & Reconnect Grace](../adr/0013-gate-p99-column-multiset-matching-and-reconnect-grace.md)
- [ADR-0014: Proxy Load-Overhead Benchmark & Docs Restructuring](../adr/0014-proxy-load-overhead-benchmark-and-docs-restructuring.md)
- [ADR-0004: Non-Blocking Shadow Proxy Architecture](../adr/0004-non-blocking-shadow-proxy-architecture.md) (`npm run benchmark:proxy`)
- [Runbook: Rollback & Database Drift Response](../runbooks/rollback-and-drift.md)
