# DriftGuard Benchmarks

This directory stores reproducible, sanitized benchmark outputs and methodology notes for DriftGuard.

## Phase 4.2 End-to-End Migration Benchmark

- **Raw sanitized output:** [`phase-4.2-e2e-results.json`](./phase-4.2-e2e-results.json) (`schemaVersion: "1.0.0"`, `benchmark: "phase-4.2-e2e-migration"`, `result: "PASS"`)
- **Reproducible command:**
  ```bash
  npm run build && npm run demo
  # or, with GNU Make:
  npm run build && make demo
  ```
- **Execution window:** `2027-01-01T08:29:39.543Z` → `2027-01-01T08:29:57.858Z` (`18.315s` total)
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
| `healthy_parity` | `healthy` | 25 | 0 | 25 / 0 | 1 | 0 | 0 | `PASS` | `shadow` | — | — | `shadowIsolatedWrites: 10`; baseline latency (ms): min `3.29`, p50 `4.92`, p95 `11.82`, p99 `20.81`, max `20.81` |
| `rounding_drift` | `rounding_drift` | 20 | 0 | 20 / 0 | 0 | 0 | 0 | `ROLLBACK` | `rolled_back` | `succeeded` | `shadowPercent: 0`, `canaryPercent: 0` | Semantic diff caught rounded totals despite HTTP `200`/`201` responses |
| `http_500_spike` | `http_500_spike` | 20 | 0 | 20 / 0 | 0 | 1 | 0 | `ROLLBACK` | `rolled_back` | `succeeded` | `shadowPercent: 0`, `canaryPercent: 0` | 100% candidate 500s contained with `0` baseline errors |
| `db_row_mismatch` | `db_row_mismatch` | 5 | 0 | 5 / 0 | 1 (`httpParityRate`) | — | 1 | `ROLLBACK` | `rolled_back` | `succeeded` | `shadowPercent: 0`, `canaryPercent: 0` | `httpRequestsSent: 5`, `correlatedDbMutationTraces: 1`, `evaluatedSampleCount: 6` `< minSampleSizePolicy: 20`; `fingerprintAlgorithm: "hmac-sha256"`, `baselineCandidateFingerprintsMatch: false` |
| `candidate_hang` | `candidate_hang` | 30 | 0 | 30 / 0 | — | — | — | — | — | — | — | `candidateHangMs: 2000`, `candidateTimeoutMs: 200`, `concurrency: 5`; baseline latency (ms): min `9.99`, p50 `11.4`, p95 `13.54`, p99 `14.35`, max `14.35`; `candidateTimedOut: 30`, `candidateFailed: 0`, `shadowDroppedNewest: 0`, `shadowDroppedConcurrency: 0` |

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

- **Synthetic loopback workload:** All scenarios execute against synthetic order payloads with zero PII on single-host loopback (`127.0.0.1`). Latency numbers demonstrate non-blocking timeout isolation (`candidate_hang` baseline p99 `14.35` ms vs. `candidateHangMs: 2000` ms and `candidateTimeoutMs: 200` ms) — they are **not** multi-host production throughput claims.
- **Correlated DB drift event:** In `db_row_mismatch`, the `5` HTTP requests flow live through `@driftguard/proxy` (`httpParityRate: 1`), while the single correlated DB mutation trace (`correlatedDbMutationTraces: 1`) is fingerprinted using `@driftguard/emitter`'s `computeRowFingerprint` (`hmac-sha256`) and submitted through HMAC-signed `POST /v1/ingest/correlation` rather than emitted from dual live order-service databases (the live `LISTEN/NOTIFY` collector daemon is deferred).
- **Non-production fixtures:** [`examples/orders-python/`](../../examples/orders-python/) and [`examples/orders-rust/`](../../examples/orders-rust/) are benchmark fixtures only. See [ADR-0009](../adr/0009-e2e-migration-benchmark-and-demo-harness.md).

## Why DriftGuard vs. Alternatives

| Dimension | DriftGuard | Generic Traffic Shadowing (e.g., Envoy Mirror Only) | Blue/Green Deploys + Aggregate APM Alerts | Ad-Hoc Manual Diff Scripts |
| :--- | :--- | :--- | :--- | :--- |
| **Semantic Response Parity** | Deterministic diffing (`@driftguard/diff`) with allowlisted volatile paths, float `epsilon` tolerances, anti-suppression guard, and bounded `jsonb::text` summaries. | Mirrors bytes only; requires separate capture, parsing, and comparison tooling. | Monitors aggregate HTTP status codes and latency; misses silent HTTP `200` payload or rounding drift. | Fragile one-off scripts; typically lack cycle/budget bounds, unordered array matching, or regression fixture replay. |
| **Database Mutation Drift** | Correlates `row_fingerprint` (`sha256:` / `hmac-sha256`) mutations to HTTP traces on `(migration_id, trace_key)`; hard DB drift triggers immediate `ROLLBACK` even below `min_sample_size`. | No awareness of database writes or row-level divergence. | Sees database errors/CPU/latency only after cutover writes land; misses silent column mismatches. | Requires manual SQL snapshots and joins after the fact without continuous gating. |
| **Non-Idempotent Write Safety** | Default baseline-only; opt-in shadow requires non-live `sideEffectMode`, raw-header `Idempotency-Key`, ephemeral HMAC TTL deduplication, method-override blocking, and candidate-only isolation headers. | Mirrors writes indiscriminately unless custom route filters/Lua/Wasm scripts are maintained. | Cuts live traffic directly to the new version; rollbacks must deal with already-committed writes. | Depends on offline staging copies rather than guarded live-traffic mirroring. |
| **Baseline Isolation & Backpressure** | Item-and-byte-bounded `ShadowQueue`, separate upstream pools, hard candidate timeout, `drop_newest` default, and pre-egress redaction (verified: `0` baseline errors during `2000ms` hangs and 100% 500 spikes). | Strong mirroring isolation when properly configured, but provides no built-in payload redaction or semantic diff ingestion pipeline. | No shadow execution; bad candidate versions impact live user requests immediately until rollback completes. | Replaying captured logs avoids inline latency risk but lags real traffic patterns and misses live interactions. |
| **Automated Drift-First Gating & Audit** | Append-only `cutover_policies` and `gate_evaluations` with 64-bit advisory locks, drift-first FSM (`PASS` / `HOLD` / `ROLLBACK`), atomic DB reset, and SSRF-hardened proxy rollback webhook. | No cutover gate FSM, policy versioning, or immutable evaluation audit trail. | Alerting triggers human investigation or latency/error-based rollbacks; no correlated trace-to-DB rollback audit trail. | Manual human judgment with no standardized `HOLD`/`ROLLBACK` history or replayable policy snapshots. |
| **Redaction Before Persistence** | Zero-dependency fail-closed redactor (`@driftguard/contracts`) plus server-side re-redaction before PostgreSQL persistence and bounded NDJSON logs. | Requires external filters/log scrubbers to avoid leaking tokens/PII in captured mirrors. | Depends on each app's APM SDK scrubbing configuration. | Frequently dumps raw production responses/secrets into local files or notebooks. |
| **Operational Footprint** | Self-hostable monorepo (PostgreSQL 13+, Node.js `>=20`); no external message broker required for v1. | Low proxy footprint alone, but higher integration effort once diffing, redaction, storage, and gating are added separately. | Reuses existing deploy/APM stack; lowest initial setup if silent semantic/DB drift is acceptable. | Minimal startup cost, high ongoing maintenance and incident risk. |

## Related Documents

- [ADR-0009: End-to-End Migration Benchmark and Demo Harness](../adr/0009-e2e-migration-benchmark-and-demo-harness.md)
- [ADR-0004: Non-Blocking Shadow Proxy Architecture](../adr/0004-non-blocking-shadow-proxy-architecture.md) (see `npm run benchmark:proxy` in [`README.md`](../../README.md))
- [Runbook: Rollback & Database Drift Response](../runbooks/rollback-and-drift.md)
