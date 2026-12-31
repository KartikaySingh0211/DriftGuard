# DriftGuard Runbook: Proxy Deployment, Tuning & Troubleshooting

## Purpose
Operational guide for deploying, configuring, tuning, benchmarking, and troubleshooting the DriftGuard non-blocking shadow/canary reverse proxy (`@driftguard/proxy`, CLI binary `driftguard-proxy`).

For design rationale and trade-offs, see [ADR-0004](../adr/0004-non-blocking-shadow-proxy-architecture.md) and [ADR-0005](../adr/0005-write-path-isolation-and-row-fingerprint-emitter.md). For Admin API schemas and error envelopes, see [`docs/api-contracts.md`](../api-contracts.md).

---

## Quick Start

Requires Node.js `>=20.0.0` and a built workspace (`npm run build` at repository root):

```bash
# Start with safe defaults (shadowPercent=0, baseline-only, admin on 127.0.0.1:9090)
npx driftguard-proxy \
  --baseline http://127.0.0.1:3001 \
  --candidate http://127.0.0.1:3002

# Enable 10% shadow traffic with 250ms candidate timeout
npx driftguard-proxy \
  --baseline http://127.0.0.1:3001 \
  --candidate http://127.0.0.1:3002 \
  --shadow-percent 10 \
  --candidate-timeout-ms 250 \
  --max-queue-size 1000 \
  --drop-policy drop_newest

# Load base config from JSON file (env vars and CLI flags override file values)
npx driftguard-proxy --config /etc/driftguard/proxy.json
```

Configuration precedence (lowest to highest):
1. Built-in defaults (`DEFAULT_CONFIG`)
2. JSON file passed via `--config <path>` (prototype-pollution keys rejected)
3. `DRIFTGUARD_*` environment variables
4. Explicit CLI flags

> **Secrets rule:** Never pass admin or HMAC secrets on the command line. Always supply `DRIFTGUARD_ADMIN_TOKEN` and `DRIFTGUARD_INGEST_HMAC_SECRET` via environment variables (or a secret-injected config file with restricted permissions).

---

## CLI Flags & Environment Variables

### CLI Flags (`packages/proxy/src/cli.ts`)

| Flag | Config Key | Default | Description |
| :--- | :--- | :--- | :--- |
| `--config <path>` | *(loader)* | — | Load base configuration from a JSON object file. |
| `--baseline <url>` | `baselineUrl` | *(required)* | Baseline upstream origin URL (`http:` or `https:`). |
| `--candidate <url>` | `candidateUrl` | *(required)* | Candidate upstream origin URL (`http:` or `https:`). |
| `--host <host>` | `listenHost` | `127.0.0.1` | Public proxy bind host. |
| `--port <port>` | `listenPort` | `8080` | Public proxy bind port (`0..65535`). |
| `--admin-host <host>` | `adminHost` | `127.0.0.1` | Separate admin server bind host. |
| `--admin-port <port>` | `adminPort` | `9090` | Separate admin server bind port (`0..65535`). |
| `--shadow-percent <0..100>` | `shadowPercent` | `0` | Integer shadow traffic percentage (`0..100`). |
| `--candidate-timeout-ms <ms>` | `candidateTimeoutMs` | `250` | Candidate hard timeout in milliseconds (`1..30000`). |
| `--max-queue-size <n>` | `maxShadowQueueSize` | `1000` | Max queued shadow tasks (`1..100000`). |
| `--drop-policy <policy>` | `dropPolicy` | `drop_newest` | Queue overflow policy: `drop_newest` or `drop_oldest`. |
| `--help`, `-h` | — | — | Print usage and exit `0`. |

### Environment Variables (`packages/proxy/src/cli.ts`)

| Environment Variable | Config Key | Notes |
| :--- | :--- | :--- |
| `DRIFTGUARD_BASELINE_URL` | `baselineUrl` | Required unless passed via `--baseline` or `--config`. |
| `DRIFTGUARD_CANDIDATE_URL` | `candidateUrl` | Required unless passed via `--candidate` or `--config`. |
| `DRIFTGUARD_LISTEN_HOST` | `listenHost` | Default `127.0.0.1`. |
| `DRIFTGUARD_LISTEN_PORT` | `listenPort` | Non-negative integer (`0..65535`). |
| `DRIFTGUARD_ADMIN_HOST` | `adminHost` | Default `127.0.0.1`. |
| `DRIFTGUARD_ADMIN_PORT` | `adminPort` | Non-negative integer (`0..65535`). |
| `DRIFTGUARD_ADMIN_TOKEN` | `adminToken` | Bearer token (`>= 16` chars, no control chars). **Mandatory** when `adminHost` is non-loopback; strongly recommended on shared hosts. |
| `DRIFTGUARD_SHADOW_PERCENT` | `shadowPercent` | Integer `0..100`. |
| `DRIFTGUARD_CANDIDATE_TIMEOUT_MS` | `candidateTimeoutMs` | Integer `1..30000`. |
| `DRIFTGUARD_MAX_QUEUE_SIZE` | `maxShadowQueueSize` | Integer `1..100000`. |
| `DRIFTGUARD_DROP_POLICY` | `dropPolicy` | `drop_newest` or `drop_oldest`. |
| `DRIFTGUARD_MIGRATION_ID` | `migrationId` | UUID; **required** when `DRIFTGUARD_INGEST_URL` is set. |
| `DRIFTGUARD_INGEST_URL` | `ingestUrl` | Control-plane base URL (`https:` required for non-loopback hosts). |
| `DRIFTGUARD_INGEST_KEY_ID` | `ingestKeyId` | HMAC key ID; **required** when `DRIFTGUARD_INGEST_URL` is set. |
| `DRIFTGUARD_INGEST_HMAC_SECRET` | `ingestHmacSecret` | HMAC secret (`>= 16` chars, no control chars); **required** when `DRIFTGUARD_INGEST_URL` is set. |

Exit codes: `0` (clean shutdown or `--help`), `1` (graceful shutdown error), `2` (configuration or startup failure; stderr output is scrubbed of secrets and control characters).

---

## Safe Startup Defaults & Production Checklist

Verify every item before exposing the proxy to production traffic:

- [ ] **Safe routing defaults:** Start with `shadowPercent: 0`, `canaryPercent: 0`, `allowNonIdempotentShadow: false`, `allowLiveWrites: false`, and `sideEffectMode: "isolated"`. Note that `allowNonIdempotentShadow: true` cannot be combined with `sideEffectMode: "live_canary"` (rejected at startup with `ProxyConfigError`), and HTTP method-override headers (`X-HTTP-Method-Override`, `X-Method-Override`, `X-HTTP-Method`) are **unconditionally** blocked from shadowing (`baseline_only`) even when `allowNonIdempotentShadow: true`. Ramp shadow traffic gradually via `PUT /policy`.
- [ ] **Admin server isolation & auth:**
  - Keep `adminHost` bound to `127.0.0.1` whenever possible and never expose the admin port through public ingress.
  - Set `DRIFTGUARD_ADMIN_TOKEN` (`>= 16` random characters) on **all** non-loopback deployments (enforced by startup fail-closed check) and on shared multi-user/sidecar hosts where loopback is accessible to sibling processes.
- [ ] **TLS termination:** Terminate inbound TLS/mTLS at your outer ingress or load balancer; `@driftguard/proxy` listens on plain HTTP (`node:http`) and speaks `http:` or `https:` to upstream origins.
- [ ] **HTTPS trace ingestion:** Set `DRIFTGUARD_INGEST_URL` to an `https://` origin for any non-loopback control plane. Plaintext `http://` is rejected at startup for non-loopback hosts (unless `allowInsecureIngestForTests: true` in programmatic tests).
- [ ] **Egress firewall rules:** `@driftguard/proxy` unconditionally blocks known cloud-metadata hosts (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`, `metadata.google.internal`, `metadata.goog`) and link-local ranges (`169.254.0.0/16`, `fe80::/10`), including trailing DNS dots and IPv4-mapped IPv6 literals. Because static hostname validation cannot prevent DNS rebinding or NAT64-translated IPv6 (`64:ff9b::/96`) at connect time, enforce host/network egress firewalls allowing only baseline, candidate, and ingest destinations.
- [ ] **Proxy header trust:** Leave `trustProxy: false` (default) unless an outer trusted reverse proxy sanitizes `Forwarded` and `X-Forwarded-*` headers before reaching DriftGuard. Inbound `X-DriftGuard-*` headers are always stripped unconditionally.
- [ ] **No test overrides in production:** Ensure `allowLinkLocalForTests` and `allowInsecureIngestForTests` are omitted or `false` in JSON config files.

---

## Admin API Guide

The admin server runs on its own listener (default `http://127.0.0.1:9090`). When `adminToken` is set, every admin request must include **exactly one** `Authorization: Bearer <token>` header (duplicate `Authorization` headers fail with `401`).

### Health Check — `GET /healthz`
```bash
curl -fsS http://127.0.0.1:9090/healthz
```
Returns `200 OK`: `{"status":"ok","shuttingDown":false,"uptimeMs":12345}`.

### Metrics — `GET /metrics`
```bash
# Prometheus text exposition format (default)
curl -fsS http://127.0.0.1:9090/metrics

# Structured JSON snapshot
curl -fsS -H "Accept: application/json" http://127.0.0.1:9090/metrics
```
All exported metrics are low-cardinality aggregate counters/gauges only — zero raw URLs, routes, query strings, client IPs, or `traceKey` labels.

### Read Policy — `GET /policy`
```bash
curl -fsS -H "Authorization: Bearer $DRIFTGUARD_ADMIN_TOKEN" http://127.0.0.1:9090/policy
```
Returns both mutable runtime policy fields and immutable startup guardrails (`baselineOrigin`, `candidateOrigin`, `allowNonIdempotentShadow`, `allowLiveWrites`, `sideEffectMode`, queue/body caps, `idempotencyMaxEntries`, `idempotencyTtlMs`, `trustProxy`).

### Update Policy — `PUT /policy`
Only the following **5 mutable fields** are accepted (body must be `application/json`, `<= 16,384` bytes, non-empty, no prototype-pollution keys):

| Field | Range / Values | Constraint |
| :--- | :--- | :--- |
| `shadowPercent` | Integer `0..100` | `shadowPercent + canaryPercent <= 100`; must stay `0` when `sideEffectMode === "live_canary"`. |
| `canaryPercent` | Integer `0..100` | `shadowPercent + canaryPercent <= 100`. |
| `candidateTimeoutMs` | Integer `1..30000` | Hard timeout per candidate shadow/canary request. |
| `dropPolicy` | `"drop_newest"` \| `"drop_oldest"` | Applied atomically to `ShadowQueue`. |
| `maxQueueWaitMs` | Integer `1..60000` | Stale-item shedding threshold in queue. |

All other keys (`baselineOrigin`, `candidateOrigin`, `allowNonIdempotentShadow`, `allowLiveWrites`, `sideEffectMode`, queue sizes, body byte caps, `idempotencyMaxEntries`, `idempotencyTtlMs`, `trustProxy`, etc.) are **immutable** and rejected with `400 INVALID_PAYLOAD`.

```bash
curl -fsS -X PUT http://127.0.0.1:9090/policy \
  -H "Authorization: Bearer $DRIFTGUARD_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -H "X-DriftGuard-Actor: oncall-sre" \
  -d '{"shadowPercent": 25, "candidateTimeoutMs": 200, "dropPolicy": "drop_newest"}'
```

Each successful update emits an NDJSON audit log line on stdout:
```json
{"timestamp":"2026-12-31T16:00:00.000Z","level":"info","event":"policy_updated","changedFields":["shadowPercent","candidateTimeoutMs"],"actor":"oncall-sre","requestId":"adm-00000000-0000-4000-8000-000000000001"}
```

---

## Queue, Timeout & Connection Pool Tuning

All numeric bounds are validated strictly at startup in `packages/proxy/src/config.ts`:

| Config Key | Default | Valid Range | Tuning Guidance |
| :--- | ---: | :--- | :--- |
| `baselineTimeoutMs` | `15000` | `1..120000` ms | Match existing baseline SLA; tripped requests return `504 UPSTREAM_TIMEOUT`. |
| `candidateTimeoutMs` | `250` | `1..30000` ms | Set tight enough to shed stalls before exhausting `maxInFlightShadow` (e.g., `2×–3×` expected candidate p99). |
| `maxShadowQueueSize` | `1000` | `1..100000` items | Bounds queued shadow tasks. Increase only with corresponding `maxShadowQueueBytes` headroom. |
| `maxShadowQueueBytes` | `8388608` (8 MiB) | `1024..268435456` bytes | Shared ceiling for both queued shadow payloads **and** concurrent inbound `activeShadowCaptureBytes`. |
| `maxQueueWaitMs` | `500` | `1..60000` ms | Drops tasks waiting too long before execution (`droppedStale`) so stale traffic does not amplify candidate recovery storms. |
| `maxInFlightShadow` | `64` | `1..4096` | Upper bound on concurrent active candidate shadow requests; keep `<= maxSocketsPerUpstream`. |
| `dropPolicy` | `drop_newest` | `drop_newest` \| `drop_oldest` | Keep `drop_newest` for steady-state protection; use `drop_oldest` only when preferring freshest samples during bursts. |
| `maxShadowRequestBytes` | `65536` (64 KiB) | `0..10485760` bytes | Requests exceeding this size still stream to baseline normally but skip shadow capture (`skippedOversized`). |
| `maxCandidateResponseBytes` | `65536` (64 KiB) | `0..10485760` bytes | Candidate shadow responses exceeding this byte count are aborted immediately (`skippedOversized`). JSON preview capture is also capped by `MAX_BODY_PREVIEW_BYTES` (`65536`). |
| `idempotencyMaxEntries` | `10000` | `1..1000000` entries | *(Immutable)* Max active HMAC-SHA256 idempotency reservations held in `IdempotencyGuard`. When full with unexpired keys, new non-idempotent shadow writes fail closed (`idempotency_cache_full`). |
| `idempotencyTtlMs` | `300000` (5 min) | `1000..3600000` ms | *(Immutable)* Retention TTL for each idempotency reservation before amortized `O(1)` expiry. Note: single-instance memory only — does not deduplicate across replicas. |
| `maxSocketsPerUpstream` | `128` | `1..4096` | Applied independently to **separate** baseline and candidate `http.Agent`/`https.Agent` keep-alive pools so candidate sockets can never starve baseline. |
| `maxFreeSocketsPerUpstream` | `32` | `0..maxSocketsPerUpstream` | Idle keep-alive sockets retained per upstream pool. |
| `maxSinkQueueSize` | `500` | `1..100000` items | Max buffered redacted trace events waiting for `BoundedTraceSink` export. |
| `maxSinkQueueBytes` | `8388608` (8 MiB) | `1024..268435456` bytes | Byte ceiling for `BoundedTraceSink` (`drop_newest`). |
| `sinkBatchSize` | `50` | `1..200` events | Max traces per `POST /v1/ingest/correlation` batch (dynamically split to fit `2 MiB`). |
| `sinkFlushTimeoutMs` | `2000` | `100..30000` ms | Hard timeout per ingest batch flush (zero retries). |
| `headersTimeoutMs` | `10000` | `100..120000` ms | Inbound HTTP header read timeout on both servers. |
| `requestTimeoutMs` | `30000` | `100..300000` ms | Total inbound request timeout on both servers. |
| `keepAliveTimeoutMs` | `5000` | `0..120000` ms | Idle client keep-alive timeout on both servers. |
| `maxHeaderSize` | `16384` (16 KiB) | `1024..65536` bytes | Max inbound HTTP header block size. |
| `shutdownTimeoutMs` | `5000` | `100..60000` ms | Max drain wait for active baseline/admin sockets after `SIGTERM`/`SIGINT`. |

**Sizing rule of thumb:** At candidate latency $L$ and desired shadow rate $R$ req/s, steady-state concurrency is $\approx R \times L$. For example, if $R = 200$ req/s and `candidateTimeoutMs = 250` ms during a full hang, a `maxInFlightShadow` of `64` caps concurrent candidate sockets well below `maxSocketsPerUpstream = 128`, shedding excess traffic via `droppedNewest` / `droppedStale` without affecting baseline latency.

---

## Fault-Injection Benchmark Reproduction

Run the reproducible 6-scenario load and fault-injection suite (`healthy`, `hang`, `slow_drip`, `http_500_spike`, `reset_socket`, `oversized_body`):

```bash
# Build workspaces and run benchmark (Markdown table + JSON summary)
npm run build
npm run benchmark:proxy

# Optional: emit JSON only or save report to a file
node packages/proxy/scripts/fault-injection.mjs --json --out benchmark-report.json
```

The benchmark exits non-zero if any scenario records `baselineErrors > 0` or if any fault scenario's baseline p99 exceeds `p99GuardrailMs = healthyP99 * 5 + 50`.

Note: `fault-injection.mjs` runs the baseline stub, candidate fault-injecting stub, proxy, and load generator inside the same Node.js process; treat RSS deltas accordingly (in `oversized_body`, the stub generates `200 × 5 MiB` responses inside the same process).

---

## Troubleshooting Symptoms

### Shadow Queue & Sink Counters (`GET /metrics`)

| Counter / Symptom | Root Cause | Operator Action |
| :--- | :--- | :--- |
| `droppedNewest` rising | Queue hit `maxShadowQueueSize` or `maxShadowQueueBytes` (or `activeShadowCaptureBytes` full under concurrent uploads). | Check `timedOut` and candidate latency first. If candidate is healthy and drop rate is unwanted, raise `maxInFlightShadow` / `maxShadowQueueSize` / `maxShadowQueueBytes` or lower `shadowPercent`. |
| `droppedOldest` rising | Same saturation condition with `dropPolicy: "drop_oldest"`. | Inspect candidate saturation or switch back to `drop_newest` for predictable newest-shed behavior. |
| `droppedStale` rising | Tasks sat in queue longer than `maxQueueWaitMs` before starting. | Candidate is slower than arrival rate. Lower `shadowPercent` or tighten `candidateTimeoutMs` rather than raising `maxQueueWaitMs`. |
| `droppedConcurrency` rising | External/caller concurrency limit drop counter incremented. | Check `shadow.inFlight` vs `maxInFlightShadow`. |
| `timedOut` rising | Candidate did not finish within `candidateTimeoutMs` (hang or slow-drip). | Check candidate logs/GC/DB locks. Keep `candidateTimeoutMs` tight so sockets release quickly; drop `shadowPercent` to `0` if candidate is unhealthy. |
| `failed` rising | Candidate reset socket (`ECONNRESET`/`EPIPE`), aborted, returned oversized body, or proxy shut down. | Compare with `skippedOversized` and candidate crash logs; verify `candidateUrl` reachability. |
| `skippedNonIdempotent` rising | Non-idempotent requests (`POST`/`PUT`/`PATCH`/`DELETE`) matched shadow/canary bucket while `allowNonIdempotentShadow: false` and `allowLiveWrites: false` (or `sideEffectMode` is not `isolated`/`dry_run`/`mocked`). | **Expected safe default.** Enable `allowNonIdempotentShadow: true` with non-live `sideEffectMode` (`isolated`/`dry_run`/`mocked`) only when candidate honors isolation headers and clients send valid `Idempotency-Key` headers. |
| `skippedDuplicateWrite` (`reason="duplicate_write"`) rising | Non-idempotent shadow write matched an active `(migrationId, method, pathname, idempotencyKey)` HMAC reservation within `idempotencyTtlMs`. | Expected duplicate-write protection. Reservations are locked once transmission starts (even on timeout/reset) until TTL expires. |
| `skippedMissingIdempotencyKey` (`reason="missing_idempotency_key"`) rising | Non-idempotent shadow write had neither `Idempotency-Key` nor `X-Idempotency-Key` while `allowNonIdempotentShadow: true`. | Ensure callers send a unique `Idempotency-Key` (or `X-Idempotency-Key`) matching `^[A-Za-z0-9._:-]{1,128}$`. |
| `skippedInvalidIdempotencyKey` (`reason="invalid_idempotency_key"`) rising | Idempotency key was empty, contained whitespace/control characters, failed `IDEMPOTENCY_KEY_PATTERN`, or `req.rawHeaders` was malformed. | Fix upstream clients to emit strict unpadded ASCII keys (`^[A-Za-z0-9._:-]{1,128}$`) without trimming reliance. |
| `skippedConflictingIdempotencyKey` (`reason="conflicting_idempotency_key"`) rising | Duplicate `Idempotency-Key`, duplicate `X-Idempotency-Key`, or differing values between the two headers in `req.rawHeaders`. | Fix clients/proxies sending duplicate or mismatched idempotency headers; proxy intentionally fails closed. |
| `skippedIdempotencyCacheFull` (`reason="idempotency_cache_full"`) rising | `IdempotencyGuard` reached `idempotencyMaxEntries` with no expired slots available. | Raise `idempotencyMaxEntries` or shorten `idempotencyTtlMs` carefully (requires restart; unexpired keys are never evicted). |
| `skippedMethodOverride` (`reason="method_override"`) rising | Request carried `X-HTTP-Method-Override`, `X-Method-Override`, or `X-HTTP-Method` (mutually exclusive with `non_idempotent`). | Expected unconditional fail-closed block (applies even when `allowNonIdempotentShadow: true`). Audit callers using method-override headers. |
| `shadowIsolatedWrites` rising | Non-idempotent shadow write requests transmitted to candidate with candidate-only isolation headers (`x-driftguard-side-effect-mode`, optional `x-driftguard-dry-run: true`, `x-driftguard-idempotency-key`). | Normal when `allowNonIdempotentShadow: true`; verify candidate handles these headers strictly in isolated/dry-run/mocked mode. |
| `skippedOversized` rising | Request body exceeded `maxShadowRequestBytes` or candidate shadow response exceeded `maxCandidateResponseBytes`. | Expected protection against memory spikes. Raise caps cautiously only if those JSON routes genuinely require diffing and fit within `maxShadowQueueBytes` (note `MAX_BODY_PREVIEW_BYTES = 65536` still caps previews). |
| `skippedEncoding` rising | Candidate sent compressed `content-encoding` (e.g., `gzip`, `br`, `deflate`). | Proxy intentionally skips preview decompression. Disable compression between proxy and candidate for internal shadow hops if JSON body diffing is needed. |
| `sink.dropped` rising | `BoundedTraceSink` queue hit `maxSinkQueueSize`/`maxSinkQueueBytes`, single event exceeded `~2 MiB`, event lacked `redactionApplied: true`, or proxy is shutting down. | Check ingest latency and `sink.exportErrors`; confirm control plane is healthy and reachable. |
| `sink.exportErrors` rising | Ingest endpoint returned non-2xx, timed out (`sinkFlushTimeoutMs`), failed TLS, or rejected HMAC signature. | Verify `DRIFTGUARD_INGEST_URL` (`https://`), `DRIFTGUARD_MIGRATION_ID`, `DRIFTGUARD_INGEST_KEY_ID`, `DRIFTGUARD_INGEST_HMAC_SECRET`, and clock skew (`±300s` HMAC window). |
| `adminAuthFailuresTotal` rising | Invalid, missing, or duplicate `Authorization: Bearer` header on admin listener. | Audit callers hitting `adminPort`; confirm secret rotation matches `DRIFTGUARD_ADMIN_TOKEN`. |

### HTTP Error Codes

| Status | Error Code | Listener | Cause / Fix |
| :--- | :--- | :--- | :--- |
| `400` | `INVALID_PAYLOAD` | Proxy / Admin | Malformed HTTP request (HTTP/0.9, invalid method, absolute-form/`//`/backslash target, control chars, duplicate `Host`, conflicting `Content-Length`, ambiguous `TE`+`CL`) or invalid/immutable/empty `PUT /policy` field. |
| `400` | `PROTOTYPE_POLLUTION_REJECTED` | Admin | `PUT /policy` body contains `__proto__`, `constructor`, or `prototype` keys. |
| `401` | `UNAUTHORIZED` | Admin | Missing, invalid, or duplicate `Authorization: Bearer` header when `adminToken` is configured. |
| `405` | `INVALID_PAYLOAD` | Admin | Wrong HTTP method for `/healthz`, `/metrics`, or `/policy`. |
| `413` | `PAYLOAD_TOO_LARGE` | Admin | `PUT /policy` body exceeds `16,384` bytes (connection closed if mid-upload). |
| `415` | `UNSUPPORTED_MEDIA_TYPE` | Admin | `PUT /policy` `Content-Type` is not `application/json`. |
| `422` | `POLICY_VIOLATION` | Admin | `shadowPercent + canaryPercent > 100`, or attempted `shadowPercent > 0` while `sideEffectMode === "live_canary"`. |
| `502` | `UPSTREAM_ERROR` | Proxy | Baseline (or canary) upstream reset/refused/errored. Check upstream health and TLS certificates. |
| `503` | `INTERNAL_ERROR` | Proxy | Proxy is shutting down (`shuttingDown: true`). |
| `504` | `UPSTREAM_TIMEOUT` | Proxy | Baseline exceeded `baselineTimeoutMs` (or canary exceeded `candidateTimeoutMs`). |

---

## Emergency Halt & Rollback

1. **Immediate traffic halt (zero restart):**
   ```bash
   curl -fsS -X PUT http://127.0.0.1:9090/policy \
     -H "Authorization: Bearer $DRIFTGUARD_ADMIN_TOKEN" \
     -H "Content-Type: application/json" \
     -H "X-DriftGuard-Actor: incident-commander" \
     -d '{"shadowPercent": 0, "canaryPercent": 0}'
   ```
2. **Confirm `shadowPercent === 0` and `canaryPercent === 0`:** Verify with `GET /policy` and monitor `driftguard_proxy_shadow_in_flight` returning to `0`.
3. **Bypass proxy if proxy itself is degraded:** Shift load-balancer/DNS traffic directly to the baseline upstream, then send `SIGTERM` to `driftguard-proxy` (aborts all queued/active shadow work immediately and drains active baseline responses up to `shutdownTimeoutMs`).
