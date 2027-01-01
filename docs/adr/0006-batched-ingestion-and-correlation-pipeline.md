# ADR-0006: Batched Ingestion and Correlation Pipeline

- **Date:** 2027-01-01
- **Status:** Accepted
- **Owner:** Repository Maintainer

## Context & Problem
DriftGuard Phase 3, Sub-Phase 3.1 introduces the NestJS + PostgreSQL control plane ([`@driftguard/control-plane`](../../apps/control-plane/src/index.ts)) implementing `POST /v1/ingest/correlation` and read/health endpoints (`/v1/healthz`, `/v1/migrations`, `/v1/migrations/:id`, `/v1/migrations/:id/traces`, `/v1/migrations/:id/traces/:traceKey/mutations`, `/v1/migrations/:id/drift-summary`).

The ingestion and correlation pipeline must satisfy strict reliability, security, and data-integrity constraints:

- **Reliable, idempotent batched ingestion:** Handle duplicate retries within the `±300s` HMAC replay window without duplicating `traffic_traces` rows or doubling `db_mutation_events`, support out-of-order DB mutation events arriving before their parent trace, and isolate single-trace persistence errors without aborting an entire batch transaction (`25P02`).
- **Strict pre-parse, authentication, and authorization boundaries:** Reject malformed headers, compressed encodings, oversized declared or chunked payloads (`> 2 MiB`), query/cookie tokens, ambiguous headers, and `x-driftguard-*` downgrade attempts before trusting payloads or querying the database. Enforce per-migration scoping strictly before existence lookups (`403` before `404`).
- **Defense-in-depth redaction and semantic correlation:** Even though proxies are expected to redact before egress, the control plane must re-run server-side semantic diffing (`@driftguard/diff`), unconditionally re-redact persisted strings/JSONB fields to PostgreSQL byte caps (`4,096` / `65,536` / `16,384` bytes), and reject NUL bytes and lone UTF-16 surrogates prior to PostgreSQL inserts.
- **Self-hostable footprint with safe retention semantics:** Keep deployment self-contained without mandatory external broker clusters, and prevent accidental deletion or lock-heavy cleanup of immutable audit history (`gate_evaluations`, `traffic_traces`, `db_mutation_events`).

## Options Considered

### 1. Ingestion Transport
1. **Option A — HTTP Batch (`POST /v1/ingest/correlation`) (Chosen)**
   - *Pros:* Direct, self-hostable integration with `@driftguard/proxy` `BoundedTraceSink` (already signs exact UTF-8 payloads with HMAC-SHA256 and dynamically splits batches to `<= 2 MiB`); synchronous `202` acknowledgment with per-batch counts and partial-failure reporting; zero broker cluster to deploy or operate; preserves end-to-end backpressure visibility.
   - *Cons:* Requires per-instance HTTP rate limiting, bounded pre-auth buffering, and explicit retry/drop handling on the sender (`BoundedTraceSink` uses `drop_newest` with zero automatic retries). Can be fronted by a durable queue later as an upstream buffer without changing the HTTP wire contract.
2. **Option B — Message Queue / Event Stream (Kafka / NATS / SQS)**
   - *Pros:* Decouples ingestion bursts from PostgreSQL write latency, enables durable replay/fan-out, and supports horizontal consumer scaling natively.
   - *Cons / Why rejected:* Heavy operational footprint (brokers, ZooKeeper/KRaft or JetStream clustering, ACLs, dead-letter queues, consumer lag monitoring) violates DriftGuard's lightweight, self-hostable v1 baseline. Remains viable as an optional upstream buffer feeding `POST /v1/ingest/correlation` in a future phase.
3. **Option C — Direct Proxy-to-PostgreSQL Writes**
   - *Pros:* Eliminates one network hop and removes the control-plane HTTP ingestion endpoint.
   - *Cons / Why rejected:* Widens database credential blast radius to every edge data-plane proxy, tightly couples baseline/proxy availability and connection pools to PostgreSQL outages or lock contention, bypasses centralized auth/rate-limiting/server-side re-redaction, and forces schema-coupled releases across data and control planes.

### 2. Retention & Archival Strategy
1. **Option A — Keep `ON DELETE RESTRICT` + Planned Monthly Range Partitioning & Cold Export (Chosen)**
   - *Pros:* Retains existing `ON DELETE RESTRICT` foreign keys across `gate_evaluations`, `traffic_traces`, and `db_mutation_events` so accidental deletes cannot erase correlated audit history; aligns with PostgreSQL best practices for a later operations phase (monthly range partitions on `captured_at` / `occurred_at` / `evaluated_at`, export to cold object storage, verify checksum, then `DROP TABLE` / detach expired partition with minimal vacuum bloat and short metadata locks).
   - *Cons:* Unbounded table growth must be monitored until automated partitioning and archival ship in a later ops phase. `0001_initial_schema.sql` remains unchanged for Phase 3.1.
2. **Option B — Unguarded `DELETE` Cron Jobs**
   - *Pros:* Simple SQL scripts without partition management.
   - *Cons / Why rejected:* Causes severe MVCC dead-tuple bloat, autovacuum pressure, long-running row/index locks competing with live ingestion, and irreversible deletion risk across `ON DELETE RESTRICT` audit relationships.

### 3. Key Sub-Decisions & Rejected Alternatives
1. **Runtime Framework & Module Format (`NestJS` + `Express 5` + `pg`, Native ESM)**
   - *Rejected — CommonJS interop divergence or `express.json({ verify })`:* Maintaining CJS output inside a native ESM monorepo (`"type": "module"`) breaks clean imports of `@driftguard/contracts` and `@driftguard/diff`; `express.json({ verify })` parses untrusted JSON *before* authentication, content-encoding checks, and strict duplicate-header checks.
   - *Chosen — Native ESM NestJS with `bodyParser: false` and explicit `@Inject(...)` tokens:* Every NestJS provider uses explicit `@Inject(...)` tokens (`CONTROL_PLANE_CONFIG`, `PRE_AUTH_RATE_LIMITER`, `POST_AUTH_RATE_LIMITER`, class tokens) to guarantee reliable DI under `NodeNext` ESM compilation. Express `x-powered-by` and `etag` are disabled. Direct parameterized `pg` queries avoid ORM abstraction drift against composite FKs and PostgreSQL byte-length `CHECK` constraints.
   - *Exact resolved dependencies added:*
     - Runtime dependencies: `@nestjs/core@11.2.16`, `@nestjs/common@11.2.16`, `@nestjs/platform-express@11.2.16` (pulls `express@5.2.1`), `pg@8.23.1`, `reflect-metadata@0.2.2`, `rxjs@7.8.2`.
     - Dev dependencies: `@types/express@5.0.6`, `@types/pg@8.23.1`, `@types/node@24.19.5`, `typescript@5.9.3`.
2. **Chunked `413 PAYLOAD_TOO_LARGE` Handling**
   - *Rejected — Immediate `req.destroy()` on overflow:* Sends TCP `RST`, causing HTTP clients to observe `ECONNRESET` instead of reading the `413` `SafeErrorEnvelope`.
   - *Chosen — Graceful TCP FIN half-close:* `readRawBodyBounded` pauses the request stream, clears buffered chunks, sets `Connection: close`, calls `res.socket?.end()` after the `413` response emits `finish`, and arms a `500ms` unref'd grace timer cleared on the underlying TCP socket's `close` event (never `res` stream `close`, which fires early on Node 24) before destroying stalled sockets.
3. **Bearer Token Storage & Constant-Time Verification**
   - *Rejected — Plaintext Bearer tokens in env/config or early-break comparison:* Plaintext secrets risk leakage via dumps or accidental logging; returning on the first match leaks positional timing information.
   - *Chosen — SHA-256 hex digest-only config + full-scan `timingSafeEqual`:* `DRIFTGUARD_BEARER_TOKEN_HASHES_JSON` accepts only 64-character lowercase SHA-256 hex digests. Incoming tokens are hashed with SHA-256 and compared against **every** active 32-byte digest with `crypto.timingSafeEqual` (no early break).
4. **Auth Downgrade & Token-Transport Guards**
   - *Rejected — Matching only the 3 canonical HMAC header names or allowing query/cookie tokens:* Typos (e.g., `X-DriftGuard-Signatur`) or extra `X-DriftGuard-*` headers could silently fall through to Bearer auth; query/cookie tokens leak into URLs, proxy logs, and browser contexts.
   - *Chosen — `hasAnyDriftGuardHeader` + global query/cookie rejection:* `parseAuthMode` in `@driftguard/contracts` forces HMAC-only mode whenever **any** `x-driftguard-*` header is present (case-insensitive, zero Bearer fallback). `AuthService.authenticate` rejects query-string token parameters and cookie auth tokens globally with `401 UNAUTHORIZED` (including malformed percent-encoding in query strings).
5. **Anti-Enumeration Scoping (`403` Before `404`)**
   - *Rejected — Loading the migration row before checking caller scope:* Leaks whether arbitrary migration UUIDs exist to unauthorized principals.
   - *Chosen — Scope check strictly before DB lookup:* `assertMigrationScope(principal, migrationId)` executes before `ensureMigrationExists` / `getMigrationById` on every scoped route, returning `403 FORBIDDEN` for out-of-scope UUIDs regardless of existence.
6. **Reconciled `IngestionBatchResponse` Contract**
   - *Rejected — Omitting partial-failure metadata from the batch response:* Hides rejected trace indices and safe error codes from senders when savepoints isolate individual bad traces inside a valid batch.
   - *Chosen — Updated `IngestionBatchResponse` in `@driftguard/contracts`:* Returns `{ migrationId, batchId, requestId, acceptedTraces, deduplicatedTraces, acceptedMutations, rejectedTraces, errors? }` where each `errors` item carries `{ index, traceKey?, errorCode }` (echoing `traceKey` only when it matches `TRACE_KEY_PATTERN`). Added `NOT_FOUND` (`404`) and `RATE_LIMITED` (`429`) to `SafeErrorCode`.
7. **Idempotency, Partial Failure Isolation & Out-of-Order Backfill**
   - *Rejected — `ON CONFLICT DO UPDATE` (overwriting first-write traces or re-inserting duplicate mutations) or letting a single-trace DB error abort the whole batch (`25P02`):* Overwriting destroys original evidence and risks doubling `db_mutation_events` on replay; unisolated errors lose all valid traces in the same batch.
   - *Chosen — First-write-wins + static `SAVEPOINT` + fatal-SQLSTATE abort + `client.release(true)` + orphan backfill:*
     - `INSERT INTO traffic_traces ... ON CONFLICT (migration_id, trace_key) DO NOTHING RETURNING id` prevents duplicate traces and stops duplicate mutation insertion on replay.
     - Each trace runs inside a static integer-indexed `SAVEPOINT sp_trace_${i}`. Non-fatal per-trace errors roll back only that savepoint and record `{ index, traceKey?, errorCode }`. Transaction-fatal SQLSTATEs (`08*`, `40*`, `57P*`, `25P03`, `57014`) abort the transaction immediately; savepoint cleanup failures log `savepoint_cleanup_failed` and rethrow the original error.
     - `DatabaseService.withTransaction` destroys broken pool clients via `client.release(true)` if `ROLLBACK` fails, preserving and rethrowing the original error.
     - Both fresh and duplicate trace paths run `backfillOrphansAndReconcileDrift`, linking `db_mutation_events` where `trace_id IS NULL` and monotonically setting `traffic_traces.drift_detected = true` when any matching mutation has `drift_against_baseline = true` (never downgrading `true` to `false`).
8. **Single-Flight Cached `/v1/healthz` & `BoundedRateLimiter` (`429`)**
   - *Rejected — Uncached `SELECT 1` per probe or unbounded IP maps:* Unauthenticated health probes can exhaust the PG pool during spikes; unbounded rate-limiter maps OOM under randomized IP floods.
   - *Chosen — Single-flight TTL cache + bounded fixed-window limiter:* `DatabaseService.checkHealth()` caches `SELECT 1` for `healthCacheTtlMs` (default `1500ms`), deduplicates concurrent probes via `inflightHealth`, and bounds probe timeout to `min(dbConnectionTimeoutMs, 2000)` ms. `BoundedRateLimiter` applies pre-auth per-IP (`120/min`) and post-auth per-principal (`600/min`) caps with `maxKeys` (default `10,000`), amortized `O(1)` head expiry, and fail-closed saturation (`429 RATE_LIMITED` + `Retry-After`) without evicting active counters.

## Decision & Trade-Offs
We adopt **Option A (HTTP Batch `POST /v1/ingest/correlation`)** implemented as a native ESM **NestJS + Express 5 (`bodyParser: false`) + `pg`** control plane (`@driftguard/control-plane`), while preserving `ON DELETE RESTRICT` integrity constraints pending a future partitioning/archival phase.

Artifacts implementing this decision:
- [`apps/control-plane/`](../../apps/control-plane/) (`config.ts`, `auth.service.ts`, `rate-limiter.ts`, `http-utils.ts`, `errors.ts`, `logger.ts`, `database.service.ts`, `correlation.repository.ts`, `control-plane.controller.ts`, `app.module.ts`, `bootstrap.ts`, `main.ts`, `index.ts`)
- Reconciled `IngestionBatchResponse`, `IngestionBatchTraceError`, `SafeErrorCode` (`NOT_FOUND`, `RATE_LIMITED`), and `hasAnyDriftGuardHeader` in [`packages/contracts/src/types.ts`](../../packages/contracts/src/types.ts) and [`packages/contracts/src/validator.ts`](../../packages/contracts/src/validator.ts)
- Unit tests ([`apps/control-plane/test/unit.test.mjs`](../../apps/control-plane/test/unit.test.mjs)) and live PostgreSQL 16 integration tests ([`apps/control-plane/test/integration-pg.test.mjs`](../../apps/control-plane/test/integration-pg.test.mjs)) running as least-privilege `driftguard_writer`

**Accepted trade-offs & deployment requirements:**
- **TLS 1.2+ mandatory for the control plane:** v1 HMAC verification on `GET` read endpoints signs `Buffer.alloc(0)` (`<timestamp>\n<keyId>\n`) without binding HTTP method, path, or query string. Deployments MUST terminate **TLS 1.2+** in front of the control plane (or keep reads on an isolated private network with TLS). Adding `v2=` canonical signing (binding method, path, and query) or restricting reads to Bearer-only auth is tracked for a future ADR.
- **`DRIFTGUARD_TRUST_PROXY=true` assumption:** When enabled, `extractClientIp` reads only a single `X-Forwarded-For` header's first entry. Operators MUST ensure the edge proxy strips/overwrites client-supplied `X-Forwarded-For` headers to prevent rate-limit spoofing.
- **`X-DriftGuard-Extra` / typoed header behavior:** Any `x-driftguard-*` header forces HMAC-only mode with zero Bearer fallback, so non-auth custom `X-DriftGuard-*` headers sent alongside Bearer credentials will intentionally fail with `401 UNAUTHORIZED`.
- **Per-instance in-memory rate limiting & `±300s` HMAC window:** Neither `BoundedRateLimiter` nor HMAC replay protection uses a distributed nonce/counter store in v1. Within the `±300s` skew window, replay safety relies on first-write-wins `(migration_id, trace_key)` idempotency and skipping mutation re-inserts on duplicates.
- **Sequential `db_mutation_events` inserts:** Mutations for a newly accepted trace are inserted sequentially via parameterized `INSERT` statements inside the trace savepoint. Multi-row `VALUES` or `UNNEST` batching is deferred as a future throughput optimization if profiling demands it.
- **Bodiless/sideless `parityStatus`:** When neither `baseline` nor `candidate` is present on an ingested trace, server-side `compareResponses` is skipped; `parityStatus` falls back to `trace.parityStatus ?? "pending"` (and `diffSummary` is still re-redacted to `16,384` bytes).
- **Pre-auth `2 MiB` buffering budget:** `readRawBodyBounded` reads up to `2,097,152` bytes before verifying HMAC signatures (required because HMAC covers raw body bytes). Pre-auth IP rate limiting (`120/min`) and `requestTimeoutMs` (`30,000ms`) bound exposure.
- **Explicitly out of scope (pending later phases):**
  - Sliding-window gate FSM evaluation, `POST /v1/migrations/:id/rollback`, policy mutations, and manual overrides (`Phase 3.2`).
  - Live `LISTEN/NOTIFY` collector daemon consuming `db/hooks/row_fingerprint_emitter.sql` events (`runtimeSide` connection-source binding required).
  - Monthly range partitioning / cold-storage archival automation (future ops phase).
  - Operator console UI and Python-vs.-Rust demo harness (`Phase 4.1`–`4.2`).
  - ESLint and Prettier setup.

## Rollback / Mitigation
- **Drain and stop control plane traffic:** Send `SIGTERM` (or `SIGINT`) to `@driftguard/control-plane`; `main.ts` and `bootstrap.ts` immediately close idle keep-alive sockets and drain in-flight HTTP requests plus the `pg.Pool` up to `DRIFTGUARD_SHUTDOWN_TIMEOUT_MS` (default `10,000ms`).
- **Schema backward compatibility:** `db/migrations/0001_initial_schema.sql` is **unchanged** by Sub-Phase 3.1; no database rollback or down-migration is required when reverting the control-plane binary or container image.
- **Containment without redeploy:** Rotate or disable compromised credentials by removing/setting `"disabled": true` in `DRIFTGUARD_HMAC_KEYS_JSON` / `DRIFTGUARD_BEARER_TOKEN_HASHES_JSON` and restarting, or lower `DRIFTGUARD_RATE_LIMIT_PRE_AUTH_PER_MINUTE` / `DRIFTGUARD_RATE_LIMIT_AUTH_PER_MINUTE`.
- **Code rollback:** Revert the Sub-Phase 3.1 squash commit on a `fix/` branch via `git revert <commit>`, re-run `npm run build`, `npm run typecheck`, and `npm test`, and verify existing workspaces (`contracts`, `emitter`, `diff`, `proxy`) remain green.
