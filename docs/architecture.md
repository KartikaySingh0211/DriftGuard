# DriftGuard System Architecture

## High-Level Diagram

```text
                        +-----------------------------------+
                        |       Next.js Control UI          |
                        |  Splits | Diffs | Drift | Gates   |
                        +-----------------+-----------------+
                                          ^
                                          | REST / SSE
                        +-----------------v-----------------+
                        |      NestJS Control Plane         |
                        |  Ingest | Correlator | Gate FSM   |
                        +---+-------------------+-----------+
                            |                   |
           Persist/Query    |                   | Policy / Rollback
                            v                   v
                    +-------+-------+   +---------+---------+
                    |  PostgreSQL   |   |  Migration Proxy  |
                    | Traces/Drift/ |   | (Tee + Guardrail) |
                    +-------+-------+   +----+---------+----+
                            ^                |         |
       Mutation events      |       Baseline |         | Shadow / Canary
     (row fingerprint)      |       (sync)   |         | (async / gated)
                            |                v         v
                        +---+----------------+---------+----+
                        |  Baseline (Python)   Candidate (Rust) |
                        +-----------------------------------+
```

## Data Storage & Scoping Boundary

Implemented in [`db/migrations/0001_initial_schema.sql`](../db/migrations/0001_initial_schema.sql) (PostgreSQL 13+, built-in `gen_random_uuid()`, single-tenant self-hosted v1; see [ADR-0002](adr/0002-data-schema-ingestion-and-redaction-contracts.md)).

### Core Tables

| Table | Role | Key Constraints & Guarantees |
| :--- | :--- | :--- |
| `schema_migrations` | Tracks applied migration versions | Primary key `version` (1..64 chars); optional lowercase 64-hex `checksum_sha256`. |
| `migrations` | Root scope (`id` / `migration_id`) | Unique kebab-case `slug`, status enum (`draft`, `shadow`, `canary`, `paused`, `rolled_back`, `completed`), `shadow_percent`/`canary_percent` (`0..100`), `allow_live_writes` default `false`, `trg_migrations_updated_at` trigger. |
| `cutover_policies` | Immutable versioned policy snapshots | `UNIQUE (migration_id, version)`, `UNIQUE (migration_id, id)`, `hard_parity_floor <= min_parity_rate`, `max_p99_ratio >= 1.00`, `window_seconds` `10..86400`, `ON DELETE RESTRICT` to `migrations`. |
| `traffic_traces` | Correlated, redacted request/response previews | No raw `Authorization`, `Cookie`, `raw_url`, `query_string`, or `raw_body` columns. `CHECK (redaction_applied = true)`, `CHECK (NOT (mode = 'shadow' AND side_effect_mode = 'live_canary'))`, `UNIQUE (migration_id, trace_key)`, `UNIQUE (migration_id, id)`, `UNIQUE (migration_id, id, trace_key)`. Preview caps: `baseline_body`/`candidate_body` `<= 65,536` bytes, `diff_summary` `<= 16,384` bytes, `captured_headers` JSON object `<= 4,096` bytes (`octet_length(col::text)`). |
| `db_mutation_events` | Row-fingerprint mutation events | Required `migration_id`, `trace_key`, `runtime_side`, `table_name`, `operation`, and full SHA-256 `row_fingerprint` (`^sha256:[0-9a-f]{64}$`). Nullable `trace_id` with composite FK `(migration_id, trace_id, trace_key) REFERENCES traffic_traces(migration_id, id, trace_key) ON DELETE RESTRICT` (default `MATCH SIMPLE`) supports out-of-order ingestion while blocking cross-migration/cross-trace linkage when populated. |
| `gate_evaluations` | Append-only cutover gate decisions & manual overrides | Composite FK `(migration_id, policy_id) REFERENCES cutover_policies(migration_id, id) ON DELETE RESTRICT`. Strictly append-only via `trg_gate_evaluations_append_only` (`BEFORE UPDATE OR DELETE`) and `trg_gate_evaluations_no_truncate` (`BEFORE TRUNCATE`). `chk_gate_evaluations_override_fields` enforces null override fields when `is_override = false` and non-blank `override_actor` (`1..128`) + `override_reason` (`10..1000`) when `true`. |

### Cross-Migration Isolation & Indexing

- **Composite `(migration_id, ...)` isolation:** Every child table carries `migration_id NOT NULL` referencing `migrations(id) ON DELETE RESTRICT`, and inter-child relationships (`cutover_policies` → `gate_evaluations`, `traffic_traces` → `db_mutation_events`) use composite foreign keys that forbid linking rows across migrations.
- **Targeted B-tree & partial indexes only (no GIN on preview JSONB bodies):**
  - `idx_traffic_traces_migration_captured_at` on `(migration_id, captured_at DESC)`
  - `idx_traffic_traces_migration_mismatch` partial index `WHERE parity_status = 'mismatch'`
  - `idx_traffic_traces_migration_drift_captured` partial index `WHERE drift_detected = true`
  - `idx_db_mutation_events_migration_trace_side` on `(migration_id, trace_key, runtime_side)`
  - `idx_db_mutation_events_migration_drift_occurred` partial index `WHERE drift_against_baseline = true`
  - `idx_db_mutation_events_migration_trace_id` partial index `WHERE trace_id IS NOT NULL`
  - `idx_gate_evaluations_migration_evaluated_at` on `(migration_id, evaluated_at DESC)`
- **Least-privilege role separation (reference grants in `0001_initial_schema.sql`):** `driftguard_migrator` (DDL), `driftguard_writer` (runtime DML with `UPDATE`, `DELETE`, `TRUNCATE` revoked on `gate_evaluations`), and `driftguard_reader` (read-only). Verified against both embedded `@electric-sql/pglite` WASM and live `PostgreSQL 16.16` (`postgres:16-alpine`).

## Redaction & Contract Boundary

All shared payload contracts, fail-closed PII/secret redaction, and HMAC-SHA256 verification live in the zero-runtime-dependency package [`packages/contracts/`](../packages/contracts/src/index.ts):

- **Trust boundary:** Untrusted traffic payloads, headers, URLs, and query strings are scrubbed **before** leaving the data plane / entering ingestion storage using `Object.create(null)` cloning, linear-time scanners, allowlist-first header sanitization, bounded recursion/shape limits, and fail-closed `"[REDACTED:<CATEGORY>]"` markers (zero raw fallback).
- **Contract enforcement:** [`packages/contracts/src/validator.ts`](../packages/contracts/src/validator.ts) and [`packages/contracts/schemas/ingest-correlation.schema.json`](../packages/contracts/schemas/ingest-correlation.schema.json) enforce `additionalProperties: false`, prototype-pollution rejection, `redactionApplied === true`, `shadow` + `live_canary` prohibition, PostgreSQL `jsonb::text` byte-length parity (`estimatePgJsonbByteLength`), strict HMAC-over-Bearer precedence, and non-echoing safe error envelopes.
- Full wire contract and marker reference: [`docs/api-contracts.md`](api-contracts.md).
- Database migration usage and layout: [`db/README.md`](../db/README.md).

## Semantic Diff & Replay Boundary

Deterministic comparison and regression replay live in the workspace package [`packages/diff/`](../packages/diff/src/index.ts) (`@driftguard/diff`), which depends solely on `@driftguard/contracts` (zero external runtime dependencies; see [ADR-0003](adr/0003-semantic-diff-and-replay-engine.md)):

- **Placement in data flow:** `@driftguard/diff` sits between raw baseline/candidate response capture (+ optional `dbMutations` drift signals) and persistence/reporting. Its output `diffSummary` conforms to PostgreSQL's `<= 16,384`-byte `jsonb::text` cap (`estimatePgJsonbByteLength`) and passes `validateIngestionBatch` cleanly.
- **Exact-value-first, context-aware redaction:** Comparisons execute on exact values *before* redaction so mutated secrets/PII are still flagged as `mismatch` and non-finite values (`NaN`, `Infinity`, `-Infinity`) are never coerced to `null`. Sensitive subtrees (via `isSensitiveJsonKey`) emit `"[REDACTED]"` on both sides with zero leakage; non-sensitive previews scrub secrets/PII *before* truncation, followed by a defense-in-depth `redactJsonValue` pass.
- **Anti-suppression volatile-path guard:** A hand-written linear-time allowlist parser strips only explicitly permitted volatile fields and refuses to suppress root, all-wildcard, prototype-pollution, or normalized `PROTECTED_DIFF_KEYS` segments at both parse time and runtime.
- **Fail-closed traversal bounds:** Separate baseline/candidate ancestor `WeakSet`s, shared `maxNodes` budgets, single-sided subtree safety scans, and capped Kuhn bipartite matching (`maxUnorderedArrayLength <= 100`) ensure cycles, DAGs, limit breaches, prototype pollution, and throwing getters always fail closed to `parityStatus: "error"`, `driftDetected: true`.
- **Deterministic CLI replay:** `driftguard-replay` loads validated JSON fixture sets (such as [`fixtures/replay/core-cases.json`](../fixtures/replay/core-cases.json)) with strict size/depth/node caps, fatal UTF-8 decoding, symlink rejection, and atomic `O_CREAT|O_EXCL` report writes, feeding the regression workflow referenced in [`docs/runbooks/rollback-and-drift.md`](runbooks/rollback-and-drift.md).

## Shadow Proxy & Timeout Isolation Boundary

Implemented in the zero-external-dependency workspace package [`packages/proxy/`](../packages/proxy/src/index.ts) (`@driftguard/proxy`, CLI `driftguard-proxy`; depends only on `@driftguard/contracts` and Node.js built-ins; see [ADR-0004](adr/0004-non-blocking-shadow-proxy-architecture.md) and [`docs/runbooks/proxy-deployment-and-tuning.md`](runbooks/proxy-deployment-and-tuning.md)):

- **Two-server topology:** Runs two independent `http.Server` instances — a public data-plane proxy listener (default `127.0.0.1:8080`) and an isolated admin listener (default `127.0.0.1:9090`, serving `GET /healthz`, `GET /metrics`, `GET /policy`, and `PUT /policy`). Non-loopback admin binding fails closed at startup unless `adminToken` (`>= 16` chars) is configured; bearer comparison hashes both values with SHA-256 before `crypto.timingSafeEqual` and rejects duplicate `Authorization` headers.
- **Separate upstream connection pools:** Allocates independent keep-alive `http.Agent`/`https.Agent` pools (`maxSocketsPerUpstream: 128`, `maxFreeSocketsPerUpstream: 32` defaults) for baseline and candidate upstreams so candidate socket exhaustion or slow-drip hangs cannot starve baseline requests.
- **Synchronous baseline streaming & async shadow tee:** Baseline traffic streams directly in both directions with `pause()`/`resume()` drain backpressure. Deterministic SHA-256 bucketing (`readUInt32BE(0) % 100` on `traceKey`, `canaryPercent` evaluated before `shadowPercent`) selects requests. Non-idempotent methods (`POST`, `PUT`, `PATCH`, `DELETE`) default to `baseline_only` unless explicitly opted in (`allowNonIdempotentShadow: true` for shadow, or `sideEffectMode: "live_canary"` + `allowLiveWrites: true` + `shadowPercent: 0` for canary).
- **Bounded `ShadowQueue` & hard candidate timeout:** Enforces both item (`maxShadowQueueSize: 1,000`) and byte (`maxShadowQueueBytes: 8 MiB`, shared with in-flight `activeShadowCaptureBytes`) caps, concurrency cap (`maxInFlightShadow: 64`), stale-item shedding (`maxQueueWaitMs: 500` ms), `drop_newest` default (optional `drop_oldest`), zero retries, and explicit `AbortController` + timer + `destroy()` teardown on `candidateTimeoutMs` (default `250` ms) with idempotent `finalize()`.
- **Bounded response capture & pre-egress redaction:** Shadow request teeing caps at `maxShadowRequestBytes` (`64 KiB`); candidate shadow responses abort immediately beyond `maxCandidateResponseBytes` (`64 KiB`). Compressed (`content-encoding` other than `identity`), non-JSON, truncated, or unparseable bodies fail closed without buffering raw text. `sanitizeRoutePattern`, `sanitizeHeaders`, and `redactJsonValue` (`MAX_BODY_PREVIEW_BYTES = 65,536`) run *before* any event enters `BoundedTraceSink`. When a baseline-routed shadow event is emitted under `sideEffectMode: "live_canary"`, it is recorded as `"isolated"` to preserve the contract invariant.
- **`BoundedTraceSink` (`2 MiB` dynamic batch split + HMAC):** Buffers redacted trace events under `maxSinkQueueSize` (`500`) and `maxSinkQueueBytes` (`8 MiB`) with `drop_newest`. When `ingestUrl` is configured (`https:` required for non-loopback hosts), flushes dynamically split batches to fit `MAX_INGEST_PAYLOAD_BYTES` (`2 MiB`) minus `512`-byte reserve to `POST /v1/ingest/correlation`, signed over exact UTF-8 payload bytes via `computeHmacSignature`, ignoring proxy env vars, never redirecting, with `sinkFlushTimeoutMs` (`2,000` ms) and zero automatic retries.
- **HTTP/0.9, smuggling & SSRF guards:** Rejects HTTP/0.9 and non-`1.0`/`1.1` versions (via Node parser `clientError` returning safe `400` and `validateInboundRequest`), non-origin-form targets (absolute-form, authority-form, `*`, `//`, `\`), control characters, duplicate `Host`, conflicting `Content-Length`, and ambiguous `Transfer-Encoding` + `Content-Length` directly on `req.rawHeaders`. Strips static and dynamic RFC 9110 hop-by-hop headers, unconditionally strips inbound `X-DriftGuard-*` headers (injecting `x-driftguard-trace-key: dg-<uuid>`), and strips `Forwarded`/`X-Forwarded-*` unless `trustProxy: true`. `validateUpstreamUrl` unconditionally blocks cloud-metadata hosts (including trailing DNS dots, zone IDs, IPv4-mapped IPv6, and expanded `fd00:ec2::254`) and link-local ranges (`169.254.0.0/16`, `fe80::/10`).
- **Graceful shutdown:** `SIGTERM`/`SIGINT` sets `shuttingDown = true`, immediately aborts all queued and in-flight shadow work (`shadowQueue.abortAll()`), drains active baseline/admin sockets up to `shutdownTimeoutMs` (`5,000` ms), destroys upstream agents, and closes `BoundedTraceSink`.

## Write-Path Isolation & Row Fingerprint Boundary

Implemented in [`packages/proxy/src/write-guard.ts`](../packages/proxy/src/write-guard.ts), [`packages/emitter/`](../packages/emitter/src/index.ts) (`@driftguard/emitter`), and the opt-in SQL hook [`db/hooks/row_fingerprint_emitter.sql`](../db/hooks/row_fingerprint_emitter.sql) (see [ADR-0005](adr/0005-write-path-isolation-and-row-fingerprint-emitter.md)):

- **Proxy write guard & idempotency deduplication:** Non-idempotent requests (`POST`, `PUT`, `PATCH`, `DELETE`) only shadow when `allowNonIdempotentShadow: true`, `sideEffectMode` is non-live (`isolated`, `dry_run`, or `mocked` — combining `allowNonIdempotentShadow: true` with `live_canary` fails at startup), and `extractIdempotencyKey(req.rawHeaders)` finds a single valid `Idempotency-Key` / `X-Idempotency-Key` without conflicts, control characters, or trimming. HTTP method-override headers (`X-HTTP-Method-Override`, `X-Method-Override`, `X-HTTP-Method`) unconditionally fail closed to `baseline_only`. `IdempotencyGuard` stores only ephemeral per-instance HMAC-SHA256 (`randomBytes(32)`) digests of `[migrationId, method, pathname, idempotencyKey]` in a bounded TTL `Map` (`idempotencyMaxEntries` default `10,000`, `idempotencyTtlMs` default `300,000` ms), fails closed as `idempotency_cache_full` rather than evicting unexpired keys, and releases reservations strictly before candidate transmission begins.
- **Candidate-only isolation headers:** Admitted non-idempotent shadow writes inject `x-driftguard-side-effect-mode`, `x-driftguard-dry-run: true` (strictly when `dry_run`), and `x-driftguard-idempotency-key` on the candidate request only (baseline never receives these headers). Pre-existing client values for these headers are stripped unconditionally.
- **`@driftguard/emitter` (zero external runtime deps; depends only on `@driftguard/contracts`):**
  - `computeRowFingerprint`: requires a non-empty ASCII `includeColumns` allowlist, rejects `PROTOTYPE_POLLUTION_KEYS` and `isSensitiveJsonKey` matches, canonicalizes values into compact ASCII-sorted JSON (`maxBytes` default `65,536`, `maxDepth` default `16`), and returns `sha256:<64 hex>` (optional `hmacSecret >= 16` non-whitespace chars) with zero raw values.
  - `DbMutationCorrelator`: correlates out-of-order `baseline` and `candidate` events scoped by `[migrationId, traceKey, tableName, operation]` (`maxEntries: 10,000`, `ttlMs: 30,000`, `maxEventsPerKey: 16`), uses `sentinelKeys: Set<string>` for `O(1)` eviction of completed empty buckets before pending unmatched ones, and flags every unmatched/expired/evicted/overflow-duplicate event with `driftAgainstBaseline: true`.
  - `BoundedMutationEmitter`: allowlist-projects only metadata fields (dropping extra/raw keys), enforces `maxItems` (`1,000`) and `maxBytes` (`4 MiB`) including in-flight async `onMutation` promises with `drop_newest` semantics, and never throws or leaks unhandled rejections.
- **Opt-in PostgreSQL trigger hook (`db/hooks/row_fingerprint_emitter.sql`):** Runs as `SECURITY INVOKER` with pinned `search_path = pg_catalog, pg_temp`, zero dynamic SQL, zero `SQLERRM`, built-in `pg_catalog.sha256()` and `pg_catalog.trim_scale()`, and an iterative `COLLATE "C"` JSONB canonicalizer. Applications set transaction-scoped GUCs (`driftguard.trace_key`, `driftguard.runtime_side`) via `SET LOCAL` or `set_config(..., ..., true)`. Missing/blank GUCs trigger a silent no-op before the `EXCEPTION` block (zero XID burn for non-DriftGuard writes). Emits compact metadata-only `pg_notify` payloads (`< 8,000` bytes). Because PostgreSQL emits an unkeyed SHA-256 digest and GUCs are application-settable, allowlists MUST exclude PII/low-entropy columns and the future Phase 3.1 `LISTEN/NOTIFY` collector MUST bind `runtimeSide` to the authenticated database connection source.
