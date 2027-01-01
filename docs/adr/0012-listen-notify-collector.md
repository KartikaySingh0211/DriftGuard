# ADR-0012: Live PostgreSQL `LISTEN/NOTIFY` Collector Daemon (`@driftguard/collector`)

- **Date:** 2027-01-01
- **Status:** Accepted
- **Owner:** Repository Maintainer

## Context & Problem

In Phase 2.2 ([ADR-0005](0005-write-path-isolation-and-row-fingerprint-emitter.md)), DriftGuard added the opt-in PostgreSQL 13+ trigger hook [`db/hooks/row_fingerprint_emitter.sql`](../../db/hooks/row_fingerprint_emitter.sql) that emits compact metadata-only `pg_notify` payloads (`< 8,000` UTF-8 bytes) alongside `@driftguard/emitter` (`DbMutationCorrelator`). However, no runtime daemon existed to:

1. Maintain dedicated, authenticated PostgreSQL `LISTEN` connections for baseline and (optional) candidate databases.
2. Bind `runtimeSide` to the authenticated connection source rather than trusting the transaction-scoped `driftguard.runtime_side` GUC alone.
3. Correlate out-of-band mutation notifications, flush expired buckets, and forward them reliably over HMAC-SHA256-signed HTTP batches to `POST /v1/ingest/correlation`.
4. Persist out-of-band database mutations idempotently **without** creating synthetic placeholder `traffic_traces` rows or doubling mutation rows on batch retries.

Constraints:
- Preserve non-blocking, bounded memory usage so notification bursts or control-plane slowdowns cannot OOM the collector or block host application writes.
- Zero leakage of raw notification payloads, `traceKey`, database URLs, credentials, HMAC secrets, or raw PostgreSQL error messages in logs or errors.
- Keep `POST /v1/ingest/correlation` 100% backward-compatible with existing `@driftguard/proxy` and `@driftguard/control-plane` `traces` payloads.
- Do not add heavy external infrastructure (Kafka, Debezium, ZooKeeper/KRaft) to the self-hosted v1 footprint.

## Options Considered

### Ingestion Transport for Live Database Mutations
1. **Option A — WAL Logical-Decoding CDC (e.g., Debezium)**
   - *Pros:* Durable replay across collector restarts and disconnects; captures committed row changes independent of triggers.
   - *Cons / Why rejected:* Requires `wal_level = logical`, replication slot lifecycle monitoring (disk-full risk on stalled consumers), and separate JVM/connect infrastructure disproportionate to DriftGuard's self-hosted v1 footprint.
2. **Option B — Application-Level HTTP Emission Only**
   - *Pros:* No database listener connections or trigger hooks needed.
   - *Cons / Why rejected:* Misses mutations executed by raw SQL, migrations, ORMs bypassing middleware, or background jobs; requires embedding HTTP batching/signing logic in every baseline and candidate runtime language (Python, Rust, Go, etc.).
3. **Option C — Dedicated PostgreSQL `LISTEN/NOTIFY` Push Collector (`@driftguard/collector`) (Chosen)**
   - *Pros:* Lightweight single-process Node.js daemon reusing existing `@driftguard/contracts` and `@driftguard/emitter` modules plus `pg` (`^8.13.0`); consumes the existing opt-in `row_fingerprint_emitter.sql` trigger hook directly; zero replication-slot disk pressure.
   - *Cons:* PostgreSQL `LISTEN/NOTIFY` is **non-durable** — notifications emitted while a listener is disconnected are lost (see non-durable gap semantics below).

### Persisting Out-of-Band Mutation Events
1. **Option A — Synthetic Placeholder `traces` Rows**
   - *Pros:* Reuses the original `traces`-only ingestion envelope without changing `POST /v1/ingest/correlation`.
   - *Cons / Why rejected:* Clobbers or fabricates `traffic_traces` HTTP status, body, and `parity_status` when an orphan mutation arrives before its HTTP trace; silently drops mutations when the real trace later deduplicates on `(migration_id, trace_key)`; and doubles `db_mutation_events` rows on collector retries inside the `±300s` HMAC window.
2. **Option B — Dedicated `orphanMutations` Envelope Field + `0002_mutation_event_idempotency.sql` Partial Unique Index (Chosen)**
   - *Pros:* Leaves `traffic_traces` HTTP fields untouched while allowing both in-order (`trace_id` linked on insert) and out-of-order (`trace_id = NULL`, backfilled later by trace arrival) persistence; deduplicates collector retries and reconnect replays cleanly via `event_key` partial unique index without affecting inline `trace.dbMutations`; upgrades `drift_against_baseline` and `traffic_traces.drift_detected` monotonically (`false -> true`, never `true -> false`).
   - *Cons:* Additive schema migration (`ALTER TABLE` + `CREATE UNIQUE INDEX` on `db_mutation_events`).

### Handling `payload.runtimeSide` Provenance
1. **Option A — Trust `driftguard.runtime_side` GUC in `pg_notify` Payload Alone**
   - *Pros:* Single connection or shared DB possible.
   - *Cons / Why rejected:* A compromised or misconfigured session/transaction GUC on the baseline database could forge `candidate` events and fabricate or hide drift.
2. **Option B — Silently Coerce `payload.runtimeSide` to the Connection Side**
   - *Pros:* Never drops notifications due to GUC misconfiguration.
   - *Cons / Why rejected:* Masks real misconfiguration or spoofing attempts and risks corrupting drift correlation with mislabeled rows.
3. **Option C — Authenticated Connection-Source Binding; Reject & Drop Spoofed `payload.runtimeSide` (Chosen)**
   - *Pros:* Enforces fail-closed provenance: any notification whose `payload.runtimeSide` disagrees with the authenticated connection source (`baseline` vs. `candidate`) is rejected, dropped, counted in `runtimeSideSpoofRejected`, and logged as `notify_payload_rejected` (`reasonCode: "RUNTIME_SIDE_MISMATCH"`).
   - *Cons:* Misconfigured `driftguard.runtime_side` GUCs drop events until fixed (surfaced immediately by `runtimeSideSpoofRejected` metrics and warnings).

## Decision & Trade-Offs

- **New workspace package [`packages/collector/`](../../packages/collector/) (`@driftguard/collector`, CLI `driftguard-collector`):**
  - Depends on `@driftguard/contracts`, `@driftguard/emitter`, and `pg` (`^8.13.0`).
  - **Contract & schema extensions:**
    - Extended `POST /v1/ingest/correlation` ([`packages/contracts/schemas/ingest-correlation.schema.json`](../../packages/contracts/schemas/ingest-correlation.schema.json), `validator.ts`, `types.ts`) with optional `orphanMutations` (`0..500` items; closed 9-key schema including `eventKey`, `traceKey`, `runtimeSide`, `tableName`, `operation`, `rowFingerprint`, and optional `lagMs`, `driftAgainstBaseline`, `occurredAt`). `traces` is optional when `orphanMutations` is non-empty, and `traces.length + orphanMutations.length >= 1` is required.
    - Added [`db/migrations/0002_mutation_event_idempotency.sql`](../../db/migrations/0002_mutation_event_idempotency.sql) adding nullable `event_key TEXT CHECK (event_key IS NULL OR event_key ~ '^sha256:[0-9a-f]{64}$')` and partial unique index `uq_db_mutation_events_migration_event_key ON db_mutation_events (migration_id, event_key) WHERE event_key IS NOT NULL`.
    - Updated `@driftguard/control-plane` (`correlation.repository.ts`, `control-plane.controller.ts`) to isolate each orphan mutation inside a static `SAVEPOINT sp_orphan_${i}`, run `ON CONFLICT (migration_id, event_key) WHERE event_key IS NOT NULL DO UPDATE SET drift_against_baseline = true WHERE ...`, monotonically update `traffic_traces.drift_detected = true` using the persisted row's `trace_id`, and emit optional `deduplicatedMutations`, `rejectedMutations`, and `mutationErrors` in the `202` response when orphan mutations are present or fail.
  - **Connection security & isolation:**
    - Enforces TLS (`ssl: { rejectUnauthorized: true }`) and rejects downgrade `sslmode` values (`disable`, `allow`, `prefer`, `no-verify`) for non-loopback PostgreSQL connections (`sslmode=no-verify` is also rejected on loopback). Passes explicit parsed `pg.ClientConfig` fields (never forwarding raw URLs into errors or logs) with `application_name: "driftguard-collector"`.
    - Rejects `candidateDatabaseUrl` resolving to the same normalized `(host, port, database)` as `baselineDatabaseUrl` (canonicalizing all loopback aliases `localhost`, `127.*`, `::1` to `__loopback__`). Programmatic-only `allowSameDatabaseForTests: true` exists for tests and is not exposed via env vars.
    - Validates `channels` against `^[a-z_][a-z0-9_]{0,62}$` (max `16`, default `["driftguard_mutations"]`, deduplicated, prototype-pollution-checked) and issues defensively quoted `LISTEN "${channel}"` / `UNLISTEN "${channel}"`.
    - Enforces SSRF protection on `ingestUrl` (blocks metadata hosts/IPs, link-local, unspecified, IPv4-mapped IPv6, userinfo, query, fragment; requires `https:` for non-loopback hosts).
  - **Strict payload parsing & deterministic `eventKey`:**
    - Rejects unlisted channels before parsing, enforces `< 8,000` UTF-8 bytes, rejects NUL bytes and lone UTF-16 surrogates, blocks prototype-pollution keys via `Object.getOwnPropertyNames`, requires the exact closed 7-key trigger payload (stripping `columnCount`), validates `runtimeSide === connectionSide`, and computes `eventKey = "sha256:" + sha256(JSON.stringify([migrationId.toLowerCase(), traceKey, runtimeSide, tableName, operation, rowFingerprint, occurredAt]))`.
  - **Correlation, periodic expiry & bounded HMAC batch sink:**
    - Runs `DbMutationCorrelator` with a periodic `correlator.flushExpired()` sweep (`max(100, min(floor(correlatorTtlMs / 2), 5000))` ms) so unmatched mutations are never stranded waiting for new traffic.
    - `CollectorIngestSink` enforces bounded FIFO backpressure (`maxQueuedEvents`, `maxQueuedBytes`, `maxInFlightBatches`, `drop_newest`), dynamically splits batches strictly under `1,900,000` UTF-8 bytes (`<= 500` items), uses direct `node:http` / `node:https` (`agent: false`, zero redirects, `Connection: close`, `<= 16 KiB` response discard), recomputes `X-DriftGuard-Timestamp` and `computeHmacSignature` on **every** attempt including retries, and retries only `429`, `5xx`, and network/timeout errors (never `3xx`, `400`, `401`, `403`, `413`, `415`, or `422`).
  - **Single-flight reconnect, non-durable gap warning & graceful shutdown:**
    - Attaches `notification`, `error`, and `end` listeners strictly before `client.connect()`; tracks `connectionEpoch` and `pendingReconnectReason` / `pendingReconnectPgCode` to prevent duplicate or dropped reconnects during in-flight connects; runs periodic `SELECT 1` keepalives; logs `pg_reconnecting` with `nonDurableGapPossible: true` on every reconnect.
    - Deterministic `stop()` stops timers/reconnects, issues best-effort `UNLISTEN`, ends PostgreSQL clients, calls `correlator.flushAll()`, and drains `CollectorIngestSink` within `shutdownTimeoutMs`.
  - **Allowlisted counter-only logger (`CollectorLogger`):** Emits NDJSON with validated event names, reason codes, 5-char SQLSTATEs, and numeric counters only — never raw payloads, `traceKey`, DB URLs, credentials, HMAC secrets, or raw PG error messages.

### Accepted Trade-Offs
- **Non-durable `LISTEN/NOTIFY` gap semantics:** Events emitted while a collector PostgreSQL session is disconnected or reconnecting can be missed permanently. Every reconnect emits `event: "pg_reconnecting"` with `nonDurableGapPossible: true` and increments `reconnectCount` so operators can treat the affected window as potentially incomplete.
- **Same-millisecond identical-row `eventKey` collision:** Because [`db/hooks/row_fingerprint_emitter.sql`](../../db/hooks/row_fingerprint_emitter.sql) truncates `occurredAt` to millisecond precision (`YYYY-MM-DD"T"HH24:MI:SS.MS"Z"`), two distinct writes on the same migration, trace key, side, table, operation, and identical row fingerprint within the same millisecond produce the same `eventKey` and deduplicate to a single persisted event.

### Explicitly Out of Scope
- Durable CDC / transactional outbox replay across collector disconnects or crashes.
- `DELETE` trigger test case in the live PostgreSQL 16 collector integration suite (`packages/collector/test/integration-pg.test.mjs`).
- Live dual-database (`baseline` + `candidate` separate PostgreSQL instances) integration test in the collector PG16 suite.
- Connect-time DNS-rebinding IP pinning on `ingestUrl` / PostgreSQL hostnames (mitigate via egress firewall rules).

## Rollback / Mitigation

1. **Stop the collector daemon independently:** Send `SIGTERM` (or `SIGINT`) to `driftguard-collector`. The proxy, control plane, and operator console continue operating normally; existing `traces` payloads remain 100% compatible without `orphanMutations`.
2. **Disable trigger notifications (optional):** Omit/unset `driftguard.trace_key` or `driftguard.runtime_side` for an immediate silent no-op in `driftguard_emit_row_fingerprint()`, or run `DROP TRIGGER <name> ON <schema>.<table>;`.
3. **Database migration rollback:**
   - In **production**, prefer leaving the nullable `event_key` column and partial unique index unused — it has zero effect on inline `trace.dbMutations` rows (`event_key IS NULL`).
   - In **development / disposable databases**, revert cleanly with:
     ```bash
     psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/migrations/0002_mutation_event_idempotency.down.sql
     ```
4. **Operational containment:** If `pg_reconnecting` fires with `nonDurableGapPossible: true`, inspect database connectivity and treat the disconnect window as potentially missing out-of-band mutation events before promoting a cutover gate. If `runtimeSideSpoofRejected` increments, inspect application `driftguard.runtime_side` GUC wiring immediately.
