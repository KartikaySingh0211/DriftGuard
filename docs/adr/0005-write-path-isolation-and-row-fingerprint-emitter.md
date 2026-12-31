# ADR-0005: Write-Path Isolation and Row Fingerprint Emitter

- **Date:** 2027-01-01
- **Status:** Accepted
- **Owner:** Repository Maintainer

## Context & Problem
DriftGuard Phase 2, Sub-Phase 2.2 hardens the data-plane write path across [`@driftguard/proxy`](../../packages/proxy/src/index.ts), [`@driftguard/emitter`](../../packages/emitter/src/index.ts), [`@driftguard/contracts`](../../packages/contracts/src/index.ts), and the opt-in PostgreSQL trigger hook [`db/hooks/row_fingerprint_emitter.sql`](../../db/hooks/row_fingerprint_emitter.sql).

Phase 2.1 left non-idempotent requests (`POST`, `PUT`, `PATCH`, `DELETE`) baseline-only by default because safe isolated write verification was not yet built. Sub-Phase 2.2 must solve four coupled problems without violating zero-downtime or privacy invariants:

- **Duplicate side effects on shadow writes:** Allowing non-idempotent requests to shadow to a candidate runtime risks double orders, duplicate charges, or corrupted shared state if retries or client replays hit the candidate, or if the candidate lacks explicit isolation metadata and idempotency keys.
- **Method-override and header-spoofing bypasses:** Clients can disguise destructive mutations as `GET`/`HEAD`/`OPTIONS` using `X-HTTP-Method-Override`, `X-Method-Override`, or `X-HTTP-Method`, or send duplicate/conflicting `Idempotency-Key` / `X-Idempotency-Key` headers (or whitespace/control-char-smuggled values) that folded `req.headers` objects silently normalize or concatenate.
- **Privacy-safe deterministic row fingerprinting with cross-runtime parity:** Verifying database writes without persisting raw business rows, PII, or secrets requires a compact canonical JSON digest (`^sha256:[0-9a-f]{64}$`) computed strictly over allowlisted non-sensitive columns that produces identical byte output between JavaScript (`@driftguard/emitter`) and PostgreSQL 13+ PL/pgSQL (`db/hooks/row_fingerprint_emitter.sql`).
- **Out-of-order `db_mutation_events` correlation:** Database mutation events from baseline and candidate runtimes can arrive in either order, duplicate within TTL, or fail to find a matching peer. The correlator must scope strictly by `(migration_id, trace_key, table_name, operation)`, bound memory, and never silently drop unmatched or extra rows.

## Options Considered

### 1. Write-Path Verification & Mutation Capture Strategy
1. **Option A — Unrestricted Dual-Write Shadowing**
   - *Pros:* Simple proxy forwarding logic; exercises real candidate write code paths against live traffic without requiring isolation headers or idempotency stores.
   - *Cons / Why rejected:* Directly causes duplicate side effects, double orders/charges, and silent data corruption whenever baseline and candidate share state or downstream dependencies. Violates DriftGuard's non-negotiable zero-downtime safety invariant that non-idempotent writes must default to isolated, gated, or dry-run handling.
2. **Option B — CDC-Based Verification Only (e.g., Debezium / Logical Replication)**
   - *Pros:* Non-intrusive to application write paths; captures committed database mutations asynchronously from the WAL regardless of ORM or query layer, including indirect triggers and batch jobs.
   - *Cons / Why rejected:* Introduces a heavy operational footprint (Kafka/Connect clusters, replication slots, WAL retention monitoring, schema registry overhead) and complex out-of-band correlation to link low-level database transactions back to originating HTTP `trace_key` values. Overkill for DriftGuard's self-hostable Phase 2 baseline; remains viable as an optional future adapter implementing the same `RawMutationRecord` / `db_mutation_events` contract.
3. **Option C — Read-Only / Mocked / Isolated Write Guards + Opt-In `row_fingerprint` Trigger Hooks (Chosen)**
   - *Pros:* Enforces strict fail-closed write isolation directly at the proxy boundary (`allowNonIdempotentShadow: true` + non-live `sideEffectMode` of `isolated`/`dry_run`/`mocked` + valid single `Idempotency-Key` + bounded HMAC-SHA256 TTL deduplication), strips spoofable headers and injects candidate-only isolation headers, and provides a lightweight zero-dependency `@driftguard/emitter` library paired with an opt-in PostgreSQL 13+ trigger hook that emits metadata-only `pg_notify` payloads (`< 8000` bytes) with zero raw column values. Keeps local, CI, and self-hosted deployments self-contained without Kafka or replication-slot infrastructure.
   - *Cons:* Requires candidate runtimes to honor `x-driftguard-side-effect-mode` / `x-driftguard-dry-run` / `x-driftguard-idempotency-key` headers, and requires application DB transactions to set transaction-local GUCs (`driftguard.trace_key`, `driftguard.runtime_side`) when enabling the opt-in SQL hook.

### 2. Key Sub-Decisions & Rejected Alternatives
1. **Idempotency Header Parsing & Cache Storage**
   - *Rejected — Folded `req.headers` lookup, raw key caching, or LRU eviction of unexpired keys:* Folded headers hide duplicate `Idempotency-Key` headers; storing raw keys/paths retains potentially sensitive client strings in heap memory; LRU eviction of unexpired reservations silently weakens duplicate-write protection under saturation.
   - *Chosen — Raw `req.rawHeaders` parsing + ephemeral HMAC-SHA256 TTL `Map` with fail-closed `cache_full`:* `extractIdempotencyKey` inspects raw header pairs without trimming, rejects multiple or conflicting `Idempotency-Key`/`X-Idempotency-Key` headers (`conflicting_idempotency_key`), rejects control characters or values failing `IDEMPOTENCY_KEY_PATTERN` (`invalid_idempotency_key`), and hashes `[migrationId, method, pathname, idempotencyKey]` using an ephemeral per-instance `randomBytes(32)` HMAC-SHA256 key (`pathname` is the unredacted `inbound.targetUrl.pathname` so distinct resource paths do not collide onto a redacted route pattern, while neither raw keys nor paths are ever retained in memory). Expired entries sit at the head of the `Map` under a monotonic clock for amortized `O(1)` eviction; unexpired entries are never evicted, failing closed as `idempotency_cache_full`.
2. **Reservation Release Timing on Candidate Failures**
   - *Rejected — Releasing idempotency reservations on timeout, TCP reset, or 5xx responses:* A candidate may have already committed or started side effects before resetting the socket or timing out; releasing the key would permit a duplicate retry.
   - *Chosen — Conservative pre-transmit-only release:* `releaseReservationOnce()` releases a reservation *only* if the shadow request is dropped, aborted, or rejected strictly before `executeCandidateShadow` begins transmission. Once transmission initiates, `markShadowTransmitted()` locks the reservation until TTL expiry even on timeout or socket reset, and `driftguard_proxy_shadow_isolated_writes_total` increments.
3. **HTTP Method-Override Handling**
   - *Rejected — Treating method-override requests as non-idempotent writes eligible for `allowNonIdempotentShadow`:* Allows a client sending `GET` + `X-HTTP-Method-Override: DELETE` to bypass method-keyed deduplication or confuse upstream routing.
   - *Chosen — Unconditional fail-closed blocking:* `hasMethodOverrideHeader` inspects `req.rawHeaders` for `x-http-method-override`, `x-method-override`, and `x-http-method` (failing closed on malformed `rawHeaders`) and routes matching requests strictly to `baseline_only` even when `allowNonIdempotentShadow: true`. The skip counter `method_override` is strictly mutually exclusive with `non_idempotent`.
4. **PostgreSQL Trigger Hook Implementation**
   - *Rejected — Recursive PL/pgSQL functions, dynamic `EXECUTE` SQL, `SECURITY DEFINER`, `SQLERRM` logging, or raw `jsonb::text` hashing:* Recursion risks stack overflow on nested JSON; dynamic SQL introduces injection surface; `SECURITY DEFINER` widens privilege blast radius; logging `SQLERRM` can leak row data into DB logs; raw `jsonb::text` includes formatting whitespace and decimal scale quirks (`200.00` vs `200`) that break cross-runtime parity with JavaScript.
   - *Chosen — Self-contained iterative PL/pgSQL canonicalizer (`db/hooks/row_fingerprint_emitter.sql`):* Runs as `SECURITY INVOKER` with pinned `SET search_path = pg_catalog, pg_temp`, zero dynamic SQL, zero `SQLERRM`, built-in `pg_catalog.sha256()`, `pg_catalog.trim_scale()`, and `COLLATE "C"` ordering matching JS UTF-16 code-unit sorting for ASCII identifiers. A fast-path no-op check runs *before* the `EXCEPTION` block so non-DriftGuard writes incur zero subtransaction XID burn. Enforces pre-loop and pre-concat bounds (`65,536` canonical bytes, `16` nesting depth, `10,000` iterative steps, `5,000` max array elements, `10,000` max stack length, `< 8,000`-byte `pg_notify` payload).
5. **Completed Bucket Eviction in `DbMutationCorrelator`**
   - *Rejected — Deleting paired buckets immediately on match or scanning the full `Map` during eviction:* Immediate deletion loses the ability to detect a duplicate/extra row arriving strictly after a 1-to-1 pair completed within TTL; full `Map` scans degrade eviction from `O(1)` to `O(n)`.
   - *Chosen — `O(1)` sentinel retention via `sentinelKeys: Set<string>`:* Paired empty buckets stay until TTL so late extra rows on the same `(migrationId, traceKey, tableName, operation)` trigger immediate drift flags (`overflowDuplicates`, `driftAgainstBaseline: true`). When capacity reaches `maxEntries`, `evictOldestSentinel()` evicts completed empty sentinels in `O(1)` before evicting pending unmatched buckets (which always emit with `driftAgainstBaseline: true`).
6. **Allowlist-Only Column Selection & Digest Keying**
   - *Rejected — Whole-row hashing or optional denylist-only filtering:* Whole-row hashing silently captures newly added PII/secret columns in future schema migrations and leaks row entropy if hashed without a key.
   - *Chosen — Mandatory non-empty `includeColumns` allowlist + sensitive-key check + unkeyed SHA-256 warning:* `computeRowFingerprint` requires explicit ASCII column names (`^[A-Za-z_][A-Za-z0-9_]{0,62}$`), blocks prototype-pollution names and `isSensitiveJsonKey` matches, rejects non-finite numbers and non-plain objects, and supports optional `hmacSecret` (`>= 16` non-whitespace chars). Because PostgreSQL GUCs must never carry HMAC secrets (visible in logs/diagnostics/`pg_stat_activity`), `db/hooks/row_fingerprint_emitter.sql` emits unkeyed SHA-256 and carries explicit warnings against allowlisting low-entropy or PII columns.
7. **Shared Contract Validation Helpers**
   - *Rejected — Duplicating ISO timestamp calendar validation and mutation field checks across `correlator.ts`, `emitter.ts`, and `validator.ts`:* Risks silent contract drift between ingestion, correlation, and emission.
   - *Chosen — Export `isValidIsoTimestamp` from `@driftguard/contracts` and centralize `validateMutationBase` in `packages/emitter/src/validation.ts`:* Eliminates duplicated validation logic and enum `as` casts while reusing `@driftguard/contracts` regexes and enums directly.

## Decision & Trade-Offs
We adopt **Option C — proxy write-path isolation guards (`WriteGuard` / `IdempotencyGuard`), zero-dependency `@driftguard/emitter` (`computeRowFingerprint`, `DbMutationCorrelator`, `BoundedMutationEmitter`), and the opt-in `db/hooks/row_fingerprint_emitter.sql` PostgreSQL 13+ trigger hook**.

Artifacts implementing this decision:
- [`packages/proxy/src/write-guard.ts`](../../packages/proxy/src/write-guard.ts) and integration in [`packages/proxy/src/proxy.ts`](../../packages/proxy/src/proxy.ts), [`config.ts`](../../packages/proxy/src/config.ts), [`metrics.ts`](../../packages/proxy/src/metrics.ts), [`types.ts`](../../packages/proxy/src/types.ts)
- [`packages/emitter/`](../../packages/emitter/) (`fingerprint.ts`, `correlator.ts`, `emitter.ts`, `validation.ts`, `types.ts`, `index.ts`)
- [`db/hooks/row_fingerprint_emitter.sql`](../../db/hooks/row_fingerprint_emitter.sql)
- Exported `isValidIsoTimestamp` in [`packages/contracts/src/index.ts`](../../packages/contracts/src/index.ts)
- Test suites in [`packages/proxy/test/write-guard.test.mjs`](../../packages/proxy/test/write-guard.test.mjs) and [`packages/emitter/test/`](../../packages/emitter/test/) (`correlator-emitter.test.mjs`, `fingerprint.test.mjs`, `pg-trigger-hook.test.mjs`)

**Accepted trade-offs:**
- **Single-instance idempotency cache:** `IdempotencyGuard` resides in process memory; it prevents duplicates within a single proxy instance but does not deduplicate across horizontally scaled proxy replicas without a shared idempotency store or upstream idempotency enforcement.
- **Unkeyed SHA-256 on PostgreSQL triggers:** Because HMAC secrets are intentionally excluded from GUCs, `db/hooks/row_fingerprint_emitter.sql` emits unkeyed `sha256:...` digests vulnerable to offline dictionary/rainbow-table reversal if applied to low-entropy or PII columns. Operators MUST strictly exclude PII, secrets, and low-entropy sensitive fields from `TG_ARGV`.
- **Untrusted GUC provenance for `runtimeSide`:** Session/transaction GUCs can be set by application code; the future `LISTEN/NOTIFY` collector MUST bind `runtimeSide` to the authenticated database connection source (baseline DB vs. candidate DB) rather than trusting `driftguard.runtime_side` alone.
- **Benign-named PII column reliance on allowlist review:** `isSensitiveJsonKey` catches standard credential/PII names, but cannot automatically recognize every benign-named personal column (such as `first_name`, `address`, or `zip_code`). Operators must review every `includeColumns` and `TG_ARGV` list.
- **JS vs. PostgreSQL canonicalization edge cases:** Extreme float exponents (e.g., `1e-7`) serialize as fixed decimals via `trim_scale()` in PostgreSQL versus exponential notation in JS `String(num)`, and `timestamptz`/`date` values serialize with `+00:00` via PostgreSQL `to_jsonb()` versus `Z` in JS `toISOString()`. Exact byte parity targets integers, standard-scale decimals, booleans, nulls, and plain strings.
- **Transient `v_stack_text` memory inside `EXCEPTION` safety boundary:** During iterative PL/pgSQL JSONB traversal, `v_stack_text` holds literal tokens transiently inside the bounded `EXCEPTION` block (capped by `v_steps <= 10000`, stack length `<= 10000`, and `65,536` canonical bytes) and is discarded on trigger return or error.
- **Startup prohibition of combined modes:** `allowNonIdempotentShadow: true` cannot be combined with `sideEffectMode: "live_canary"`; attempting both fails closed at startup with `ProxyConfigError`.

**Explicitly out of scope:**
- Non-standard query-parameter HTTP method overrides (e.g., `?_method=DELETE`).
- Distributed/shared idempotency stores (e.g., Redis) across multiple proxy replicas.
- Automatic CDC/logical-replication adapters (Debezium/WAL).
- Live `LISTEN/NOTIFY` collector service and NestJS `POST /v1/ingest/correlation` ingestion server (scheduled for Phase 3.1).

## Rollback / Mitigation
- **Instant proxy write-guard disable (config + restart):** Set `allowNonIdempotentShadow: false` (default) to immediately return all non-idempotent shadow requests to `baseline_only` without altering read shadowing or baseline traffic. For zero-restart halt of all candidate traffic, issue `PUT /policy` with `{"shadowPercent": 0, "canaryPercent": 0}`.
- **Disable opt-in PostgreSQL trigger hook without data impact:** Omit or unset `driftguard.trace_key` / `driftguard.runtime_side` GUCs for an immediate zero-XID-burn silent no-op, or run `DROP TRIGGER <trigger_name> ON <schema>.<table>;` on target tables (and optionally `DROP FUNCTION driftguard_emit_row_fingerprint();`). Business tables and migration history tables remain untouched.
- **Code rollback:** Revert the Sub-Phase 2.2 squash commit on a `fix/` branch via `git revert <commit>`, re-run `npm run build`, `npm run typecheck`, and `npm test`, and verify `@driftguard/contracts`, `@driftguard/diff`, and `@driftguard/proxy` remain green.
