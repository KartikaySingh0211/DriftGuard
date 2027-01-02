# DriftGuard API Contracts

> **Implementation status:** The schemas, redaction rules, payload validators, and HMAC-SHA256 verification helpers for `POST /v1/ingest/correlation` are implemented in [`@driftguard/contracts`](../packages/contracts/src/index.ts) and mirrored in [`db/migrations/0001_initial_schema.sql`](../db/migrations/0001_initial_schema.sql), [`db/migrations/0002_mutation_event_idempotency.sql`](../db/migrations/0002_mutation_event_idempotency.sql), and [`db/migrations/0003_gate_p99_breached_column.sql`](../db/migrations/0003_gate_p99_breached_column.sql). The deterministic semantic diff engine and `driftguard-replay` CLI are implemented in [`@driftguard/diff`](../packages/diff/src/index.ts). The non-blocking shadow proxy, write-path isolation / idempotency guard, and separate Admin API listener (`GET /healthz`, `GET /metrics`, `GET /policy`, `PUT /policy`) are implemented in [`@driftguard/proxy`](../packages/proxy/src/index.ts). The privacy-safe row fingerprint computer, order-independent multiset mutation correlator, and bounded emitter are implemented in [`@driftguard/emitter`](../packages/emitter/src/index.ts) alongside the opt-in PostgreSQL trigger hook [`db/hooks/row_fingerprint_emitter.sql`](../db/hooks/row_fingerprint_emitter.sql). The NestJS control-plane ingestion server (`POST /v1/ingest/correlation`, supporting optional `orphanMutations`), read/health endpoints (`GET /v1/healthz`, `GET /v1/migrations`, `GET /v1/migrations/:id`, `GET /v1/migrations/:id/traces`, `GET /v1/migrations/:id/traces/:traceKey/mutations`, `GET /v1/migrations/:id/drift-summary`), and policy, sliding-window gate FSM, rollback, and override endpoints (`GET/POST /v1/migrations/:id/policies`, `GET /v1/migrations/:id/gates`, `POST /v1/migrations/:id/gates/evaluate`, `POST /v1/migrations/:id/rollback`, `POST /v1/migrations/:id/gates/override`) are implemented in [`@driftguard/control-plane`](../apps/control-plane/src/index.ts) (see [ADR-0006](adr/0006-batched-ingestion-and-correlation-pipeline.md), [ADR-0007](adr/0007-sliding-window-gate-fsm-and-rollback-audit.md), and [ADR-0013](adr/0013-gate-p99-column-multiset-matching-and-reconnect-grace.md)). The Next.js 16 Operator Console & hardened same-origin BFF are implemented in [`@driftguard/console`](../apps/console/package.json) (see [ADR-0008](adr/0008-operator-console-bff-and-ui-architecture.md)), the end-to-end Python-to-Rust demo harness is implemented in [`scripts/demo-e2e.mjs`](../scripts/demo-e2e.mjs) (see [ADR-0009](adr/0009-e2e-migration-benchmark-and-demo-harness.md)), and the live PostgreSQL `LISTEN/NOTIFY` collector daemon (`@driftguard/collector`) is implemented in [`packages/collector/`](../packages/collector/src/index.ts) (see [ADR-0012](adr/0012-listen-notify-collector.md)).

Machine-readable JSON Schema (Draft 2020-12): [`packages/contracts/schemas/ingest-correlation.schema.json`](../packages/contracts/schemas/ingest-correlation.schema.json)

---

## Ingestion Endpoint

### `POST /v1/ingest/correlation`

Accepts a bounded batch of correlated, **already-redacted** baseline vs. candidate HTTP traces, optional inline database mutation fingerprint events, and/or optional out-of-band `orphanMutations` scoped to a single `migrationId`.

- **Idempotency:** Duplicate `(migration_id, trace_key)` entries are scoped by `UNIQUE (migration_id, trace_key)` and handled first-write-wins via `ON CONFLICT (migration_id, trace_key) DO NOTHING RETURNING id` in `@driftguard/control-plane`. Duplicates do not re-insert `dbMutations` (preventing replay doubling inside the `±300s` HMAC window), while both fresh and duplicate traces run orphan backfill (`UPDATE db_mutation_events SET trace_id = $1 ... WHERE trace_id IS NULL`) and monotonic drift reconciliation (`drift_detected = true`, never downgrading `true` to `false`). Out-of-band `orphanMutations` deduplicate via the partial unique index `uq_db_mutation_events_migration_event_key` on `(migration_id, event_key) WHERE event_key IS NOT NULL` ([`db/migrations/0002_mutation_event_idempotency.sql`](../db/migrations/0002_mutation_event_idempotency.sql)), never create or overwrite `traffic_traces` HTTP status/body/parity rows, and upgrade `drift_against_baseline` and linked `traffic_traces.drift_detected` monotonically (`false` → `true` only).
- **Partial batch failure isolation:** Each trace executes inside a static integer-indexed `SAVEPOINT sp_trace_${i}` and each orphan mutation executes inside `SAVEPOINT sp_orphan_${i}`. Non-fatal per-item errors roll back only that savepoint and are reported in `errors` (`{ index, traceKey?, errorCode }`) or `mutationErrors` (`{ index, eventKey?, errorCode }`), keeping valid sibling items committed. Transaction-fatal SQLSTATEs (`08*`, `40*`, `57P*`, `25P03`, `57014`) abort the batch transaction.
- **Server-side diff & re-redaction:** When either `baseline` or `candidate` is present, `@driftguard/control-plane` re-runs `@driftguard/diff` `compareResponses` in memory (when neither side is present, `parityStatus` defaults to `trace.parityStatus ?? "pending"`). Before persistence, it unconditionally re-redacts `routePattern`, `capturedHeaders` (`<= 4,096` bytes), `baseline.body` / `candidate.body` (`<= 65,536` bytes), and `diffSummary` (`<= 16,384` bytes), rejects NUL bytes and lone UTF-16 surrogates, and stores `redacted_field_count = min(MAX_INT4, max(trace.redactedFieldCount, serverRedactedCount))`.
- **Success status:** Returns HTTP `202 Accepted` with `IngestionBatchResponse`.
- **Security headers:** Every control-plane response sets `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `X-Frame-Options: DENY` (`x-powered-by` and `etag` disabled).
- **Deployment boundary:** Single-tenant self-hosted v1. **TLS 1.2+ is mandatory** in front of the control plane.

---

### Authentication

Service-to-service requests authenticate using HMAC-SHA256 headers (verified by `verifyHmacHeaders` in [`packages/contracts/src/validator.ts`](../packages/contracts/src/validator.ts)):

| Header | Format / Rule |
| :--- | :--- |
| `X-DriftGuard-Key-Id` | Required. Matches `^[A-Za-z0-9._:-]{1,128}$`. |
| `X-DriftGuard-Timestamp` | Required. Unix epoch **seconds**, no leading zeros (`^(?:0|[1-9]\d{0,11})$`), within **`±300` seconds** (`HMAC_MAX_SKEW_SECONDS = 300`) of server time. |
| `X-DriftGuard-Signature` | Required. Format `v1=<64 lowercase hex>` (`^v1=[0-9a-f]{64}$`). |

- **Canonical signing string:**
  ```text
  <timestamp>\n<keyId>\n<rawBody>
  ```
  Control characters (`[\x00-\x1F\x7F]`) are rejected in `timestamp` and `keyId`. Signatures are computed over the exact raw request body UTF-8 bytes and compared in constant time via `crypto.timingSafeEqual`.
- **Strict HMAC-over-Bearer precedence (`hasAnyDriftGuardHeader`):** `parseAuthMode` inspects raw duplicate-preserving headers case-insensitively. If **any** `x-driftguard-*` header is present — including typos, incomplete headers, duplicate headers, or non-auth custom headers such as `X-DriftGuard-Extra` — HMAC mode is selected exclusively with **zero fallback** to `Authorization: Bearer ...`. Duplicate/array header values are rejected as ambiguous (`401`).
- **Global query-string & cookie token rejection:** `AuthService.authenticate` rejects query-string token parameters (`token`, `accesstoken`, `access_token`, `auth`, `authorization`, `bearer`, `apikey`, `api_key`, `key`, `jwt`, `sig`, `signature`, `secret`, or invalid percent-encoding) and cookie-carried auth tokens (`token`, `access_token`, `accesstoken`, `bearer`, `authorization`, `auth`, `jwt`, `session`, `session_id`, `api_key`, `apikey`) globally with `401 UNAUTHORIZED`.
- **Bearer token verification:** Implemented in `@driftguard/control-plane` (`AuthService`). Bearer tokens are **never** stored in plaintext; `DRIFTGUARD_BEARER_TOKEN_HASHES_JSON` accepts only 64-character lowercase SHA-256 hex digests. Incoming tokens are hashed with SHA-256 and compared against **all** active 32-byte digests using `crypto.timingSafeEqual` (no early break). Single `Authorization: Bearer <token>` header required (no internal whitespace).
- **Principal action scopes (`PRINCIPAL_SCOPES`):** Every credential carries explicit `scopes` checked via `AuthService.assertScope` strictly before DB existence lookups (`403 FORBIDDEN` before `404 NOT_FOUND`):
  - Allowed scopes: `"ingest"`, `"read"`, `"gate_evaluate"`, `"policy_write"`, `"rollback"`, `"override"`.
  - **HMAC keys** default to `["ingest", "read"]` (`DEFAULT_HMAC_SCOPES`) and are **hard-restricted** to `["ingest", "read"]`; configuring any mutation scope on an HMAC key fails startup validation.
  - **Bearer tokens** default to `["read", "gate_evaluate", "policy_write", "rollback", "override"]` (`DEFAULT_BEARER_SCOPES`).
- **Per-migration authorization (`403` before `404`):** Every credential is bound to `migrationIds` (explicit UUID list or `["*"]`). `assertMigrationScope` runs strictly before any database existence lookup, returning `403 FORBIDDEN` for out-of-scope UUIDs without leaking whether a migration exists.
- **TLS 1.2+ requirement on `GET` HMAC reads:** Read endpoints (`GET /v1/migrations*`) verify HMAC signatures over `Buffer.alloc(0)` (`<timestamp>\n<keyId>\n`) without binding HTTP method, path, or query string. Deployments MUST terminate **TLS 1.2+** before the control plane (method/path/query-bound `v2=` signing or Bearer-only reads are deferred to a future ADR).

---

### Content-Type & Payload Limits

Validated by `validateContentTypeAndSize` and `validateIngestionBatch`:

| Constraint | Limit / Value | Failure Status |
| :--- | :--- | :--- |
| `Content-Type` | Single `application/json` header (optional parameters like `; charset=utf-8` allowed) | `415 UNSUPPORTED_MEDIA_TYPE` |
| `Content-Encoding` | Omitted or single `identity` header (compressed / duplicate encodings rejected) | `415 UNSUPPORTED_MEDIA_TYPE` |
| `Content-Length` / `Transfer-Encoding` | No conflicting `Content-Length` + `Transfer-Encoding`, no duplicate headers, `Transfer-Encoding` must be `chunked` or `identity` | `400 INVALID_PAYLOAD` |
| Raw request body size | `<= 2,097,152` bytes (`2 MiB`), enforced pre-read on `Content-Length` and while streaming chunked bodies (sets `Connection: close` + graceful TCP FIN half-close) | `413 PAYLOAD_TOO_LARGE` |
| `traces` array length | `0..200` entries (optional when `orphanMutations` is non-empty; requires `traces.length + orphanMutations.length >= 1`) | `400 INVALID_PAYLOAD` |
| `orphanMutations` array length | `0..500` entries (optional; `MAX_ORPHAN_MUTATIONS_PER_BATCH = 500`; requires `traces.length + orphanMutations.length >= 1`) | `400 INVALID_PAYLOAD` |
| `dbMutations` per trace | `0..100` entries | `400 INVALID_PAYLOAD` |
| `baseline.body` / `candidate.body` | `<= 65,536` bytes (`64 KiB`), estimated PG `jsonb::text` UTF-8 bytes | `400 INVALID_PAYLOAD` |
| `diffSummary` | `<= 16,384` bytes (`16 KiB`), estimated PG `jsonb::text` UTF-8 bytes | `400 INVALID_PAYLOAD` |
| `capturedHeaders` | `<= 4,096` bytes (`4 KiB`), estimated PG `jsonb::text` UTF-8 bytes | `400 INVALID_PAYLOAD` |
| Redaction nesting depth | `16` (`MAX_REDACTION_DEPTH`); safety scanner allows `20` | Truncated to `[REDACTED:DEPTH_LIMIT]` / rejected `400` |
| Redaction keys per object | `100` (`MAX_KEYS_PER_OBJECT`) | Truncated with `"[REDACTED:KEY_LIMIT]": true` |
| Redaction elements per array | `200` (`MAX_ELEMENTS_PER_ARRAY`) | Truncated with `"[REDACTED:ARRAY_LIMIT]"` |
| Structural safety scan cap | `100,000` visited nodes (`MAX_SAFETY_SCAN_NODES`) | `400 INVALID_PAYLOAD` |

> **PostgreSQL byte-length parity:** PostgreSQL's `jsonb::text` formats structural `:` as `: ` and `,` as `, ` outside string literals. `estimatePgJsonbByteLength()` counts those extra spaces so payloads accepted by the validator also pass PostgreSQL `octet_length(col::text)` `CHECK` constraints.

---

### Schema & Hard Safety Invariants

All objects (`envelope`, `trace`, `baseline`/`candidate`, `dbMutation`, `orphanMutation`) enforce `additionalProperties: false` and recursively reject own `__proto__`, `constructor`, and `prototype` keys (enumerable and non-enumerable via `Object.getOwnPropertyNames`).

Key field rules and invariants:

- **`migrationId`**: UUID (`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`, case-insensitive).
- **`batchId`**: `^[A-Za-z0-9._:-]{1,128}$`.
- **`traceKey`**: `^[A-Za-z0-9._:-]{16,128}$` (supports W3C `traceparent` strings).
- **`routePattern`**: `1..256` characters; **must not** be whitespace-only, contain `?` or `#`, or contain ASCII control characters (`[\x00-\x1F\x7F]`).
- **`httpMethod`**: `GET`, `HEAD`, `OPTIONS`, `POST`, `PUT`, `PATCH`, `DELETE`.
- **`mode`**: `shadow` or `canary`.
- **`sideEffectMode`**: `isolated`, `dry_run`, `mocked`, or `live_canary`.
- **No live writes in shadow mode (HARD INVARIANT):** `mode: "shadow"` paired with `sideEffectMode: "live_canary"` is rejected with **`422 POLICY_VIOLATION`** and blocked by SQL constraint `chk_traffic_traces_no_shadow_live_writes`.
- **`idempotencyKey`**: optional `null` or `^[A-Za-z0-9._:-]{1,128}$`.
- **`capturedAt` / `dbMutations[].occurredAt`**: strict ISO-8601 timestamp with timezone (`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$`). The runtime validator also verifies calendar round-trips to reject rollover dates like `2026-02-29T00:00:00Z`, `2026-02-31T00:00:00Z`, and `2026-04-31T00:00:00Z`.
- **`redactionApplied`**: **must** be boolean `true` (`422 POLICY_VIOLATION` otherwise; enforced in SQL by `CHECK (redaction_applied = true)`).
- **`redactionVersion`**: `^[0-9A-Za-z._-]{1,32}$` (current constant: `"1.0.0"`).
- **`status`**: integer `100..599`.
- **INT4 numeric bounds:** `latencyMs`, `lagMs`, and `redactedFieldCount` must be integers in `0..2,147,483,647` (`MAX_INT4`) matching PostgreSQL `INT`. (Note: the Draft 2020-12 JSON Schema checks `minimum: 0`; `MAX_INT4` is enforced by `validator.ts` and PostgreSQL.)
- **`capturedHeaders`**: `null` or object of string values. Allowlist-first (`content-type`, `content-length`, `accept`, `x-request-id`, `traceparent`, `tracestate`, `x-idempotency-key`); denied or non-allowlisted header names fail with **`422 POLICY_VIOLATION`**; duplicate keys after case-folding or control characters (including CRLF) fail with **`400 INVALID_PAYLOAD`**. Normalized keys are lowercase.
- **`parityStatus`**: `pending`, `match`, `mismatch`, `error`, `baseline_only`, `candidate_only`.
- **`dbMutations[].runtimeSide`**: `baseline` or `candidate`.
- **`dbMutations[].tableName`**: `^[A-Za-z_][A-Za-z0-9_.]{0,127}$`.
- **`dbMutations[].operation`**: `INSERT`, `UPDATE`, or `DELETE`.
- **`dbMutations[].rowFingerprint`**: full lowercase SHA-256 format `^sha256:[0-9a-f]{64}$`.
- **`orphanMutations[]` (out-of-band DB mutations, closed 9-key schema):** Optional batch array (`0..500` items; `traces` may be omitted or empty when `orphanMutations` is non-empty, with `traces.length + orphanMutations.length >= 1`). Required keys: `eventKey` (`^sha256:[0-9a-f]{64}$`, backed by `db/migrations/0002_mutation_event_idempotency.sql` `event_key` column and partial unique index `uq_db_mutation_events_migration_event_key`), `traceKey` (`^[A-Za-z0-9._:-]{16,128}$`), `runtimeSide` (`"baseline"` \| `"candidate"`), `tableName` (`^[A-Za-z_][A-Za-z0-9_.]{0,127}$`), `operation` (`"INSERT"` \| `"UPDATE"` \| `"DELETE"`), `rowFingerprint` (`^sha256:[0-9a-f]{64}$`). Optional keys: `lagMs` (integer `0..MAX_INT4`), `driftAgainstBaseline` (`boolean`), `occurredAt` (strict ISO-8601 with timezone). Unknown keys are rejected with `400 INVALID_PAYLOAD`.
- **Strict JSON values:** `baseline.body`, `candidate.body`, and `diffSummary` reject `undefined`, functions, symbols, `bigint`, `NaN`/`Infinity`, sparse arrays, circular references, and non-plain object instances.

---

### Redaction Rules & Markers

Implemented in [`packages/contracts/src/redactor.ts`](../packages/contracts/src/redactor.ts) (`REDACTION_VERSION = "1.0.0"`). All functions are fail-closed, never mutate caller inputs, clone objects with `Object.create(null)`, never emit hashes/lengths/last-4 fragments, and have zero raw fallback.

| Marker (`REDACTION_MARKERS`) | Trigger |
| :--- | :--- |
| `[REDACTED]` | Sensitive JSON key matched via `DENIED_JSON_KEYS` / `DENIED_JSON_KEY_WORDS` (e.g., `password`, `secret`, `token`, `apiKey`, `ssn`, `creditCard`, `cvv`, `email`, `phone`, `dob`, `iban`) |
| `[REDACTED:AUTH]` | `Bearer` / `Basic` authorization scheme values |
| `[REDACTED:JWT]` | Three-segment `eyJ...` JWT strings |
| `[REDACTED:SECRET]` | AWS (`AKIA`/`ASIA`), GitHub (`gh[pousr]_`/`github_pat_`), Stripe (`sk`/`rk`/`pk` `_live_`/`_test_`), Slack (`xox[baprs]-`), OpenAI (`sk-`/`sk-proj-`), and Google (`AIza...`) tokens |
| `[REDACTED:PRIVATE_KEY]` | Complete or truncated PEM `-----BEGIN ... PRIVATE KEY-----` and `-----BEGIN PGP PRIVATE KEY BLOCK-----` blocks |
| `[REDACTED:CREDENTIAL_URL]` | Authority credentials inside URLs (`user:pass@host`, `:pass@host`, `token@host`) |
| `[REDACTED:EMAIL]` | Email addresses |
| `[REDACTED:PHONE]` | E.164 compact and formatted phone numbers (bounded to avoid UUIDs, trace keys, ISO timestamps) |
| `[REDACTED:SSN]` | `\d{3}-\d{2}-\d{4}` |
| `[REDACTED:CARD]` | 13–19 digit uniform-separator card numbers passing the Luhn checksum |
| `[REDACTED:QUERY_PARAM]` | Sensitive query parameter values (and scrubbed parameter keys containing secrets/PII) |
| `[REDACTED:OVERSIZED]` | Post-redaction JSON exceeds byte cap (estimated in PG `jsonb::text` bytes) |
| `[REDACTED:DEPTH_LIMIT]` | Nesting depth `>= 16` |
| `[REDACTED:KEY_LIMIT]` | Object has more than `100` enumerable keys |
| `[REDACTED:ARRAY_LIMIT]` | Array has more than `200` elements |
| `[REDACTED:CIRCULAR]` | Circular object reference detected |
| `[REDACTED:UNPARSEABLE]` | Non-string/non-JSON value (`undefined`, function, symbol, invalid `Date`) |
| `[REDACTED:ERROR]` | Fail-closed fallback on any unexpected runtime exception |
| `[REDACTED:HEADER]` | Defined marker constant for redacted header values (`sanitizeHeaders` drops denied/non-allowlisted headers entirely before persistence) |

- **Header sanitization (`sanitizeHeaders`):** Allowlist-first (`ALLOWED_HEADER_NAMES`) with case-insensitive denylist override (`DENIED_HEADER_NAMES` and `DENIED_HEADER_SUBSTRINGS` including `auth`, `cookie`, `secret`, `token`, `signature`, `password`, `passwd`, `apikey`, `api-key`, `credential`, `private-key`, `session`). Values of surviving headers are passed through string secret/PII scrubbing, and the serialized map is capped at `4,096` bytes.
- **Route sanitization (`sanitizeRoutePattern`):** Strips `?query`, `#fragment`, and control characters, runs secret/PII scrubbing, and caps length to `256` characters.
- **Phase 1.2 `@driftguard/contracts` refinements:**
  - `isSensitiveJsonKey` is exported for reuse by `@driftguard/diff` (`"auth"` stays exact-match only in `DENIED_JSON_KEYS` to avoid falsely collapsing compound keys like `author` / `authorId`, while `authorization` matches both exact and word-level sets).
  - `CONTROL_CHAR_GLOBAL_PATTERN` (`/[\x00-\x1F\x7F-\x9F]+/g`, covering both C0 and C1 control ranges) is exported and replaced with `" "` (never `""`) so control-char-split secrets cannot reassemble across stripped delimiters.
  - `AUTH_SCHEME_PATTERN` uses a negative lookbehind `(?<![A-Za-z0-9])` so underscore-prefixed schemes such as `_Bearer` and `_Basic` are scrubbed while benign alphanumeric words are preserved.
- **`"tokens"` key-matching trade-off:** Exact normalized `"tokens"` is in `DENIED_JSON_KEYS` and redacted immediately. It is intentionally omitted from `DENIED_JSON_KEY_WORDS` so benign plural telemetry fields (e.g., `promptTokens`, `totalTokens`) survive and wrapper objects (e.g., `nestedTokens`) are deep-walked so every child key and secret value pattern is still scrubbed. See [ADR-0002](adr/0002-data-schema-ingestion-and-redaction-contracts.md).

---

### Success Response Envelope (`IngestionBatchResponse`)

Returned by `POST /v1/ingest/correlation` with HTTP `202 Accepted`:

```json
{
  "migrationId": "5b7c8b8e-4c6e-4d5e-9d1a-1234567890ab",
  "batchId": "batch-2026-12-31T14:00:00Z-01",
  "requestId": "req-00000000-0000-4000-8000-000000000001",
  "acceptedTraces": 1,
  "deduplicatedTraces": 0,
  "acceptedMutations": 2,
  "rejectedTraces": 0
}
```

When one or more individual traces fail inside their savepoint while sibling traces succeed, `rejectedTraces > 0` and optional `errors` is included (`traceKey` is echoed only when it matches `TRACE_KEY_PATTERN`). When `orphanMutations` is present and non-empty, the response also includes `deduplicatedMutations` and `rejectedMutations`; when one or more orphan mutations fail inside `sp_orphan_${i}`, optional `mutationErrors` (`{ index, eventKey?, errorCode }`, echoing `eventKey` only when it matches `EVENT_KEY_PATTERN`) is included:

```json
{
  "migrationId": "5b7c8b8e-4c6e-4d5e-9d1a-1234567890ab",
  "batchId": "batch-2026-12-31T14:00:00Z-02",
  "requestId": "req-00000000-0000-4000-8000-000000000002",
  "acceptedTraces": 1,
  "deduplicatedTraces": 0,
  "acceptedMutations": 0,
  "rejectedTraces": 1,
  "errors": [
    {
      "index": 1,
      "traceKey": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-02",
      "errorCode": "INVALID_PAYLOAD"
    }
  ]
}
```

Orphan-mutation-only response example (`202 Accepted`):

```json
{
  "migrationId": "5b7c8b8e-4c6e-4d5e-9d1a-1234567890ab",
  "batchId": "collector-00000000-0000-4000-8000-000000000003",
  "requestId": "req-00000000-0000-4000-8000-000000000003",
  "acceptedTraces": 0,
  "deduplicatedTraces": 0,
  "acceptedMutations": 1,
  "deduplicatedMutations": 1,
  "rejectedTraces": 0,
  "rejectedMutations": 0
}
```

---

### Safe Error Envelope (`SafeErrorEnvelope`)

Errors never echo raw request bodies, attacker key names, signatures, secrets, or lookup error details:

```json
{
  "errorCode": "POLICY_VIOLATION",
  "message": "traces[0] violates safety invariant: mode 'shadow' cannot use sideEffectMode 'live_canary'.",
  "requestId": "550e8400-e29b-41d4-a716-446655440000"
}
```

| HTTP Status | `errorCode` | Meaning / Emission Status |
| :--- | :--- | :--- |
| `400` | `INVALID_PAYLOAD` | Schema, regex, timestamp, INT4, UTF-8, NUL/lone-surrogate, JSON-serializability, node-limit, conflicting framing header, query-parameter, or preview-size violation (`@driftguard/contracts` & `@driftguard/control-plane`). |
| `400` | `PROTOTYPE_POLLUTION_REJECTED` | Forbidden `__proto__`, `constructor`, or `prototype` key detected in payload, headers, or query params (`@driftguard/contracts` & `@driftguard/control-plane`). |
| `401` | `UNAUTHORIZED` | Missing, incomplete, ambiguous, expired, malformed, or invalid HMAC/Bearer auth, `x-driftguard-*` downgrade attempt, or query/cookie-carried token (`@driftguard/contracts` & `@driftguard/control-plane`). |
| `403` | `FORBIDDEN` | Authenticated caller lacks scope for the requested `migrationId`; checked strictly before DB existence lookup (`@driftguard/control-plane`). |
| `404` | `NOT_FOUND` | Authorized `migrationId` does not exist (`@driftguard/control-plane`). |
| `413` | `PAYLOAD_TOO_LARGE` | Raw payload exceeds `2,097,152` bytes; response sets `Connection: close` (`@driftguard/contracts` & `@driftguard/control-plane`). |
| `415` | `UNSUPPORTED_MEDIA_TYPE` | `Content-Type` is missing/duplicate/not `application/json`, or `Content-Encoding` is duplicate/non-`identity` (`@driftguard/contracts` & `@driftguard/control-plane`). |
| `422` | `POLICY_VIOLATION` | Hard safety invariant violation: `shadow` + `live_canary`, `live_canary` when `allow_live_writes = false`, `redactionApplied !== true`, or forbidden/non-allowlisted header in `capturedHeaders` (`@driftguard/contracts` & `@driftguard/control-plane`). |
| `429` | `RATE_LIMITED` | Pre-auth IP (`120/min` default) or post-auth principal (`600/min` default) fixed-window limit exceeded, or limiter key table saturated (`maxKeys`, `10,000` default); includes `Retry-After` header (`>= 1` second) (`@driftguard/control-plane`). |
| `500` | `INTERNAL_ERROR` | Safe generic server error without stack traces, SQL details, parameters, or secrets (`@driftguard/control-plane`). |

---

### Request Body Example

Verbatim copy of [`fixtures/ingestion/valid-batch.json`](../fixtures/ingestion/valid-batch.json):

```json
{
  "migrationId": "5b7c8b8e-4c6e-4d5e-9d1a-1234567890ab",
  "batchId": "batch-2026-12-31T14:00:00Z-01",
  "traces": [
    {
      "traceKey": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
      "routePattern": "POST /v1/orders",
      "httpMethod": "POST",
      "mode": "shadow",
      "idempotencyKey": "idem-99812",
      "sideEffectMode": "isolated",
      "capturedAt": "2026-12-31T13:59:58.412Z",
      "baseline": {
        "status": 201,
        "latencyMs": 44,
        "body": {
          "orderId": "ord_1",
          "total": 199.99,
          "createdAt": "2026-12-31T13:59:58Z"
        },
        "bodyTruncated": false
      },
      "candidate": {
        "status": 201,
        "latencyMs": 11,
        "body": {
          "orderId": "ord_1",
          "total": 200.0,
          "createdAt": "2026-12-31T13:59:59Z"
        },
        "bodyTruncated": false
      },
      "capturedHeaders": {
        "content-type": "application/json",
        "x-idempotency-key": "idem-99812",
        "x-request-id": "req-fixture-001",
        "traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
      },
      "parityStatus": "mismatch",
      "diffSummary": {
        "changedPaths": ["$.total"],
        "reason": "float_delta_exceeds_epsilon"
      },
      "driftDetected": true,
      "redactionApplied": true,
      "redactionVersion": "1.0.0",
      "redactedFieldCount": 0,
      "dbMutations": [
        {
          "runtimeSide": "baseline",
          "tableName": "orders",
          "operation": "INSERT",
          "rowFingerprint": "sha256:037bf39a0add00dc5a17793c84c064eaac26e0ff4c10ef989722c86f6a02c37a",
          "lagMs": 12,
          "driftAgainstBaseline": false,
          "occurredAt": "2026-12-31T13:59:58.424Z"
        },
        {
          "runtimeSide": "candidate",
          "tableName": "orders",
          "operation": "INSERT",
          "rowFingerprint": "sha256:617a49bde7977fece218d29180312eb8cf7120917a69d36e3cc1f56880252b3f",
          "lagMs": 19,
          "driftAgainstBaseline": true,
          "occurredAt": "2026-12-31T13:59:58.431Z"
        }
      ]
    }
  ]
}
```

---

## Semantic Diff Summary (`diffSummary`) & Replay CLI

Implemented in [`@driftguard/diff`](../packages/diff/src/index.ts) (see [ADR-0003](adr/0003-semantic-diff-and-replay-engine.md)).

### `BoundedDiffSummary` Shape

`diffSummary` is bounded to `<= 16,384` UTF-8 bytes as estimated for PostgreSQL `jsonb::text` (`estimatePgJsonbByteLength`) and passes `validateIngestionBatch`. When trimming is needed, trailing `strippedPaths` are dropped first (`strippedTruncated = true`), then trailing `entries` (`omittedCount` incremented, `truncated = true`), preserving exact counts.

| Field | Type | Meaning |
| :--- | :--- | :--- |
| `statusMatch` | `boolean \| null` | `true`/`false` for HTTP status comparison (`null` for `diffJsonValues` or missing sides). |
| `dbDriftDetected` | `boolean` | `true` if any `dbMutations` entry has `driftAgainstBaseline: true` (forces `driftDetected: true` even on HTTP match). |
| `entries` | `DiffEntry[]` | Bounded array of `{ path, kind, baseline?, candidate?, message? }`. |
| `totalDiffCount` | `number` | Exact total diffs detected before entry trimming. |
| `omittedCount` | `number` | Count of entries omitted due to `maxEntries` or `maxSummaryBytes`. |
| `strippedPaths` | `string[]` | Deduplicated volatile paths stripped (capped at `64` entries). |
| `strippedCount` | `number` | Total volatile-path strip occurrences. |
| `strippedTruncated` | `boolean` | `true` when `strippedPaths` was capped or trimmed to fit `maxSummaryBytes`. |
| `truncated` | `boolean` | `true` when one or more diff entries were omitted. |
| `errorCode` | `DiffErrorCode?` | Present when comparison fails closed (`INVALID_CONFIG`, `INVALID_VOLATILE_PATH`, `SUPPRESSED_PROTECTED_PATH`, `INVALID_FIXTURE`, `FIXTURE_IO_ERROR`, `PROTOTYPE_POLLUTION`, `LIMIT_EXCEEDED`, `CYCLE_DETECTED`, `INTERNAL_ERROR`). |
| `redactionApplied` | `true` | Always `true`; defense-in-depth `redactJsonValue` pass runs before returning. |
| `redactionVersion` | `string` | Matches `REDACTION_VERSION` (`"1.0.0"`). |

- **`extra_key` vs `missing_key` convention:**
  - `extra_key` — key is present on **baseline only** (including baseline `null` vs candidate missing when `treatMissingAsNull: false`).
  - `missing_key` — key is present on **candidate only** (including baseline missing vs candidate `null` when `treatMissingAsNull: false`).
- **Non-finite number previews:** `NaN`, `Infinity`, and `-Infinity` are compared strictly (`nanPolicy` controls `NaN === NaN`) and formatted in previews as tagged strings `"[NON_FINITE:NaN]"`, `"[NON_FINITE:Infinity]"`, and `"[NON_FINITE:-Infinity]"`.
- **Sensitive-subtree redaction:** Exact values are compared first; inside any sensitive key subtree (`isSensitiveJsonKey`), both `baseline` and `candidate` previews in `DiffEntry` are replaced strictly with `"[REDACTED]"` (zero raw value, delta, length, hash, prefix, or suffix leaked).

### `DiffConfig` Safe Defaults & Bounds

Invalid configs (unknown keys, out-of-range values, prototype-pollution keys, invalid volatile paths, or protected-key suppression) throw `DiffConfigError`.

| Option | Default | Allowed Range / Values |
| :--- | :--- | :--- |
| `epsilon` | `0` | Finite number `>= 0` (absolute tolerance) |
| `relativeEpsilon` | `0` | Finite number `>= 0` (relative tolerance) |
| `nanPolicy` | `"mismatch"` | `"mismatch"` \| `"match"` |
| `treatMissingAsNull` | `false` | `boolean` |
| `ignoreArrayOrder` | `false` | `boolean` (direct-index fast pass + Kuhn bipartite matching) |
| `volatilePaths` | `[]` | Array of up to `64` validated path strings |
| `maxDepth` | `16` | Integer `1..16` (`MAX_REDACTION_DEPTH`) |
| `maxNodes` | `50,000` | Integer `1..50,000` (`DEFAULT_MAX_NODES`) |
| `maxKeysPerObject` | `100` | Integer `1..100` (`MAX_KEYS_PER_OBJECT`) |
| `maxArrayLength` | `200` | Integer `1..200` (`MAX_ELEMENTS_PER_ARRAY`) |
| `maxUnorderedArrayLength` | `100` | Integer `1..100` (`DEFAULT_MAX_UNORDERED_ARRAY_LENGTH`) |
| `maxEntries` | `50` | Integer `1..500` (`MAX_ALLOWED_ENTRIES`) |
| `maxValuePreviewChars` | `128` | Integer `1..1,024` (`MAX_ALLOWED_VALUE_PREVIEW_CHARS`) |
| `maxSummaryBytes` | `16,384` | Integer `256..16,384` (`MIN_SUMMARY_BYTES`..`MAX_DIFF_SUMMARY_BYTES`) |

### Volatile-Path Syntax & Anti-Suppression

Hand-written linear-time allowlist parser (zero user-input `RegExp`, zero recursive descent `$..`):

- Optional `$.` root prefix (or `$[` for root arrays).
- Property segments: `[A-Za-z0-9_-]{1,128}`.
- Wildcards: `*` (single property or array index segment) and `[*]` (any array index).
- Canonical non-negative array indices: `[0]` through `[199]` (`0..MAX_ELEMENTS_PER_ARRAY - 1`), no leading zeros.
- Bounds: max `64` patterns, `256` chars/pattern, `16` segments, `128` chars/segment; rejects whitespace padding, control chars, and prototype-pollution segments.
- **Anti-suppression guard:** Rejects root (`$`), all-wildcard patterns, and explicit protected keys at parse time, and refuses to strip protected keys at runtime even under `*`. Normalized protected keys (case-insensitive, `-`/`_` stripped): `status`, `statusCode`, `httpStatus`, `error`, `errors`, `errorCode`, `total`, `amount`, `balance`, `currency`, `driftDetected`, `parityStatus`, `rowFingerprint`, `redactionApplied`.

### `driftguard-replay` CLI

Binary declared in [`packages/diff/package.json`](../packages/diff/package.json):

```text
Usage: driftguard-replay --fixtures <path> [--format <text|json>] [--out <path>]
       driftguard-replay --help
```

| Flag | Rule |
| :--- | :--- |
| `--fixtures <path>` | Required path to replay fixture JSON file (unless running `--help` alone). |
| `--format <text\|json>` | Output format (default: `text`). |
| `--out <path>` | Optional output path written atomically via exclusive temp file (`O_CREAT\|O_EXCL`, mode `0o600`) + `renameSync`; refuses to alias `--fixtures`, symlinks, directories, or special files. |
| `--help` | Print usage and exit `0` (cannot be combined with other flags). |

- **Exit codes:** `0` (all fixture cases passed or `--help`), `1` (one or more fixture cases failed), `2` (usage, config, policy, schema, I/O, prototype-pollution, or internal error).
- **Fixture safety caps:** `5 MiB` file size (`5,242,880` bytes), `1,000` cases per fixture set (`MAX_FIXTURE_CASES`), JSON depth `64` (`MAX_FIXTURE_JSON_DEPTH`), JSON nodes `100,000` (`MAX_FIXTURE_JSON_NODES`), fatal UTF-8 decoding, `additionalProperties: false`, unique case IDs (`^[A-Za-z0-9._:-]{1,128}$`), and scrubbed error output with zero raw body/secret leakage.

---

## Proxy Admin API (Separate Listener, Default `127.0.0.1:9090`)

Implemented in [`@driftguard/proxy`](../packages/proxy/src/proxy.ts) (see [ADR-0004](adr/0004-non-blocking-shadow-proxy-architecture.md) and [`docs/runbooks/proxy-deployment-and-tuning.md`](runbooks/proxy-deployment-and-tuning.md)). The admin server runs on an independent `http.Server` listener isolated from public proxy traffic.

### Authentication & Header Rules

- **Bind address:** Default `127.0.0.1:9090` (`adminHost` / `adminPort`). Binding `adminHost` to any non-loopback address without `adminToken` (`>= 16` chars, no control chars) **fails closed at startup**.
- **Bearer token matching:** When `adminToken` is configured, every admin endpoint requires **exactly one** `Authorization: Bearer <token>` header. Duplicate `Authorization` headers (inspected on `req.rawHeaders`) or malformed/whitespace tokens are rejected with `401 UNAUTHORIZED` and `WWW-Authenticate: Bearer`. Matching hashes both presented and expected tokens with SHA-256 and compares via `crypto.timingSafeEqual` (zero length leak).
- **Actor audit header:** `PUT /policy` reads optional `X-DriftGuard-Actor`, scrubs secrets/PII and control characters, truncates to `128` chars (default `"admin"`), and emits an NDJSON `policy_updated` audit log line containing `timestamp`, `level`, `event`, `changedFields`, `actor`, and `requestId` (`adm-<uuid>`).
- **Public proxy outbound header:** Forwarded requests to baseline/candidate always strip any client-supplied `X-DriftGuard-*` headers unconditionally and inject `x-driftguard-trace-key: dg-<uuid>`. Inbound `X-Forwarded-*` and `Forwarded` headers are stripped unless `trustProxy: true`.
- **Candidate-only write-guard headers (shadow non-idempotent isolation):** When a non-idempotent request (`POST`, `PUT`, `PATCH`, `DELETE`) is admitted for isolated shadow execution (`allowNonIdempotentShadow: true`, `sideEffectMode` in `isolated` | `dry_run` | `mocked`, valid single idempotency key, and reserved slot in `IdempotencyGuard`), `executeCandidateShadow` unconditionally strips any prior `x-driftguard-side-effect-mode`, `x-driftguard-dry-run`, and `x-driftguard-idempotency-key` headers and injects them **strictly on the candidate request** (never on baseline):
  - `x-driftguard-side-effect-mode`: `"isolated"` | `"dry_run"` | `"mocked"`
  - `x-driftguard-dry-run`: `"true"` (set **strictly** when `sideEffectMode === "dry_run"`)
  - `x-driftguard-idempotency-key`: validated client idempotency key
- **Idempotency key & method-override rules (inspected on `req.rawHeaders`, zero trimming):**
  - Checks both `Idempotency-Key` and `X-Idempotency-Key` case-insensitively on raw header pairs. Duplicate occurrences of either header or differing values across the two headers fail closed as `conflicting_idempotency_key`.
  - Empty strings, ASCII/C1 control characters (`CONTROL_CHAR_GLOBAL_PATTERN`), or values failing `IDEMPOTENCY_KEY_PATTERN` (`^[A-Za-z0-9._:-]{1,128}$`) fail closed as `invalid_idempotency_key` (zero whitespace trimming).
  - Missing key on non-idempotent shadow requests fails closed as `missing_idempotency_key`.
  - HTTP method-override headers (`X-HTTP-Method-Override`, `X-Method-Override`, `X-HTTP-Method`) and malformed `rawHeaders` **unconditionally** fail closed to `baseline_only` even when `allowNonIdempotentShadow: true`, incrementing `method_override` (strictly mutually exclusive with `non_idempotent`).
- **Write-guard Prometheus metrics (`GET /metrics`):**
  - `driftguard_proxy_shadow_skipped_total{reason="<reason>"}` now includes mutually exclusive write-guard reasons alongside `non_idempotent`, `oversized`, and `encoding`:
    - `duplicate_write` — idempotency tuple `[migrationId, method, pathname, idempotencyKey]` already reserved within `idempotencyTtlMs`.
    - `missing_idempotency_key` — neither `Idempotency-Key` nor `X-Idempotency-Key` present.
    - `invalid_idempotency_key` — control characters, malformed `rawHeaders`, or failed `IDEMPOTENCY_KEY_PATTERN`.
    - `conflicting_idempotency_key` — duplicate or mismatched `Idempotency-Key` / `X-Idempotency-Key` headers.
    - `idempotency_cache_full` — bounded `IdempotencyGuard` reached `idempotencyMaxEntries` with zero expired slots (fail closed; unexpired reservations are never evicted).
    - `method_override` — inbound request carried `X-HTTP-Method-Override`, `X-Method-Override`, or `X-HTTP-Method` (mutually exclusive with `non_idempotent`).
  - `driftguard_proxy_shadow_isolated_writes_total` — counter of non-idempotent shadow write requests transmitted to the candidate under write-path isolation (paired with conservative pre-transmit-only reservation locking).

### Endpoints

| Method & Path | Response Content-Type | Behavior |
| :--- | :--- | :--- |
| `GET /healthz` | `application/json; charset=utf-8` | Returns `200 OK` with `{ status: "ok", shuttingDown, uptimeMs }`. |
| `GET /metrics` | `text/plain; version=0.0.4; charset=utf-8` (default) or `application/json; charset=utf-8` (when `Accept` includes `application/json`) | Returns low-cardinality aggregate counters/gauges only (`driftguard_proxy_*` in Prometheus format or `ProxyMetricsSnapshot` in JSON). Zero raw URL, route, query, IP, or `traceKey` labels. |
| `GET /policy` | `application/json; charset=utf-8` | Returns `200 OK` with `PolicySnapshot` (current mutable runtime policy plus immutable startup fields). |
| `PUT /policy` | `application/json; charset=utf-8` | Atomically updates allowed mutable runtime policy fields, updates `ShadowQueue` runtime limits, emits `policy_updated` audit log, and returns `200 OK` with updated `PolicySnapshot`. |

### `PUT /policy` Mutable vs. Immutable Fields

- **Mutable fields (`ALLOWED_RUNTIME_POLICY_KEYS`):**
  - `shadowPercent` — integer `0..100`
  - `canaryPercent` — integer `0..100` (`shadowPercent + canaryPercent <= 100`; `shadowPercent` must stay `0` when `sideEffectMode === "live_canary"`)
  - `candidateTimeoutMs` — integer `1..30000`
  - `dropPolicy` — `"drop_newest"` \| `"drop_oldest"`
  - `maxQueueWaitMs` — integer `1..60000`
- **Immutable fields (rejected with `400 INVALID_PAYLOAD`):** `baselineOrigin`, `candidateOrigin`, `allowNonIdempotentShadow`, `allowLiveWrites`, `sideEffectMode`, `maxShadowQueueSize`, `maxShadowQueueBytes`, `maxInFlightShadow`, `maxShadowRequestBytes`, `maxCandidateResponseBytes`, `idempotencyMaxEntries`, `idempotencyTtlMs`, `trustProxy`, and any unknown key.
- **Startup safety check:** `allowNonIdempotentShadow: true` combined with `sideEffectMode: "live_canary"` is rejected at startup with `ProxyConfigError`. `idempotencyMaxEntries` accepts integer `1..1000000` (default `10000`); `idempotencyTtlMs` accepts integer `1000..3600000` ms (default `300000`).
- **Request body requirements:** `Content-Type` must be `application/json` (otherwise `415 UNSUPPORTED_MEDIA_TYPE`), non-empty valid JSON object (`<= 16,384` bytes; larger bodies fail with `413 PAYLOAD_TOO_LARGE` and close the connection if mid-upload), at least one allowed field, and zero prototype-pollution keys (`__proto__`, `constructor`, `prototype`).

### Admin & Data-Plane Error Responses

Error envelopes follow `{ errorCode, message, requestId }` with `Cache-Control: no-store`. Note that `UPSTREAM_TIMEOUT` and `UPSTREAM_ERROR` are **proxy-emitted** safe error codes on the data-plane listener (distinct from `@driftguard/contracts` ingestion `SafeErrorCode` values).

| HTTP Status | `errorCode` | Listener | Meaning |
| :--- | :--- | :--- | :--- |
| `400` | `INVALID_PAYLOAD` | Proxy / Admin | Malformed HTTP request/path, unknown or immutable policy field, empty body, or out-of-range field value. |
| `400` | `PROTOTYPE_POLLUTION_REJECTED` | Admin | `__proto__`, `constructor`, or `prototype` key detected in `PUT /policy` JSON. |
| `401` | `UNAUTHORIZED` | Admin | Missing, invalid, or duplicate `Authorization: Bearer` token (`WWW-Authenticate: Bearer`). |
| `404` | `INVALID_PAYLOAD` | Admin | Admin route not found. |
| `405` | `INVALID_PAYLOAD` | Admin | HTTP method not allowed for admin route. |
| `413` | `PAYLOAD_TOO_LARGE` | Admin | `PUT /policy` body exceeds `16,384` bytes. |
| `415` | `UNSUPPORTED_MEDIA_TYPE` | Admin | `PUT /policy` `Content-Type` is not `application/json`. |
| `422` | `POLICY_VIOLATION` | Admin | `shadowPercent + canaryPercent > 100`, or `shadowPercent > 0` while `sideEffectMode === "live_canary"`. |
| `500` | `INTERNAL_ERROR` | Admin | Safe generic failure while applying policy update. |
| `502` | `UPSTREAM_ERROR` | Proxy *(proxy-emitted)* | Baseline (or canary) upstream reset, refused, or returned an invalid stream error. |
| `503` | `INTERNAL_ERROR` | Proxy | Proxy is shutting down. |
| `504` | `UPSTREAM_TIMEOUT` | Proxy *(proxy-emitted)* | Baseline exceeded `baselineTimeoutMs` (or canary exceeded `candidateTimeoutMs`). |

Internal shadow/trace fault taxonomy (`FaultCode` in [`packages/proxy/src/types.ts`](../packages/proxy/src/types.ts)): `TIMEOUT`, `RESET`, `ABORTED`, `OVERSIZED`, `QUEUE_FULL`, `QUEUE_STALE`, `CONCURRENCY_LIMIT`, `UPSTREAM_ERROR`, `BAD_ENCODING`.

### Admin `PUT /policy` Example

```json
{
  "shadowPercent": 25,
  "candidateTimeoutMs": 200,
  "dropPolicy": "drop_newest"
}
```

Response (`200 OK`):

```json
{
  "shadowPercent": 25,
  "canaryPercent": 0,
  "candidateTimeoutMs": 200,
  "dropPolicy": "drop_newest",
  "maxQueueWaitMs": 500,
  "baselineOrigin": "http://127.0.0.1:3001",
  "candidateOrigin": "http://127.0.0.1:3002",
  "allowNonIdempotentShadow": false,
  "allowLiveWrites": false,
  "sideEffectMode": "isolated",
  "maxShadowQueueSize": 1000,
  "maxShadowQueueBytes": 8388608,
  "maxInFlightShadow": 64,
  "maxShadowRequestBytes": 65536,
  "maxCandidateResponseBytes": 65536,
  "idempotencyMaxEntries": 10000,
  "idempotencyTtlMs": 300000,
  "trustProxy": false
}
```

---

## Row Fingerprint Trigger Hook `pg_notify` Payload Contract

Implemented in the opt-in PostgreSQL 13+ trigger hook [`db/hooks/row_fingerprint_emitter.sql`](../db/hooks/row_fingerprint_emitter.sql) (see [ADR-0005](adr/0005-write-path-isolation-and-row-fingerprint-emitter.md)).

- **Channel:** Default `'driftguard_mutations'` (overridable via `driftguard.notify_channel`, matching `^[a-z_][a-z0-9_]{0,62}$`).
- **Required transaction-local GUCs (set with `SET LOCAL` or `set_config(..., ..., true)`):**
  - `driftguard.trace_key` — `^[A-Za-z0-9._:-]{16,128}$`
  - `driftguard.runtime_side` — `'baseline'` or `'candidate'` *(`@driftguard/collector` binds `runtimeSide` to the authenticated DB connection source and rejects & drops any payload whose `runtimeSide` disagrees)*
- **Payload shape (`< 8,000` UTF-8 bytes, zero raw row values or secrets):**

```json
{
  "tableName": "public.orders",
  "operation": "INSERT",
  "runtimeSide": "baseline",
  "traceKey": "dg-00000000-0000-4000-8000-000000000001",
  "rowFingerprint": "sha256:037bf39a0add00dc5a17793c84c064eaac26e0ff4c10ef989722c86f6a02c37a",
  "columnCount": 4,
  "occurredAt": "2027-01-01T12:00:00.123Z"
}
```

| Field | Format / Constraint | Notes |
| :--- | :--- | :--- |
| `tableName` | `TG_TABLE_SCHEMA \|\| '.' \|\| TG_TABLE_NAME`, matches `^[A-Za-z_][A-Za-z0-9_.]{0,127}$` | Schema-qualified table identifier. |
| `operation` | `"INSERT"` \| `"UPDATE"` \| `"DELETE"` | Trigger `TG_OP`; uses `OLD` on `DELETE`, `NEW` otherwise. |
| `runtimeSide` | `"baseline"` \| `"candidate"` | From `driftguard.runtime_side`; must be verified against connection source by collector. |
| `traceKey` | `^[A-Za-z0-9._:-]{16,128}$` | From `driftguard.trace_key`. |
| `rowFingerprint` | `^sha256:[0-9a-f]{64}$` | Unkeyed SHA-256 over compact `COLLATE "C"` canonical JSON of allowlisted `TG_ARGV` columns only. |
| `columnCount` | Integer `>= 0` | Count of allowlisted columns actually present in the row JSONB. |
| `occurredAt` | `YYYY-MM-DD"T"HH24:MI:SS.MS"Z"` (UTC) | Generated via `clock_timestamp() AT TIME ZONE 'UTC'`. |

If either required GUC is unset/blank, invalid, the payload is `>= 8,000` bytes, or any canonicalization bound (`65,536` bytes, `16` depth, `10,000` steps, `5,000` array elements, `10,000` stack length) is exceeded, the hook silently returns `COALESCE(NEW, OLD)` without aborting the host transaction or emitting `SQLERRM`.

---

## Control-Plane Read & Health Endpoints (Phase 3.1)

Implemented in [`apps/control-plane/src/control-plane.controller.ts`](../apps/control-plane/src/control-plane.controller.ts) (`@driftguard/control-plane`). All responses carry `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `X-Frame-Options: DENY`. Query-string parsers enforce an explicit per-route allowlist and reject unknown keys, duplicate keys, bracket syntax (`[`/`]`), prototype-pollution keys, control chars, NUL bytes, and lone UTF-16 surrogates (`400`).

- **Pagination defaults & bounds:** `limit` default `25` (`1..100`), `offset` default `0` (`0..100000`).
- **Timestamps:** PostgreSQL `TIMESTAMPTZ` values are serialized explicitly as ISO-8601 strings (`created_at`, `updated_at`, `captured_at`, `ingested_at`, `occurred_at`).
- **Auth & scoping:** All `/v1/migrations*` routes require valid HMAC or SHA-256 Bearer auth (TLS 1.2+ required; see Authentication above), enforce pre-auth/post-auth rate limiting (`429`), and check `assertMigrationScope` strictly before DB existence lookups (`403` before `404`).

| Method & Path | Auth | Query Params (Allowlisted) | Success Response | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `GET /v1/healthz` | None | None | `200 { "status": "ok" }` / `503 { "status": "degraded" }` | Single-flight cached `SELECT 1` probe (`DRIFTGUARD_HEALTH_CACHE_TTL_MS` default `1500` ms, probe timeout `min(dbConnectionTimeoutMs, 2000)` ms). |
| `GET /v1/migrations` | Required | `limit`, `offset` | `200 { "migrations": MigrationRow[] }` | Ordered `created_at DESC, id DESC`; scoped to caller `migrationIds` (all if `["*"]`). |
| `GET /v1/migrations/:id` | Required | None | `200 MigrationRow` | Valid UUID `:id`; `403` before `404`. |
| `GET /v1/migrations/:id/traces` | Required | `limit`, `offset`, `parityStatus`, `driftDetected` (`"true"`/`"false"`), `routePattern` (`1..256` chars, no `?`/`#`/control chars) | `200 { "traces": TrafficTraceRow[] }` | Valid UUID `:id`; `403` before `404`; ordered `captured_at DESC, id DESC`. |
| `GET /v1/migrations/:id/traces/:traceKey/mutations` | Required | None | `200 { "mutations": DbMutationEventRow[] }` | Valid UUID `:id` + `TRACE_KEY_PATTERN` `:traceKey`; `403` before `404`; ordered `occurred_at ASC, runtime_side ASC, id ASC`. |
| `GET /v1/migrations/:id/drift-summary` | Required | None | `200 DriftSummaryResponse` | Valid UUID `:id`; `403` before `404`. Returns `{ migrationId, totalTraces, matchCount, mismatchCount, errorCount, pendingCount, baselineOnlyCount, candidateOnlyCount, driftDetectedTraces, parityRate, totalMutations, driftMutations, uncorrelatedOrphanMutations }`. `parityRate` is `matchCount / (matchCount + mismatchCount + errorCount)` rounded to 4 decimals, or `null` if `0` compared traces. |

---

## Policies, Gate Evaluations, Rollback & Override Endpoints (Phase 3.2)

Implemented in [`apps/control-plane/src/control-plane.controller.ts`](../apps/control-plane/src/control-plane.controller.ts), [`gate.service.ts`](../apps/control-plane/src/gate.service.ts), [`gate-evaluator.ts`](../apps/control-plane/src/gate-evaluator.ts), [`gate-worker.service.ts`](../apps/control-plane/src/gate-worker.service.ts), and [`rollback-webhook.ts`](../apps/control-plane/src/rollback-webhook.ts) (see [ADR-0007](adr/0007-sliding-window-gate-fsm-and-rollback-audit.md)).

- **Request body limit (`POST` routes):** `MAX_CONTROL_BODY_BYTES = 16,384` (`16 KiB`). All `POST` control endpoints require `Content-Type: application/json`, omitted or `identity` `Content-Encoding` (`415`), empty query string (`400`), fatal UTF-8 decode, strict JSON object matching exact allowlisted keys (`additionalProperties: false`), NUL/lone-surrogate rejection, and prototype-pollution rejection (`400`).
- **Actor binding & reason redaction:** `created_by` and `override_actor` are derived from the authenticated principal via `AuthService.bindActor` (optional `label` produces `<principalId> (<scrubbedLabel>)`, max `128` chars; `"auto-gate"` is reserved for automated evaluations and rejected with `400 INVALID_PAYLOAD`). Manual `reason` strings must be `10..1,000` characters (`MIN_OVERRIDE_REASON_LENGTH = 10`, `MAX_OVERRIDE_REASON_LENGTH = 1000`), contain zero C0/C1 control characters, NUL bytes, or lone surrogates, and are scrubbed via `redactStringValue` + UTF-16-safe truncation before persistence.
- **Authorization order:** All routes enforce `assertScope` and `assertMigrationScope` strictly before database existence lookups (`403 FORBIDDEN` before `404 NOT_FOUND`). HMAC keys are hard-restricted to `["ingest", "read"]` and cannot invoke any `POST` policy, gate, rollback, or override route.

| Method & Path | Required Scope | Query / Body | Success Response | Key Behavior & Error Rules |
| :--- | :--- | :--- | :--- | :--- |
| `GET /v1/migrations/:id/policies` | `read` | Query: `limit`, `offset` | `200 { "policies": CutoverPolicyRow[] }` | Ordered `version DESC, id DESC`; `403` before `404`. |
| `POST /v1/migrations/:id/policies` | `policy_write` | Body (`<= 16 KiB`): all 10 required policy fields | `201 CutoverPolicyRow` | Append-only (`version = COALESCE(MAX(version), 0) + 1`). Leaves `migrations` row **unchanged**. Enforces `shadowPercent`/`canaryPercent` in `0..100`, `shadowPercent + canaryPercent <= 100`, `!(allowLiveWrites && shadowPercent > 0)`, `minSampleSize` in `1..2147483647`, `windowSeconds` in `10..86400`, `minParityRate`/`maxErrorRateDelta` in `0..1`, `hardParityFloor` in `0..minParityRate`, `maxP99Ratio` in `1..9999.99` (`NUMERIC(6,2)` max), and `maxDbDriftEvents` in `0..2147483647` (`422 POLICY_VIOLATION` on out-of-range/cross-column violation). |
| `GET /v1/migrations/:id/gates` | `read` | Query: `limit`, `offset` | `200 { "evaluations": GateEvaluationRow[] }` | Ordered `evaluated_at DESC, id DESC`; `403` before `404`. Includes explicit `p99_breached` (`boolean`, [`0003_gate_p99_breached_column.sql`](../db/migrations/0003_gate_p99_breached_column.sql)). |
| `POST /v1/migrations/:id/gates/evaluate` | `gate_evaluate` | Body (`<= 16 KiB`): optional `windowStart`, `windowEnd` (strict ISO-8601 w/ tz) | `201 GateEvaluationResponse` | Evaluates latest policy window (`windowEnd - windowStart` in `(0, 86400s]`). Persists `is_override: false`, `override_actor: null`, `override_reason: null`. On `ROLLBACK`, atomically resets `migrations` (`status = 'rolled_back', shadow_percent = 0, canary_percent = 0, allow_live_writes = false`) and fires post-commit proxy webhook. Returns `{ evaluation, migrationStatus, webhookStatus? }`. |
| `POST /v1/migrations/:id/rollback` | `rollback` | Body (`<= 16 KiB`): required `reason` (`10..1000`), optional `label` | `200 GateEvaluationResponse` | Records `decision: "ROLLBACK"`, `is_override: true`, bound `override_actor`, redacted `override_reason`. Atomically resets `migrations` (`status = 'rolled_back', shadow_percent = 0, canary_percent = 0, allow_live_writes = false`) and fires post-commit proxy webhook. Returns `{ evaluation, migrationStatus: "rolled_back", webhookStatus }`. |
| `POST /v1/migrations/:id/gates/override` | `override` | Body (`<= 16 KiB`): required `decision` (`"PASS"` \| `"HOLD"` \| `"ROLLBACK"`), `reason` (`10..1000`), optional `label` | `201 GateEvaluationResponse` | Records `is_override: true`. Rejects `decision: "PASS"` with `422 POLICY_VIOLATION` when `migration.status === "rolled_back"` **or** the latest evaluation (override or auto) has `decision === "ROLLBACK"`. On `ROLLBACK`, resets `migrations` and fires post-commit proxy webhook. |

### `GateEvaluationResponse` Example (`POST /v1/migrations/:id/rollback`)

```json
{
  "evaluation": {
    "id": "2d9c6e2f-8d40-4a8e-9b5a-6b1a2c3d4e5f",
    "migration_id": "5b7c8b8e-4c6e-4d5e-9d1a-1234567890ab",
    "policy_id": "7a4e1f9c-1b2c-4d3e-8f9a-0b1c2d3e4f5a",
    "window_start": "2027-01-01T07:30:00.000Z",
    "window_end": "2027-01-01T07:35:00.000Z",
    "sample_count": 42,
    "parity_rate": "0.9524",
    "error_rate_delta": "0.0238",
    "p99_ratio": "1.180",
    "p99_breached": false,
    "db_drift_count": 1,
    "decision": "ROLLBACK",
    "reason": "Manual emergency rollback after customer order total mismatch",
    "is_override": true,
    "override_actor": "ops-admin (oncall-primary)",
    "override_reason": "Manual emergency rollback after customer order total mismatch",
    "evaluated_at": "2027-01-01T07:35:00.123Z"
  },
  "migrationStatus": "rolled_back",
  "webhookStatus": "succeeded"
}
```

### Outbound Proxy Rollback Webhook (`RollbackWebhookClient`)

Triggered **strictly after** PostgreSQL commits a `ROLLBACK` evaluation (automated, manual, or override).

- **Target:** `PUT <validatedOrigin>/policy` with JSON body `{"shadowPercent":0,"canaryPercent":0}`.
- **Transport:** Direct `node:http` / `node:https` with `agent: false` (ignores `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY`), zero retries, zero redirects (`3xx` treated as `"failed"`), bounded response read (`<= 4,096` bytes; truncated or `!res.complete` responses treated as `"failed"`).
- **Headers sent:**
  - `Content-Type: application/json`
  - `Content-Length: 37`
  - `X-DriftGuard-Actor: gate-engine`
  - `X-DriftGuard-Migration-Id: <migrationId>`
  - `X-DriftGuard-Evaluation-Id: <evaluationId>`
  - `Connection: close`
  - `Authorization: Bearer <DRIFTGUARD_PROXY_ADMIN_TOKEN>` (when configured)
- **Result status (`webhookStatus`):** `"succeeded"` (only when `res.complete === true`, `!truncated`, and HTTP `200..299`), `"failed"` (timeout, redirect, `4xx`/`5xx`, truncated/incomplete response, or network error), or `"skipped"` (when `DRIFTGUARD_PROXY_ADMIN_URL` is unset).

### Control-Plane Gate & Webhook Environment Variables (Phase 3.2)

| Environment Variable | Default | Allowed Range / Rules |
| :--- | :--- | :--- |
| `DRIFTGUARD_PROXY_ADMIN_URL` | Unset (webhook skipped) | Valid `http://` or `https://` **origin** URL (no userinfo, query, fragment, or sub-path; port `1..65535`). Blocks cloud metadata hosts/IPs (incl. `169.254.169.254`, `169.254.170.2`, `169.254.170.23`, `100.100.100.200`, `fd00:ec2::254`, `::ffff:0:0/96`), unspecified (`0.0.0.0/8`, `::`), and link-local (`169.254.0.0/16`, `fe80::/10`). Non-loopback hosts require `https:` **and** `DRIFTGUARD_PROXY_ADMIN_TOKEN`. |
| `DRIFTGUARD_PROXY_ADMIN_TOKEN` | Unset | `16..512` characters, no C0/C1 control chars. Required when `DRIFTGUARD_PROXY_ADMIN_URL` targets a non-loopback host. |
| `DRIFTGUARD_PROXY_WEBHOOK_TIMEOUT_MS` | `2500` | Integer `100..10000` ms. |
| `DRIFTGUARD_GATE_EVAL_INTERVAL_MS` | `0` (disabled) | `0` or integer `10000..300000` ms. Enables periodic single-flight evaluation across migrations with `status IN ('shadow', 'canary')`. |

> **Security note:** There is **no** environment variable to disable link-local webhook blocking (`DRIFTGUARD_ALLOW_LINK_LOCAL_WEBHOOK_FOR_TESTS` is **not** read from `process.env`). The test-only `allowLinkLocalWebhookForTests` boolean is accepted strictly programmatically in `loadControlPlaneConfig`.

---

## Operator Console BFF API (`@driftguard/console`, Phase 4.1)

Implemented as 11 dynamic Next.js `16.5.3` App Router route handler files under [`apps/console/src/app/api/`](../apps/console/src/app/api/) backed by the direct `node:http` / `node:https` upstream transport [`apps/console/src/lib/upstream-transport.ts`](../apps/console/src/lib/upstream-transport.ts) (see [ADR-0008](adr/0008-operator-console-bff-and-ui-architecture.md)).

### Routes & Upstream Mapping

| BFF Route | Upstream Control-Plane Route | Query / Body Guards | Upstream Response Cap |
| :--- | :--- | :--- | :--- |
| `GET /api/health` | `GET /v1/healthz` (unauthenticated) | Empty query allowlist | `1 MiB` (preserves `503 { "status": "degraded" }`) |
| `GET /api/migrations` | `GET /v1/migrations` | `limit` (`1..100`), `offset` (`0..100000`) | `1 MiB` |
| `GET /api/migrations/:id` | `GET /v1/migrations/:id` | UUID `:id`, empty query | `1 MiB` |
| `GET /api/migrations/:id/drift-summary` | `GET /v1/migrations/:id/drift-summary` | UUID `:id`, empty query | `1 MiB` |
| `GET /api/migrations/:id/traces` | `GET /v1/migrations/:id/traces` | UUID `:id`, `limit`, `offset`, `parityStatus`, `driftDetected`, `routePattern` | `16 MiB` |
| `GET /api/migrations/:id/traces/:traceKey/mutations` | `GET /v1/migrations/:id/traces/:traceKey/mutations` | UUID `:id`, `TRACE_KEY_PATTERN` `:traceKey`, empty query | `1 MiB` |
| `GET /api/migrations/:id/policies` | `GET /v1/migrations/:id/policies` | UUID `:id`, `limit`, `offset` | `1 MiB` |
| `POST /api/migrations/:id/policies` | `POST /v1/migrations/:id/policies` | In-handler CSRF + UUID `:id` + empty query + `<= 16,384` B JSON (all 10 policy fields) | `1 MiB` |
| `GET /api/migrations/:id/gates` | `GET /v1/migrations/:id/gates` | UUID `:id`, `limit`, `offset` | `1 MiB` |
| `POST /api/migrations/:id/gates/evaluate` | `POST /v1/migrations/:id/gates/evaluate` | In-handler CSRF + UUID `:id` + empty query + `<= 16,384` B JSON (`windowStart?`, `windowEnd?`) | `1 MiB` |
| `POST /api/migrations/:id/rollback` | `POST /v1/migrations/:id/rollback` | In-handler CSRF + UUID `:id` + empty query + `<= 16,384` B JSON (`reason`, `label?`) | `1 MiB` |
| `POST /api/migrations/:id/gates/override` | `POST /v1/migrations/:id/gates/override` | In-handler CSRF + UUID `:id` + empty query + `<= 16,384` B JSON (`decision`, `reason`, `label?`) | `1 MiB` |

*(Note: `GET/POST /api/migrations/:id/policies` live in one `route.ts` file, totaling 11 route files and 12 HTTP operations.)*

- **Explicitly excluded routes (return `404`):** `POST /v1/ingest/correlation` (`/api/ingest/correlation`) and proxy Admin `/policy` (`/api/policy`) are **never** proxied by `@driftguard/console`.
- **In-handler CSRF & framing requirements (all 4 mutating `POST` routes, checked strictly before UUID/body validation):**
  - `Sec-Fetch-Site`: omitted, `same-origin`, or `none` (otherwise `403 FORBIDDEN`).
  - `Origin`: required, exact match against `DRIFTGUARD_CONSOLE_ORIGIN` (otherwise `403 FORBIDDEN`).
  - `X-Console-Action`: required, exact value `1` (otherwise `403 FORBIDDEN`).
  - `Content-Type`: single `application/json` (optional parameters like `; charset=utf-8` allowed; otherwise `415 UNSUPPORTED_MEDIA_TYPE`).
  - `Content-Encoding`: omitted or single `identity` (otherwise `415 UNSUPPORTED_MEDIA_TYPE`).
  - Request body: streamed cap `<= 16,384` bytes (`413 PAYLOAD_TOO_LARGE`), fatal UTF-8 decode, strict JSON, prototype-pollution and NUL/lone-surrogate rejection (`400`).
- **Response headers & transport invariants:** Every `/api/**` response sets `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy: camera=(), microphone=(), geolocation=()`, `Cache-Control: no-store`, and sanitized `X-Request-Id`. Outbound upstream requests send **only** `Accept`, `X-Request-Id`, `Connection: close`, `Authorization: Bearer <token>` (except `/v1/healthz`), and `Content-Type`/`Content-Length` on `POST` — zero `Cookie` or `X-DriftGuard-*` forwarding, zero CORS headers, zero redirects (`3xx` → `502 UPSTREAM_ERROR`), zero retries, and sanitized `Retry-After` forwarding (`<= 3,600` s) on `429 RATE_LIMITED`.
- **Additional BFF-originated safe error codes:** `UPSTREAM_ERROR` (`502`), `UPSTREAM_TIMEOUT` (`504`), and `CONFIG_ERROR` (`503`). Upstream `4xx`/`5xx` bodies pass through **only** when matching the strict `SafeErrorEnvelope` shape.

### Console Server-Only Environment Variables

| Environment Variable | Default | Allowed Range / Rules |
| :--- | :--- | :--- |
| `DRIFTGUARD_CONTROL_PLANE_URL` | Required | Valid `http://` or `https://` **origin** URL (no userinfo, path, query, or fragment; port `1..65535`). Blocks cloud metadata hosts/IPs, link-local (`169.254.0.0/16`, `fe80::/10`), unspecified (`0.0.0.0/8`, `::`), numeric obfuscated hosts, and IPv4-mapped IPv6 (`::ffff:0:0/96`). Non-loopback hosts **must** use `https:`. |
| `DRIFTGUARD_CONTROL_PLANE_TOKEN` | Required | `16..512` characters, no whitespace or C0/C1 control chars. Loaded strictly server-side; never prefixed with `NEXT_PUBLIC_`. |
| `DRIFTGUARD_CONSOLE_ORIGIN` | `http://127.0.0.1:3000,http://localhost:3000` | Comma-separated exact `http://` or `https://` origin(s) for CSRF `Origin` checks. Non-loopback hosts **must** use `https:`. |
| `DRIFTGUARD_CONTROL_PLANE_TIMEOUT_MS` | `8000` | Integer `1000..30000` ms. |

> **Explicit omission:** `DRIFTGUARD_CONSOLE_TRUST_PROXY` is **not** used or read by `@driftguard/console` (the console performs no IP-based auth or rate limiting).

---

## Collector Daemon (`@driftguard/collector`)

Implemented in [`packages/collector/`](../packages/collector/src/index.ts) (binary `driftguard-collector`; see [ADR-0012](adr/0012-listen-notify-collector.md) and [ADR-0013](adr/0013-gate-p99-column-multiset-matching-and-reconnect-grace.md)). Consumes metadata-only `pg_notify` events emitted by [`db/hooks/row_fingerprint_emitter.sql`](../db/hooks/row_fingerprint_emitter.sql), verifies authenticated connection-source `runtimeSide` binding, correlates events in `DbMutationCorrelator` using order-independent exact-`rowFingerprint` multiset matching (`CorrelationStatus`: `"matched" | "mismatch" | "unmatched" | "overflow_duplicate"`) with periodic `flushExpired()` sweeps, applies `reconnectGraceMs` suppression strictly to single-sided `"unmatched"` events during reconnect windows (`suppressedReconnectGraceDrift`), and posts bounded HMAC-SHA256-signed `orphanMutations` batches (`<= 1,900,000` UTF-8 bytes, `<= 500` items, fresh `X-DriftGuard-Timestamp` per attempt/retry) to `POST /v1/ingest/correlation`.

### Environment Variables (`loadCollectorConfigFromEnv`)

| Environment Variable | Required / Default | Allowed Range / Rules |
| :--- | :--- | :--- |
| `DRIFTGUARD_BASELINE_DATABASE_URL` | Required | Valid `postgres://` or `postgresql://` URL with non-empty database name and no control chars. Non-loopback hosts enforce `ssl: { rejectUnauthorized: true }` and reject `sslmode` `disable`, `allow`, `prefer`, or `no-verify` (`no-verify` is also rejected on loopback). |
| `DRIFTGUARD_CANDIDATE_DATABASE_URL` | Optional | Same validation as baseline URL. Must not resolve to the same normalized `(host, port, database)` as baseline (loopback aliases `localhost`, `127.*`, `::1` canonicalized together). |
| `DRIFTGUARD_COLLECTOR_CHANNELS` | `driftguard_mutations` | Comma-separated list of `1..16` unique channel names matching `^[a-z_][a-z0-9_]{0,62}$` (prototype-pollution keys rejected). |
| `DRIFTGUARD_INGEST_URL` | Required | Valid `http://` or `https://` URL to `POST /v1/ingest/correlation` (no userinfo, query, fragment, metadata/link-local/unspecified/IPv4-mapped IPv6 hosts; `https:` mandatory for non-loopback hosts). |
| `DRIFTGUARD_MIGRATION_ID` | Required | Valid UUID (lowercased internally). |
| `DRIFTGUARD_HMAC_KEY_ID` | Required | `1..128` safe key characters matching `KEY_ID_PATTERN`. |
| `DRIFTGUARD_HMAC_SECRET` | Required | `16..512` characters, non-blank, no control characters. |
| `DRIFTGUARD_COLLECTOR_MAX_QUEUED_EVENTS` | `5000` | Integer `1..100000`. |
| `DRIFTGUARD_COLLECTOR_MAX_QUEUED_BYTES` | `8388608` (`8 MiB`) | Integer `1024..67108864`. |
| `DRIFTGUARD_COLLECTOR_MAX_IN_FLIGHT_BATCHES` | `2` | Integer `1..16`. |
| `DRIFTGUARD_COLLECTOR_BATCH_SIZE` | `100` | Integer `1..500` (`MAX_ORPHAN_MUTATIONS_PER_BATCH`). |
| `DRIFTGUARD_COLLECTOR_FLUSH_INTERVAL_MS` | `500` | Integer `50..60000` ms. |
| `DRIFTGUARD_COLLECTOR_FLUSH_TIMEOUT_MS` | `5000` | Integer `100..60000` ms. |
| `DRIFTGUARD_COLLECTOR_RETRY_MAX_ATTEMPTS` | `3` | Integer `1..10` (retries only `429`, `5xx`, network/timeout; never `3xx`, `400`, `401`, `403`, `413`, `415`, or `422`). |
| `DRIFTGUARD_COLLECTOR_RECONNECT_INITIAL_MS` | `250` | Integer `50..60000` ms. |
| `DRIFTGUARD_COLLECTOR_RECONNECT_MAX_MS` | `15000` | Integer `reconnectInitialMs..300000` ms. |
| `DRIFTGUARD_COLLECTOR_RECONNECT_GRACE_MS` | `5000` | Integer `0..60000` ms. When `> 0`, checks whether an unmatched event's waiting period overlapped any disconnect/reconnect interval (`[outageStartMs, recoveredAtMs + reconnectGraceMs]`) and emits `driftAgainstBaseline: false, correlationStatus: "reconnect_degraded"` (persisted via migration `0004`, counted in `suppressedReconnectGraceDrift`) so the control plane **HOLDs** instead of silently dropping or false-rolling back. Verified two-sided `"mismatch"` events still emit as drift on TTL expiry (timeout-bounded matching), and `"overflow_duplicate"` emits on arrival. Set `0` for baseline-only single-sided collectors that expect unmatched events to emit as drift. |
| `DRIFTGUARD_COLLECTOR_KEEPALIVE_INTERVAL_MS` | `15000` | Integer `500..300000` ms (`SELECT 1` keepalive). |
| `DRIFTGUARD_COLLECTOR_KEEPALIVE_TIMEOUT_MS` | `3000` | Integer `100..60000` ms. |
| `DRIFTGUARD_COLLECTOR_CORRELATOR_MAX_ENTRIES` | `10000` | Integer `1..1000000`. |
| `DRIFTGUARD_COLLECTOR_CORRELATOR_TTL_MS` | `5000` | Integer `50..3600000` ms. |
| `DRIFTGUARD_COLLECTOR_CORRELATOR_MAX_EVENTS_PER_KEY` | `16` | Integer `1..256`. |
| `DRIFTGUARD_COLLECTOR_SHUTDOWN_TIMEOUT_MS` | `5000` | Integer `100..60000` ms. |

> **Security note:** There is **no** environment variable to disable the same-database guard (`allowSameDatabaseForTests` is programmatic-only in `loadCollectorConfig` for automated tests). Configuration errors never echo database URLs, credentials, or HMAC secrets.

### Deterministic `eventKey` Computation

Each correlated event emitted as an `orphanMutation` carries a SHA-256 idempotency key computed by `computeMutationEventKey`:

```text
eventKey = "sha256:" + sha256(UTF8(JSON.stringify([
  migrationId.toLowerCase(),
  traceKey,
  runtimeSide,
  tableName,
  operation,
  rowFingerprint,
  occurredAt
])))
```
