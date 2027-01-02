# DriftGuard Verification Reference

Every count, exit status, and check listed below maps to a reproducible command in this repository. Benchmark JSON outputs live under [`docs/benchmarks/`](benchmarks/README.md).

## Reproducible Command Matrix

| Check | Command | Verified Result |
| :--- | :--- | :--- |
| **Production dependency audit** | `npm audit --omit=dev --audit-level=high` | `0 vulnerabilities` |
| **Lint** | `npm run lint` | Exit `0` (`0` errors, `0` warnings) |
| **Formatting** | `npm run format:check` | Exit `0` |
| **Build (all 7 workspaces)** | `npm run build` | Exit `0` (`contracts` → `emitter` → `diff` → `proxy` → `collector` → `control-plane` → `console`; sets `0o755` on CLI `dist/cli.js` files) |
| **Typecheck (all 7 workspaces)** | `npm run typecheck` | Exit `0` |
| **Unit, contract, security & bundle tests** | `npm test` | `266 pass, 0 fail, 0 cancelled, 1 skip` *(267 total; Windows symlink `EPERM` skip in `@driftguard/diff`)* |
| **Offline replay CLI (`npm` script)** | `npm run replay -- --fixtures fixtures/replay/core-cases.json --format text` | `18/18 passed` |
| **Offline replay CLI (`npx` binary)** | `npx --no-install driftguard-replay --fixtures fixtures/replay/core-cases.json --format text` | `18/18 passed` *(verified in CI)* |
| **PG16 integration (`@driftguard/control-plane`)** | `npm run test:integration --workspace=@driftguard/control-plane` | `21/21 pass` *(ephemeral `postgres:16-alpine`, least-privilege `driftguard_writer`, `0001`–`0004` migrations)* |
| **PG16 integration (`@driftguard/collector`)** | `npm run test:integration --workspace=@driftguard/collector` | `6/6 pass` *(real `LISTEN/NOTIFY`, `row_fingerprint_emitter.sql` trigger hook, reconnect after `pg_terminate_backend`, `0001`–`0004` migrations)* |
| **End-to-end demo harness** | `npm run build && npm run demo` | `result: "PASS"` in `24.095s` (`5` scenarios incl. live Python/Rust DB writes + PG trigger + collector `db_row_mismatch`, plus live `next start` console checks) |
| **Proxy fault-injection benchmark** | `npm run benchmark:proxy` | `0` baseline errors across 6 fault scenarios (`healthy`, `hang`, `slow_drip`, `http_500_spike`, `reset_socket`, `oversized_body`; `p99GuardrailMs: 339.05`) |
| **Proxy load-overhead benchmark** | `npm run benchmark:load` | `passed: true`, `0` errors across `9,000` measured requests (`3,000` per mode), `0` invalid HMAC batches, `0` unredacted traces ([`proxy-load-overhead.json`](benchmarks/proxy-load-overhead.json)) |

## Per-Workspace Unit Test Breakdown (`npm test`)

Measured on `feat/credibility-hardening` (`node v24.4.1`, `win32`/`x64`):

| Workspace | Tests | Pass | Fail | Cancelled | Skipped | Notes |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `@driftguard/collector` | 15 | 15 | 0 | 0 | 0 | Config/TLS/SSRF, 7-key parser, `eventKey`, HMAC retry sink, wait-period overlap & `reconnect_degraded` HOLD |
| `@driftguard/contracts` | 47 | 47 | 0 | 0 | 0 | JSON Schema Draft 2020-12, redactor, ReDoS bounds, framing/auth, `pglite` migrations `0001`–`0004` |
| `@driftguard/diff` | 42 | 41 | 0 | 0 | 1 | Semantic diff, volatile paths, Kuhn matching, replay CLI (`1` Windows symlink `EPERM` skip) |
| `@driftguard/emitter` | 30 | 30 | 0 | 0 | 0 | `computeRowFingerprint`, multiset `DbMutationCorrelator` + `CorrelationStatus`, `BoundedMutationEmitter`, `pglite` trigger parity |
| `@driftguard/proxy` | 63 | 63 | 0 | 0 | 0 | Non-blocking tee, `ShadowQueue`, timeouts, SSRF/smuggling guards, Admin API, `write-guard` idempotency |
| `@driftguard/console` | 24 | 24 | 0 | 0 | 0 | `security-and-validation.test.mjs`, `bundle-check.test.mjs` (`.next/static/` secret isolation) |
| `@driftguard/control-plane` | 46 | 46 | 0 | 0 | 0 | Config, HTTP/framing guards, rate limiter, auth scopes, `p99_breached` & `reconnect_degraded` gate FSM, rollback webhook, worker |
| **Total** | **267** | **266** | **0** | **0** | **1** | |

## Node.js 20 / 22 / 24 Compatibility

- Root `engines.node` requires `>=20.0.0`.
- Earlier test runs on Node 20 and Node 22 cancelled 3–4 timer-driven tests in `@driftguard/control-plane` (`gate-fsm.test.mjs`, `unit.test.mjs`) because `.unref()`'d timers allowed the event loop to exit before async assertions settled (while Node 24 waited).
- Adding explicit `keepAlive` timers cleared inside `finally` resolved the divergence: **`@driftguard/control-plane` unit tests now pass `46/46, 0 cancelled` across Node 20, Node 22, and Node 24**.
- All CLI packages (`@driftguard/diff`, `@driftguard/proxy`, `@driftguard/collector`) apply cross-platform `chmodSync('dist/cli.js', 0o755)` on build so `npx --no-install driftguard-replay` works reliably on POSIX runners (and silently no-ops on Windows).

## Live Security & Hardening Verification

- **Operator console (`@driftguard/console`, live `next start` smoke check):** `29/29 PASS` against a mock upstream covering:
  - Per-request CSPRNG CSP nonces (distinct across consecutive requests, zero `'unsafe-eval'` in production).
  - In-handler CSRF enforcement strictly before UUID validation (`403 FORBIDDEN` before `400 INVALID_PAYLOAD`).
  - Strict outbound header allowlist (zero `Cookie` or `X-DriftGuard-*` forwarding).
  - Excluded routes returning `404` (`/api/ingest/correlation`, `/api/policy`).
  - Redirect blocking (`302` → `502 UPSTREAM_ERROR`).
  - `.next/static/` bundle check confirming zero server-only token/env markers (`test/bundle-check.test.mjs`).
- **Live console check inside `npm run demo` (`phase-4.2-e2e-results.json`):** `homeStatus: 200`, `uniqueNonceCsp: true`, `healthStatus: 200`, `migrationsCount: 5`, `roundingDriftTraceCount: 20`, `dbDriftRollbackVisible: true`, `missingCsrfRollbackStatus: 403`.
- **Sample candidate hardening (`examples/orders-rust/`):** `34/34` negative HTTP checks passing against the containerized non-root (`USER 10001:10001`) Rust fixture.
- **Database role & append-only enforcement:** Verified on both embedded `@electric-sql/pglite` and live `postgres:16-alpine` (`0001`–`0003` migrations, least-privilege `driftguard_writer` / `driftguard_reader` denials, superuser `gate_evaluations` `UPDATE`/`DELETE`/`TRUNCATE` rejection, and `PG == JS` `sha256:...` parity on `INSERT`/`UPDATE`/`DELETE`).

## GitHub Actions CI ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml))

Runs automatically on pushes and pull requests targeting `main`, `develop`, and `phase/**` with least-privilege `permissions: contents: read`, zero repository secrets, and `timeout-minutes: 15`:

1. **`verify` (`Build, Typecheck & Unit Tests`, Node 24 on `ubuntu-latest`):**
   - SHA-256 Git checkout, `npm ci`, `npm audit --omit=dev --audit-level=high`, `npm run lint`, `npm run format:check`, `npm run build`, **`npx --no-install driftguard-replay --fixtures fixtures/replay/core-cases.json --format text`**, `npm run typecheck`, `npm test`, and syntax checks on `scripts/demo-e2e.mjs` and `examples/orders-python/server.py`.
2. **`integration-postgres16` (`PostgreSQL 16 Integration Tests`, Node 24 on `ubuntu-latest`):**
   - SHA-256 Git checkout, `npm ci`, builds `@driftguard/contracts`, `@driftguard/emitter`, `@driftguard/diff`, `@driftguard/collector`, and `@driftguard/control-plane`, pulls `postgres:16-alpine`, runs `test:integration` for both `@driftguard/control-plane` (`21/21`) and `@driftguard/collector` (`6/6`), and cleans up ephemeral containers (`dg-cp-pg`, `dg-gate-pg`, `dg-collector-pg`) under `if: always()`.

## Related Documents

- [Benchmarks & Load-Overhead Methodology](benchmarks/README.md)
- [ADR-0010: GitHub Actions CI Workflow](adr/0010-github-actions-ci-workflow.md)
- [ADR-0013: Explicit `p99_breached` Column, Multiset Matching & Reconnect Grace](adr/0013-gate-p99-column-multiset-matching-and-reconnect-grace.md)
- [ADR-0014: Proxy Load-Overhead Benchmark & Docs Restructuring](adr/0014-proxy-load-overhead-benchmark-and-docs-restructuring.md)
