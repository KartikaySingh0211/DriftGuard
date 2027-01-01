# ADR-0010: GitHub Actions CI Workflow & PostgreSQL 16 Integration Verification

- **Date:** 2027-01-01
- **Status:** Accepted
- **Owner:** Repository Maintainer

## Context & Problem

DriftGuard spans six npm workspaces (`@driftguard/contracts`, `@driftguard/emitter`, `@driftguard/diff`, `@driftguard/proxy`, `@driftguard/control-plane`, `@driftguard/console`) plus Python/Rust benchmark fixtures and PostgreSQL 16 integration tests that verify schema constraints, composite foreign keys, least-privilege `driftguard_writer` role enforcement, append-only `gate_evaluations` triggers, advisory locking, and rollback audit trails. Previously, verification relied solely on manual local runs before merging.

Constraints:
- Require **zero repository secrets** so pull requests from forks and contributors run safely.
- Enforce **least-privilege** workflow permissions (`permissions: contents: read`, `persist-credentials: false`).
- Build all workspaces in dependency order before `typecheck` and `npm test` (including `next build` so `@driftguard/console`'s `bundle-check.test.mjs` actually inspects `.next/static/` instead of skipping).
- Reuse the repository's existing ephemeral Docker-based PostgreSQL 16 integration suites (`integration-pg.test.mjs`, `integration-gate-pg.test.mjs`) rather than maintaining a parallel CI-only database bootstrap path.
- Keep execution fast and cancel superseded runs on the same ref.

## Options Considered

1. **Option A — GitHub Actions `services: postgres:16-alpine` with duplicated schema setup**
   - *Pros:* Built-in GitHub Actions service container lifecycle.
   - *Cons / Why rejected:* Both `apps/control-plane/test/integration-pg.test.mjs` and `integration-gate-pg.test.mjs` already launch isolated `postgres:16-alpine` containers (`dg-cp-pg`, `dg-gate-pg`), apply `0001_initial_schema.sql`, create least-privilege `driftguard_writer`, and bind ephemeral ports directly via Docker. Duplicating setup in YAML would drift from local test behavior and require refactoring both suites to accept external connection strings.

2. **Option B — Single monolithic CI job running build, tests, and integration tests sequentially**
   - *Pros:* Runs `npm ci` once instead of twice.
   - *Cons / Why rejected:* Mixes fast unit/build feedback with Docker image pulls and container startup in a single check, hiding whether a failure came from compilation/types vs. database integration.

3. **Option C — Full `npm run demo` (including Dockerized Rust build) on every push**
   - *Pros:* Exercises the full Phase 4.2 demo harness on every commit.
   - *Cons / Why rejected:* Pulling and compiling `rust:1.86-alpine` plus starting five services adds significant runtime and registry-flake risk on every docs/UI commit. Better kept as an optional scheduled or release-gate workflow later.

4. **Option D — Two parallel least-privilege jobs (`verify` and `integration-postgres16`) (Chosen)**
   - *Pros:* Distinct GitHub PR status checks for build/typecheck/unit/audit vs. live PostgreSQL 16 integration tests; zero secrets; reuses exact local Docker test suites; pre-pulls `postgres:16-alpine` cleanly; includes `if: always()` container cleanup; cancels outdated runs via `concurrency`.
   - *Cons:* Runs `npm ci` twice (mitigated via `actions/setup-node` npm cache). Uses `@v4` major tags rather than immutable commit SHAs in this initial revision (recorded below as a follow-up hardening item).

## Decision & Trade-Offs

Adopted **Option D** in [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml):
- Triggers on `push` and `pull_request` for `main`, `develop`, and `phase/**`.
- Top-level `permissions: contents: read`, `persist-credentials: false`, `timeout-minutes: 15` per job, and `concurrency` cancellation.
- **`verify` job (Node 24, `ubuntu-latest`):** Native SHA-256 checkout (`git init --object-format=sha256`), `npm ci`, `npm audit --omit=dev --audit-level=high`, `npm run build` (all 6 workspaces incl. `next build`), `npm run typecheck`, `npm test` (including client bundle secret-isolation checks and the symlink test on Linux), plus syntax checks on `scripts/demo-e2e.mjs` and `examples/orders-python/server.py`.
- **`integration-postgres16` job (Node 24, `ubuntu-latest`):** Native SHA-256 checkout (`git init --object-format=sha256`), `npm ci`, builds `@driftguard/contracts` → `@driftguard/emitter` → `@driftguard/diff` → `@driftguard/control-plane`, pulls `postgres:16-alpine`, runs `npm run test:integration --workspace=@driftguard/control-plane`, and guarantees cleanup with `if: always()`.

**Why native `git init --object-format=sha256` instead of `actions/checkout@v4`:**
DriftGuard's GitHub remote uses the SHA-256 Git object format. `actions/checkout@v4` pre-initializes an empty SHA-1 repository before running `git fetch`, which fails with `fatal: couldn't find remote ref <sha256>`. Initializing with `--object-format=sha256`, passing ref/SHA via `env:`, using zero credentials on public checkout, and asserting `git rev-parse HEAD == CHECKOUT_SHA` keeps CI both compatible and credential-free. (If the repository is later made private, inject a short-lived `github.token` via ephemeral `-c http.https://github.com/.extraheader` without persisting it to `.git/config`.)

**Accepted trade-offs & out of scope:**
- `actions/setup-node@v4` currently references a major tag rather than an immutable commit SHA; SHA pinning (e.g., via Dependabot/Renovate) is a recommended future hardening pass once verified against GitHub.
- Full `npm run demo` (Dockerized Rust candidate), Playwright browser E2E tests, and ESLint/Prettier checks remain out of scope for this workflow.

## Rollback / Mitigation

- Delete or disable [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) if runner issues block merges; no application code, database schema, or npm scripts depend on it.
- All CI checks remain reproducible locally via `npm run build && npm run typecheck && npm test` and `npm run test:integration --workspace=@driftguard/control-plane`.
- If `postgres:16-alpine` pulls hit Docker Hub rate limits, configure a cached registry mirror or pull-through proxy via workflow env without altering test suites.
