# ADR-0011: MIT License, Repo-Wide ESLint/Prettier Tooling & `setup-node@v5`

- **Date:** 2027-01-01
- **Status:** Accepted
- **Owner:** Repository Maintainer

## Context & Problem

Ahead of tagging **`v1.0.0`**, DriftGuard had three remaining release-readiness gaps:
1. No root `LICENSE` file clarifying open-source redistribution terms.
2. No automated repo-wide linting or formatting checks (relying on manual code reviews for unused variables, `no-explicit-any`, `eqeqeq`, and consistent formatting across all 6 workspaces and `scripts/`).
3. GitHub Actions CI emitted a deprecation annotation because `actions/setup-node@v4` targeted Node 20 on Node 24 runners.

Constraints:
- Keep tooling minimal, fast, zero runtime dependency impact (`devDependencies` only), and compatible with existing native ESM, NestJS, and Next.js 16 workspaces.
- Preserve strict security regexes (control-character validation) and secret-scrubbed error handling (avoid attaching raw `cause` errors containing unredacted child `stderr`).
- Do not change runtime behavior across any workspace.

## Options Considered

1. **Option A — Per-workspace ESLint configs (NestJS + Next.js + separate Node configs)**
   - *Pros:* Framework-specific plugin rules out of the box.
   - *Cons / Why rejected:* Adds 6 overlapping configs, heavier transitive dependency trees, and higher maintenance overhead for a small monorepo.

2. **Option B — Biome instead of ESLint + Prettier**
   - *Pros:* Single fast Rust binary.
   - *Cons / Why rejected:* Less familiar to typical TypeScript/NestJS/Next.js contributors and weaker parity with existing `typescript-eslint` rule expectations.

3. **Option C — Root flat-config ESLint (`eslint` + `@eslint/js` + `typescript-eslint`) + Prettier + MIT `LICENSE` + `actions/setup-node@v5` (Chosen)**
   - *Pros:* Single `eslint.config.mjs` and `.prettierrc.json` covering all 6 workspaces and `scripts/`; zero runtime dependency footprint (`npm audit --omit=dev` remains `0 vulnerabilities`); clean CI enforcement via `npm run lint` and `npm run format:check`; removes Node 20 deprecation warning on GitHub Actions.
   - *Cons:* One-time formatting diff across 86 source/test files (`endOfLine: "auto"` avoids Windows CRLF vs. Linux LF churn).

## Decision & Trade-Offs

- Added MIT [`LICENSE`](../../LICENSE) at repository root (`Copyright (c) 2026-2027 Kartikay Singh`) matching `README.md`.
- Added minimal repo-wide [`eslint.config.mjs`](../../eslint.config.mjs) (flat config with `@eslint/js` recommended, `typescript-eslint` recommended, `@typescript-eslint/no-explicit-any: "error"`, `eqeqeq: ["error", "always"]`, `no-console: "warn"`, and `no-control-regex: "off"` for intentional security control-character validators) and [`.prettierrc.json`](../../.prettierrc.json) + [`.prettierignore`](../../.prettierignore).
- Wired `lint`, `format`, and `format:check` in root [`package.json`](../../package.json) (bumped `version` to `"1.0.0"`) and added `npm run lint` + `npm run format:check` to [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml).
- Applied minimal surgical fixes for real lint findings: removed unused initializers in `gate-evaluator.ts` and `fault-injection.mjs`, moved cleanup rethrow outside `finally` in `scripts/demo-e2e.mjs` (`no-unsafe-finally`), and documented intentional omission of `err` `cause` in `runExecFile` (`preserve-caught-error`) to avoid leaking unredacted child `stderr`.
- Bumped `actions/setup-node@v4` → `actions/setup-node@v5` in [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml).

**Out of scope:**
- Next.js / React Hooks ESLint plugin rules (can be added later without disrupting `v1.0.0`).
- Automated formatting commits / pre-commit hooks.

## Rollback / Mitigation

- Revert the release-prep commit or remove `eslint.config.mjs`, `.prettierrc.json`, `.prettierignore`, and the CI `lint`/`format:check` steps; zero runtime code or database schemas depend on these dev tools.
- Revert `actions/setup-node@v5` to `@v4` if runner compatibility issues occur.
