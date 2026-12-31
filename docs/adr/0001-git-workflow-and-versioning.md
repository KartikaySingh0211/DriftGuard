# ADR-0001: Git Branching, PR Governance, and SemVer Release Policy

- **Date:** 2026-12-31
- **Status:** Accepted
- **Owner:** Repository Maintainer

## Context & Problem
DriftGuard is starting Phase 1 with strict zero-downtime, security, testing, and documentation gates. Before writing application code, the repository needs a clear, enforceable Git workflow covering remote setup, secret hygiene, branch isolation per roadmap phase/sub-phase, commit formatting, PR verification gates, and versioned releases.

## Options Considered
1. **Option A — Trunk-Based Development (direct commits/PRs to `main`)**
   - *Pros:* Minimal branch overhead; fast iteration for a single maintainer.
   - *Cons / Why rejected:* No clear integration boundary for multi-sub-phase roadmap work, higher risk of mixing incomplete sub-phases with release-ready state on `main`, and weaker separation between ongoing development and SemVer-tagged releases.
2. **Option B — Full GitFlow (`main`, `develop`, `release/*`, `hotfix/*`, `feature/*`)**
   - *Pros:* Strong separation of releases and hotfixes.
   - *Cons / Why rejected:* `release/*` branch ceremony adds unnecessary overhead before `v1.0.0` while phases already provide cohesive integration milestones.
3. **Option C — Protected `main` + `develop` + `phase/*` + `feat/<phase.sub>-*` with Conventional Commits & SemVer Tags (Chosen)**
   - *Pros:* Maps cleanly to `docs/roadmap.md` phases and sub-phases, enforces PR review and engineering sign-off gates before integration, keeps `main` release-verified for annotated SemVer tags, and avoids redundant `release/*` branches.
   - *Cons:* Requires disciplined branch creation, cleanup after merge, and keeping `develop` synchronized on hotfixes.

## Decision & Trade-Offs
We adopt **Option C**, documented operationally in [`docs/git-workflow.md`](../git-workflow.md):
- `main` is strictly PR-only and release-verified; `develop` integrates completed phases/sub-phases.
- Phase branches (`phase/<number>-<slug>`) and sub-phase branches (`feat/<phase.sub>-<slug>`) isolate work, supported by `fix/`, `docs/`, `chore/`, `security/`, and `test/` prefixes.
- Commits follow Conventional Commits; feature PRs squash-and-merge into phase/`develop`, and releases merge into `main` via merge commit or fast-forward.
- Releases use annotated SemVer tags (`v0.1.0`–`v1.0.0`, with `-alpha.N`/`-rc.N` pre-releases) tied to `CHANGELOG.md`.
- **Accepted trade-off:** Extra branch/PR steps compared to trunk-based development in exchange for auditable sub-phase gates and safe rollback points.
- **Out of scope:** GitHub Actions CI workflow YAML and server-side branch protection configuration (must be configured in GitHub repository settings; tracked separately once tooling/code exists).

## Rollback / Mitigation
- If phase branches add friction for small independent sub-phases, `feat/<phase.sub>-<slug>` branches are already permitted to branch directly from `develop`.
- Policy adjustments must be captured by a superseding ADR updating `docs/git-workflow.md` in the same PR.
- Accidental pushes or bad merges are reverted with `git revert` on a new `fix/` or `security/` branch rather than rewriting shared history on `main` or `develop`.
