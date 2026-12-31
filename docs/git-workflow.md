# DriftGuard Git & GitHub Workflow

This document defines the mandatory Git, branching, commit, pull request, versioning, and release rules for DriftGuard.

---

## 1. Repository & Remote Setup

- **Canonical Remote (`origin`):** `https://github.com/KartikaySingh0211/DriftGuard.git`
- **Verify Remote:**
  ```bash
  git remote -v
  ```
- **Secret & Artifact Hygiene:** `.gitignore` excludes `.env*` (except `.env.example`), private keys/certificates, `node_modules/`, build outputs (`dist/`, `.next/`, `target/`), coverage reports, and local/temporary database files. Never force-add ignored files (`git add -f`).
- **Pre-Commit Safety Check:** Confirm `git status` and `git diff --cached` contain no secrets, tokens, PII fixtures, or unrelated changes before committing.

---

## 2. Branching Strategy

| Branch / Pattern | Branched From | Merged Into | Merge Strategy | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `main` | — | — | Merge commit or fast-forward from `develop` | Protected, release-verified branch. **Direct pushes are strictly forbidden.** |
| `develop` | `main` | `main` (via release PR) | Squash-and-merge from feature/phase PRs | Integration branch for completed phases and sub-phases. |
| `phase/<number>-<slug>` | `develop` | `develop` | Squash-and-merge or PR merge after sub-phases pass | Groups related sub-phases for one roadmap phase (e.g., `phase/1-contracts-schema`). |
| `feat/<phase.sub>-<slug>` | `phase/<number>-<slug>` (or `develop` if independent) | Corresponding phase branch (or `develop`) | **Squash-and-merge** | Scoped roadmap sub-phase work (e.g., `feat/1.1-data-ingestion-contracts`). |
| `fix/<slug>` | Affected base (`develop` or phase branch; `main` only for hotfixes) | Same base branch | Squash-and-merge | Bug fixes outside an active feature branch. |
| `docs/<slug>` | `develop` (or active phase branch) | Same base branch | Squash-and-merge | Documentation, runbook, or ADR-only updates. |
| `chore/<slug>` | `develop` (or active phase branch) | Same base branch | Squash-and-merge | Tooling, CI, dependency, or repo hygiene changes. |
| `security/<slug>` | Affected base (`develop`, phase branch, or `main` for urgent fixes) | Same base branch | Squash-and-merge | Security, auth, redaction, or isolation fixes. |
| `test/<slug>` | `develop` (or active phase branch) | Same base branch | Squash-and-merge | Standalone test coverage, fixtures, or fault-injection harnesses. |

### Branch Lifecycle Rules
1. **No Direct Commits to `main`:** All changes reach `main` via reviewed PR from `develop` (or an emergency `fix/` / `security/` hotfix PR that is immediately back-merged into `develop`).
2. **Branch Protection (GitHub Settings):** Configure GitHub branch protection rules on `main` (and recommended on `develop`) to require pull requests, status checks, and up-to-date branches while blocking force pushes and deletions.
3. **Sub-Phase Isolation:** Keep every `feat/<phase.sub>-<slug>` branch strictly scoped to one roadmap sub-phase in [`docs/roadmap.md`](./roadmap.md).
4. **Cleanup:** Delete merged feature, fix, docs, chore, security, and test branches promptly after merge (`git branch -d <branch>` and `git push origin --delete <branch>`).

---

## 3. Commit Rules (Conventional Commits)

All commit messages MUST follow [Conventional Commits](https://www.conventionalcommits.org/):

```text
<type>(<optional-scope>): <short imperative summary>

[optional body explaining context, trade-offs, or verification]
[optional footer: ADR ref, issue ref, BREAKING CHANGE]
```

### Allowed Types
- `feat`: New feature, schema, contract, proxy rule, endpoint, or UI capability.
- `fix`: Bug fix or regression repair.
- `docs`: Documentation, ADR, runbook, or changelog updates.
- `test`: Adding or updating unit, integration, contract, fault-injection, or replay tests.
- `refactor`: Code restructuring with no intended behavioral change.
- `chore`: Repository setup, tooling, build config, CI, or dependency maintenance.
- `security`: Redaction, auth, isolation, header-injection, or boundary hardening.

### Examples
- `feat(schema): add traffic_traces and db_mutation_events migrations`
- `security(redaction): scrub authorization headers and bearer tokens before persist`
- `test(diff): cover NaN, rounding epsilon, and reordered key edge cases`
- `docs(adr): record ADR-0002 for PostgreSQL schema and trace_key design`
- `chore(git): initialize repository governance and .gitignore`

---

## 4. Pull Request Rules & Required Template

GitHub auto-populates this checklist from [`.github/pull_request_template.md`](../.github/pull_request_template.md). Every PR MUST include:

1. **Summary & Scope:** Concise description of changes and explicit roadmap sub-phase link (e.g., `Phase 1.1` from [`docs/roadmap.md`](./roadmap.md)).
2. **ADR Link:** Path to the mandatory ADR (`docs/adr/NNNN-*.md`) documenting options considered, rejected alternatives, trade-offs, and rollback plan.
3. **Verification Steps & Output:** Exact commands executed and observed results (pass/fail/skip counts, lint/typecheck exit codes, or benchmark artifacts). No unverified claims.
4. **Engineering Sign-Off Checklist:**
   - [ ] **Testing:** `PASS` (reproducible tests, no flaky or skipped critical paths)
   - [ ] **Code Quality:** `PASS` (types, lint, error handling, structured logs, no dead code)
   - [ ] **Security & Privacy:** `PASS` (required when touching auth, redaction, ingestion, proxy, SQL, or headers)
   - [ ] **Documentation:** `PASS` (`README.md`, `docs/architecture.md`, `docs/api-contracts.md`, `docs/runbooks/`, `docs/adr/`, and `CHANGELOG.md` updated as applicable)
   - [ ] **Review:** `APPROVE` (safety invariants, backward compatibility, blast radius, and ADR completeness verified)

### Merge Strategy Rules
- **Feature / supporting branches → phase branch or `develop`:** **Squash-and-merge** (keeps history linear and tied to Conventional Commit PR titles), then delete the source branch.
- **Phase branch → `develop`:** **Squash-and-merge** (or merge commit only if explicitly needed to preserve per-sub-phase milestones).
- **`develop` → `main` (Releases):** **Merge commit** (preferred for explicit release boundaries) or clean **fast-forward**, never rebase-force-pushing `main`.

---

## 5. Versioning & Git Tags (SemVer)

DriftGuard uses **Semantic Versioning** (`vMAJOR.MINOR.PATCH`):
- `MAJOR`: Breaking API, ingestion contract, schema, or operational behavior changes (once `v1.0.0` is reached).
- `MINOR`: Backward-compatible new capabilities or completed roadmap phases.
- `PATCH`: Backward-compatible bug fixes, security patches, or doc/ops corrections.
- **Pre-releases:** Use `-alpha.N` or `-rc.N` suffixes when cutting pre-release checkpoints (e.g., `v0.1.0-alpha.1`, `v1.0.0-rc.1`).

### Milestone Tag Mapping
| Tag | Roadmap Milestone |
| :--- | :--- |
| `v0.1.0` | Phase 1 complete — Contracts, Schema & Replay Harness |
| `v0.2.0` | Phase 2 complete — Shadow Proxy & Side-Effect Guard |
| `v0.3.0` | Phase 3 complete — Control Plane & Gate Engine |
| `v0.4.0` | Phase 4 complete — Cutover Console & Demo Benchmark |
| `v1.0.0` | Release-ready, documented, benchmarked DriftGuard |

### Tagging Requirements
1. Every tag MUST be an **annotated** Git tag:
   ```bash
   git checkout main
   git pull --ff-only origin main
   git tag -a v0.1.0 -m "Release v0.1.0: Phase 1 — Contracts, Schema & Replay Harness"
   git push origin v0.1.0
   ```
2. Every tag MUST point to a verified commit on `main`.
3. Every tag MUST have a matching entry in [`CHANGELOG.md`](../CHANGELOG.md) following the Keep a Changelog format.

---

## 6. Quick Command Reference

```bash
# Start a phase branch from develop
git checkout develop
git checkout -b phase/1-contracts-schema

# Start a sub-phase feature branch from the phase branch
git checkout phase/1-contracts-schema
git checkout -b feat/1.1-data-ingestion-contracts

# Verify clean working tree and remotes
git status
git remote -v

# Clean up merged local branch
git branch -d feat/1.1-data-ingestion-contracts
```
