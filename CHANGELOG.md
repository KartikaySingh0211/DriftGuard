# Changelog

All notable changes to **DriftGuard** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Git branching, Conventional Commits, PR sign-off, and SemVer release workflow in [`docs/git-workflow.md`](./docs/git-workflow.md).
- Auto-populated pull request checklist in [`.github/pull_request_template.md`](./.github/pull_request_template.md).
- Repository `.gitignore` excluding secrets, environment files, dependencies, build artifacts, coverage outputs, and temporary database files.
- Initial architecture and planning documentation (`README.md`, `docs/roadmap.md`, `docs/architecture.md`, `docs/api-contracts.md`, `docs/adr/0000-template.md`, `docs/runbooks/rollback-and-drift.md`).
- ADR recording Git workflow, branching model, PR gates, and SemVer policy in [`docs/adr/0001-git-workflow-and-versioning.md`](./docs/adr/0001-git-workflow-and-versioning.md).

## Planned Release Milestones

- **`v0.1.0`** — Phase 1 complete: Contracts, Schema & Replay Harness.
- **`v0.2.0`** — Phase 2 complete: Shadow Proxy & Side-Effect Guard.
- **`v0.3.0`** — Phase 3 complete: Control Plane & Gate Engine.
- **`v0.4.0`** — Phase 4 complete: Cutover Console & Demo Benchmark.
- **`v1.0.0`** — Release-ready, documented, benchmarked DriftGuard.
