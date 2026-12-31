## Summary & Scope
- **Roadmap Sub-Phase / Phase:** <!-- e.g., Phase 1.1 (`feat/1.1-data-ingestion-contracts`) -->
- **Summary:**
  - <!-- Concise bullet summary of changes -->

## Mandatory ADR Reference
- **ADR Link:** <!-- e.g., `docs/adr/0002-<slug>.md` (must include Context, Options Considered + rejected reasons, Decision & Trade-Offs, Rollback/Mitigation) -->

## Documentation Sync
- [ ] `README.md` (if quickstart, layout, or commands changed)
- [ ] `docs/architecture.md` (if topology, data flows, or invariants changed)
- [ ] `docs/api-contracts.md` (if routes, auth, schemas, limits, or redaction changed)
- [ ] `docs/runbooks/` (if operator procedures or rollback steps changed)
- [ ] `CHANGELOG.md` (if user-facing or release milestone changes)
- [ ] Not applicable (explain why): <!-- reason -->

## Verification Steps & Output
<!-- Paste exact commands run and real observed outputs (pass/fail/skip counts, lint/typecheck exit codes, benchmark artifacts). No unverified claims. -->
```text
<command and output>
```

## Safety & Zero-Downtime Checklist
- [ ] Shadowing/mirroring remains non-blocking and bounded (if applicable)
- [ ] Non-idempotent writes (`POST`, `PUT`, `PATCH`, `DELETE`) default to isolated/gated/dry-run handling (if applicable)
- [ ] Secrets, tokens, and PII are scrubbed/redacted before persistence or logging (if applicable)
- [ ] Database drift and error-rate spikes take priority over latency improvements in gating (if applicable)

## Engineering Sign-Off Checklist
- [ ] **Testing:** `PASS` — reproducible tests, no flaky or skipped critical paths
- [ ] **Code Quality:** `PASS` — types, lint, error handling, structured logs, no dead code
- [ ] **Security & Privacy:** `PASS` — required when touching auth, redaction, ingestion, proxy, SQL, or headers (or mark `N/A` with reason)
- [ ] **Documentation:** `PASS` — ADRs and affected docs updated with verified facts only
- [ ] **Review:** `APPROVE` — safety invariants, backward compatibility, blast radius, and ADR completeness verified

## Merge Notes
- Feature/supporting PRs → phase branch or `develop`: **squash-and-merge** and delete source branch.
- Release PR (`develop` → `main`): **merge commit** (or fast-forward), then tag annotated SemVer release on `main`.
