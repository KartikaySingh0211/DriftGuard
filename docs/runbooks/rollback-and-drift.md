# DriftGuard Runbook: Rollback & Database Drift Response

## Purpose
Standard operating procedure when DriftGuard triggers a `HOLD` or `ROLLBACK` gate event during a phased migration.

## Severity Triggers
- **`ROLLBACK` (Hard Fail):**
  - `db_drift_count > max_db_drift_events`
  - `error_rate_delta > max_error_rate_delta`
  - `parity_rate` falls below the hard floor margin
- **`HOLD` (Soft Fail):**
  - `parity_rate < min_parity_rate` (above hard floor)
  - `p99_ratio > max_p99_ratio` for 2 consecutive windows

## Immediate Actions
1. **Verify traffic is safe:** Confirm `canary_percent` is `0%` in the Next.js console or via `GET /v1/migrations`. If auto-rollback is disabled, call `POST /v1/migrations/:id/rollback`.
2. **Freeze policy promotion:** Do not advance phase/split until root cause is resolved and re-verified in shadow mode.
3. **Inspect correlated traces:** Filter `GET /v1/migrations/:id/traces` by `parity_status=mismatch` or `drift_detected=true`.
4. **Check DB mutation events:** Compare `row_fingerprint` values between `baseline` and `candidate` on the same `trace_key` to identify rounding, schema, or ordering bugs.

## Recovery & Re-Entry
1. Fix the divergence in the candidate runtime and add the failing payload as a regression fixture executed via `npx driftguard-replay --fixtures fixtures/replay/core-cases.json` (or a dedicated fixture JSON file).
2. Re-enable `shadow` mode at a controlled percentage.
3. Require `N` consecutive `PASS` gate windows before re-entering canary rollout.