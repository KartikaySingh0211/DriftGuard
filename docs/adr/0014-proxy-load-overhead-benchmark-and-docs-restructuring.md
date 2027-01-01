# ADR-0014: Proxy Load-Overhead Benchmark & Documentation Restructuring

- **Date:** 2027-01-01
- **Status:** Accepted
- **Owner:** Repository Maintainer

## Context & Problem

DriftGuard previously published a 6-scenario fault-injection benchmark (`npm run benchmark:proxy`) demonstrating baseline timeout isolation, plus a 100-request end-to-end demo (`npm run demo`). However, two credibility and readability gaps remained:

1. **No multi-thousand-request proxy overhead benchmark:** Operators evaluating DriftGuard could not inspect reproducible latency (`p50`, `p95`, `p99`), throughput (`rps`), or RSS memory numbers comparing direct baseline traffic vs. proxied baseline-only traffic vs. `100%` shadowed traffic with live pre-egress redaction and HMAC-signed ingest verification.
2. **Dense, phase-heavy documentation layout:** Detailed test matrices, CI job inventories, security check counts, and benchmark notes were spread inline across `README.md`, making onboarding harder and burying key architectural lessons and trade-offs. Readers also lacked a concise non-demo migration walkthrough and an explicit place for a short demo video/GIF.

Constraints:
- Benchmark scripts must run cleanly in a single local command with zero external tools or cloud accounts, zero PII, zero hardcoded secrets, and sanitized JSON output.
- Every published number must come verbatim from reproducible JSON artifacts — no extrapolated multi-host production claims.
- Do not fabricate production customer metrics; any case study must be transparently framed as an illustrative engineering walkthrough grounded in implemented behavior and verified failure modes.

## Options Considered

### 1. Proxy Overhead Benchmarking Methodology
- **Option A — External load generator (k6 / wrk / autocannon) against separate processes**
  - *Pros:* Eliminates single-process event-loop contention between client, proxy, and mock upstreams.
  - *Cons / Why rejected:* Adds external binary dependencies that break `npm run` reproducibility on Windows/Linux/macOS developer machines and CI runners without extra installation steps.
- **Option B — Built-in Node.js `9,000`-request loopback harness using real `@driftguard/proxy` defaults and real HMAC ingest verification (Chosen)**
  - *Pros:* Zero extra dependencies (`npm run benchmark:load`); exercises the real `createProxy(...)` data path, `BoundedTraceSink`, pre-egress redaction (`totalRedactedFields`), and constant-time HMAC signature verification (`timingSafeEqual`); emits sanitized machine-readable JSON to [`docs/benchmarks/proxy-load-overhead.json`](../benchmarks/proxy-load-overhead.json).
  - *Cons:* All components (load client, baseline server, candidate server, mock ingest, active proxy) share one Node.js process over loopback (`127.0.0.1`), so CPU/GC/event-loop contention inflates absolute proxy latency deltas and merges RSS across all actors. Mitigated by documenting `scope: "single_process_loopback"`, `measurementNotes.rssScope`, and explicit caveats alongside every published number.

### 2. Documentation Structure & Verification Reference
- **Option A — Keep full verification matrices and security notes inline in `README.md`**
  - *Pros:* Everything in one file.
  - *Cons / Why rejected:* Bloats the repository landing page, obscures core capabilities and real trade-offs, and mixes operator verification checklists with high-level evaluation guidance.
- **Option B — Split into concise `README.md` + `docs/verification.md` + `docs/case-studies/orders-pricing-migration.md` (Chosen)**
  - *Pros:* `README.md` stays scannable with a crisp `Decisions and lessons` section, preserved screenshots, and a clean placeholder slot for a 60–90s demo video/GIF (no broken image tags); [`docs/verification.md`](../verification.md) holds the exact command matrix, Node 20/22/24 compatibility, PG16 integration counts, and security checks; [`docs/case-studies/orders-pricing-migration.md`](../case-studies/orders-pricing-migration.md) walks through a concrete `POST /v1/pricing/quote` Python → Rust migration including honest blind spots.
  - *Cons:* Adds two additional docs to keep in sync when test counts or benchmark outputs change.

### 3. Case Study Framing
- **Option A — Invented customer migration metrics**
  - *Pros:* Reads like marketing proof.
  - *Cons / Why rejected:* Violates DriftGuard's strict evidence standard against unverified or fabricated claims.
- **Option B — Transparently labeled engineering walkthrough of `POST /v1/pricing/quote` (Python → Rust) grounded in implemented capabilities and verified failure modes (Chosen)**
  - *Pros:* Gives engineers a realistic mental model of rollout stages, what DriftGuard catches, and what still requires human verification — without fabricating business metrics.
  - *Cons:* Explicitly labeled illustrative rather than a customer testimonial.

## Decision & Trade-Offs

1. **Add `packages/proxy/scripts/load-overhead-benchmark.mjs` and root script `npm run benchmark:load`:**
   - Runs three sequential modes over loopback (`127.0.0.1:0`, keep-alive HTTP agents, `300` warmup + `3,000` measured requests per mode = `9,000` measured requests at `concurrency: 25`, `275`-byte synthetic JSON order payload):
     - `direct_baseline` — client directly to baseline HTTP server.
     - `proxied_baseline_only` — through `@driftguard/proxy` with `shadowPercent: 0`.
     - `proxied_shadow_100` — through `@driftguard/proxy` with `shadowPercent: 100`, default queue/timeout limits (`dropPolicy: "drop_newest"`, `candidateTimeoutMs: 250`, `maxShadowQueueSize: 1000`, `maxShadowQueueBytes: 8388608`, `maxInFlightShadow: 64`, `maxQueueWaitMs: 500`), real pre-egress redaction, and real HMAC-SHA256 ingest verification.
   - Captures nearest-rank latency percentiles (`minMs`, `p50Ms`, `p95Ms`, `p99Ms`, `maxMs`), throughput (`rps`), shared-process RSS (`rssStartMiB`, `rssEndMiB`, `rssDeltaMiB`), shadow/sink drain counters (after up to `4,000` ms settle wait), and ingest verification counters (`invalidHmacBatches`, `invalidPayloadBatches`, `unredactedTraces`).
   - Writes sanitized output to [`docs/benchmarks/proxy-load-overhead.json`](../benchmarks/proxy-load-overhead.json) (no hostnames, usernames, absolute paths, or secrets). Recorded baseline run (`node v24.4.1`, `win32`/`x64`, `12` CPUs): `0` errors across all `9,000` requests, `0` drops, `0` invalid HMAC batches, `0` unredacted traces, `totalRedactedFields: 9000`, `proxied_baseline_only` p99 `+12.33` ms (`throughputRatio: 0.455`), and `proxied_shadow_100` p99 `+23.57` ms (`throughputRatio: 0.206`, `rssDeltaMiB: 103.12`).
2. **Restructure documentation:**
   - Created [`docs/verification.md`](../verification.md) with the complete reproducible command matrix, Node 20/22/24 compatibility notes, live PG16 counts, console security checks, and CI overview.
   - Created [`docs/case-studies/orders-pricing-migration.md`](../case-studies/orders-pricing-migration.md) walking through a `POST /v1/pricing/quote` Python → Rust migration (explicitly labeled illustrative).
   - Updated [`docs/benchmarks/README.md`](../benchmarks/README.md) with the load-overhead table/caveats and regenerated `phase-4.2-e2e-results.json` figures.
   - Streamlined [`README.md`](../../README.md) with a clean 60–90s demo video/GIF placeholder slot (no broken `<img>` tag), a concise `Decisions and lessons` section (plain 2-sentence intro, 2 real trade-offs, and 1 real bug fixed), preserved screenshots, and tight links to `docs/verification.md`, `docs/benchmarks/README.md`, and `docs/case-studies/orders-pricing-migration.md`.

### Accepted Trade-Offs
- **Single-process loopback skew:** Reported latency deltas and `+103.12 MiB` RSS delta in `proxied_shadow_100` overstate per-proxy overhead relative to a dedicated multi-host deployment because one Node.js event loop and heap host all five actors simultaneously.
- **Manual video capture:** The demo video/GIF slot in `README.md` uses a documented placeholder path (`docs/assets/demo/driftguard-demo.gif` / `.mp4`) until a maintainer records and commits the clip.

### Explicitly Out of Scope
- Multi-host distributed load testing across dedicated proxy, upstream, PostgreSQL, and control-plane nodes.
- Continuous performance regression gating in GitHub Actions (shared CI runners have noisy neighbors).
- Replacing the custom zero-dependency Node.js proxy with Envoy or Rust.

## Rollback / Mitigation

1. **Revert documentation layout:** Standard Git revert restores the prior `README.md` layout without touching any runtime code, schemas, or contracts.
2. **Remove benchmark script:** Delete `packages/proxy/scripts/load-overhead-benchmark.mjs` and the `benchmark:load` entries in root and proxy `package.json`; zero runtime packages import it.
3. **Avoid misinterpretation:** Keep the `single_process_loopback` scope label and RSS caveat adjacent to every quoted load-benchmark number; re-run `npm run benchmark:load` on dedicated multi-host hardware before citing production capacity targets.
