# ADR-0004: Non-Blocking Shadow Proxy Architecture and Timeout Isolation

- **Date:** 2026-12-31
- **Status:** Accepted
- **Owner:** Repository Maintainer

## Context & Problem
DriftGuard Phase 2, Sub-Phase 2.1 introduces the data-plane reverse proxy (`@driftguard/proxy`, CLI `driftguard-proxy`) that serves baseline traffic synchronously while mirroring a configurable percentage of requests asynchronously to a candidate runtime for verification.

The proxy must satisfy strict zero-downtime, memory-safety, security, and pre-egress privacy requirements:

- **Non-blocking baseline protection:** Candidate hangs, slow-drip responses, HTTP 5xx spikes, TCP resets, or oversized payloads must never stall, fail, or materially degrade baseline response latency or availability.
- **Bounded memory and concurrency:** Under sustained candidate slowdown or bursty uploads, in-flight tasks, queued payloads, active request-body tee buffers, and trace-sink buffers must all stay strictly bounded with explicit drop policies (`drop_newest` default, zero automatic retries) so the proxy cannot OOM.
- **Safe write-path defaults (pre-Phase 2.2):** Non-idempotent HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`) must remain baseline-only by default unless explicit opt-in flags are configured (`allowNonIdempotentShadow: true` for shadow, or `sideEffectMode: "live_canary"` with `allowLiveWrites: true` and `shadowPercent: 0` for canary).
- **SSRF and request-smuggling defense:** Untrusted inbound requests must be validated against CRLF/control-character injection, absolute-form/authority-form/`*`/`//`/backslash request targets, duplicate `Host`, conflicting `Content-Length`, ambiguous `Transfer-Encoding` + `Content-Length`, hop-by-hop smuggling, and spoofed `X-DriftGuard-*` / `X-Forwarded-*` headers. Configured upstream and ingest URLs must reject cloud metadata and link-local addresses.
- **Admin isolation and fail-closed auth:** Health, metrics, and runtime policy mutation endpoints must be isolated from public traffic on a separate loopback listener by default and require a strong bearer token (`>= 16` characters) whenever bound to a non-loopback address.
- **Pre-egress redaction and correlation:** Any captured headers, route patterns, or JSON body previews must be scrubbed via `@driftguard/contracts` *before* entering the bounded trace sink or leaving the proxy over HMAC-SHA256-signed HTTPS batches.

## Options Considered

### 1. Proxy Implementation Strategy
1. **Option A — Envoy / NGINX Sidecar Shadowing**
   - *Pros:* Battle-tested C++/C L7 data planes with built-in HTTP traffic mirroring, high multi-Gbps throughput, and native TLS/mTLS termination.
   - *Cons / Why rejected:* Adds a separate external runtime and configuration DSL, making tight coupling to DriftGuard's `trace_key` generation, deterministic SHA-256 bucketing, pre-egress `@driftguard/contracts` PII/secret redaction, bounded `row_fingerprint` correlation (Phase 2.2), and single-command local/CI reproducible fault-injection benchmarks significantly harder to build, test, and audit without tribal operational knowledge.
2. **Option B — Gateway-Only Routing (Cloud / API Gateway Mirroring)**
   - *Pros:* Avoids introducing an extra proxy hop when traffic already traverses a managed cloud gateway.
   - *Cons / Why rejected:* Introduces cloud-vendor lock-in, inconsistent timeout/queue/drop-policy observability across providers, weak support for custom pre-egress redaction and `X-DriftGuard-*` header invariants, and no portable self-hosted local/CI path for gating non-idempotent writes.
3. **Option C — Custom Zero-Dependency Node.js Proxy (`@driftguard/proxy`, Chosen)**
   - *Pros:* Uses only Node.js built-ins (`node:http`, `node:https`, `node:crypto`, `node:perf_hooks`) plus `@driftguard/contracts` (zero external runtime dependencies). Provides separate bounded keep-alive `Agent` pools for baseline and candidate, direct `rawHeaders` smuggling inspection, explicit `AbortController` + timer + `destroy()` teardown, item-and-byte-bounded `ShadowQueue` with stale-item shedding, a separate loopback admin server, direct reuse of `@driftguard/contracts` redaction/HMAC helpers, and self-contained fault-injection testing (`npm run benchmark:proxy`).
   - *Cons:* Single-process Node.js event-loop throughput ceiling is lower than C++/Rust proxies such as Envoy for extreme multi-Gbps edge deployments; TLS termination is left to an upstream ingress/load balancer in v1.

### 2. Key Sub-Decisions & Rejected Alternatives
1. **Admin Listener Topology**
   - *Rejected — Multiplexed routes on public proxy port:* Risk of accidentally exposing `/metrics` or `PUT /policy` to external clients if ingress path filters drift.
   - *Chosen — Separate `http.Server` listener (default `127.0.0.1:9090`):* Structural separation between data plane and operator control listener. Non-loopback binding fails closed at startup unless `adminToken` (`>= 16` chars) is set; duplicate `Authorization` headers are rejected, and tokens are compared in constant time via SHA-256 digests + `crypto.timingSafeEqual`.
2. **Queue Overflow & Failure Policy**
   - *Rejected — Unbounded queues or automatic candidate retries:* Amplifies latency spikes during candidate outages and causes unbounded memory growth / OOM crashes.
   - *Chosen — Bounded `ShadowQueue` (`drop_newest` default, optional `drop_oldest`) with zero retries:* Enforces both item (`maxShadowQueueSize`, default `1,000`) and byte (`maxShadowQueueBytes`, default `8 MiB`) caps, concurrency cap (`maxInFlightShadow`, default `64`), stale-item shedding (`maxQueueWaitMs`, default `500` ms), and explicit low-cardinality counters (`droppedNewest`, `droppedOldest`, `droppedStale`, `droppedConcurrency`).
3. **Request/Response Body Handling**
   - *Rejected — Full request/response buffering before forwarding:* Adds tail latency to baseline responses and exposes memory to large uploads or multi-megabyte candidate responses.
   - *Chosen — Synchronous baseline streaming with backpressure + capped shadow tee:* Inbound chunks stream directly to baseline using `pause()`/`resume()` drain backpressure. Only shadow-selected requests tee up to `maxShadowRequestBytes` (default `64 KiB`) into a buffer tracked by the shared `activeShadowCaptureBytes` cap against `maxShadowQueueBytes`. Candidate shadow responses abort immediately once bytes exceed `maxCandidateResponseBytes` (default `64 KiB`), and compressed (`content-encoding` other than `identity`) or non-JSON bodies are never decoded or buffered as previews.
4. **Upstream SSRF & Metadata Blocking**
   - *Rejected — Hostname string prefix checks or trusting caller URLs:* Easily bypassed by trailing DNS dots, IPv6 zone IDs, or IPv4-mapped IPv6 literals (`::ffff:169.254.169.254`, `::ffff:a9fe:a9fe`).
   - *Chosen — Unconditional cloud-metadata blocking + link-local blocking:* `validateUpstreamUrl` allows only `http:`/`https:`, rejects userinfo/query/fragment/control chars and invalid ports, normalizes brackets/zone IDs/trailing dots/IPv4-mapped IPv6/expanded `fd00:ec2::254`, unconditionally blocks known cloud-metadata endpoints (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`, `metadata.google.internal`, `metadata.goog`), and blocks `169.254.0.0/16` and `fe80::/10` link-local ranges unless `allowLinkLocalForTests: true` is explicitly set for tests.
5. **Trace Export Transport**
   - *Rejected — Plaintext HTTP ingest for remote hosts or unbounded retry buffers:* Risks leaking redacted telemetry metadata or HMAC headers over cleartext networks and accumulating memory when the control plane is unreachable.
   - *Chosen — `BoundedTraceSink` requiring `https:` for non-loopback `ingestUrl`:* Dynamically splits batches to fit `MAX_INGEST_PAYLOAD_BYTES` (`2 MiB`) minus `512`-byte envelope reserve, drops individual traces exceeding that cap, signs exact UTF-8 payload bytes using `computeHmacSignature`, ignores proxy environment variables, never follows redirects, enforces `sinkFlushTimeoutMs` (default `2,000` ms), and performs zero automatic retries. Remote plaintext `http:` fails closed at startup unless `allowInsecureIngestForTests: true`.
6. **Traffic Split Bucketing**
   - *Rejected — Floating-point percentages or `Math.random()`:* Floating-point rounding ambiguities near `0`/`100` and non-deterministic decision paths.
   - *Chosen — Integer `0..100` percentages with SHA-256 `% 100` bucketing:* `selectRouteBucket` hashes the CSPRNG `traceKey` (`dg-<uuid>`) with SHA-256 and takes `readUInt32BE(0) % 100` (`canaryPercent` evaluated first, then `shadowPercent`, then `baseline_only`), enforcing `shadowPercent + canaryPercent <= 100`.

## Decision & Trade-Offs
We adopt **Option C — the custom zero-dependency Node.js reverse proxy (`@driftguard/proxy`)** with separate baseline/candidate `Agent` pools, separate loopback admin listener, item-and-byte-bounded `ShadowQueue` (`drop_newest` default), streaming baseline forwarding with capped shadow tee, unconditional SSRF/smuggling guards, `https:`-enforced remote `ingestUrl`, SHA-256 integer bucketing, and pre-egress `@driftguard/contracts` redaction.

Artifacts implementing this decision:
- [`packages/proxy/`](../../packages/proxy/) (`cli.ts`, `config.ts`, `http-utils.ts`, `logger.ts`, `metrics.ts`, `proxy.ts`, `shadow-queue.ts`, `trace-sink.ts`, `types.ts`, `index.ts`)
- [`packages/proxy/scripts/fault-injection.mjs`](../../packages/proxy/scripts/fault-injection.mjs) (reproducible 6-scenario benchmark run via `npm run benchmark:proxy`)
- [`packages/proxy/test/`](../../packages/proxy/test/) (`config-utils.test.mjs`, `proxy-integration.test.mjs`, `shadow-queue-sink.test.mjs` — 42 passing tests)
- [`docs/runbooks/proxy-deployment-and-tuning.md`](../runbooks/proxy-deployment-and-tuning.md)

**Accepted trade-offs:**
- **Throughput ceiling vs. C++/Rust proxies:** A single Node.js proxy process is well-suited for self-hosted deployments, staging verification, and controlled service migrations, but high-scale multi-Gbps edge fleets should run Envoy/NGINX ahead of or across horizontally scaled `@driftguard/proxy` instances.
- **Shared `activeShadowCaptureBytes` cap:** Concurrent shadow request-body tee buffers share the same byte ceiling as `maxShadowQueueBytes`. Under heavy concurrent uploads, early tee capture can reject new shadow copies with `QUEUE_FULL` even before items sit in the queue, prioritizing memory safety over shadow sample completeness.
- **In-process benchmark RSS observation:** In `npm run benchmark:proxy` (Node `v24.4.1`), RSS moved from `57.19 MiB` to `111.31 MiB` (`+54.12 MiB`) across all 6 scenarios; this includes the in-process fault-injecting candidate stub generating `200 × 5 MiB` responses inside the same Node process rather than proxy-only memory growth.
- **Static URL validation limits:** Hostname-level SSRF checks cannot prevent DNS rebinding or NAT64-translated IPv6 (`64:ff9b::/96`) destinations at connect time. Deployments should pair proxy configuration with egress firewall rules blocking metadata/private ranges not needed for baseline, candidate, or ingest.
- **Shared-host loopback admin risk:** Loopback binding (`127.0.0.1:9090`) permits unauthenticated admin calls by default to simplify local development. On shared multi-user hosts or pod networks with sidecars, always configure `DRIFTGUARD_ADMIN_TOKEN` (`>= 16` chars).
- **Pending workspace items:** ESLint/Prettier configuration and live networked PostgreSQL server testing remain pending later sub-phases.

**Explicitly out of scope:**
- Phase 2.2 write-path isolation hooks, idempotency-key replay stores, and database `row_fingerprint` emitters.
- TLS/mTLS termination on inbound proxy and admin listeners (terminate TLS at the outer ingress/load balancer and keep admin on loopback or a private network).
- Phase 3.1 NestJS control-plane ingestion server, Bearer middleware, and HTTP rate limiting.
- Decompression of `gzip`/`br`/`deflate` candidate responses for JSON preview diffing (compressed bodies skip preview capture and increment `skippedEncoding`).

## Rollback / Mitigation
- **Instant traffic protection (no restart):** Issue `PUT /policy` on the admin listener with `{"shadowPercent": 0, "canaryPercent": 0}` to immediately stop all candidate shadowing and canary routing while keeping baseline traffic flowing. This update is atomic and emits a `policy_updated` NDJSON audit log entry.
- **Immutable safety guardrails:** `allowLiveWrites`, `allowNonIdempotentShadow`, and `sideEffectMode` cannot be toggled via `PUT /policy`; changing them requires a deliberate config update and restart.
- **Data-plane bypass:** If the proxy process itself exhibits bugs or resource pressure, route ingress/DNS/load-balancer traffic directly back to the baseline upstream origin and drain the proxy via `SIGTERM` (aborts all queued/active shadow work immediately and drains baseline requests up to `shutdownTimeoutMs`).
- **Code rollback:** Revert the Sub-Phase 2.1 squash commit on a `fix/` branch via `git revert <commit>`, re-run `npm run build`, `npm run typecheck`, and `npm test`, and verify `@driftguard/contracts` and `@driftguard/diff` remain green.
