# ADR-0008: Operator Console BFF Proxy, Security Hardening, and UI Architecture

- **Date:** 2027-01-01
- **Status:** Accepted
- **Owner:** Repository Maintainer

## Context & Problem
DriftGuard Phase 4, Sub-Phase 4.1 introduces [`@driftguard/console`](../../apps/console/package.json), a self-hostable Next.js App Router + Tailwind CSS operator console for inspecting migrations, drift summaries, correlated traces and database mutation fingerprints, append-only cutover policies, and sliding-window gate timelines — and for executing high-impact operator actions (`evaluate`, `rollback`, `override`, `policy_write`).

The console architecture must satisfy strict security, isolation, and safety constraints:

- **Zero browser credential exposure:** The NestJS control plane (`@driftguard/control-plane`) authenticates mutations with Bearer tokens (`DRIFTGUARD_BEARER_TOKEN_HASHES_JSON`) and globally rejects cookie-carried auth tokens (`401`). A static SPA cannot safely hold or transmit Bearer tokens, and opening CORS on the control plane would widen its attack surface.
- **Hardened server-to-control-plane transport:** The console's server layer acts as a Backend-for-Frontend (BFF) holding `DRIFTGUARD_CONTROL_PLANE_TOKEN` strictly server-side, so it must defend against SSRF, ambient proxy hijacking, redirect following, unbounded response buffering, and cross-site request forgery (`CSRF`) on every mutating route.
- **Strict Content Security Policy & modern framework baseline:** Client pages must enforce per-request CSPRNG nonces without `'unsafe-eval'` in production, isolate secrets from `.next/static/` client bundles, and resolve bundled dependency advisories.
- **Bounded, predictable operator UI state:** Polling dashboards must avoid overlapping requests, pause in hidden tabs, stop cleanly on `401`/`403`, and honor `Retry-After` on `429` without heavy client state dependencies.
- **Fail-closed operator action guardrails:** Destructive or high-blast-radius actions (emergency rollback, manual `PASS` overrides, `allowLiveWrites` policy creation) must surface exact atomic side effects and refuse unsafe transitions in both UI and server layers.

## Options Considered

### 1. Browser-to-Control-Plane Integration Model
1. **Option A — Next.js App Router Same-Origin BFF (`apps/console/src/app/api/**`) (Chosen)**
   - *Pros:* Bearer token (`DRIFTGUARD_CONTROL_PLANE_TOKEN`) stays strictly server-side (`import "server-only"`); zero CORS changes required on `@driftguard/control-plane`; exposes an explicit allowlist of 11 route files while excluding `POST /v1/ingest/correlation` and proxy Admin `/policy`; enforces CSRF, query/body allowlisting, byte caps, and safe error envelopes before touching the control plane; verified zero server markers in `.next/static/` via `bundle-check.test.mjs`.
   - *Cons:* Adds one local HTTP hop between browser and control plane and requires running a Node.js server (`next start`).
2. **Option B — Direct Browser CORS Calls to `@driftguard/control-plane`**
   - *Pros:* Eliminates the BFF server hop; console could be exported as static files.
   - *Cons / Why rejected:* Requires exposing control-plane Bearer tokens to browser JavaScript (XSS/DevTools exfiltration risk) or prompting operators to paste raw tokens into `localStorage`; requires widening control-plane CORS configuration; exposes `POST /v1/ingest/correlation` and all control-plane endpoints directly to browser clients.
3. **Option C — Cookie-Session SPA Directly Against `@driftguard/control-plane`**
   - *Pros:* Standard browser auth pattern if the control plane managed interactive login sessions.
   - *Cons / Why rejected:* `@driftguard/control-plane` is explicitly designed as a stateless API that globally rejects cookie-carried auth tokens (`401 UNAUTHORIZED`) to eliminate CSRF/session-storage attack surface on service APIs. Adding session storage and user login tables to the control plane is out of scope for v1 single-operator self-hosting.

### 2. UI State & Polling Strategy
1. **Option A — Native React Hooks + Single-Flight Bounded Polling (Chosen)**
   - *Pros:* Zero extra runtime dependencies; `MigrationsOverview` enforces single-flight `inFlightRef`, `AbortController` cleanup on unmount, default `10s` polling (`MIN_POLL_SECONDS = 5`), pauses when `document.hidden` is true, stops automatically on `401`/`403`, and honors clamped `Retry-After` seconds on `429`. Simple to audit and test.
   - *Cons:* Updates lag by up to one poll interval; no cross-tab shared cache.
2. **Option B — WebSockets / Server-Sent Events (SSE)**
   - *Pros:* Lower update latency when new evaluations or traces arrive.
   - *Cons / Why rejected:* Requires long-lived connection state, heartbeat/reconnect logic, and reverse-proxy buffering configuration on both `@driftguard/control-plane` and the BFF; adds minimal operational value over bounded `10s` polling for a single-operator console.
3. **Option C — External State / Query Libraries (TanStack Query, Redux)**
   - *Pros:* Built-in deduplication, stale-while-revalidate caches, and DevTools.
   - *Cons / Why rejected:* Adds bundle weight and extra dependency supply-chain surface to solve a small 2-page console with explicit safety requirements (`401`/`403` halt, `429 Retry-After` backoff, strict `AbortController` cancellation).

### 3. Framework Version & Content Security Policy (CSP)
1. **Option A — Next.js `16.5.3` + `src/proxy.ts` Per-Request CSPRNG Nonce CSP (Chosen)**
   - *Pros:* Upgrading from Next.js `15.5.31` to `16.5.3` (React `19.2.9`, Tailwind CSS `4.3.5`, `@tailwindcss/postcss` `4.3.5`) resolved bundled `postcss` security advisories (`npm audit --omit=dev` reports `found 0 vulnerabilities`). Uses the Next.js 16 `src/proxy.ts` convention to generate a unique 16-byte Web Crypto nonce per page request, sets `script-src 'self' 'nonce-<nonce>' 'strict-dynamic'` (zero `'unsafe-eval'` in production; `'unsafe-eval'` enabled only when `NODE_ENV === "development"`), and applies `default-src 'none'; frame-ancestors 'none'; base-uri 'none'` on `/api/**`. Root layout reads `x-nonce` dynamically (`dynamic = "force-dynamic"`).
   - *Cons:* Accepts `style-src 'self' 'unsafe-inline'` because Next.js injects inline style attributes during hydration/layout (scoped strictly to styles while `script-src` remains nonce-enforced). Requires dynamic rendering for HTML pages.
2. **Option B — Stay on Next.js `15.5.31` with `middleware.ts`**
   - *Pros:* Avoided minor/major framework upgrade during Phase 4.1.
   - *Cons / Why rejected:* Retained bundled `postcss` vulnerabilities reported by `npm audit --omit=dev`.
3. **Option C — Static CSP Without Nonces or `'unsafe-inline'` for Scripts**
   - *Pros:* Allows static HTML caching.
   - *Cons / Why rejected:* Incompatible with Next.js App Router inline bootstrap/hydration scripts unless `'unsafe-inline'` is added to `script-src`, which materially weakens XSS protection.

### 4. Server-to-Control-Plane HTTP Transport
1. **Option A — Direct `node:http` / `node:https` Client (`agent: false`) (Chosen)**
   - *Pros:* Ignores ambient `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` environment variables; strictly rejects `3xx` redirects as `502 UPSTREAM_ERROR`; zero retries on writes or reads; enforces `AbortController` + timer + `req.destroy()` timeout (`1,000..30,000` ms, default `8,000` ms); enforces strict outbound header allowlist (`Accept`, `X-Request-Id`, `Connection: close`, optional `Authorization`, and `Content-Type`/`Content-Length` on `POST`); caps streamed response bytes (`1 MiB` standard, `16 MiB` for `/traces`); requires `res.complete === true && !truncated` plus fatal UTF-8 decode and JSON safety scan; passes through upstream errors only when matching `SafeErrorEnvelope`.
   - *Cons:* Slightly more code than calling global `fetch()` (`apps/console/src/lib/upstream-transport.ts`).
2. **Option B — Global `fetch()` / `undici`**
   - *Pros:* Fewer lines of transport code and native `Response` streaming helpers.
   - *Cons / Why rejected:* Global `fetch()` may honor runtime proxy/TLS/dispatcher overrides and offers less direct guarantees on exact raw `res.complete` framing checks and ambient agent isolation across Node versions.

### 5. CSRF Protection Placement
1. **Option A — In-Handler CSRF Verification on Every Mutating `POST` Route (Chosen)**
   - *Pros:* Runs inside every mutating route handler (`policies`, `gates/evaluate`, `rollback`, `gates/override`) strictly before UUID/body parsing (`403` before bad-UUID `400`). Checks `Sec-Fetch-Site` (`same-origin`, `none`, or absent), exact `Origin` matching `DRIFTGUARD_CONSOLE_ORIGIN` (requiring `https:` for non-loopback hosts; defaulting to `http://127.0.0.1:3000,http://localhost:3000`), required `X-Console-Action: 1`, single `Content-Type: application/json`, omitted/`identity` `Content-Encoding` (`415`), and streamed body cap `<= 16,384` bytes (`413`). Guarantees CSRF cannot be skipped by future `proxy.ts` matcher edits.
   - *Cons:* Duplicates the explicit `checkMutatingCsrf` call at the top of each mutating route handler (4 files).
2. **Option B — Middleware / `proxy.ts`-Only CSRF Protection**
   - *Pros:* Single centralized check.
   - *Cons / Why rejected:* Vulnerable to accidental matcher bypass, path normalization mismatches, or framework routing edge cases; fails defense-in-depth requirements for destructive rollback and policy endpoints.

### 6. Shared Validation & Transport Module Packaging
1. **Option A — Browser-Safe `src/lib/validation.ts` + Standalone `tsconfig.lib.json` (Chosen)**
   - *Pros:* Zero `node:*`, zero `server-only`, and zero `next/*` imports in `src/lib/types.ts` and `src/lib/validation.ts`, making validation rules reusable in both Client Components and Route Handlers without bundling Node built-ins into client chunks. `tsconfig.lib.json` compiles `types.ts`, `validation.ts`, and `upstream-transport.ts` cleanly to CommonJS in `dist/` for fast `node --test` execution without requiring a Next.js runtime.
   - *Cons:* Duplicates a subset of constants/regexes mirrored from `@driftguard/contracts` and `@driftguard/control-plane` (must be kept synchronized when upstream contracts change).
2. **Option B — Import `@driftguard/contracts` Directly in Client Components**
   - *Pros:* Single source of truth for validation constants.
   - *Cons / Why rejected:* `@driftguard/contracts` imports `node:crypto` (for HMAC-SHA256 verification helpers), which breaks strict client-bundle isolation and triggers Next.js browser polyfill/build failures.

### 7. Operator Action Confirmations & Fail-Closed Guardrails
1. **Option A — Explicit Multi-Step Confirmations & Fail-Closed UI Disabling (Chosen)**
   - *Pros:*
     - **Emergency Rollback (`EmergencyRollbackDialog`):** Displays the exact atomic side effects (`status = 'rolled_back'`, `shadow_percent = 0`, `canary_percent = 0`, `allow_live_writes = false`, post-commit best-effort proxy webhook with no retry), requires a scrubbed `10..1,000`-char `reason`, rejects reserved label `"auto-gate"`, and requires typing `"ROLLBACK"` verbatim.
     - **Manual Override (`ManualOverrideDialog`):** Requires explicit acknowledgement checkbox, `10..1,000`-char `reason`, and disables `PASS` whenever `currentStatus === "rolled_back"`, `latestDecision === "ROLLBACK"`, **or** `gateFetchFailed === true` (fail closed when gate state cannot be verified).
     - **Policies (`PoliciesTab`):** Shows an explicit append-only disclaimer stating policy creation does **not** mutate `migrations` live traffic splits or `allow_live_writes`; requires `shadowPercent = 0` and triggers a secondary confirmation dialog whenever `allowLiveWrites` is enabled.
     - **Evaluate Gate (`EvaluateGateDialog`):** Validates optional ISO-8601 window bounds before submission.
   - *Cons:* Adds friction during incident actions by design to prevent accidental cutover or live-write mistakes.
2. **Option B — Single-Click Rollback / Override Buttons**
   - *Pros:* Faster click count.
   - *Cons / Why rejected:* Unacceptable blast radius for irreversible audit records and traffic-zeroing rollbacks.

## Decision & Trade-Offs
Adopt the **Next.js `16.5.3` App Router same-origin BFF (`@driftguard/console`)** with `src/proxy.ts` per-request CSPRNG CSP nonces, direct `node:http`/`node:https` upstream transport (`agent: false`, no redirects, strict header allowlist, bounded streaming reads), in-handler CSRF protection (`Sec-Fetch-Site` + exact `Origin` + `X-Console-Action: 1` + `application/json` + `<= 16,384` B), browser-safe `src/lib/validation.ts` compiled via `tsconfig.lib.json`, native React single-flight polling (`10s` default / `5s` min), and explicit fail-closed operator confirmations.

**Accepted trade-offs:**
- `style-src 'self' 'unsafe-inline'` is permitted strictly for styles to support Next.js hydration attributes, while `script-src` enforces per-request nonces and `'strict-dynamic'` (zero `'unsafe-eval'` in production).
- Constants and payload validators in `apps/console/src/lib/validation.ts` mirror `@driftguard/contracts` and `@driftguard/control-plane` to avoid pulling `node:crypto` into client bundles; contract changes must update both packages together.
- `DRIFTGUARD_CONSOLE_TRUST_PROXY` is intentionally **not** implemented because the console does not make IP-based authorization or rate-limit decisions.
- Single-operator self-hosted deployment boundary: if `@driftguard/console` is exposed beyond loopback (`127.0.0.1`), it **MUST** sit behind TLS 1.2+ and an identity/network access gateway (e.g., VPN, OIDC reverse proxy, or mTLS ingress).

**Explicitly out of scope for Sub-Phase 4.1:**
- Multi-user authentication, RBAC, or SSO login screens inside `@driftguard/console`.
- Live PostgreSQL `LISTEN/NOTIFY` collector daemon.
- WebSockets or Server-Sent Events (SSE) live push streams.
- Browser-driven E2E / Playwright walkthroughs and screenshots (not run yet).
- Phase 4.2 end-to-end Python-to-Rust migration demo harness and combined live `next start` + `@driftguard/control-plane` + PostgreSQL run.

## Rollback / Mitigation
1. **Isolate console failures independently:** `@driftguard/console` is a stateless presentation/BFF tier with no database connection and no role in request proxying. Stop or remove the `@driftguard/console` process/container immediately without affecting `@driftguard/proxy`, baseline/candidate services, or `@driftguard/control-plane`.
2. **Fall back to direct control-plane CLI/API operations:** Operators can inspect migrations, drift summaries, traces, policies, and gate histories — and execute `POST /v1/migrations/:id/rollback` or `PUT <proxy-admin>/policy` — directly via `curl` using authorized Bearer tokens (see [`docs/runbooks/rollback-and-drift.md`](../runbooks/rollback-and-drift.md)).
3. **Read-only safe observation mode:** Configure `DRIFTGUARD_CONTROL_PLANE_TOKEN` with a Bearer token restricted to `scopes: ["read"]` in `@driftguard/control-plane`. All mutating console actions will fail closed with `403 FORBIDDEN` while dashboards and diff/mutation inspectors remain usable.
4. **Revert framework/config regressions:** If a Next.js or CSP change causes hydration breakage, revert the `@driftguard/console` package commit cleanly; never relax `script-src` to `'unsafe-inline'` or `'unsafe-eval'` in production.
