# ADR-0003: Deterministic Semantic Diff Engine and Replay CLI

- **Date:** 2026-12-31
- **Status:** Accepted
- **Owner:** Repository Maintainer

## Context & Problem
DriftGuard Phase 1.2 implements deterministic comparison of baseline vs. candidate HTTP responses and correlated database mutation drift signals, alongside a reproducible CLI fixture runner (`driftguard-replay`) used for regression testing.

The engine must satisfy strict safety, privacy, determinism, and storage constraints:

- **Zero non-determinism:** No `Date.now()`, `Math.random()`, `localeCompare`, or timezone dependence; identical inputs and config must produce byte-identical reports.
- **Noise suppression without blind spots:** Ignore expected volatile fields (timestamps, trace IDs) and configured floating-point rounding tolerances (`epsilon` / `relativeEpsilon`) without ever allowing volatile-path rules to suppress status, error, financial, or audit fields.
- **Privacy-safe diffs without masking drift:** Compare exact values so changed passwords/secrets/PII are still detected as `mismatch`, while never leaking raw values, lengths, hashes, prefixes, or suffixes in stored summaries or CLI output.
- **Bounded PostgreSQL persistence:** Keep `diffSummary` strictly within PostgreSQL's `16,384`-byte `jsonb::text` `CHECK` constraint (`MAX_DIFF_SUMMARY_BYTES`, using `estimatePgJsonbByteLength`) and pass `@driftguard/contracts` ingestion validation.
- **Fail-closed safety on adversarial inputs:** Cycles, Billion-Laughs shared-reference DAGs, prototype-pollution keys (enumerable and non-enumerable), depth/node/key/array overflows, non-JSON types, throwing getters, and malformed fixtures must never yield `"match"` or crash with raw excerpts.
- **Reproducible fixture replay:** Load fixture files safely (bounded size/depth/nodes, fatal UTF-8 decoding, symlink rejection, atomic report writes) and exit with deterministic pass/fail/error status codes (`0`, `1`, `2`).

## Options Considered

### 1. Diff Paradigm
1. **Option A — Exact JSON Diff**
   - *Pros:* Minimal code and zero configuration surface.
   - *Cons / Why rejected:* Produces constant false positives on object key insertion order, timestamps/request IDs, signed zero (`-0` vs `0`), and legitimate IEEE-754 floating-point artifacts (e.g., `0.1 + 0.2` vs `0.3`).
2. **Option B — AST / Structural Diff**
   - *Pros:* Represents syntactic edits cleanly for schema-level comparisons.
   - *Cons / Why rejected:* Adds parser/AST complexity while ignoring numeric tolerances (`epsilon` / `relativeEpsilon`), non-finite semantics (`NaN` / `Infinity`), and `dbMutations` drift correlation that must override HTTP matches.
3. **Option C — Normalized Semantic Diff (Chosen)**
   - *Pros:* Sorts enumerable own keys by UTF-16 code units, applies strict allowlisted volatile-path stripping, evaluates overflow-safe absolute/relative float tolerances and explicit `nanPolicy`, preserves type distinctions (`null` vs missing vs `""` vs `0`), propagates `db_drift`, and emits bounded PostgreSQL-safe diff summaries.
   - *Cons:* Requires strict configuration validation (`normalizeDiffConfig`) and explicit anti-suppression guardrails so callers cannot weaken safety guarantees silently.

### 2. Redaction Timing
1. **Option A — Pre-Redacting Inputs Before Diffing**
   - *Pros:* Reuses `redactJsonValue` once before traversal so the diff engine never touches raw values.
   - *Cons / Why rejected:* Masks changed secrets/PII as equal (`"[REDACTED]" === "[REDACTED]"` → false `"match"`), and coerces non-finite numbers (`NaN`, `Infinity`, `-Infinity`) to `null` before comparison, hiding real behavioral drift.
2. **Option B — Context-Aware Diff Before Redaction + Defense-in-Depth Scrub (Chosen)**
   - *Pros:* Compares exact values first so secret/PII mutations still report `mismatch` and non-finite numbers emit tagged previews (`[NON_FINITE:NaN]`, `[NON_FINITE:Infinity]`, `[NON_FINITE:-Infinity]`). Inside any sensitive subtree (matched via `isSensitiveJsonKey`), both previews become `"[REDACTED]"` with zero deltas, lengths, hashes, prefixes, or suffixes leaked. Non-sensitive previews scrub dynamic secret/PII values *before* truncating to `maxValuePreviewChars` and run a final `redactJsonValue` defense-in-depth pass over the serialized summary.
   - *Cons:* Requires propagating `inSensitiveSubtree` state cleanly across object, array, and unordered-array probe traversals.

### 3. Volatile-Path Parsing
1. **Option A — Third-Party JSONPath Libraries / Compiled `RegExp`**
   - *Pros:* Supports expressive query syntax out of the box.
   - *Cons / Why rejected:* Introduces supply-chain surface, ReDoS risk, recursive descent (`$..`), and filter expression injection that complicate security auditing and anti-suppression enforcement.
2. **Option B — Hand-Written Linear-Time Allowlist Parser with Anti-Suppression Guard (Chosen)**
   - *Pros:* Zero `RegExp` compilation from user input, zero `eval`/`Function`, and zero recursive descent. Strictly parses optional `$.` (or `$[` for array roots), property segments `[A-Za-z0-9_-]{1,128}`, `*`, `[*]`, and canonical non-negative array indices `[0..199]` (no leading zeros, strictly `< MAX_ELEMENTS_PER_ARRAY`). Bounded at `64` patterns, `256` chars/pattern, `16` segments (`MAX_REDACTION_DEPTH`), and `128` chars/segment. Rejects prototype-pollution segments, root (`$`), all-wildcard patterns, and explicit protected keys at parse time, and enforces runtime anti-suppression even under wildcards.
   - *Cons:* Does not support recursive descent, filters, slices, or arbitrary quoted keys containing spaces/dots.

### 4. Unordered Array Matching (`ignoreArrayOrder: true`)
1. **Option A — Sort / Hash Elements**
   - *Pros:* `O(n log n)` runtime and straightforward implementation.
   - *Cons / Why rejected:* Breaks on non-transitive `epsilon` / `relativeEpsilon` tolerances (where `a ≈ b` and `b ≈ c` does not imply `a ≈ c`) and on mixed/nested object structures without a canonical order.
2. **Option B — Greedy First-Match Pairing**
   - *Pros:* Simple loop over candidate indices without augmenting-path state.
   - *Cons / Why rejected:* Fails to find valid 1-to-1 bijections on overlapping epsilon intervals (e.g., matching an element with two candidates to the one needed by a later element).
3. **Option C — Direct-Index Fast Pass + Kuhn Augmenting-Path Bipartite Matching (Chosen)**
   - *Pros:* Identical ordered arrays lock in `O(n)` direct matches first; remaining elements run Kuhn's augmenting-path maximum bipartite matching with memoized element-comparison edges, preserving multiset multiplicity and finding valid bijections under non-transitive tolerances. Strictly capped at `maxUnorderedArrayLength <= 100` (failing closed with `LIMIT_EXCEEDED` → `parityStatus: "error"`, `driftDetected: true`).
   - *Cons:* Worst-case complexity is `O(n^2 * elementCost)` for cached element comparisons plus `O(n^3)` bipartite DFS steps, mitigated by the `<= 100` cap and shared `maxNodes` traversal budget.

### 5. Cycle & DAG Safety
1. **Option A — Single Shared `WeakSet`**
   - *Pros:* Tracks visited objects with minimal state.
   - *Cons / Why rejected:* Produces false-positive cycle errors when comparing identical object references on both baseline and candidate sides.
2. **Option B — Ancestor-Only Tracking Without Node Budget**
   - *Pros:* Distinguishes real cycles from shared siblings.
   - *Cons / Why rejected:* Vulnerable to Billion-Laughs shared-reference DAGs causing exponential traversal time without ever forming a cycle.
3. **Option C — Separate Baseline/Candidate Ancestor `WeakSet`s + Shared `maxNodes` Budget + Single-Sided Subtree Safety Scan (Chosen)**
   - *Pros:* Detects real cycles independently per side without false positives on shared refs, bounds DAG expansion via shared `maxNodes` (default and max `50,000`), and runs an iterative `scanSingleSubtreeSafety` pass on missing/type-mismatched/unmatched subtrees so hidden cycles, limit breaches, non-JSON values, and non-enumerable prototype-pollution keys cannot slip past early-return branches.
   - *Cons:* Slightly higher traversal overhead on large asymmetric subtrees (still bounded by `maxNodes`).

### 6. Protected Keys Policy
1. **Option A — No Protected Keys (Trust Caller `volatilePaths`)**
   - *Pros:* Maximum flexibility for callers.
   - *Cons / Why rejected:* Allows misconfigured or malicious `volatilePaths` (or broad wildcards) to silently suppress HTTP status, error codes, financial totals, drift flags, or redaction metadata.
2. **Option B — Case/Delimiter-Normalized `PROTECTED_DIFF_KEYS` Allowlist Guard (Chosen)**
   - *Pros:* Normalizes keys by stripping `-` and `_` and lowercasing ASCII `A-Z`, blocking suppression at both parse time and runtime (including under `*`) for exactly: `status`, `statusCode`, `httpStatus`, `error`, `errors`, `errorCode`, `total`, `amount`, `balance`, `currency`, `driftDetected`, `parityStatus`, `rowFingerprint`, and `redactionApplied`.
   - *Cons:* Compound business field names such as `amountCents` or `subtotal` are not normalized to those exact keys and remain intentionally configurable unless elevated in a future policy update.

### 7. Shared Contract Refinements in `@driftguard/contracts`
1. **Option A — Duplicate Key/Control-Char/Auth Helpers Inside `@driftguard/diff`**
   - *Pros:* Leaves `@driftguard/contracts` untouched.
   - *Cons / Why rejected:* Splits security logic across two packages and risks drift between ingestion redaction and diff preview scrubbing.
2. **Option B — Export and Harden Shared Helpers in `@driftguard/contracts` (Chosen)**
   - *Pros:* Single source of truth for both packages:
     - Exported `isSensitiveJsonKey` (exact `"auth"` in `DENIED_JSON_KEYS` only, avoiding false redaction on compound keys like `author` / `authorId` while still redacting `"auth"` itself and `authorization` everywhere).
     - Exported `CONTROL_CHAR_GLOBAL_PATTERN` (`[\x00-\x1F\x7F-\x9F]+`, global C0+C1 match) replaced with `" "` instead of `""` so control-char-split secrets cannot reassemble across stripped delimiters.
     - Updated `AUTH_SCHEME_PATTERN` with negative lookbehind `(?<![A-Za-z0-9])` so underscore-prefixed schemes such as `_Bearer` and `_Basic` are scrubbed while benign alphanumeric words remain intact.
   - *Cons:* Minor contract export expansion (`@driftguard/contracts` stays at zero runtime dependencies and remains backward-compatible).

## Decision & Trade-Offs
We adopt **normalized semantic diffing**, **exact-value-first comparison with post-diff context-aware redaction and defense-in-depth scrubbing**, the **linear-time allowlisted volatile-path parser with anti-suppression guards**, **direct-index + Kuhn bipartite matching capped at `100`**, **separate ancestor `WeakSet`s with `maxNodes` and single-sided safety scans**, the **14-key normalized `PROTECTED_DIFF_KEYS` guard**, and the **shared `@driftguard/contracts` helper exports/hardening**.

Artifacts implementing this decision:
- [`packages/diff/`](../../packages/diff/) (`types.ts`, `paths.ts`, `diff.ts`, `replay.ts`, `cli.ts`, `index.ts`)
- [`fixtures/replay/core-cases.json`](../../fixtures/replay/core-cases.json) (18 deterministic regression cases)
- [`packages/contracts/src/redactor.ts`](../../packages/contracts/src/redactor.ts) and [`packages/contracts/src/index.ts`](../../packages/contracts/src/index.ts)
- [`package.json`](../../package.json) (explicit workspace build order: `@driftguard/contracts` before `@driftguard/diff`)

**Accepted trade-offs:**
- Worst-case unordered array matching is `O(n^2 * elementCost)` + `O(n^3)` bipartite DFS steps, strictly capped at `maxUnorderedArrayLength <= 100` and bounded by `maxNodes`.
- Because `@driftguard/diff` imports built types from `@driftguard/contracts`, fresh checkouts must run `npm run build` before `npm run typecheck`.
- `isSensitiveJsonKey` matches `"auth"` as an exact normalized key in `DENIED_JSON_KEYS` rather than a word-level token in `DENIED_JSON_KEY_WORDS` to avoid falsely redacting benign compound keys such as `author` or `authorId`.
- Compound financial names (e.g., `amountCents`, `subtotal`) are configurable unless explicitly added to `PROTECTED_DIFF_KEYS` in a later ADR.
- On Windows without symlink-creation privileges (`EPERM`), the symlink rejection test in `replay-cli.test.mjs` skips gracefully while remaining active on Unix/privileged runners.

**Explicitly out of scope:**
- HTTP control-plane server, routing, and live ingestion endpoints (Phase 3.1).
- Shadow proxy runtime and write-path isolation hooks (Phases 2.1–2.2).
- ESLint / Prettier configuration.
- Windows `O_NOFOLLOW` kernel enforcement and POSIX `O_NONBLOCK` FIFO open hardening (residual I/O notes: `fs.constants.O_NOFOLLOW ?? 0` falls back to `lstatSync` checks on platforms lacking `O_NOFOLLOW`; regular-file `lstatSync`/`fstatSync` guards exist but do not replace kernel-level `O_NONBLOCK` for adversarial FIFO races).
- Live networked PostgreSQL server testing and role-grant enforcement (Phases 2–3).
- Elevating compound financial keys (`amountCents`, `subtotal`) into `PROTECTED_DIFF_KEYS`.

## Rollback / Mitigation
- **Safe defaults contain behavior:** `normalizeDiffConfig` defaults to `epsilon: 0`, `relativeEpsilon: 0`, `nanPolicy: "mismatch"`, `treatMissingAsNull: false`, and `ignoreArrayOrder: false`, so unconfigured callers receive strict semantic comparisons.
- **Isolated workspace package:** `@driftguard/diff` has zero external runtime dependencies (only `@driftguard/contracts`) and does not modify the PostgreSQL schema (`db/migrations/0001_initial_schema.sql` remains unchanged and backward-compatible).
- **Revert procedure:** If a regression is discovered in diffing or replay behavior, revert the Phase 1.2 squash commit on a `fix/` branch via `git revert <commit>`, re-run `npm run build`, `npm run typecheck`, and `npm test`, and verify existing `@driftguard/contracts` tests pass unchanged. If only volatile-path or tolerance tuning causes false negatives, tighten caller `DiffConfig` (e.g., clear `volatilePaths`, set `epsilon: 0`, `ignoreArrayOrder: false`) immediately without code changes.
