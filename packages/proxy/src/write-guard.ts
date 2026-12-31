/**
 * Write-path isolation and idempotency guard for `@driftguard/proxy`.
 *
 * Security invariants:
 *   - Inspects raw HTTP header pairs (`req.rawHeaders`), never folded `req.headers`.
 *   - Rejects duplicate or conflicting `Idempotency-Key` / `X-Idempotency-Key` headers.
 *   - Rejects keys failing `IDEMPOTENCY_KEY_PATTERN` or containing control chars
 *     with zero trimming smuggling.
 *   - Detects HTTP method-override headers (`X-HTTP-Method-Override`, `X-Method-Override`,
 *     `X-HTTP-Method`) so `GET`/`HEAD`/`OPTIONS` bypasses are treated as non-idempotent.
 *   - `IdempotencyGuard` stores ONLY ephemeral HMAC-SHA256 digests (`randomBytes(32)` key)
 *     in a bounded TTL `Map` — zero raw idempotency keys or paths retained in heap.
 *   - Fails closed (`"cache_full"`) rather than evicting unexpired reservations.
 */

import { createHmac, randomBytes } from "node:crypto";
import { performance } from "node:perf_hooks";
import {
  CONTROL_CHAR_GLOBAL_PATTERN,
  IDEMPOTENCY_KEY_PATTERN,
} from "@driftguard/contracts";

export const MIN_IDEMPOTENCY_MAX_ENTRIES = 1 as const;
export const MAX_IDEMPOTENCY_MAX_ENTRIES = 1_000_000 as const;
export const MIN_IDEMPOTENCY_TTL_MS = 1_000 as const;
export const MAX_IDEMPOTENCY_TTL_MS = 3_600_000 as const;

const METHOD_OVERRIDE_HEADERS: ReadonlySet<string> = new Set([
  "x-http-method-override",
  "x-method-override",
  "x-http-method",
]);

export type IdempotencyKeyResult =
  | { readonly ok: true; readonly key: string | null }
  | {
      readonly ok: false;
      readonly reason: "INVALID_IDEMPOTENCY_KEY" | "CONFLICTING_IDEMPOTENCY_KEY";
    };

/**
 * Extract and strictly validate an idempotency key from `req.rawHeaders` pairs.
 *
 * Rules:
 *   - Multiple values for `Idempotency-Key` or multiple values for `X-Idempotency-Key`
 *     are rejected as `CONFLICTING_IDEMPOTENCY_KEY`.
 *   - If both headers appear with different values, rejected as `CONFLICTING_IDEMPOTENCY_KEY`.
 *   - Zero trimming is performed; leading/trailing whitespace or control characters fail
 *     closed as `INVALID_IDEMPOTENCY_KEY`.
 */
export function extractIdempotencyKey(
  rawHeaders: readonly string[],
): IdempotencyKeyResult {
  if (!Array.isArray(rawHeaders) || rawHeaders.length % 2 !== 0) {
    return { ok: false, reason: "INVALID_IDEMPOTENCY_KEY" };
  }

  const standardValues: string[] = [];
  const xValues: string[] = [];

  for (let i = 0; i < rawHeaders.length; i += 2) {
    const rawName = rawHeaders[i];
    const rawValue = rawHeaders[i + 1];
    if (typeof rawName !== "string" || typeof rawValue !== "string") {
      return { ok: false, reason: "INVALID_IDEMPOTENCY_KEY" };
    }
    const lower = rawName.toLowerCase();
    if (lower === "idempotency-key") {
      standardValues.push(rawValue);
    } else if (lower === "x-idempotency-key") {
      xValues.push(rawValue);
    }
  }

  if (standardValues.length === 0 && xValues.length === 0) {
    return { ok: true, key: null };
  }

  if (standardValues.length > 1 || xValues.length > 1) {
    return { ok: false, reason: "CONFLICTING_IDEMPOTENCY_KEY" };
  }

  const stdVal = standardValues[0];
  const xVal = xValues[0];
  if (stdVal !== undefined && xVal !== undefined && stdVal !== xVal) {
    return { ok: false, reason: "CONFLICTING_IDEMPOTENCY_KEY" };
  }

  const candidate = stdVal ?? xVal ?? "";
  // `String.prototype.search` ignores/preserves global regex lastIndex.
  if (
    candidate.length === 0 ||
    candidate.search(CONTROL_CHAR_GLOBAL_PATTERN) !== -1 ||
    !IDEMPOTENCY_KEY_PATTERN.test(candidate)
  ) {
    return { ok: false, reason: "INVALID_IDEMPOTENCY_KEY" };
  }

  return { ok: true, key: candidate };
}

/**
 * Return true if `req.rawHeaders` contains any HTTP method-override header.
 * Fails closed (`true`) on malformed `rawHeaders`.
 */
export function hasMethodOverrideHeader(rawHeaders: readonly string[]): boolean {
  if (!Array.isArray(rawHeaders) || rawHeaders.length % 2 !== 0) {
    return true;
  }
  for (let i = 0; i < rawHeaders.length; i += 2) {
    const rawName = rawHeaders[i];
    if (typeof rawName !== "string") {
      return true;
    }
    if (METHOD_OVERRIDE_HEADERS.has(rawName.toLowerCase())) {
      return true;
    }
  }
  return false;
}

export interface IdempotencyTuple {
  readonly migrationId?: string | undefined;
  readonly method: string;
  readonly pathname: string;
  readonly idempotencyKey: string;
}

export interface IdempotencyReservationToken {
  readonly __brand: "IdempotencyReservationToken";
}

export type IdempotencyReserveResult =
  | { readonly status: "reserved"; readonly token: IdempotencyReservationToken }
  | { readonly status: "duplicate" }
  | { readonly status: "cache_full" };

export interface IdempotencyGuardOptions {
  maxEntries: number;
  ttlMs: number;
  clock?: (() => number) | undefined;
}

export interface IdempotencyGuardSnapshot {
  readonly activeEntries: number;
  readonly deduplicated: number;
  readonly cacheFull: number;
  readonly released: number;
}

interface ReservationEntry {
  readonly expiresAt: number;
  readonly token: IdempotencyReservationToken;
}

/**
 * Bounded, TTL-scoped HMAC-SHA256 idempotency reservation guard.
 *
 * Uses a per-instance ephemeral CSPRNG key so raw idempotency keys and request
 * paths are never retained in memory. Unexpired entries are never evicted; when
 * capacity is exhausted, `reserve()` fails closed with `"cache_full"`.
 */
export class IdempotencyGuard {
  private readonly maxEntries: number;
  private readonly ttlMs: number;
  private readonly now: () => number;
  private readonly hmacKey: Buffer;
  private readonly entries = new Map<string, ReservationEntry>();
  private readonly tokenToDigest = new WeakMap<IdempotencyReservationToken, string>();

  private deduplicated = 0;
  private cacheFull = 0;
  private released = 0;

  constructor(options: IdempotencyGuardOptions) {
    if (
      !Number.isInteger(options.maxEntries) ||
      options.maxEntries < MIN_IDEMPOTENCY_MAX_ENTRIES ||
      options.maxEntries > MAX_IDEMPOTENCY_MAX_ENTRIES
    ) {
      throw new RangeError(
        `IdempotencyGuard maxEntries must be an integer between ${MIN_IDEMPOTENCY_MAX_ENTRIES} and ${MAX_IDEMPOTENCY_MAX_ENTRIES}`,
      );
    }
    if (
      !Number.isInteger(options.ttlMs) ||
      options.ttlMs < 1 ||
      options.ttlMs > MAX_IDEMPOTENCY_TTL_MS
    ) {
      throw new RangeError(
        `IdempotencyGuard ttlMs must be an integer between 1 and ${MAX_IDEMPOTENCY_TTL_MS}`,
      );
    }
    if (options.clock !== undefined && typeof options.clock !== "function") {
      throw new TypeError("IdempotencyGuard clock must be a function");
    }
    this.maxEntries = options.maxEntries;
    this.ttlMs = options.ttlMs;
    this.now = options.clock ?? (() => performance.now());
    this.hmacKey = randomBytes(32);
  }

  private evictExpired(nowMs: number): void {
    // Entries are inserted with constant ttlMs on a monotonic clock, so expired
    // entries always sit at the head of the Map (O(1) amortized eviction).
    for (const [digest, entry] of this.entries) {
      if (entry.expiresAt <= nowMs) {
        this.entries.delete(digest);
        this.tokenToDigest.delete(entry.token);
      } else {
        break;
      }
    }
  }

  private computeDigest(tuple: IdempotencyTuple): string {
    const canonical = JSON.stringify([
      tuple.migrationId ?? "",
      tuple.method.toUpperCase(),
      tuple.pathname,
      tuple.idempotencyKey,
    ]);
    return createHmac("sha256", this.hmacKey).update(canonical, "utf8").digest("hex");
  }

  /**
   * Synchronously reserve an idempotency tuple before scheduling shadow execution.
   */
  public reserve(tuple: IdempotencyTuple): IdempotencyReserveResult {
    const nowMs = this.now();
    this.evictExpired(nowMs);

    const digest = this.computeDigest(tuple);
    const existing = this.entries.get(digest);
    if (existing !== undefined) {
      if (existing.expiresAt > nowMs) {
        this.deduplicated += 1;
        return { status: "duplicate" };
      }
      // Defensive: handle non-monotonic test clocks without leaking stale entry.
      this.entries.delete(digest);
      this.tokenToDigest.delete(existing.token);
    }

    if (this.entries.size >= this.maxEntries) {
      this.cacheFull += 1;
      return { status: "cache_full" };
    }

    const token = Object.freeze({}) as IdempotencyReservationToken;
    this.entries.set(digest, {
      expiresAt: nowMs + this.ttlMs,
      token,
    });
    this.tokenToDigest.set(token, digest);
    return { status: "reserved", token };
  }

  /**
   * Release a reservation ONLY if the shadow request was dropped or aborted
   * strictly before transmission to the candidate upstream.
   */
  public release(token: IdempotencyReservationToken | undefined): boolean {
    if (token === undefined) {
      return false;
    }
    const digest = this.tokenToDigest.get(token);
    if (digest === undefined) {
      return false;
    }
    this.tokenToDigest.delete(token);
    const existing = this.entries.get(digest);
    if (existing === undefined || existing.token !== token) {
      return false;
    }
    this.entries.delete(digest);
    this.released += 1;
    return true;
  }

  public snapshot(): IdempotencyGuardSnapshot {
    this.evictExpired(this.now());
    return {
      activeEntries: this.entries.size,
      deduplicated: this.deduplicated,
      cacheFull: this.cacheFull,
      released: this.released,
    };
  }
}
