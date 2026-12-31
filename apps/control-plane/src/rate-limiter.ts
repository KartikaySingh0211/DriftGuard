/**
 * Bounded fixed-window rate limiter using monotonic `performance.now()`.
 *
 * Security & memory invariants:
 *   - Hard `maxKeys` cap prevents memory exhaustion (OOM) from randomized key floods.
 *   - Insertion-ordered `Map` with uniform `windowMs` allows O(1) amortized head eviction
 *     of expired entries without scanning the entire map.
 *   - Fails closed (`allowed: false`) when saturated with active keys — never evicts
 *     active client counters to let attackers reset their own quota.
 */

import { performance } from "node:perf_hooks";

export interface BoundedRateLimiterOptions {
  readonly maxPerWindow: number;
  readonly windowMs: number;
  readonly maxKeys: number;
  readonly now?: (() => number) | undefined;
}

export interface RateLimitResult {
  readonly allowed: boolean;
  readonly remaining: number;
  readonly retryAfterSeconds: number;
}

interface WindowEntry {
  count: number;
  readonly expiresAt: number;
}

export const PRE_AUTH_RATE_LIMITER: unique symbol = Symbol(
  "DRIFTGUARD_PRE_AUTH_RATE_LIMITER",
);
export const POST_AUTH_RATE_LIMITER: unique symbol = Symbol(
  "DRIFTGUARD_POST_AUTH_RATE_LIMITER",
);

export class BoundedRateLimiter {
  private readonly maxPerWindow: number;
  private readonly windowMs: number;
  private readonly maxKeys: number;
  private readonly nowFn: () => number;
  private readonly entries = new Map<string, WindowEntry>();

  public constructor(options: BoundedRateLimiterOptions) {
    if (!Number.isInteger(options.maxPerWindow) || options.maxPerWindow < 1) {
      throw new RangeError("maxPerWindow must be an integer >= 1.");
    }
    if (!Number.isFinite(options.windowMs) || options.windowMs <= 0) {
      throw new RangeError("windowMs must be a positive finite number.");
    }
    if (!Number.isInteger(options.maxKeys) || options.maxKeys < 1) {
      throw new RangeError("maxKeys must be an integer >= 1.");
    }
    this.maxPerWindow = options.maxPerWindow;
    this.windowMs = options.windowMs;
    this.maxKeys = options.maxKeys;
    this.nowFn = options.now ?? (() => performance.now());
  }

  public get size(): number {
    return this.entries.size;
  }

  private evictExpiredHead(now: number): void {
    while (this.entries.size > 0) {
      const first = this.entries.entries().next();
      if (first.done || first.value[1].expiresAt > now) {
        break;
      }
      this.entries.delete(first.value[0]);
    }
  }

  public consume(key: string): RateLimitResult {
    const now = this.nowFn();
    this.evictExpiredHead(now);

    const existing = this.entries.get(key);
    if (existing !== undefined && existing.expiresAt > now) {
      existing.count += 1;
      const retryAfterSeconds = Math.max(1, Math.ceil((existing.expiresAt - now) / 1000));
      if (existing.count > this.maxPerWindow) {
        return {
          allowed: false,
          remaining: 0,
          retryAfterSeconds,
        };
      }
      return {
        allowed: true,
        remaining: Math.max(0, this.maxPerWindow - existing.count),
        retryAfterSeconds: 0,
      };
    }

    if (existing !== undefined) {
      this.entries.delete(key);
    }

    if (this.entries.size >= this.maxKeys) {
      const head = this.entries.values().next();
      const headRetry =
        !head.done && head.value.expiresAt > now
          ? Math.max(1, Math.ceil((head.value.expiresAt - now) / 1000))
          : Math.max(1, Math.ceil(this.windowMs / 1000));
      return {
        allowed: false,
        remaining: 0,
        retryAfterSeconds: headRetry,
      };
    }

    this.entries.set(key, {
      count: 1,
      expiresAt: now + this.windowMs,
    });
    return {
      allowed: true,
      remaining: Math.max(0, this.maxPerWindow - 1),
      retryAfterSeconds: 0,
    };
  }
}
