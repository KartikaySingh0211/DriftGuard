/**
 * Authentication and per-migration authorization service for `@driftguard/control-plane`.
 *
 * Security invariants:
 *   - Uses `parseAuthMode` over raw duplicate-preserving headers: ANY `x-driftguard-*`
 *     header forces HMAC-only mode with ZERO fallback to Bearer auth.
 *   - HMAC verification uses exact raw UTF-8 request body bytes, `±maxSkewSeconds`
 *     replay window, and constant-time signature comparison via `verifyHmacHeaders`.
 *   - Bearer tokens are never stored in plaintext; SHA-256 digest of presented token is
 *     compared against ALL active 32-byte digests with `crypto.timingSafeEqual` (no early break).
 *   - Query-string and cookie-carried tokens are rejected.
 *   - `assertMigrationScope` checks caller authorization strictly BEFORE DB existence lookups
 *     (`403 FORBIDDEN` before `404 NOT_FOUND`).
 */

import { createHash, timingSafeEqual } from "node:crypto";
import {
  BEARER_PREFIX,
  parseAuthMode,
  verifyHmacHeaders,
} from "@driftguard/contracts";
import { Inject, Injectable } from "@nestjs/common";
import {
  CONTROL_PLANE_CONFIG,
  type ControlPlaneConfig,
  type NormalizedBearerToken,
  type NormalizedHmacKey,
} from "./config.js";
import { ControlPlaneHttpError } from "./errors.js";
import {
  parseRawQueryPairs,
  toContractHeaderMap,
  type RawHeaderMap,
} from "./http-utils.js";

export interface AuthPrincipal {
  readonly principalId: string;
  readonly method: "hmac" | "bearer";
  readonly migrationIds: readonly string[];
}

const FORBIDDEN_QUERY_TOKEN_KEYS: ReadonlySet<string> = new Set([
  "token",
  "accesstoken",
  "access_token",
  "auth",
  "authorization",
  "bearer",
  "apikey",
  "api_key",
  "key",
  "jwt",
  "sig",
  "signature",
  "secret",
]);

const FORBIDDEN_COOKIE_TOKEN_NAME_PATTERN =
  /(?:^|;)\s*(?:token|access_token|accesstoken|bearer|authorization|auth|jwt|session|session_id|api_key|apikey)\s*=/i;

function hasQueryToken(rawUrl: string | undefined): boolean {
  if (rawUrl === undefined) {
    return false;
  }
  let pairs: Array<[string, string]>;
  try {
    pairs = parseRawQueryPairs(rawUrl);
  } catch {
    return true;
  }
  for (let i = 0; i < pairs.length; i += 1) {
    const pair = pairs[i];
    if (pair === undefined) {
      continue;
    }
    if (FORBIDDEN_QUERY_TOKEN_KEYS.has(pair[0].trim().toLowerCase())) {
      return true;
    }
  }
  return false;
}

function hasCookieAuthToken(rawHeaderMap: RawHeaderMap): boolean {
  const cookies = rawHeaderMap["cookie"];
  if (cookies === undefined) {
    return false;
  }
  for (let i = 0; i < cookies.length; i += 1) {
    const value = cookies[i];
    if (value !== undefined && FORBIDDEN_COOKIE_TOKEN_NAME_PATTERN.test(value)) {
      return true;
    }
  }
  return false;
}

@Injectable()
export class AuthService {
  private readonly activeHmacKeys: ReadonlyMap<string, NormalizedHmacKey>;
  private readonly activeBearerTokens: readonly NormalizedBearerToken[];
  private readonly maxSkewSeconds: number;

  public constructor(
    @Inject(CONTROL_PLANE_CONFIG)
    config: ControlPlaneConfig,
  ) {
    const hmacMap = new Map<string, NormalizedHmacKey>();
    for (const key of config.hmacKeys) {
      if (!key.disabled) {
        hmacMap.set(key.keyId, key);
      }
    }
    this.activeHmacKeys = hmacMap;
    this.activeBearerTokens = Object.freeze(
      config.bearerTokens.filter((token) => !token.disabled),
    );
    this.maxSkewSeconds = config.maxSkewSeconds;
  }

  public authenticate(
    rawHeaderMap: RawHeaderMap,
    rawBody: Buffer,
    rawUrl: string | undefined,
    requestId: string,
  ): AuthPrincipal {
    // Reject query-string and cookie-carried tokens globally so credentials
    // never leak into URLs/logs or bypass auth mode selection.
    if (hasQueryToken(rawUrl)) {
      throw new ControlPlaneHttpError(
        401,
        "UNAUTHORIZED",
        "Query-string authentication tokens are not permitted.",
      );
    }
    if (hasCookieAuthToken(rawHeaderMap)) {
      throw new ControlPlaneHttpError(
        401,
        "UNAUTHORIZED",
        "Cookie-carried authentication tokens are not permitted.",
      );
    }

    const contractHeaders = toContractHeaderMap(rawHeaderMap);
    const authMode = parseAuthMode(contractHeaders);

    if (authMode.mode === "hmac") {
      if (!authMode.complete) {
        throw new ControlPlaneHttpError(
          401,
          "UNAUTHORIZED",
          "Valid HMAC authentication headers are required.",
        );
      }
      const verified = verifyHmacHeaders(
        contractHeaders,
        rawBody,
        (keyId) => this.activeHmacKeys.get(keyId)?.secret,
        {
          maxSkewSeconds: this.maxSkewSeconds,
          requestId,
        },
      );
      if (!verified.ok) {
        throw new ControlPlaneHttpError(
          401,
          "UNAUTHORIZED",
          "Invalid HMAC authentication credentials.",
        );
      }
      const entry = this.activeHmacKeys.get(verified.value.keyId);
      if (entry === undefined || entry.disabled) {
        throw new ControlPlaneHttpError(
          401,
          "UNAUTHORIZED",
          "Invalid HMAC authentication credentials.",
        );
      }
      return {
        principalId: entry.keyId,
        method: "hmac",
        migrationIds: entry.migrationIds,
      };
    }

    if (authMode.mode === "bearer") {
      const authHeaders = rawHeaderMap["authorization"];
      if (authHeaders === undefined || authHeaders.length !== 1) {
        throw new ControlPlaneHttpError(
          401,
          "UNAUTHORIZED",
          "Invalid Authorization header.",
        );
      }

      const rawHeader = authHeaders[0]?.trim() ?? "";
      if (
        rawHeader.length <= BEARER_PREFIX.length ||
        rawHeader.slice(0, BEARER_PREFIX.length).toLowerCase() !== BEARER_PREFIX
      ) {
        throw new ControlPlaneHttpError(
          401,
          "UNAUTHORIZED",
          "Invalid Bearer authentication token.",
        );
      }

      const token = rawHeader.slice(BEARER_PREFIX.length).trim();
      if (token.length === 0 || /\s/.test(token)) {
        throw new ControlPlaneHttpError(
          401,
          "UNAUTHORIZED",
          "Invalid Bearer authentication token.",
        );
      }

      const presentedDigest = createHash("sha256").update(token, "utf8").digest();
      let matched: NormalizedBearerToken | undefined;

      // Always iterate across all active digests with constant-time comparison.
      for (let i = 0; i < this.activeBearerTokens.length; i += 1) {
        const candidate = this.activeBearerTokens[i];
        if (candidate === undefined) {
          continue;
        }
        if (
          candidate.digest.length === presentedDigest.length &&
          timingSafeEqual(presentedDigest, candidate.digest)
        ) {
          matched = candidate;
        }
      }

      if (matched === undefined || matched.disabled) {
        throw new ControlPlaneHttpError(
          401,
          "UNAUTHORIZED",
          "Invalid Bearer authentication token.",
        );
      }

      return {
        principalId: matched.tokenId,
        method: "bearer",
        migrationIds: matched.migrationIds,
      };
    }

    throw new ControlPlaneHttpError(
      401,
      "UNAUTHORIZED",
      "Authentication credentials are required.",
    );
  }

  /**
   * Enforce per-migration authorization strictly BEFORE any DB existence lookup
   * so unauthorized callers receive `403 FORBIDDEN` instead of leaking `404 NOT_FOUND`.
   */
  public assertMigrationScope(principal: AuthPrincipal, migrationId: string): void {
    const normalized = migrationId.toLowerCase();
    if (
      principal.migrationIds.includes("*") ||
      principal.migrationIds.includes(normalized)
    ) {
      return;
    }
    throw new ControlPlaneHttpError(
      403,
      "FORBIDDEN",
      "Caller is not authorized for the requested migration.",
    );
  }
}
