/**
 * Fail-closed configuration loader and validator for `@driftguard/control-plane`.
 *
 * Security invariants:
 *   - Fails closed if `DATABASE_URL` is missing or invalid.
 *   - Fails closed if zero active (non-disabled) auth credentials are configured.
 *   - Never supplies default/hardcoded secrets or stores plaintext Bearer tokens.
 *   - Bearer tokens are accepted strictly as 64-char lowercase SHA-256 hex digests.
 *   - Never echoes secrets, token hashes, or `DATABASE_URL` in thrown error messages.
 */

import {
  CONTROL_CHAR_PATTERN,
  HMAC_MAX_SKEW_SECONDS,
  KEY_ID_PATTERN,
  PROTOTYPE_POLLUTION_KEYS,
  UUID_PATTERN,
} from "@driftguard/contracts";

export const CONTROL_PLANE_CONFIG: unique symbol = Symbol(
  "DRIFTGUARD_CONTROL_PLANE_CONFIG",
);

export const MIN_HMAC_SECRET_LENGTH = 16 as const;
export const MAX_HMAC_SECRET_LENGTH = 512 as const;
export const MIN_PROXY_ADMIN_TOKEN_LENGTH = 16 as const;
export const MAX_PROXY_ADMIN_TOKEN_LENGTH = 512 as const;
export const MIN_GATE_EVAL_INTERVAL_MS = 10_000 as const;
export const MAX_GATE_EVAL_INTERVAL_MS = 300_000 as const;
export const MIN_WEBHOOK_TIMEOUT_MS = 100 as const;
export const MAX_WEBHOOK_TIMEOUT_MS = 10_000 as const;
const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/;
const INTEGER_STRING_PATTERN = /^(?:0|[1-9]\d*)$/;
const C1_CONTROL_CHAR_PATTERN = /[\x80-\x9F]/;
const PORT_DIGITS_PATTERN = /^[1-9]\d{0,4}$/;
const IPV4_PATTERN = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

export const PRINCIPAL_SCOPES = [
  "ingest",
  "read",
  "gate_evaluate",
  "policy_write",
  "rollback",
  "override",
] as const;

export type PrincipalScope = (typeof PRINCIPAL_SCOPES)[number];

const PRINCIPAL_SCOPE_SET: ReadonlySet<string> = new Set(PRINCIPAL_SCOPES);

export const DEFAULT_HMAC_SCOPES: readonly PrincipalScope[] = Object.freeze([
  "ingest",
  "read",
]);

const ALLOWED_HMAC_SCOPE_SET: ReadonlySet<string> = new Set(DEFAULT_HMAC_SCOPES);

export const DEFAULT_BEARER_SCOPES: readonly PrincipalScope[] = Object.freeze([
  "read",
  "gate_evaluate",
  "policy_write",
  "rollback",
  "override",
]);

export interface HmacKeyConfig {
  keyId: string;
  secret: string;
  migrationIds: readonly string[];
  scopes?: readonly PrincipalScope[] | undefined;
  disabled?: boolean | undefined;
}

export interface BearerTokenConfig {
  tokenId: string;
  sha256Hex: string;
  migrationIds: readonly string[];
  scopes?: readonly PrincipalScope[] | undefined;
  disabled?: boolean | undefined;
}

export interface ControlPlaneConfigInput {
  databaseUrl: string;
  hmacKeys?: readonly HmacKeyConfig[] | undefined;
  bearerTokens?: readonly BearerTokenConfig[] | undefined;
  host?: string | undefined;
  port?: number | undefined;
  dbPoolMax?: number | undefined;
  dbIdleTimeoutMs?: number | undefined;
  dbConnectionTimeoutMs?: number | undefined;
  dbStatementTimeoutMs?: number | undefined;
  dbIdleInTransactionTimeoutMs?: number | undefined;
  dbLockTimeoutMs?: number | undefined;
  rateLimitPreAuthPerMinute?: number | undefined;
  rateLimitAuthPerMinute?: number | undefined;
  rateLimitMaxKeys?: number | undefined;
  healthCacheTtlMs?: number | undefined;
  trustProxy?: boolean | undefined;
  headersTimeoutMs?: number | undefined;
  requestTimeoutMs?: number | undefined;
  keepAliveTimeoutMs?: number | undefined;
  shutdownTimeoutMs?: number | undefined;
  maxHeadersCount?: number | undefined;
  maxSkewSeconds?: number | undefined;
  proxyAdminUrl?: string | undefined;
  proxyAdminToken?: string | undefined;
  proxyWebhookTimeoutMs?: number | undefined;
  gateEvalIntervalMs?: number | undefined;
  allowLinkLocalWebhookForTests?: boolean | undefined;
}

export interface NormalizedHmacKey {
  readonly keyId: string;
  readonly secret: string;
  readonly migrationIds: readonly string[];
  readonly scopes: readonly PrincipalScope[];
  readonly disabled: boolean;
}

export interface NormalizedBearerToken {
  readonly tokenId: string;
  readonly sha256Hex: string;
  readonly digest: Buffer;
  readonly migrationIds: readonly string[];
  readonly scopes: readonly PrincipalScope[];
  readonly disabled: boolean;
}

export interface ControlPlaneConfig {
  readonly databaseUrl: string;
  readonly hmacKeys: readonly NormalizedHmacKey[];
  readonly bearerTokens: readonly NormalizedBearerToken[];
  readonly host: string;
  readonly port: number;
  readonly dbPoolMax: number;
  readonly dbIdleTimeoutMs: number;
  readonly dbConnectionTimeoutMs: number;
  readonly dbStatementTimeoutMs: number;
  readonly dbIdleInTransactionTimeoutMs: number;
  readonly dbLockTimeoutMs: number;
  readonly rateLimitPreAuthPerMinute: number;
  readonly rateLimitAuthPerMinute: number;
  readonly rateLimitMaxKeys: number;
  readonly healthCacheTtlMs: number;
  readonly trustProxy: boolean;
  readonly headersTimeoutMs: number;
  readonly requestTimeoutMs: number;
  readonly keepAliveTimeoutMs: number;
  readonly shutdownTimeoutMs: number;
  readonly maxHeadersCount: number;
  readonly maxSkewSeconds: number;
  readonly proxyAdminUrl: string | undefined;
  readonly proxyAdminToken: string | undefined;
  readonly proxyWebhookTimeoutMs: number;
  readonly gateEvalIntervalMs: number;
  readonly allowLinkLocalWebhookForTests: boolean;
}

export const CONFIG_DEFAULTS = {
  host: "127.0.0.1",
  port: 3000,
  dbPoolMax: 10,
  dbIdleTimeoutMs: 30_000,
  dbConnectionTimeoutMs: 5_000,
  dbStatementTimeoutMs: 5_000,
  dbIdleInTransactionTimeoutMs: 5_000,
  dbLockTimeoutMs: 2_000,
  rateLimitPreAuthPerMinute: 120,
  rateLimitAuthPerMinute: 600,
  rateLimitMaxKeys: 10_000,
  healthCacheTtlMs: 1_500,
  trustProxy: false,
  headersTimeoutMs: 10_000,
  requestTimeoutMs: 30_000,
  keepAliveTimeoutMs: 5_000,
  shutdownTimeoutMs: 10_000,
  maxHeadersCount: 100,
  maxSkewSeconds: HMAC_MAX_SKEW_SECONDS,
  proxyWebhookTimeoutMs: 2_500,
  gateEvalIntervalMs: 0,
  allowLinkLocalWebhookForTests: false,
} as const;

export class ControlPlaneConfigError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "ControlPlaneConfigError";
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

function assertNoPrototypePollution(root: unknown, label: string): void {
  const seen = new WeakSet<object>();
  const stack: unknown[] = [root];

  while (stack.length > 0) {
    const current = stack.pop();
    if (typeof current !== "object" || current === null) {
      continue;
    }
    if (seen.has(current)) {
      throw new ControlPlaneConfigError(`${label} must not contain circular references.`);
    }
    seen.add(current);

    for (const key of Object.getOwnPropertyNames(current)) {
      if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
        throw new ControlPlaneConfigError(
          `${label} contains forbidden prototype-pollution key.`,
        );
      }
    }

    if (Array.isArray(current)) {
      for (let i = 0; i < current.length; i += 1) {
        stack.push(current[i]);
      }
    } else {
      const record = current as Record<string, unknown>;
      for (const key of Object.keys(record)) {
        stack.push(record[key]);
      }
    }
  }
}

function validateIntInRange(
  name: string,
  value: unknown,
  min: number,
  max: number,
  fallback: number,
): number {
  if (value === undefined) {
    return fallback;
  }
  if (
    typeof value !== "number" ||
    !Number.isInteger(value) ||
    value < min ||
    value > max
  ) {
    throw new ControlPlaneConfigError(
      `${name} must be an integer between ${min} and ${max}.`,
    );
  }
  return value;
}

function validateMigrationIds(raw: unknown, label: string): readonly string[] {
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new ControlPlaneConfigError(
      `${label}.migrationIds must be a non-empty array of UUIDs or ["*"].`,
    );
  }
  const normalized: string[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < raw.length; i += 1) {
    const item = raw[i];
    if (typeof item !== "string") {
      throw new ControlPlaneConfigError(
        `${label}.migrationIds[${i}] must be a string.`,
      );
    }
    if (item === "*") {
      if (!seen.has("*")) {
        seen.add("*");
        normalized.push("*");
      }
      continue;
    }
    if (!UUID_PATTERN.test(item)) {
      throw new ControlPlaneConfigError(
        `${label}.migrationIds[${i}] must be a valid UUID or "*".`,
      );
    }
    const lower = item.toLowerCase();
    if (!seen.has(lower)) {
      seen.add(lower);
      normalized.push(lower);
    }
  }
  return Object.freeze(normalized);
}

function hasAnyControlChar(value: string): boolean {
  return CONTROL_CHAR_PATTERN.test(value) || C1_CONTROL_CHAR_PATTERN.test(value);
}

function validateScopes(
  raw: unknown,
  defaultScopes: readonly PrincipalScope[],
  label: string,
  allowedScopes: ReadonlySet<string> = PRINCIPAL_SCOPE_SET,
): readonly PrincipalScope[] {
  if (raw === undefined) {
    return defaultScopes;
  }
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new ControlPlaneConfigError(
      `${label}.scopes must be a non-empty array of allowed principal scopes.`,
    );
  }
  const normalized: PrincipalScope[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < raw.length; i += 1) {
    const item = raw[i];
    if (typeof item !== "string" || !allowedScopes.has(item)) {
      throw new ControlPlaneConfigError(
        `${label}.scopes[${i}] must be a valid principal scope.`,
      );
    }
    if (!seen.has(item)) {
      seen.add(item);
      normalized.push(item as PrincipalScope);
    }
  }
  return Object.freeze(normalized);
}

function parseIpv4Octets(host: string): [number, number, number, number] | null {
  const match = IPV4_PATTERN.exec(host);
  if (match === null) {
    return null;
  }
  const o0 = Number(match[1]);
  const o1 = Number(match[2]);
  const o2 = Number(match[3]);
  const o3 = Number(match[4]);
  if (o0 > 255 || o1 > 255 || o2 > 255 || o3 > 255) {
    return null;
  }
  return [o0, o1, o2, o3];
}

function parseIpv6Hextets(host: string): number[] | null {
  const doubleColonParts = host.split("::");
  if (doubleColonParts.length > 2) {
    return null;
  }

  const parseGroups = (part: string, allowIpv4Tail: boolean): number[] | null => {
    if (part.length === 0) {
      return [];
    }
    const tokens = part.split(":");
    const groups: number[] = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (tok === undefined || tok.length === 0) {
        return null;
      }
      if (tok.includes(".")) {
        if (!allowIpv4Tail || i !== tokens.length - 1) {
          return null;
        }
        const octets = parseIpv4Octets(tok);
        if (octets === null) {
          return null;
        }
        groups.push((octets[0] << 8) | octets[1]);
        groups.push((octets[2] << 8) | octets[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) {
          return null;
        }
        groups.push(Number.parseInt(tok, 16));
      }
    }
    return groups;
  };

  if (doubleColonParts.length === 1) {
    const groups = parseGroups(doubleColonParts[0] ?? "", true);
    return groups !== null && groups.length === 8 ? groups : null;
  }

  const left = parseGroups(doubleColonParts[0] ?? "", false);
  const right = parseGroups(doubleColonParts[1] ?? "", true);
  if (left === null || right === null) {
    return null;
  }
  const missing = 8 - (left.length + right.length);
  if (missing < 1) {
    return null;
  }
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function isBlockedMetadataHostname(hostNoDot: string): boolean {
  return (
    hostNoDot === "metadata.google.internal" ||
    hostNoDot.endsWith(".metadata.google.internal") ||
    hostNoDot === "metadata.goog" ||
    hostNoDot.endsWith(".metadata.goog")
  );
}

function isBlockedMetadataIpv4(o: readonly [number, number, number, number]): boolean {
  return (
    (o[0] === 169 && o[1] === 254 && o[2] === 169 && o[3] === 254) ||
    (o[0] === 169 && o[1] === 254 && o[2] === 170 && o[3] === 2) ||
    (o[0] === 169 && o[1] === 254 && o[2] === 170 && o[3] === 23) ||
    (o[0] === 100 && o[1] === 100 && o[2] === 100 && o[3] === 200)
  );
}

function isLinkLocalIpv4(o: readonly [number, number, number, number]): boolean {
  return o[0] === 169 && o[1] === 254;
}

function extractEmbeddedIpv4FromIpv6(
  hextets: readonly number[],
): [number, number, number, number] | null {
  // IPv4-mapped IPv6 (::ffff:0:0/96)
  if (
    hextets[0] === 0 &&
    hextets[1] === 0 &&
    hextets[2] === 0 &&
    hextets[3] === 0 &&
    hextets[4] === 0 &&
    hextets[5] === 0xffff
  ) {
    const hi = hextets[6] ?? 0;
    const lo = hextets[7] ?? 0;
    return [(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff];
  }
  return null;
}

function isBlockedMetadataIpv6(hextets: readonly number[]): boolean {
  // AWS IPv6 IMDS fd00:ec2::254
  if (
    hextets[0] === 0xfd00 &&
    hextets[1] === 0x0ec2 &&
    hextets[2] === 0 &&
    hextets[3] === 0 &&
    hextets[4] === 0 &&
    hextets[5] === 0 &&
    hextets[6] === 0 &&
    hextets[7] === 0x0254
  ) {
    return true;
  }
  const embedded = extractEmbeddedIpv4FromIpv6(hextets);
  return embedded !== null && isBlockedMetadataIpv4(embedded);
}

function isLinkLocalIpv6(hextets: readonly number[]): boolean {
  // fe80::/10
  if (((hextets[0] ?? 0) & 0xffc0) === 0xfe80) {
    return true;
  }
  const embedded = extractEmbeddedIpv4FromIpv6(hextets);
  return embedded !== null && isLinkLocalIpv4(embedded);
}

function isStrictLoopbackHost(
  hostNoDot: string,
  ipv4: readonly [number, number, number, number] | null,
  ipv6: readonly number[] | null,
): boolean {
  if (hostNoDot === "localhost") {
    return true;
  }
  if (ipv4 !== null) {
    return ipv4[0] === 127;
  }
  if (ipv6 !== null) {
    return (
      ipv6[0] === 0 &&
      ipv6[1] === 0 &&
      ipv6[2] === 0 &&
      ipv6[3] === 0 &&
      ipv6[4] === 0 &&
      ipv6[5] === 0 &&
      ipv6[6] === 0 &&
      ipv6[7] === 1
    );
  }
  return false;
}

function validateProxyAdminToken(raw: unknown): string | undefined {
  if (raw === undefined) {
    return undefined;
  }
  if (
    typeof raw !== "string" ||
    raw.length < MIN_PROXY_ADMIN_TOKEN_LENGTH ||
    raw.length > MAX_PROXY_ADMIN_TOKEN_LENGTH ||
    hasAnyControlChar(raw)
  ) {
    throw new ControlPlaneConfigError(
      `proxyAdminToken must be ${MIN_PROXY_ADMIN_TOKEN_LENGTH}..${MAX_PROXY_ADMIN_TOKEN_LENGTH} characters without control characters.`,
    );
  }
  return raw;
}

function validateProxyAdminUrl(
  raw: unknown,
  allowLinkLocalWebhookForTests: boolean,
  hasToken: boolean,
): string | undefined {
  if (raw === undefined) {
    return undefined;
  }
  if (
    typeof raw !== "string" ||
    raw.length === 0 ||
    raw !== raw.trim() ||
    hasAnyControlChar(raw)
  ) {
    throw new ControlPlaneConfigError(
      "proxyAdminUrl must be a valid http:// or https:// origin without control characters.",
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new ControlPlaneConfigError("proxyAdminUrl must be a valid URL.");
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new ControlPlaneConfigError(
      "proxyAdminUrl must use http: or https: protocol.",
    );
  }

  // Reject userinfo (including empty userinfo like http://@host).
  const schemeEnd = raw.indexOf("://");
  if (schemeEnd === -1) {
    throw new ControlPlaneConfigError("proxyAdminUrl must include ://.");
  }
  const restAfterScheme = raw.slice(schemeEnd + 3);
  const authorityEnd = restAfterScheme.search(/[/?#]/);
  const authority =
    authorityEnd === -1 ? restAfterScheme : restAfterScheme.slice(0, authorityEnd);
  if (
    parsed.username !== "" ||
    parsed.password !== "" ||
    authority.includes("@")
  ) {
    throw new ControlPlaneConfigError(
      "proxyAdminUrl must not contain userinfo credentials.",
    );
  }

  if (
    raw.includes("?") ||
    raw.includes("#") ||
    parsed.search !== "" ||
    parsed.hash !== ""
  ) {
    throw new ControlPlaneConfigError(
      "proxyAdminUrl must not contain query parameters or fragments.",
    );
  }

  if (parsed.pathname !== "/") {
    throw new ControlPlaneConfigError(
      "proxyAdminUrl must be an origin URL without a sub-path.",
    );
  }

  if (parsed.port !== "") {
    if (!PORT_DIGITS_PATTERN.test(parsed.port)) {
      throw new ControlPlaneConfigError(
        "proxyAdminUrl port must be between 1 and 65535.",
      );
    }
    const portNum = Number(parsed.port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65_535) {
      throw new ControlPlaneConfigError(
        "proxyAdminUrl port must be between 1 and 65535.",
      );
    }
  }

  const rawHostname = parsed.hostname.toLowerCase();
  if (rawHostname.length === 0 || rawHostname.includes("%")) {
    throw new ControlPlaneConfigError(
      "proxyAdminUrl must have a valid non-empty hostname.",
    );
  }

  const isBracketedIpv6 = rawHostname.startsWith("[") && rawHostname.endsWith("]");
  const bareHost = isBracketedIpv6 ? rawHostname.slice(1, -1) : rawHostname;
  const hostNoDot = isBracketedIpv6 ? bareHost : bareHost.replace(/\.+$/, "");
  if (hostNoDot.length === 0) {
    throw new ControlPlaneConfigError(
      "proxyAdminUrl must have a valid non-empty hostname.",
    );
  }

  if (isBlockedMetadataHostname(hostNoDot)) {
    throw new ControlPlaneConfigError(
      "proxyAdminUrl must not target cloud metadata endpoints.",
    );
  }

  const ipv4 = isBracketedIpv6 ? null : parseIpv4Octets(hostNoDot);
  const ipv6 = isBracketedIpv6 ? parseIpv6Hextets(hostNoDot) : null;
  if (isBracketedIpv6 && ipv6 === null) {
    throw new ControlPlaneConfigError("proxyAdminUrl contains an invalid IPv6 host.");
  }

  if (ipv4 !== null) {
    if (ipv4[0] === 0) {
      throw new ControlPlaneConfigError(
        "proxyAdminUrl must not target unspecified network addresses.",
      );
    }
    if (isBlockedMetadataIpv4(ipv4)) {
      throw new ControlPlaneConfigError(
        "proxyAdminUrl must not target cloud metadata endpoints.",
      );
    }
    if (!allowLinkLocalWebhookForTests && isLinkLocalIpv4(ipv4)) {
      throw new ControlPlaneConfigError(
        "proxyAdminUrl must not target link-local addresses.",
      );
    }
  }

  if (ipv6 !== null) {
    const isUnspecifiedV6 = ipv6.every((h) => h === 0);
    if (isUnspecifiedV6) {
      throw new ControlPlaneConfigError(
        "proxyAdminUrl must not target unspecified network addresses.",
      );
    }
    if (isBlockedMetadataIpv6(ipv6)) {
      throw new ControlPlaneConfigError(
        "proxyAdminUrl must not target cloud metadata endpoints.",
      );
    }
    if (!allowLinkLocalWebhookForTests && isLinkLocalIpv6(ipv6)) {
      throw new ControlPlaneConfigError(
        "proxyAdminUrl must not target link-local addresses.",
      );
    }
  }

  const loopback = isStrictLoopbackHost(hostNoDot, ipv4, ipv6);
  if (!loopback) {
    if (parsed.protocol !== "https:") {
      throw new ControlPlaneConfigError(
        "proxyAdminUrl must use https: for non-loopback hosts.",
      );
    }
    if (!hasToken) {
      throw new ControlPlaneConfigError(
        "proxyAdminToken is required when proxyAdminUrl targets a non-loopback host.",
      );
    }
  }

  return parsed.origin;
}

function normalizeHmacKeys(raw: unknown): readonly NormalizedHmacKey[] {
  if (raw === undefined) {
    return Object.freeze([]);
  }
  if (!Array.isArray(raw)) {
    throw new ControlPlaneConfigError("hmacKeys must be an array.");
  }
  assertNoPrototypePollution(raw, "hmacKeys");

  const seenIds = new Set<string>();
  const result: NormalizedHmacKey[] = [];

  for (let i = 0; i < raw.length; i += 1) {
    const entry = raw[i];
    const label = `hmacKeys[${i}]`;
    if (!isPlainObject(entry)) {
      throw new ControlPlaneConfigError(`${label} must be a plain object.`);
    }
    const keyId = entry["keyId"];
    if (typeof keyId !== "string" || !KEY_ID_PATTERN.test(keyId)) {
      throw new ControlPlaneConfigError(`${label}.keyId has an invalid format.`);
    }
    if (seenIds.has(keyId)) {
      throw new ControlPlaneConfigError(`${label}.keyId must be unique.`);
    }
    seenIds.add(keyId);

    const secret = entry["secret"];
    if (
      typeof secret !== "string" ||
      secret.length < MIN_HMAC_SECRET_LENGTH ||
      secret.length > MAX_HMAC_SECRET_LENGTH ||
      hasAnyControlChar(secret)
    ) {
      throw new ControlPlaneConfigError(
        `${label}.secret must be ${MIN_HMAC_SECRET_LENGTH}..${MAX_HMAC_SECRET_LENGTH} characters without control characters.`,
      );
    }

    const migrationIds = validateMigrationIds(entry["migrationIds"], label);
    const scopes = validateScopes(
      entry["scopes"],
      DEFAULT_HMAC_SCOPES,
      label,
      ALLOWED_HMAC_SCOPE_SET,
    );

    const disabledRaw = entry["disabled"];
    if (disabledRaw !== undefined && typeof disabledRaw !== "boolean") {
      throw new ControlPlaneConfigError(`${label}.disabled must be a boolean.`);
    }

    result.push(
      Object.freeze({
        keyId,
        secret,
        migrationIds,
        scopes,
        disabled: disabledRaw ?? false,
      }),
    );
  }

  return Object.freeze(result);
}

function normalizeBearerTokens(raw: unknown): readonly NormalizedBearerToken[] {
  if (raw === undefined) {
    return Object.freeze([]);
  }
  if (!Array.isArray(raw)) {
    throw new ControlPlaneConfigError("bearerTokens must be an array.");
  }
  assertNoPrototypePollution(raw, "bearerTokens");

  const seenIds = new Set<string>();
  const result: NormalizedBearerToken[] = [];

  for (let i = 0; i < raw.length; i += 1) {
    const entry = raw[i];
    const label = `bearerTokens[${i}]`;
    if (!isPlainObject(entry)) {
      throw new ControlPlaneConfigError(`${label} must be a plain object.`);
    }
    const tokenId = entry["tokenId"];
    if (typeof tokenId !== "string" || !KEY_ID_PATTERN.test(tokenId)) {
      throw new ControlPlaneConfigError(`${label}.tokenId has an invalid format.`);
    }
    if (seenIds.has(tokenId)) {
      throw new ControlPlaneConfigError(`${label}.tokenId must be unique.`);
    }
    seenIds.add(tokenId);

    const sha256Hex = entry["sha256Hex"];
    if (typeof sha256Hex !== "string" || !SHA256_HEX_PATTERN.test(sha256Hex)) {
      throw new ControlPlaneConfigError(
        `${label}.sha256Hex must be a 64-character lowercase SHA-256 hex digest (plaintext bearer tokens are forbidden).`,
      );
    }

    const migrationIds = validateMigrationIds(entry["migrationIds"], label);
    const scopes = validateScopes(entry["scopes"], DEFAULT_BEARER_SCOPES, label);

    const disabledRaw = entry["disabled"];
    if (disabledRaw !== undefined && typeof disabledRaw !== "boolean") {
      throw new ControlPlaneConfigError(`${label}.disabled must be a boolean.`);
    }

    result.push(
      Object.freeze({
        tokenId,
        sha256Hex,
        digest: Buffer.from(sha256Hex, "hex"),
        migrationIds,
        scopes,
        disabled: disabledRaw ?? false,
      }),
    );
  }

  return Object.freeze(result);
}

/**
 * Validate an explicit configuration object and fail closed on missing
 * database URL, missing/disabled auth credentials, or unsafe bounds.
 */
export function loadControlPlaneConfig(
  input: ControlPlaneConfigInput,
): ControlPlaneConfig {
  if (!isPlainObject(input)) {
    throw new ControlPlaneConfigError("Configuration input must be a plain object.");
  }

  const databaseUrl = input["databaseUrl"];
  if (
    typeof databaseUrl !== "string" ||
    databaseUrl.trim().length === 0 ||
    CONTROL_CHAR_PATTERN.test(databaseUrl) ||
    (!databaseUrl.startsWith("postgres://") &&
      !databaseUrl.startsWith("postgresql://"))
  ) {
    throw new ControlPlaneConfigError(
      "DATABASE_URL must be a valid postgres:// or postgresql:// connection URI.",
    );
  }

  const hmacKeys = normalizeHmacKeys(input["hmacKeys"]);
  const bearerTokens = normalizeBearerTokens(input["bearerTokens"]);

  const activeHmacCount = hmacKeys.filter((k) => !k.disabled).length;
  const activeBearerCount = bearerTokens.filter((t) => !t.disabled).length;
  if (activeHmacCount + activeBearerCount === 0) {
    throw new ControlPlaneConfigError(
      "At least one active (non-disabled) HMAC key or Bearer token hash must be configured.",
    );
  }

  const hostRaw = input["host"];
  const host = hostRaw === undefined ? CONFIG_DEFAULTS.host : hostRaw;
  if (
    typeof host !== "string" ||
    host.trim().length === 0 ||
    host.length > 255 ||
    CONTROL_CHAR_PATTERN.test(host)
  ) {
    throw new ControlPlaneConfigError("host must be a valid non-empty hostname or IP.");
  }

  const trustProxyRaw = input["trustProxy"];
  if (trustProxyRaw !== undefined && typeof trustProxyRaw !== "boolean") {
    throw new ControlPlaneConfigError("trustProxy must be a boolean.");
  }

  const allowLinkLocalRaw = input["allowLinkLocalWebhookForTests"];
  if (allowLinkLocalRaw !== undefined && typeof allowLinkLocalRaw !== "boolean") {
    throw new ControlPlaneConfigError(
      "allowLinkLocalWebhookForTests must be a boolean.",
    );
  }
  const allowLinkLocalWebhookForTests =
    allowLinkLocalRaw ?? CONFIG_DEFAULTS.allowLinkLocalWebhookForTests;

  const proxyAdminToken = validateProxyAdminToken(input["proxyAdminToken"]);
  const proxyAdminUrl = validateProxyAdminUrl(
    input["proxyAdminUrl"],
    allowLinkLocalWebhookForTests,
    proxyAdminToken !== undefined,
  );

  const gateEvalIntervalMs = validateIntInRange(
    "gateEvalIntervalMs",
    input["gateEvalIntervalMs"],
    0,
    MAX_GATE_EVAL_INTERVAL_MS,
    CONFIG_DEFAULTS.gateEvalIntervalMs,
  );
  if (gateEvalIntervalMs !== 0 && gateEvalIntervalMs < MIN_GATE_EVAL_INTERVAL_MS) {
    throw new ControlPlaneConfigError(
      `gateEvalIntervalMs must be 0 (disabled) or an integer between ${MIN_GATE_EVAL_INTERVAL_MS} and ${MAX_GATE_EVAL_INTERVAL_MS}.`,
    );
  }

  const headersTimeoutMs = validateIntInRange(
    "headersTimeoutMs",
    input["headersTimeoutMs"],
    1_000,
    120_000,
    CONFIG_DEFAULTS.headersTimeoutMs,
  );
  const keepAliveTimeoutMs = validateIntInRange(
    "keepAliveTimeoutMs",
    input["keepAliveTimeoutMs"],
    500,
    119_000,
    CONFIG_DEFAULTS.keepAliveTimeoutMs,
  );
  if (keepAliveTimeoutMs >= headersTimeoutMs) {
    throw new ControlPlaneConfigError(
      "keepAliveTimeoutMs must be strictly less than headersTimeoutMs.",
    );
  }

  return Object.freeze({
    databaseUrl,
    hmacKeys,
    bearerTokens,
    host: host.trim(),
    port: validateIntInRange("port", input["port"], 0, 65_535, CONFIG_DEFAULTS.port),
    dbPoolMax: validateIntInRange(
      "dbPoolMax",
      input["dbPoolMax"],
      1,
      100,
      CONFIG_DEFAULTS.dbPoolMax,
    ),
    dbIdleTimeoutMs: validateIntInRange(
      "dbIdleTimeoutMs",
      input["dbIdleTimeoutMs"],
      1_000,
      300_000,
      CONFIG_DEFAULTS.dbIdleTimeoutMs,
    ),
    dbConnectionTimeoutMs: validateIntInRange(
      "dbConnectionTimeoutMs",
      input["dbConnectionTimeoutMs"],
      100,
      60_000,
      CONFIG_DEFAULTS.dbConnectionTimeoutMs,
    ),
    dbStatementTimeoutMs: validateIntInRange(
      "dbStatementTimeoutMs",
      input["dbStatementTimeoutMs"],
      100,
      60_000,
      CONFIG_DEFAULTS.dbStatementTimeoutMs,
    ),
    dbIdleInTransactionTimeoutMs: validateIntInRange(
      "dbIdleInTransactionTimeoutMs",
      input["dbIdleInTransactionTimeoutMs"],
      100,
      60_000,
      CONFIG_DEFAULTS.dbIdleInTransactionTimeoutMs,
    ),
    dbLockTimeoutMs: validateIntInRange(
      "dbLockTimeoutMs",
      input["dbLockTimeoutMs"],
      100,
      60_000,
      CONFIG_DEFAULTS.dbLockTimeoutMs,
    ),
    rateLimitPreAuthPerMinute: validateIntInRange(
      "rateLimitPreAuthPerMinute",
      input["rateLimitPreAuthPerMinute"],
      1,
      1_000_000,
      CONFIG_DEFAULTS.rateLimitPreAuthPerMinute,
    ),
    rateLimitAuthPerMinute: validateIntInRange(
      "rateLimitAuthPerMinute",
      input["rateLimitAuthPerMinute"],
      1,
      1_000_000,
      CONFIG_DEFAULTS.rateLimitAuthPerMinute,
    ),
    rateLimitMaxKeys: validateIntInRange(
      "rateLimitMaxKeys",
      input["rateLimitMaxKeys"],
      1,
      1_000_000,
      CONFIG_DEFAULTS.rateLimitMaxKeys,
    ),
    healthCacheTtlMs: validateIntInRange(
      "healthCacheTtlMs",
      input["healthCacheTtlMs"],
      0,
      60_000,
      CONFIG_DEFAULTS.healthCacheTtlMs,
    ),
    trustProxy: trustProxyRaw ?? CONFIG_DEFAULTS.trustProxy,
    headersTimeoutMs,
    requestTimeoutMs: validateIntInRange(
      "requestTimeoutMs",
      input["requestTimeoutMs"],
      1_000,
      300_000,
      CONFIG_DEFAULTS.requestTimeoutMs,
    ),
    keepAliveTimeoutMs,
    shutdownTimeoutMs: validateIntInRange(
      "shutdownTimeoutMs",
      input["shutdownTimeoutMs"],
      500,
      120_000,
      CONFIG_DEFAULTS.shutdownTimeoutMs,
    ),
    maxHeadersCount: validateIntInRange(
      "maxHeadersCount",
      input["maxHeadersCount"],
      10,
      1_000,
      CONFIG_DEFAULTS.maxHeadersCount,
    ),
    maxSkewSeconds: validateIntInRange(
      "maxSkewSeconds",
      input["maxSkewSeconds"],
      1,
      3_600,
      CONFIG_DEFAULTS.maxSkewSeconds,
    ),
    proxyAdminUrl,
    proxyAdminToken,
    proxyWebhookTimeoutMs: validateIntInRange(
      "proxyWebhookTimeoutMs",
      input["proxyWebhookTimeoutMs"],
      MIN_WEBHOOK_TIMEOUT_MS,
      MAX_WEBHOOK_TIMEOUT_MS,
      CONFIG_DEFAULTS.proxyWebhookTimeoutMs,
    ),
    gateEvalIntervalMs,
    allowLinkLocalWebhookForTests,
  });
}

function parseOptionalEnvInt(
  env: NodeJS.ProcessEnv,
  name: string,
): number | undefined {
  const raw = env[name];
  if (raw === undefined || raw === "") {
    return undefined;
  }
  if (!INTEGER_STRING_PATTERN.test(raw)) {
    throw new ControlPlaneConfigError(`${name} must be a non-negative integer.`);
  }
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed)) {
    throw new ControlPlaneConfigError(`${name} is out of safe integer range.`);
  }
  return parsed;
}

function parseOptionalEnvBool(
  env: NodeJS.ProcessEnv,
  name: string,
): boolean | undefined {
  const raw = env[name];
  if (raw === undefined || raw === "") {
    return undefined;
  }
  if (raw === "true") {
    return true;
  }
  if (raw === "false") {
    return false;
  }
  throw new ControlPlaneConfigError(`${name} must be 'true' or 'false'.`);
}

function parseOptionalEnvJson(
  env: NodeJS.ProcessEnv,
  name: string,
): unknown {
  const raw = env[name];
  if (raw === undefined || raw.trim() === "") {
    return undefined;
  }
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    throw new ControlPlaneConfigError(`${name} must be valid JSON.`);
  }
}

/**
 * Load and validate control-plane configuration from environment variables.
 * Never logs or echoes raw env values on validation failure.
 */
export function loadControlPlaneConfigFromEnv(
  env: NodeJS.ProcessEnv = process.env,
): ControlPlaneConfig {
  const databaseUrl = env["DATABASE_URL"];
  if (typeof databaseUrl !== "string" || databaseUrl.trim().length === 0) {
    throw new ControlPlaneConfigError("DATABASE_URL environment variable is required.");
  }

  return loadControlPlaneConfig({
    databaseUrl,
    hmacKeys: parseOptionalEnvJson(env, "DRIFTGUARD_HMAC_KEYS_JSON") as
      | readonly HmacKeyConfig[]
      | undefined,
    bearerTokens: parseOptionalEnvJson(
      env,
      "DRIFTGUARD_BEARER_TOKEN_HASHES_JSON",
    ) as readonly BearerTokenConfig[] | undefined,
    host: env["DRIFTGUARD_HOST"],
    port: parseOptionalEnvInt(env, "DRIFTGUARD_PORT"),
    dbPoolMax: parseOptionalEnvInt(env, "DRIFTGUARD_DB_POOL_MAX"),
    dbIdleTimeoutMs: parseOptionalEnvInt(env, "DRIFTGUARD_DB_IDLE_TIMEOUT_MS"),
    dbConnectionTimeoutMs: parseOptionalEnvInt(
      env,
      "DRIFTGUARD_DB_CONNECTION_TIMEOUT_MS",
    ),
    dbStatementTimeoutMs: parseOptionalEnvInt(
      env,
      "DRIFTGUARD_DB_STATEMENT_TIMEOUT_MS",
    ),
    dbIdleInTransactionTimeoutMs: parseOptionalEnvInt(
      env,
      "DRIFTGUARD_DB_IDLE_IN_TX_TIMEOUT_MS",
    ),
    dbLockTimeoutMs: parseOptionalEnvInt(env, "DRIFTGUARD_DB_LOCK_TIMEOUT_MS"),
    rateLimitPreAuthPerMinute: parseOptionalEnvInt(
      env,
      "DRIFTGUARD_RATE_LIMIT_PRE_AUTH_PER_MINUTE",
    ),
    rateLimitAuthPerMinute: parseOptionalEnvInt(
      env,
      "DRIFTGUARD_RATE_LIMIT_AUTH_PER_MINUTE",
    ),
    rateLimitMaxKeys: parseOptionalEnvInt(env, "DRIFTGUARD_RATE_LIMIT_MAX_KEYS"),
    healthCacheTtlMs: parseOptionalEnvInt(env, "DRIFTGUARD_HEALTH_CACHE_TTL_MS"),
    trustProxy: parseOptionalEnvBool(env, "DRIFTGUARD_TRUST_PROXY"),
    headersTimeoutMs: parseOptionalEnvInt(env, "DRIFTGUARD_HEADERS_TIMEOUT_MS"),
    requestTimeoutMs: parseOptionalEnvInt(env, "DRIFTGUARD_REQUEST_TIMEOUT_MS"),
    keepAliveTimeoutMs: parseOptionalEnvInt(env, "DRIFTGUARD_KEEP_ALIVE_TIMEOUT_MS"),
    shutdownTimeoutMs: parseOptionalEnvInt(env, "DRIFTGUARD_SHUTDOWN_TIMEOUT_MS"),
    maxHeadersCount: parseOptionalEnvInt(env, "DRIFTGUARD_MAX_HEADERS_COUNT"),
    maxSkewSeconds: parseOptionalEnvInt(env, "DRIFTGUARD_HMAC_MAX_SKEW_SECONDS"),
    proxyAdminUrl:
      env["DRIFTGUARD_PROXY_ADMIN_URL"] === ""
        ? undefined
        : env["DRIFTGUARD_PROXY_ADMIN_URL"],
    proxyAdminToken:
      env["DRIFTGUARD_PROXY_ADMIN_TOKEN"] === ""
        ? undefined
        : env["DRIFTGUARD_PROXY_ADMIN_TOKEN"],
    proxyWebhookTimeoutMs: parseOptionalEnvInt(
      env,
      "DRIFTGUARD_PROXY_WEBHOOK_TIMEOUT_MS",
    ),
    gateEvalIntervalMs: parseOptionalEnvInt(env, "DRIFTGUARD_GATE_EVAL_INTERVAL_MS"),
  });
}
