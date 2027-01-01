/**
 * Fail-closed configuration loader and validator for `@driftguard/collector`.
 *
 * Security invariants:
 *   - Requires `baselineDatabaseUrl`; validates `candidateDatabaseUrl` when present
 *     and rejects identical normalized `(host, port, database)` targets unless
 *     programmatic `allowSameDatabaseForTests: true` is explicitly supplied.
 *   - Requires TLS (`ssl: { rejectUnauthorized: true }`) and rejects downgrade
 *     `sslmode` values (`disable`, `allow`, `prefer`, `no-verify`) for non-loopback
 *     PostgreSQL connections.
 *   - Enforces SSRF protection on `ingestUrl` (blocks metadata, link-local,
 *     unspecified, IPv4-mapped IPv6, userinfo, query, fragment; requires `https:`
 *     for non-loopback hosts).
 *   - Validates `channels` against an explicit allowlist and PostgreSQL identifier regex.
 *   - Never echoes DB URLs, credentials, or HMAC secrets in thrown error messages.
 */

import {
  CONTROL_CHAR_PATTERN,
  KEY_ID_PATTERN,
  MAX_ORPHAN_MUTATIONS_PER_BATCH,
  PROTOTYPE_POLLUTION_KEYS,
  UUID_PATTERN,
} from "@driftguard/contracts";
import type pg from "pg";

export const DEFAULT_NOTIFY_CHANNEL = "driftguard_mutations" as const;
export const CHANNEL_NAME_PATTERN = /^[a-z_][a-z0-9_]{0,62}$/;
export const MAX_CHANNELS = 16 as const;
export const MIN_HMAC_SECRET_LENGTH = 16 as const;
export const MAX_HMAC_SECRET_LENGTH = 512 as const;

const C1_CONTROL_CHAR_PATTERN = /[\x80-\x9F]/;
const INTEGER_STRING_PATTERN = /^(?:0|[1-9]\d*)$/;
const PORT_DIGITS_PATTERN = /^[1-9]\d{0,4}$/;
const IPV4_PATTERN = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

export const COLLECTOR_DEFAULTS = {
  channels: [DEFAULT_NOTIFY_CHANNEL] as readonly string[],
  maxQueuedEvents: 5_000,
  maxQueuedBytes: 8_388_608, // 8 MiB
  maxInFlightBatches: 2,
  batchSize: 100,
  flushIntervalMs: 500,
  flushTimeoutMs: 5_000,
  retryMaxAttempts: 3,
  reconnectInitialMs: 250,
  reconnectMaxMs: 15_000,
  reconnectGraceMs: 5_000,
  keepaliveIntervalMs: 15_000,
  keepaliveTimeoutMs: 3_000,
  correlatorMaxEntries: 10_000,
  correlatorTtlMs: 5_000,
  correlatorMaxEventsPerKey: 16,
  shutdownTimeoutMs: 5_000,
  allowSameDatabaseForTests: false,
} as const;

export class CollectorConfigError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "CollectorConfigError";
  }
}

export interface NormalizedDbConfig {
  readonly host: string;
  readonly port: number;
  readonly database: string;
  readonly user: string | undefined;
  readonly password: string | undefined;
  readonly ssl: false | { readonly rejectUnauthorized: true };
  readonly identityKey: string;
  readonly isLoopback: boolean;
}

export interface CollectorConfigInput {
  baselineDatabaseUrl: string;
  candidateDatabaseUrl?: string | undefined;
  channels?: readonly string[] | undefined;
  ingestUrl: string;
  migrationId: string;
  hmacKeyId: string;
  hmacSecret: string;
  maxQueuedEvents?: number | undefined;
  maxQueuedBytes?: number | undefined;
  maxInFlightBatches?: number | undefined;
  batchSize?: number | undefined;
  flushIntervalMs?: number | undefined;
  flushTimeoutMs?: number | undefined;
  retryMaxAttempts?: number | undefined;
  reconnectInitialMs?: number | undefined;
  reconnectMaxMs?: number | undefined;
  reconnectGraceMs?: number | undefined;
  keepaliveIntervalMs?: number | undefined;
  keepaliveTimeoutMs?: number | undefined;
  correlatorMaxEntries?: number | undefined;
  correlatorTtlMs?: number | undefined;
  correlatorMaxEventsPerKey?: number | undefined;
  shutdownTimeoutMs?: number | undefined;
  allowSameDatabaseForTests?: boolean | undefined;
}

export interface CollectorConfig {
  readonly baselineDb: NormalizedDbConfig;
  readonly candidateDb: NormalizedDbConfig | undefined;
  readonly channels: readonly string[];
  readonly ingestUrl: string;
  readonly migrationId: string;
  readonly hmacKeyId: string;
  readonly hmacSecret: string;
  readonly maxQueuedEvents: number;
  readonly maxQueuedBytes: number;
  readonly maxInFlightBatches: number;
  readonly batchSize: number;
  readonly flushIntervalMs: number;
  readonly flushTimeoutMs: number;
  readonly retryMaxAttempts: number;
  readonly reconnectInitialMs: number;
  readonly reconnectMaxMs: number;
  readonly reconnectGraceMs: number;
  readonly keepaliveIntervalMs: number;
  readonly keepaliveTimeoutMs: number;
  readonly correlatorMaxEntries: number;
  readonly correlatorTtlMs: number;
  readonly correlatorMaxEventsPerKey: number;
  readonly shutdownTimeoutMs: number;
  readonly allowSameDatabaseForTests: boolean;
}

export function toPgClientConfig(
  db: NormalizedDbConfig,
  connectionTimeoutMs: number,
): pg.ClientConfig {
  const cfg: pg.ClientConfig = {
    host: db.host,
    port: db.port,
    database: db.database,
    ssl: db.ssl,
    connectionTimeoutMillis: connectionTimeoutMs,
    application_name: "driftguard-collector",
  };
  if (db.user !== undefined) {
    cfg.user = db.user;
  }
  if (db.password !== undefined) {
    cfg.password = db.password;
  }
  return cfg;
}

function hasAnyControlChar(value: string): boolean {
  return CONTROL_CHAR_PATTERN.test(value) || C1_CONTROL_CHAR_PATTERN.test(value);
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

function isIpv4MappedIpv6(hextets: readonly number[]): boolean {
  return (
    hextets[0] === 0 &&
    hextets[1] === 0 &&
    hextets[2] === 0 &&
    hextets[3] === 0 &&
    hextets[4] === 0 &&
    hextets[5] === 0xffff
  );
}

function isBlockedMetadataIpv6(hextets: readonly number[]): boolean {
  // AWS IPv6 IMDS fd00:ec2::254
  return (
    hextets[0] === 0xfd00 &&
    hextets[1] === 0x0ec2 &&
    hextets[2] === 0 &&
    hextets[3] === 0 &&
    hextets[4] === 0 &&
    hextets[5] === 0 &&
    hextets[6] === 0 &&
    hextets[7] === 0x0254
  );
}

function isLinkLocalIpv6(hextets: readonly number[]): boolean {
  return ((hextets[0] ?? 0) & 0xffc0) === 0xfe80;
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

function parseValidatedDatabaseUrl(raw: unknown, label: string): NormalizedDbConfig {
  if (typeof raw !== "string" || raw.length === 0 || raw !== raw.trim() || hasAnyControlChar(raw)) {
    throw new CollectorConfigError(
      `${label} must be a valid postgres:// or postgresql:// URL without control characters.`,
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new CollectorConfigError(`${label} must be a valid PostgreSQL connection URL.`);
  }

  if (parsed.protocol !== "postgres:" && parsed.protocol !== "postgresql:") {
    throw new CollectorConfigError(`${label} must use postgres:// or postgresql:// protocol.`);
  }

  const rawHostname = parsed.hostname.toLowerCase();
  if (rawHostname.length === 0 || rawHostname.includes("%")) {
    throw new CollectorConfigError(`${label} must have a valid non-empty hostname.`);
  }

  const isBracketedIpv6 = rawHostname.startsWith("[") && rawHostname.endsWith("]");
  const bareHost = isBracketedIpv6 ? rawHostname.slice(1, -1) : rawHostname;
  const hostNoDot = isBracketedIpv6 ? bareHost : bareHost.replace(/\.+$/, "");
  if (hostNoDot.length === 0) {
    throw new CollectorConfigError(`${label} must have a valid non-empty hostname.`);
  }

  const ipv4 = isBracketedIpv6 ? null : parseIpv4Octets(hostNoDot);
  const ipv6 = isBracketedIpv6 ? parseIpv6Hextets(hostNoDot) : null;
  if (isBracketedIpv6 && ipv6 === null) {
    throw new CollectorConfigError(`${label} contains an invalid IPv6 host.`);
  }

  let port = 5432;
  if (parsed.port !== "") {
    if (!PORT_DIGITS_PATTERN.test(parsed.port)) {
      throw new CollectorConfigError(`${label} port must be between 1 and 65535.`);
    }
    const portNum = Number(parsed.port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65_535) {
      throw new CollectorConfigError(`${label} port must be between 1 and 65535.`);
    }
    port = portNum;
  }

  const rawPath = parsed.pathname.startsWith("/") ? parsed.pathname.slice(1) : parsed.pathname;
  let database: string;
  try {
    database = decodeURIComponent(rawPath);
  } catch {
    throw new CollectorConfigError(`${label} database name contains invalid encoding.`);
  }
  if (
    database.length === 0 ||
    database.trim().length === 0 ||
    database.includes("/") ||
    hasAnyControlChar(database)
  ) {
    throw new CollectorConfigError(`${label} must specify a valid non-empty database name.`);
  }

  let user: string | undefined;
  let password: string | undefined;
  try {
    if (parsed.username !== "") {
      user = decodeURIComponent(parsed.username);
    }
    if (parsed.password !== "") {
      password = decodeURIComponent(parsed.password);
    }
  } catch {
    throw new CollectorConfigError(`${label} credentials contain invalid percent-encoding.`);
  }

  const isLoopback = isStrictLoopbackHost(hostNoDot, ipv4, ipv6);
  const sslModeValues = parsed.searchParams.getAll("sslmode");
  if (sslModeValues.length > 1) {
    throw new CollectorConfigError(`${label} must not specify duplicate sslmode parameters.`);
  }
  const rawSslMode = sslModeValues[0]?.trim().toLowerCase();

  let ssl: false | { readonly rejectUnauthorized: true };
  if (rawSslMode === "no-verify") {
    throw new CollectorConfigError(`${label} must not use insecure sslmode=no-verify.`);
  }

  if (isLoopback) {
    if (
      rawSslMode === undefined ||
      rawSslMode === "disable" ||
      rawSslMode === "allow" ||
      rawSslMode === "prefer"
    ) {
      ssl = false;
    } else if (
      rawSslMode === "require" ||
      rawSslMode === "verify-ca" ||
      rawSslMode === "verify-full"
    ) {
      ssl = { rejectUnauthorized: true };
    } else {
      throw new CollectorConfigError(`${label} has an unsupported sslmode value.`);
    }
  } else {
    if (rawSslMode === "disable" || rawSslMode === "allow" || rawSslMode === "prefer") {
      throw new CollectorConfigError(
        `${label} must enforce TLS for non-loopback PostgreSQL hosts (sslmode=${rawSslMode} rejected).`,
      );
    }
    if (
      rawSslMode !== undefined &&
      rawSslMode !== "require" &&
      rawSslMode !== "verify-ca" &&
      rawSslMode !== "verify-full"
    ) {
      throw new CollectorConfigError(`${label} has an unsupported sslmode value.`);
    }
    ssl = { rejectUnauthorized: true };
  }

  const identityHost = isLoopback ? "__loopback__" : hostNoDot;

  return Object.freeze({
    host: hostNoDot,
    port,
    database,
    user,
    password,
    ssl,
    identityKey: JSON.stringify([identityHost, port, database]),
    isLoopback,
  });
}

function validateIngestUrl(raw: unknown): string {
  if (typeof raw !== "string" || raw.length === 0 || raw !== raw.trim() || hasAnyControlChar(raw)) {
    throw new CollectorConfigError(
      "ingestUrl must be a valid http:// or https:// URL without control characters.",
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new CollectorConfigError("ingestUrl must be a valid URL.");
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new CollectorConfigError("ingestUrl must use http: or https: protocol.");
  }

  const schemeEnd = raw.indexOf("://");
  if (schemeEnd === -1) {
    throw new CollectorConfigError("ingestUrl must include ://.");
  }
  const restAfterScheme = raw.slice(schemeEnd + 3);
  const authorityEnd = restAfterScheme.search(/[/?#]/);
  const authority = authorityEnd === -1 ? restAfterScheme : restAfterScheme.slice(0, authorityEnd);
  if (parsed.username !== "" || parsed.password !== "" || authority.includes("@")) {
    throw new CollectorConfigError("ingestUrl must not contain userinfo credentials.");
  }

  if (raw.includes("?") || raw.includes("#") || parsed.search !== "" || parsed.hash !== "") {
    throw new CollectorConfigError("ingestUrl must not contain query parameters or fragments.");
  }

  if (parsed.port !== "") {
    if (!PORT_DIGITS_PATTERN.test(parsed.port)) {
      throw new CollectorConfigError("ingestUrl port must be between 1 and 65535.");
    }
    const portNum = Number(parsed.port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65_535) {
      throw new CollectorConfigError("ingestUrl port must be between 1 and 65535.");
    }
  }

  const rawHostname = parsed.hostname.toLowerCase();
  if (rawHostname.length === 0 || rawHostname.includes("%")) {
    throw new CollectorConfigError("ingestUrl must have a valid non-empty hostname.");
  }

  const isBracketedIpv6 = rawHostname.startsWith("[") && rawHostname.endsWith("]");
  const bareHost = isBracketedIpv6 ? rawHostname.slice(1, -1) : rawHostname;
  const hostNoDot = isBracketedIpv6 ? bareHost : bareHost.replace(/\.+$/, "");
  if (hostNoDot.length === 0) {
    throw new CollectorConfigError("ingestUrl must have a valid non-empty hostname.");
  }

  if (isBlockedMetadataHostname(hostNoDot)) {
    throw new CollectorConfigError("ingestUrl must not target cloud metadata endpoints.");
  }

  const ipv4 = isBracketedIpv6 ? null : parseIpv4Octets(hostNoDot);
  const ipv6 = isBracketedIpv6 ? parseIpv6Hextets(hostNoDot) : null;
  if (isBracketedIpv6 && ipv6 === null) {
    throw new CollectorConfigError("ingestUrl contains an invalid IPv6 host.");
  }

  if (ipv4 !== null) {
    if (ipv4[0] === 0) {
      throw new CollectorConfigError("ingestUrl must not target unspecified network addresses.");
    }
    if (isBlockedMetadataIpv4(ipv4)) {
      throw new CollectorConfigError("ingestUrl must not target cloud metadata endpoints.");
    }
    if (isLinkLocalIpv4(ipv4)) {
      throw new CollectorConfigError("ingestUrl must not target link-local addresses.");
    }
  }

  if (ipv6 !== null) {
    if (ipv6.every((h) => h === 0)) {
      throw new CollectorConfigError("ingestUrl must not target unspecified network addresses.");
    }
    if (isIpv4MappedIpv6(ipv6)) {
      throw new CollectorConfigError("ingestUrl must not target IPv4-mapped IPv6 addresses.");
    }
    if (isBlockedMetadataIpv6(ipv6)) {
      throw new CollectorConfigError("ingestUrl must not target cloud metadata endpoints.");
    }
    if (isLinkLocalIpv6(ipv6)) {
      throw new CollectorConfigError("ingestUrl must not target link-local addresses.");
    }
  }

  const loopback = isStrictLoopbackHost(hostNoDot, ipv4, ipv6);
  if (!loopback && parsed.protocol !== "https:") {
    throw new CollectorConfigError("ingestUrl must use https: for non-loopback hosts.");
  }

  if (!parsed.pathname.startsWith("/") || parsed.pathname.includes("..")) {
    throw new CollectorConfigError("ingestUrl must have a valid normalized path.");
  }

  return parsed.toString();
}

function validateChannels(raw: unknown): readonly string[] {
  if (raw === undefined) {
    return Object.freeze([...COLLECTOR_DEFAULTS.channels]);
  }
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > MAX_CHANNELS) {
    throw new CollectorConfigError(
      `channels must be a non-empty array of 1..${MAX_CHANNELS} PostgreSQL channel names.`,
    );
  }
  const seen = new Set<string>();
  const normalized: string[] = [];
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (typeof ch !== "string" || PROTOTYPE_POLLUTION_KEYS.has(ch)) {
      throw new CollectorConfigError(`channels[${i}] must be a valid PostgreSQL channel name.`);
    }
    if (!CHANNEL_NAME_PATTERN.test(ch)) {
      throw new CollectorConfigError(`channels[${i}] must match ^[a-z_][a-z0-9_]{0,62}$.`);
    }
    if (seen.has(ch)) {
      throw new CollectorConfigError(`channels[${i}] is duplicated in allowlist.`);
    }
    seen.add(ch);
    normalized.push(ch);
  }
  return Object.freeze(normalized);
}

function validateIntInRange(
  name: string,
  raw: unknown,
  min: number,
  max: number,
  fallback: number,
): number {
  if (raw === undefined) {
    return fallback;
  }
  if (typeof raw !== "number" || !Number.isInteger(raw) || raw < min || raw > max) {
    throw new CollectorConfigError(`${name} must be an integer between ${min} and ${max}.`);
  }
  return raw;
}

export function loadCollectorConfig(input: CollectorConfigInput): CollectorConfig {
  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    throw new CollectorConfigError("Collector configuration must be a plain object.");
  }

  const allowSameDatabaseForTests =
    input.allowSameDatabaseForTests === undefined
      ? COLLECTOR_DEFAULTS.allowSameDatabaseForTests
      : input.allowSameDatabaseForTests;
  if (typeof allowSameDatabaseForTests !== "boolean") {
    throw new CollectorConfigError("allowSameDatabaseForTests must be a boolean.");
  }

  const baselineDb = parseValidatedDatabaseUrl(input.baselineDatabaseUrl, "baselineDatabaseUrl");
  const candidateDb =
    input.candidateDatabaseUrl !== undefined && input.candidateDatabaseUrl !== ""
      ? parseValidatedDatabaseUrl(input.candidateDatabaseUrl, "candidateDatabaseUrl")
      : undefined;

  if (
    candidateDb !== undefined &&
    !allowSameDatabaseForTests &&
    baselineDb.identityKey === candidateDb.identityKey
  ) {
    throw new CollectorConfigError(
      "candidateDatabaseUrl must not resolve to the same (host, port, database) as baselineDatabaseUrl.",
    );
  }

  const channels = validateChannels(input.channels);
  const ingestUrl = validateIngestUrl(input.ingestUrl);

  if (typeof input.migrationId !== "string" || !UUID_PATTERN.test(input.migrationId)) {
    throw new CollectorConfigError("migrationId must be a valid UUID.");
  }
  const migrationId = input.migrationId.toLowerCase();

  if (typeof input.hmacKeyId !== "string" || !KEY_ID_PATTERN.test(input.hmacKeyId)) {
    throw new CollectorConfigError("hmacKeyId must be 1..128 safe key characters.");
  }

  if (
    typeof input.hmacSecret !== "string" ||
    input.hmacSecret.trim().length === 0 ||
    input.hmacSecret.length < MIN_HMAC_SECRET_LENGTH ||
    input.hmacSecret.length > MAX_HMAC_SECRET_LENGTH ||
    hasAnyControlChar(input.hmacSecret)
  ) {
    throw new CollectorConfigError(
      `hmacSecret must be ${MIN_HMAC_SECRET_LENGTH}..${MAX_HMAC_SECRET_LENGTH} characters without control characters.`,
    );
  }

  const reconnectInitialMs = validateIntInRange(
    "reconnectInitialMs",
    input.reconnectInitialMs,
    50,
    60_000,
    COLLECTOR_DEFAULTS.reconnectInitialMs,
  );
  const reconnectMaxMs = validateIntInRange(
    "reconnectMaxMs",
    input.reconnectMaxMs,
    reconnectInitialMs,
    300_000,
    Math.max(reconnectInitialMs, COLLECTOR_DEFAULTS.reconnectMaxMs),
  );

  return Object.freeze({
    baselineDb,
    candidateDb,
    channels,
    ingestUrl,
    migrationId,
    hmacKeyId: input.hmacKeyId,
    hmacSecret: input.hmacSecret,
    maxQueuedEvents: validateIntInRange(
      "maxQueuedEvents",
      input.maxQueuedEvents,
      1,
      100_000,
      COLLECTOR_DEFAULTS.maxQueuedEvents,
    ),
    maxQueuedBytes: validateIntInRange(
      "maxQueuedBytes",
      input.maxQueuedBytes,
      1_024,
      67_108_864,
      COLLECTOR_DEFAULTS.maxQueuedBytes,
    ),
    maxInFlightBatches: validateIntInRange(
      "maxInFlightBatches",
      input.maxInFlightBatches,
      1,
      16,
      COLLECTOR_DEFAULTS.maxInFlightBatches,
    ),
    batchSize: validateIntInRange(
      "batchSize",
      input.batchSize,
      1,
      MAX_ORPHAN_MUTATIONS_PER_BATCH,
      COLLECTOR_DEFAULTS.batchSize,
    ),
    flushIntervalMs: validateIntInRange(
      "flushIntervalMs",
      input.flushIntervalMs,
      50,
      60_000,
      COLLECTOR_DEFAULTS.flushIntervalMs,
    ),
    flushTimeoutMs: validateIntInRange(
      "flushTimeoutMs",
      input.flushTimeoutMs,
      100,
      60_000,
      COLLECTOR_DEFAULTS.flushTimeoutMs,
    ),
    retryMaxAttempts: validateIntInRange(
      "retryMaxAttempts",
      input.retryMaxAttempts,
      1,
      10,
      COLLECTOR_DEFAULTS.retryMaxAttempts,
    ),
    reconnectInitialMs,
    reconnectMaxMs,
    reconnectGraceMs: validateIntInRange(
      "reconnectGraceMs",
      input.reconnectGraceMs,
      0,
      60_000,
      COLLECTOR_DEFAULTS.reconnectGraceMs,
    ),
    keepaliveIntervalMs: validateIntInRange(
      "keepaliveIntervalMs",
      input.keepaliveIntervalMs,
      500,
      300_000,
      COLLECTOR_DEFAULTS.keepaliveIntervalMs,
    ),
    keepaliveTimeoutMs: validateIntInRange(
      "keepaliveTimeoutMs",
      input.keepaliveTimeoutMs,
      100,
      60_000,
      COLLECTOR_DEFAULTS.keepaliveTimeoutMs,
    ),
    correlatorMaxEntries: validateIntInRange(
      "correlatorMaxEntries",
      input.correlatorMaxEntries,
      1,
      1_000_000,
      COLLECTOR_DEFAULTS.correlatorMaxEntries,
    ),
    correlatorTtlMs: validateIntInRange(
      "correlatorTtlMs",
      input.correlatorTtlMs,
      50,
      3_600_000,
      COLLECTOR_DEFAULTS.correlatorTtlMs,
    ),
    correlatorMaxEventsPerKey: validateIntInRange(
      "correlatorMaxEventsPerKey",
      input.correlatorMaxEventsPerKey,
      1,
      256,
      COLLECTOR_DEFAULTS.correlatorMaxEventsPerKey,
    ),
    shutdownTimeoutMs: validateIntInRange(
      "shutdownTimeoutMs",
      input.shutdownTimeoutMs,
      100,
      60_000,
      COLLECTOR_DEFAULTS.shutdownTimeoutMs,
    ),
    allowSameDatabaseForTests,
  });
}

function parseOptionalEnvInt(env: NodeJS.ProcessEnv, name: string): number | undefined {
  const raw = env[name];
  if (raw === undefined || raw === "") {
    return undefined;
  }
  if (!INTEGER_STRING_PATTERN.test(raw)) {
    throw new CollectorConfigError(`${name} must be a non-negative integer.`);
  }
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed)) {
    throw new CollectorConfigError(`${name} is out of safe integer range.`);
  }
  return parsed;
}

function parseOptionalEnvChannels(env: NodeJS.ProcessEnv): readonly string[] | undefined {
  const raw = env["DRIFTGUARD_COLLECTOR_CHANNELS"];
  if (raw === undefined || raw.trim() === "") {
    return undefined;
  }
  return raw.split(",").map((part) => part.trim());
}

export function loadCollectorConfigFromEnv(env: NodeJS.ProcessEnv = process.env): CollectorConfig {
  const baselineDatabaseUrl = env["DRIFTGUARD_BASELINE_DATABASE_URL"];
  if (typeof baselineDatabaseUrl !== "string" || baselineDatabaseUrl.trim().length === 0) {
    throw new CollectorConfigError(
      "DRIFTGUARD_BASELINE_DATABASE_URL environment variable is required.",
    );
  }

  const ingestUrl = env["DRIFTGUARD_INGEST_URL"];
  if (typeof ingestUrl !== "string" || ingestUrl.trim().length === 0) {
    throw new CollectorConfigError("DRIFTGUARD_INGEST_URL environment variable is required.");
  }

  const migrationId = env["DRIFTGUARD_MIGRATION_ID"];
  if (typeof migrationId !== "string" || migrationId.trim().length === 0) {
    throw new CollectorConfigError("DRIFTGUARD_MIGRATION_ID environment variable is required.");
  }

  const hmacKeyId = env["DRIFTGUARD_HMAC_KEY_ID"];
  if (typeof hmacKeyId !== "string" || hmacKeyId.trim().length === 0) {
    throw new CollectorConfigError("DRIFTGUARD_HMAC_KEY_ID environment variable is required.");
  }

  const hmacSecret = env["DRIFTGUARD_HMAC_SECRET"];
  if (typeof hmacSecret !== "string" || hmacSecret.length === 0) {
    throw new CollectorConfigError("DRIFTGUARD_HMAC_SECRET environment variable is required.");
  }

  const candidateDatabaseUrl = env["DRIFTGUARD_CANDIDATE_DATABASE_URL"];

  return loadCollectorConfig({
    baselineDatabaseUrl,
    candidateDatabaseUrl: candidateDatabaseUrl === "" ? undefined : candidateDatabaseUrl,
    channels: parseOptionalEnvChannels(env),
    ingestUrl,
    migrationId,
    hmacKeyId,
    hmacSecret,
    maxQueuedEvents: parseOptionalEnvInt(env, "DRIFTGUARD_COLLECTOR_MAX_QUEUED_EVENTS"),
    maxQueuedBytes: parseOptionalEnvInt(env, "DRIFTGUARD_COLLECTOR_MAX_QUEUED_BYTES"),
    maxInFlightBatches: parseOptionalEnvInt(env, "DRIFTGUARD_COLLECTOR_MAX_IN_FLIGHT_BATCHES"),
    batchSize: parseOptionalEnvInt(env, "DRIFTGUARD_COLLECTOR_BATCH_SIZE"),
    flushIntervalMs: parseOptionalEnvInt(env, "DRIFTGUARD_COLLECTOR_FLUSH_INTERVAL_MS"),
    flushTimeoutMs: parseOptionalEnvInt(env, "DRIFTGUARD_COLLECTOR_FLUSH_TIMEOUT_MS"),
    retryMaxAttempts: parseOptionalEnvInt(env, "DRIFTGUARD_COLLECTOR_RETRY_MAX_ATTEMPTS"),
    reconnectInitialMs: parseOptionalEnvInt(env, "DRIFTGUARD_COLLECTOR_RECONNECT_INITIAL_MS"),
    reconnectMaxMs: parseOptionalEnvInt(env, "DRIFTGUARD_COLLECTOR_RECONNECT_MAX_MS"),
    reconnectGraceMs: parseOptionalEnvInt(env, "DRIFTGUARD_COLLECTOR_RECONNECT_GRACE_MS"),
    keepaliveIntervalMs: parseOptionalEnvInt(env, "DRIFTGUARD_COLLECTOR_KEEPALIVE_INTERVAL_MS"),
    keepaliveTimeoutMs: parseOptionalEnvInt(env, "DRIFTGUARD_COLLECTOR_KEEPALIVE_TIMEOUT_MS"),
    correlatorMaxEntries: parseOptionalEnvInt(env, "DRIFTGUARD_COLLECTOR_CORRELATOR_MAX_ENTRIES"),
    correlatorTtlMs: parseOptionalEnvInt(env, "DRIFTGUARD_COLLECTOR_CORRELATOR_TTL_MS"),
    correlatorMaxEventsPerKey: parseOptionalEnvInt(
      env,
      "DRIFTGUARD_COLLECTOR_CORRELATOR_MAX_EVENTS_PER_KEY",
    ),
    shutdownTimeoutMs: parseOptionalEnvInt(env, "DRIFTGUARD_COLLECTOR_SHUTDOWN_TIMEOUT_MS"),
  });
}
