/**
 * Strict configuration validation for `@driftguard/proxy`.
 *
 * Security invariants:
 *   - Upstream URLs allow only `http:` / `https:`, non-empty hostname, port `1..65535`,
 *     no userinfo/query/fragment/control chars, and block cloud metadata / link-local IPs
 *     (link-local allowed only via explicit `allowLinkLocalForTests: true`).
 *   - Admin server fails closed at startup if bound to a non-loopback host without
 *     an `adminToken` of at least 16 characters.
 *   - Immutable safety defaults: `allowNonIdempotentShadow: false`, `allowLiveWrites: false`,
 *     `sideEffectMode: "isolated"`, `canaryPercent: 0`.
 *   - Hard-rejects `sideEffectMode: "live_canary"` with `shadowPercent > 0` or without
 *     `allowLiveWrites: true`.
 */

import {
  CONTROL_CHAR_PATTERN,
  SIDE_EFFECT_MODES,
  UUID_PATTERN,
} from "@driftguard/contracts";
import type { SideEffectMode } from "@driftguard/contracts";
import {
  extractIpv4FromMappedIpv6,
  hasPrototypePollutionKey,
  isLoopbackHost,
  isValidIpv4,
} from "./http-utils.js";
import {
  ProxyConfigError,
  type DropPolicy,
  type NormalizedProxyConfig,
  type ProxyConfig,
  type RuntimePolicy,
  type ValidatedUpstream,
} from "./types.js";
import {
  MAX_IDEMPOTENCY_MAX_ENTRIES,
  MAX_IDEMPOTENCY_TTL_MS,
  MIN_IDEMPOTENCY_MAX_ENTRIES,
  MIN_IDEMPOTENCY_TTL_MS,
} from "./write-guard.js";

const DROP_POLICIES: ReadonlySet<string> = new Set([
  "drop_newest",
  "drop_oldest",
]);

const SIDE_EFFECT_MODE_SET: ReadonlySet<string> = new Set(SIDE_EFFECT_MODES);

const CLOUD_METADATA_HOSTS: ReadonlySet<string> = new Set([
  "169.254.169.254",
  "169.254.170.2",
  "100.100.100.200",
  "fd00:ec2::254",
  "metadata.google.internal",
  "metadata.goog",
]);

export const DEFAULT_CONFIG = {
  listenHost: "127.0.0.1",
  listenPort: 8080,
  adminHost: "127.0.0.1",
  adminPort: 9090,
  shadowPercent: 0,
  canaryPercent: 0,
  allowNonIdempotentShadow: false,
  allowLiveWrites: false,
  sideEffectMode: "isolated" as SideEffectMode,
  baselineTimeoutMs: 15_000,
  candidateTimeoutMs: 250,
  maxShadowQueueSize: 1_000,
  maxShadowQueueBytes: 8 * 1024 * 1024,
  maxQueueWaitMs: 500,
  maxInFlightShadow: 64,
  maxShadowRequestBytes: 64 * 1024,
  maxCandidateResponseBytes: 64 * 1024,
  idempotencyMaxEntries: 10_000,
  idempotencyTtlMs: 300_000,
  maxSinkQueueSize: 500,
  maxSinkQueueBytes: 8 * 1024 * 1024,
  sinkBatchSize: 50,
  sinkFlushTimeoutMs: 2_000,
  maxSocketsPerUpstream: 128,
  maxFreeSocketsPerUpstream: 32,
  headersTimeoutMs: 10_000,
  requestTimeoutMs: 30_000,
  keepAliveTimeoutMs: 5_000,
  maxHeaderSize: 16_384,
  shutdownTimeoutMs: 5_000,
  dropPolicy: "drop_newest" as DropPolicy,
  trustProxy: false,
  allowLinkLocalForTests: false,
  allowInsecureIngestForTests: false,
} as const;

export const ALLOWED_RUNTIME_POLICY_KEYS: ReadonlySet<string> = new Set([
  "shadowPercent",
  "canaryPercent",
  "candidateTimeoutMs",
  "dropPolicy",
  "maxQueueWaitMs",
]);

export const MIN_ADMIN_TOKEN_LENGTH = 16 as const;
export const MAX_ADMIN_POLICY_BODY_BYTES = 16 * 1024;
export const MAX_CANDIDATE_TIMEOUT_MS = 30_000;
export const MAX_QUEUE_WAIT_MS = 60_000;

function assertIntegerInRange(
  value: unknown,
  label: string,
  min: number,
  max: number,
): number {
  if (
    typeof value !== "number" ||
    !Number.isFinite(value) ||
    !Number.isInteger(value) ||
    value < min ||
    value > max
  ) {
    throw new ProxyConfigError(
      `${label} must be an integer between ${min} and ${max}`,
    );
  }
  return value;
}

function assertBoolean(value: unknown, label: string): boolean {
  if (typeof value !== "boolean") {
    throw new ProxyConfigError(`${label} must be a boolean`);
  }
  return value;
}

function isLinkLocalIpv4(ipv4: string): boolean {
  return isValidIpv4(ipv4) && ipv4.startsWith("169.254.");
}

function isLinkLocalIpv6(host: string): boolean {
  // Strip zone ID (e.g. fe80::1%eth0) before checking prefix
  const zoneIdx = host.indexOf("%");
  const clean = zoneIdx === -1 ? host : host.slice(0, zoneIdx);
  // fe80::/10 covers fe80..febf
  return /^fe[89ab][0-9a-f]:/i.test(clean);
}

function isCloudMetadataHostname(rawHostname: string): boolean {
  const lower = rawHostname.toLowerCase().replace(/^\[|\]$/g, "");
  const zoneIdx = lower.indexOf("%");
  const host = (zoneIdx === -1 ? lower : lower.slice(0, zoneIdx)).replace(/\.+$/, "");
  if (CLOUD_METADATA_HOSTS.has(host)) {
    return true;
  }
  const mappedIpv4 = extractIpv4FromMappedIpv6(host);
  if (mappedIpv4 !== null && CLOUD_METADATA_HOSTS.has(mappedIpv4)) {
    return true;
  }
  // Canonical check for expanded fd00:0ec2:...::254
  if (host.startsWith("fd00:") && host.includes("ec2") && host.endsWith(":254")) {
    return true;
  }
  return false;
}

function isLinkLocalHostname(rawHostname: string): boolean {
  const lower = rawHostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (isLinkLocalIpv4(lower)) {
    return true;
  }
  const mappedIpv4 = extractIpv4FromMappedIpv6(lower);
  if (mappedIpv4 !== null && isLinkLocalIpv4(mappedIpv4)) {
    return true;
  }
  if (isLinkLocalIpv6(lower)) {
    return true;
  }
  return false;
}

function extractExplicitPortToken(raw: string): string | null {
  const schemeEnd = raw.indexOf("://");
  if (schemeEnd === -1) {
    return null;
  }
  const afterScheme = raw.slice(schemeEnd + 3);
  const pathStart = afterScheme.search(/[/?#]/);
  const authority = pathStart === -1 ? afterScheme : afterScheme.slice(0, pathStart);
  if (authority.startsWith("[")) {
    const closeBracket = authority.indexOf("]");
    if (closeBracket === -1) {
      return null;
    }
    const rest = authority.slice(closeBracket + 1);
    return rest.startsWith(":") ? rest.slice(1) : null;
  }
  const colonIdx = authority.lastIndexOf(":");
  if (colonIdx === -1) {
    return null;
  }
  return authority.slice(colonIdx + 1);
}

/**
 * Validate an upstream origin URL strictly.
 */
export function validateUpstreamUrl(
  raw: unknown,
  label: string,
  options?: { allowLinkLocalForTests?: boolean | undefined },
): ValidatedUpstream {
  if (typeof raw !== "string" || raw.trim().length === 0) {
    throw new ProxyConfigError(`${label} must be a non-empty URL string`);
  }
  if (CONTROL_CHAR_PATTERN.test(raw)) {
    throw new ProxyConfigError(`${label} must not contain control characters`);
  }
  if (raw.includes("?") || raw.includes("#")) {
    throw new ProxyConfigError(`${label} must not contain query or fragment components`);
  }

  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new ProxyConfigError(`${label} is not a valid URL`);
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new ProxyConfigError(`${label} must use http: or https: protocol`);
  }
  if (parsed.hostname.length === 0) {
    throw new ProxyConfigError(`${label} must include a non-empty hostname`);
  }
  if (parsed.username.length > 0 || parsed.password.length > 0) {
    throw new ProxyConfigError(`${label} must not contain embedded userinfo credentials`);
  }
  if (parsed.search.length > 0 || parsed.hash.length > 0) {
    throw new ProxyConfigError(`${label} must not contain query or fragment components`);
  }

  const explicitPort = extractExplicitPortToken(raw);
  if (explicitPort !== null) {
    if (!/^[0-9]+$/.test(explicitPort)) {
      throw new ProxyConfigError(`${label} contains an invalid port`);
    }
    const portNum = Number(explicitPort);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65_535) {
      throw new ProxyConfigError(`${label} port must be between 1 and 65535`);
    }
  }

  const effectivePort =
    parsed.port.length > 0
      ? Number(parsed.port)
      : parsed.protocol === "https:"
        ? 443
        : 80;
  if (!Number.isInteger(effectivePort) || effectivePort < 1 || effectivePort > 65_535) {
    throw new ProxyConfigError(`${label} port must be between 1 and 65535`);
  }

  // Always block cloud metadata endpoints
  if (isCloudMetadataHostname(parsed.hostname)) {
    throw new ProxyConfigError(`${label} must not target cloud metadata endpoints`);
  }

  const allowLinkLocal = options?.allowLinkLocalForTests === true;
  if (!allowLinkLocal && isLinkLocalHostname(parsed.hostname)) {
    throw new ProxyConfigError(
      `${label} must not target link-local addresses`,
    );
  }

  return Object.freeze({
    url: parsed,
    origin: parsed.origin,
    host: parsed.host,
    hostname: parsed.hostname,
    port: effectivePort,
    protocol: parsed.protocol,
  });
}

function assertNonEmptyHost(raw: unknown, label: string): string {
  if (typeof raw !== "string") {
    throw new ProxyConfigError(`${label} must be a non-empty string`);
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || CONTROL_CHAR_PATTERN.test(trimmed)) {
    throw new ProxyConfigError(`${label} must be a valid host string`);
  }
  return trimmed;
}

/**
 * Validate and normalize the complete proxy configuration.
 */
export function normalizeProxyConfig(rawConfig: ProxyConfig): NormalizedProxyConfig {
  if (rawConfig === null || typeof rawConfig !== "object" || Array.isArray(rawConfig)) {
    throw new ProxyConfigError("Proxy configuration must be a plain object");
  }
  if (hasPrototypePollutionKey(rawConfig)) {
    throw new ProxyConfigError("Proxy configuration contains forbidden property names");
  }

  const allowLinkLocalForTests =
    rawConfig.allowLinkLocalForTests === undefined
      ? DEFAULT_CONFIG.allowLinkLocalForTests
      : assertBoolean(rawConfig.allowLinkLocalForTests, "allowLinkLocalForTests");

  const allowInsecureIngestForTests =
    rawConfig.allowInsecureIngestForTests === undefined
      ? DEFAULT_CONFIG.allowInsecureIngestForTests
      : assertBoolean(rawConfig.allowInsecureIngestForTests, "allowInsecureIngestForTests");

  const baseline = validateUpstreamUrl(rawConfig.baselineUrl, "baselineUrl", {
    allowLinkLocalForTests,
  });
  const candidate = validateUpstreamUrl(rawConfig.candidateUrl, "candidateUrl", {
    allowLinkLocalForTests,
  });

  const listenHost =
    rawConfig.listenHost === undefined
      ? DEFAULT_CONFIG.listenHost
      : assertNonEmptyHost(rawConfig.listenHost, "listenHost");
  const listenPort =
    rawConfig.listenPort === undefined
      ? DEFAULT_CONFIG.listenPort
      : assertIntegerInRange(rawConfig.listenPort, "listenPort", 0, 65_535);

  const adminHost =
    rawConfig.adminHost === undefined
      ? DEFAULT_CONFIG.adminHost
      : assertNonEmptyHost(rawConfig.adminHost, "adminHost");
  const adminPort =
    rawConfig.adminPort === undefined
      ? DEFAULT_CONFIG.adminPort
      : assertIntegerInRange(rawConfig.adminPort, "adminPort", 0, 65_535);

  let adminToken: string | undefined;
  if (rawConfig.adminToken !== undefined) {
    if (
      typeof rawConfig.adminToken !== "string" ||
      rawConfig.adminToken.length < MIN_ADMIN_TOKEN_LENGTH ||
      CONTROL_CHAR_PATTERN.test(rawConfig.adminToken)
    ) {
      throw new ProxyConfigError(
        `adminToken must be a string of at least ${MIN_ADMIN_TOKEN_LENGTH} characters without control characters`,
      );
    }
    adminToken = rawConfig.adminToken;
  }

  // Fail closed when binding admin server to a non-loopback address without auth
  if (!isLoopbackHost(adminHost) && adminToken === undefined) {
    throw new ProxyConfigError(
      `adminToken (min ${MIN_ADMIN_TOKEN_LENGTH} chars) is required when adminHost is non-loopback`,
    );
  }

  const shadowPercent =
    rawConfig.shadowPercent === undefined
      ? DEFAULT_CONFIG.shadowPercent
      : assertIntegerInRange(rawConfig.shadowPercent, "shadowPercent", 0, 100);
  const canaryPercent =
    rawConfig.canaryPercent === undefined
      ? DEFAULT_CONFIG.canaryPercent
      : assertIntegerInRange(rawConfig.canaryPercent, "canaryPercent", 0, 100);

  if (shadowPercent + canaryPercent > 100) {
    throw new ProxyConfigError("shadowPercent + canaryPercent must not exceed 100");
  }

  const allowNonIdempotentShadow =
    rawConfig.allowNonIdempotentShadow === undefined
      ? DEFAULT_CONFIG.allowNonIdempotentShadow
      : assertBoolean(rawConfig.allowNonIdempotentShadow, "allowNonIdempotentShadow");

  const allowLiveWrites =
    rawConfig.allowLiveWrites === undefined
      ? DEFAULT_CONFIG.allowLiveWrites
      : assertBoolean(rawConfig.allowLiveWrites, "allowLiveWrites");

  const sideEffectMode: SideEffectMode =
    rawConfig.sideEffectMode === undefined
      ? DEFAULT_CONFIG.sideEffectMode
      : rawConfig.sideEffectMode;
  if (!SIDE_EFFECT_MODE_SET.has(sideEffectMode)) {
    throw new ProxyConfigError("sideEffectMode must be a valid SideEffectMode");
  }

  if (allowNonIdempotentShadow && sideEffectMode === "live_canary") {
    throw new ProxyConfigError(
      'allowNonIdempotentShadow: true cannot be combined with sideEffectMode "live_canary"',
    );
  }

  if (sideEffectMode === "live_canary") {
    if (shadowPercent > 0) {
      throw new ProxyConfigError(
        'sideEffectMode "live_canary" cannot be combined with shadowPercent > 0',
      );
    }
    if (!allowLiveWrites) {
      throw new ProxyConfigError(
        'sideEffectMode "live_canary" requires allowLiveWrites: true',
      );
    }
  }

  const baselineTimeoutMs =
    rawConfig.baselineTimeoutMs === undefined
      ? DEFAULT_CONFIG.baselineTimeoutMs
      : assertIntegerInRange(rawConfig.baselineTimeoutMs, "baselineTimeoutMs", 1, 120_000);

  const candidateTimeoutMs =
    rawConfig.candidateTimeoutMs === undefined
      ? DEFAULT_CONFIG.candidateTimeoutMs
      : assertIntegerInRange(
          rawConfig.candidateTimeoutMs,
          "candidateTimeoutMs",
          1,
          MAX_CANDIDATE_TIMEOUT_MS,
        );

  const maxShadowQueueSize =
    rawConfig.maxShadowQueueSize === undefined
      ? DEFAULT_CONFIG.maxShadowQueueSize
      : assertIntegerInRange(rawConfig.maxShadowQueueSize, "maxShadowQueueSize", 1, 100_000);

  const maxShadowQueueBytes =
    rawConfig.maxShadowQueueBytes === undefined
      ? DEFAULT_CONFIG.maxShadowQueueBytes
      : assertIntegerInRange(
          rawConfig.maxShadowQueueBytes,
          "maxShadowQueueBytes",
          1_024,
          256 * 1024 * 1024,
        );

  const maxQueueWaitMs =
    rawConfig.maxQueueWaitMs === undefined
      ? DEFAULT_CONFIG.maxQueueWaitMs
      : assertIntegerInRange(
          rawConfig.maxQueueWaitMs,
          "maxQueueWaitMs",
          1,
          MAX_QUEUE_WAIT_MS,
        );

  const maxInFlightShadow =
    rawConfig.maxInFlightShadow === undefined
      ? DEFAULT_CONFIG.maxInFlightShadow
      : assertIntegerInRange(rawConfig.maxInFlightShadow, "maxInFlightShadow", 1, 4_096);

  const maxShadowRequestBytes =
    rawConfig.maxShadowRequestBytes === undefined
      ? DEFAULT_CONFIG.maxShadowRequestBytes
      : assertIntegerInRange(
          rawConfig.maxShadowRequestBytes,
          "maxShadowRequestBytes",
          0,
          10 * 1024 * 1024,
        );

  const maxCandidateResponseBytes =
    rawConfig.maxCandidateResponseBytes === undefined
      ? DEFAULT_CONFIG.maxCandidateResponseBytes
      : assertIntegerInRange(
          rawConfig.maxCandidateResponseBytes,
          "maxCandidateResponseBytes",
          0,
          10 * 1024 * 1024,
        );

  const idempotencyMaxEntries =
    rawConfig.idempotencyMaxEntries === undefined
      ? DEFAULT_CONFIG.idempotencyMaxEntries
      : assertIntegerInRange(
          rawConfig.idempotencyMaxEntries,
          "idempotencyMaxEntries",
          MIN_IDEMPOTENCY_MAX_ENTRIES,
          MAX_IDEMPOTENCY_MAX_ENTRIES,
        );

  const idempotencyTtlMs =
    rawConfig.idempotencyTtlMs === undefined
      ? DEFAULT_CONFIG.idempotencyTtlMs
      : assertIntegerInRange(
          rawConfig.idempotencyTtlMs,
          "idempotencyTtlMs",
          MIN_IDEMPOTENCY_TTL_MS,
          MAX_IDEMPOTENCY_TTL_MS,
        );

  const maxSinkQueueSize =
    rawConfig.maxSinkQueueSize === undefined
      ? DEFAULT_CONFIG.maxSinkQueueSize
      : assertIntegerInRange(rawConfig.maxSinkQueueSize, "maxSinkQueueSize", 1, 100_000);

  const maxSinkQueueBytes =
    rawConfig.maxSinkQueueBytes === undefined
      ? DEFAULT_CONFIG.maxSinkQueueBytes
      : assertIntegerInRange(
          rawConfig.maxSinkQueueBytes,
          "maxSinkQueueBytes",
          1_024,
          256 * 1024 * 1024,
        );

  const sinkBatchSize =
    rawConfig.sinkBatchSize === undefined
      ? DEFAULT_CONFIG.sinkBatchSize
      : assertIntegerInRange(rawConfig.sinkBatchSize, "sinkBatchSize", 1, 200);

  const sinkFlushTimeoutMs =
    rawConfig.sinkFlushTimeoutMs === undefined
      ? DEFAULT_CONFIG.sinkFlushTimeoutMs
      : assertIntegerInRange(rawConfig.sinkFlushTimeoutMs, "sinkFlushTimeoutMs", 100, 30_000);

  const maxSocketsPerUpstream =
    rawConfig.maxSocketsPerUpstream === undefined
      ? DEFAULT_CONFIG.maxSocketsPerUpstream
      : assertIntegerInRange(
          rawConfig.maxSocketsPerUpstream,
          "maxSocketsPerUpstream",
          1,
          4_096,
        );

  const maxFreeSocketsPerUpstream =
    rawConfig.maxFreeSocketsPerUpstream === undefined
      ? Math.min(DEFAULT_CONFIG.maxFreeSocketsPerUpstream, maxSocketsPerUpstream)
      : assertIntegerInRange(
          rawConfig.maxFreeSocketsPerUpstream,
          "maxFreeSocketsPerUpstream",
          0,
          maxSocketsPerUpstream,
        );

  const headersTimeoutMs =
    rawConfig.headersTimeoutMs === undefined
      ? DEFAULT_CONFIG.headersTimeoutMs
      : assertIntegerInRange(rawConfig.headersTimeoutMs, "headersTimeoutMs", 100, 120_000);

  const requestTimeoutMs =
    rawConfig.requestTimeoutMs === undefined
      ? DEFAULT_CONFIG.requestTimeoutMs
      : assertIntegerInRange(rawConfig.requestTimeoutMs, "requestTimeoutMs", 100, 300_000);

  const keepAliveTimeoutMs =
    rawConfig.keepAliveTimeoutMs === undefined
      ? DEFAULT_CONFIG.keepAliveTimeoutMs
      : assertIntegerInRange(rawConfig.keepAliveTimeoutMs, "keepAliveTimeoutMs", 0, 120_000);

  const maxHeaderSize =
    rawConfig.maxHeaderSize === undefined
      ? DEFAULT_CONFIG.maxHeaderSize
      : assertIntegerInRange(rawConfig.maxHeaderSize, "maxHeaderSize", 1_024, 65_536);

  const shutdownTimeoutMs =
    rawConfig.shutdownTimeoutMs === undefined
      ? DEFAULT_CONFIG.shutdownTimeoutMs
      : assertIntegerInRange(rawConfig.shutdownTimeoutMs, "shutdownTimeoutMs", 100, 60_000);

  const dropPolicy: DropPolicy =
    rawConfig.dropPolicy === undefined
      ? DEFAULT_CONFIG.dropPolicy
      : rawConfig.dropPolicy;
  if (!DROP_POLICIES.has(dropPolicy)) {
    throw new ProxyConfigError('dropPolicy must be "drop_newest" or "drop_oldest"');
  }

  const trustProxy =
    rawConfig.trustProxy === undefined
      ? DEFAULT_CONFIG.trustProxy
      : assertBoolean(rawConfig.trustProxy, "trustProxy");

  let migrationId: string | undefined;
  if (rawConfig.migrationId !== undefined) {
    if (typeof rawConfig.migrationId !== "string" || !UUID_PATTERN.test(rawConfig.migrationId)) {
      throw new ProxyConfigError("migrationId must be a valid UUID");
    }
    migrationId = rawConfig.migrationId;
  }

  let ingest: ValidatedUpstream | undefined;
  let ingestKeyId: string | undefined;
  let ingestHmacSecret: string | undefined;
  if (rawConfig.ingestUrl !== undefined) {
    ingest = validateUpstreamUrl(rawConfig.ingestUrl, "ingestUrl", {
      allowLinkLocalForTests,
    });
    if (
      !allowInsecureIngestForTests &&
      ingest.protocol !== "https:" &&
      !isLoopbackHost(ingest.hostname)
    ) {
      throw new ProxyConfigError(
        "ingestUrl must use https: when targeting a non-loopback host",
      );
    }
    if (
      typeof rawConfig.ingestKeyId !== "string" ||
      rawConfig.ingestKeyId.trim().length === 0 ||
      CONTROL_CHAR_PATTERN.test(rawConfig.ingestKeyId)
    ) {
      throw new ProxyConfigError(
        "ingestKeyId is required when ingestUrl is configured",
      );
    }
    if (
      typeof rawConfig.ingestHmacSecret !== "string" ||
      rawConfig.ingestHmacSecret.length < MIN_ADMIN_TOKEN_LENGTH ||
      CONTROL_CHAR_PATTERN.test(rawConfig.ingestHmacSecret)
    ) {
      throw new ProxyConfigError(
        `ingestHmacSecret (min ${MIN_ADMIN_TOKEN_LENGTH} chars) is required when ingestUrl is configured`,
      );
    }
    if (migrationId === undefined) {
      throw new ProxyConfigError(
        "migrationId is required when ingestUrl is configured",
      );
    }
    ingestKeyId = rawConfig.ingestKeyId;
    ingestHmacSecret = rawConfig.ingestHmacSecret;
  }

  if (rawConfig.onTrace !== undefined && typeof rawConfig.onTrace !== "function") {
    throw new ProxyConfigError("onTrace must be a function");
  }
  if (rawConfig.onLog !== undefined && typeof rawConfig.onLog !== "function") {
    throw new ProxyConfigError("onLog must be a function");
  }

  return Object.freeze({
    baseline,
    candidate,
    listenHost,
    listenPort,
    adminHost,
    adminPort,
    adminToken,
    shadowPercent,
    canaryPercent,
    allowNonIdempotentShadow,
    allowLiveWrites,
    sideEffectMode,
    baselineTimeoutMs,
    candidateTimeoutMs,
    maxShadowQueueSize,
    maxShadowQueueBytes,
    maxQueueWaitMs,
    maxInFlightShadow,
    maxShadowRequestBytes,
    maxCandidateResponseBytes,
    idempotencyMaxEntries,
    idempotencyTtlMs,
    maxSinkQueueSize,
    maxSinkQueueBytes,
    sinkBatchSize,
    sinkFlushTimeoutMs,
    maxSocketsPerUpstream,
    maxFreeSocketsPerUpstream,
    headersTimeoutMs,
    requestTimeoutMs,
    keepAliveTimeoutMs,
    maxHeaderSize,
    shutdownTimeoutMs,
    dropPolicy,
    trustProxy,
    allowLinkLocalForTests,
    allowInsecureIngestForTests,
    migrationId,
    ingest,
    ingestKeyId,
    ingestHmacSecret,
    onTrace: rawConfig.onTrace,
    onLog: rawConfig.onLog,
  });
}

export interface PolicyPatchResult {
  readonly ok: true;
  readonly policy: RuntimePolicy;
  readonly changedFields: string[];
}

export interface PolicyPatchError {
  readonly ok: false;
  readonly status: 400 | 422;
  readonly errorCode:
    | "INVALID_PAYLOAD"
    | "POLICY_VIOLATION"
    | "PROTOTYPE_POLLUTION_REJECTED";
  readonly message: string;
}

/**
 * Validate and apply a runtime `PUT /policy` patch against the current policy
 * and immutable startup configuration.
 */
export function validateRuntimePolicyPatch(
  rawBody: unknown,
  current: RuntimePolicy,
  immutable: Pick<NormalizedProxyConfig, "sideEffectMode">,
): PolicyPatchResult | PolicyPatchError {
  if (rawBody === null || typeof rawBody !== "object" || Array.isArray(rawBody)) {
    return {
      ok: false,
      status: 400,
      errorCode: "INVALID_PAYLOAD",
      message: "Policy update body must be a JSON object",
    };
  }
  if (hasPrototypePollutionKey(rawBody)) {
    return {
      ok: false,
      status: 400,
      errorCode: "PROTOTYPE_POLLUTION_REJECTED",
      message: "Policy update contains forbidden property names",
    };
  }

  const record = rawBody as Record<string, unknown>;
  const keys = Object.getOwnPropertyNames(record);
  if (keys.length === 0) {
    return {
      ok: false,
      status: 400,
      errorCode: "INVALID_PAYLOAD",
      message: "Policy update must include at least one allowed field",
    };
  }

  for (const key of keys) {
    if (!ALLOWED_RUNTIME_POLICY_KEYS.has(key)) {
      return {
        ok: false,
        status: 400,
        errorCode: "INVALID_PAYLOAD",
        message: "Policy update contains unknown or immutable field",
      };
    }
  }

  let shadowPercent = current.shadowPercent;
  let canaryPercent = current.canaryPercent;
  let candidateTimeoutMs = current.candidateTimeoutMs;
  let dropPolicy = current.dropPolicy;
  let maxQueueWaitMs = current.maxQueueWaitMs;
  const changedFields: string[] = [];

  try {
    if (Object.prototype.hasOwnProperty.call(record, "shadowPercent")) {
      const next = assertIntegerInRange(record["shadowPercent"], "shadowPercent", 0, 100);
      if (next !== shadowPercent) changedFields.push("shadowPercent");
      shadowPercent = next;
    }
    if (Object.prototype.hasOwnProperty.call(record, "canaryPercent")) {
      const next = assertIntegerInRange(record["canaryPercent"], "canaryPercent", 0, 100);
      if (next !== canaryPercent) changedFields.push("canaryPercent");
      canaryPercent = next;
    }
    if (Object.prototype.hasOwnProperty.call(record, "candidateTimeoutMs")) {
      const next = assertIntegerInRange(
        record["candidateTimeoutMs"],
        "candidateTimeoutMs",
        1,
        MAX_CANDIDATE_TIMEOUT_MS,
      );
      if (next !== candidateTimeoutMs) changedFields.push("candidateTimeoutMs");
      candidateTimeoutMs = next;
    }
    if (Object.prototype.hasOwnProperty.call(record, "dropPolicy")) {
      const rawDrop = record["dropPolicy"];
      if (typeof rawDrop !== "string" || !DROP_POLICIES.has(rawDrop)) {
        throw new ProxyConfigError('dropPolicy must be "drop_newest" or "drop_oldest"');
      }
      const next = rawDrop as DropPolicy;
      if (next !== dropPolicy) changedFields.push("dropPolicy");
      dropPolicy = next;
    }
    if (Object.prototype.hasOwnProperty.call(record, "maxQueueWaitMs")) {
      const next = assertIntegerInRange(
        record["maxQueueWaitMs"],
        "maxQueueWaitMs",
        1,
        MAX_QUEUE_WAIT_MS,
      );
      if (next !== maxQueueWaitMs) changedFields.push("maxQueueWaitMs");
      maxQueueWaitMs = next;
    }
  } catch (err) {
    return {
      ok: false,
      status: 400,
      errorCode: "INVALID_PAYLOAD",
      message: err instanceof ProxyConfigError ? err.message : "Invalid policy field value",
    };
  }

  if (shadowPercent + canaryPercent > 100) {
    return {
      ok: false,
      status: 422,
      errorCode: "POLICY_VIOLATION",
      message: "shadowPercent + canaryPercent must not exceed 100",
    };
  }

  if (immutable.sideEffectMode === "live_canary" && shadowPercent > 0) {
    return {
      ok: false,
      status: 422,
      errorCode: "POLICY_VIOLATION",
      message: 'shadowPercent must remain 0 when sideEffectMode is "live_canary"',
    };
  }

  return {
    ok: true,
    policy: Object.freeze({
      shadowPercent,
      canaryPercent,
      candidateTimeoutMs,
      dropPolicy,
      maxQueueWaitMs,
    }),
    changedFields,
  };
}
