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
const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/;
const INTEGER_STRING_PATTERN = /^(?:0|[1-9]\d*)$/;

export interface HmacKeyConfig {
  keyId: string;
  secret: string;
  migrationIds: readonly string[];
  disabled?: boolean | undefined;
}

export interface BearerTokenConfig {
  tokenId: string;
  sha256Hex: string;
  migrationIds: readonly string[];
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
}

export interface NormalizedHmacKey {
  readonly keyId: string;
  readonly secret: string;
  readonly migrationIds: readonly string[];
  readonly disabled: boolean;
}

export interface NormalizedBearerToken {
  readonly tokenId: string;
  readonly sha256Hex: string;
  readonly digest: Buffer;
  readonly migrationIds: readonly string[];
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
      CONTROL_CHAR_PATTERN.test(secret)
    ) {
      throw new ControlPlaneConfigError(
        `${label}.secret must be ${MIN_HMAC_SECRET_LENGTH}..${MAX_HMAC_SECRET_LENGTH} characters without control characters.`,
      );
    }

    const migrationIds = validateMigrationIds(entry["migrationIds"], label);

    const disabledRaw = entry["disabled"];
    if (disabledRaw !== undefined && typeof disabledRaw !== "boolean") {
      throw new ControlPlaneConfigError(`${label}.disabled must be a boolean.`);
    }

    result.push(
      Object.freeze({
        keyId,
        secret,
        migrationIds,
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
  });
}
