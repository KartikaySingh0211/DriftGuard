/**
 * `@driftguard/control-plane` public API surface.
 */

export { ControlPlaneAppModule } from "./app.module.js";
export { AuthService, type AuthPrincipal } from "./auth.service.js";
export {
  createControlPlaneApp,
  type ControlPlaneAppHandle,
} from "./bootstrap.js";
export {
  CONFIG_DEFAULTS,
  CONTROL_PLANE_CONFIG,
  ControlPlaneConfigError,
  MAX_HMAC_SECRET_LENGTH,
  MIN_HMAC_SECRET_LENGTH,
  loadControlPlaneConfig,
  loadControlPlaneConfigFromEnv,
  type BearerTokenConfig,
  type ControlPlaneConfig,
  type ControlPlaneConfigInput,
  type HmacKeyConfig,
  type NormalizedBearerToken,
  type NormalizedHmacKey,
} from "./config.js";
export { ControlPlaneController } from "./control-plane.controller.js";
export {
  CorrelationRepository,
  type DriftSummaryResponse,
  type TraceListFilters,
} from "./correlation.repository.js";
export {
  DatabaseService,
  MAX_HEALTH_PROBE_TIMEOUT_MS,
  type HealthCacheEntry,
} from "./database.service.js";
export {
  ControlPlaneHttpError,
  SafeExceptionFilter,
  applySecurityHeaders,
  getRequestId,
  sendSafeErrorResponse,
  setRequestId,
} from "./errors.js";
export {
  DEFAULT_PAGINATION_LIMIT,
  MAX_PAGINATION_LIMIT,
  MAX_PAGINATION_OFFSET,
  REQUEST_ID_PATTERN,
  assertValidTraceKey,
  assertValidUuid,
  buildRawHeaderMap,
  decodeUtf8Strict,
  extractClientIp,
  extractRequestId,
  parseAllowlistedQueryParams,
  parseJsonStrict,
  parsePagination,
  parseRawQueryPairs,
  readRawBodyBounded,
  rejectNullBytesAndLoneSurrogates,
  toContractHeaderMap,
  validatePreParseHeaders,
  type PaginationParams,
  type RawHeaderMap,
} from "./http-utils.js";
export {
  StructuredLogger,
  extractPgCode,
  scrubLogString,
  type LogLevel,
  type LogSink,
  type StructuredLogEvent,
} from "./logger.js";
export {
  BoundedRateLimiter,
  POST_AUTH_RATE_LIMITER,
  PRE_AUTH_RATE_LIMITER,
  type BoundedRateLimiterOptions,
  type RateLimitResult,
} from "./rate-limiter.js";
