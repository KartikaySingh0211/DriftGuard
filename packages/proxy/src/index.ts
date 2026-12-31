/**
 * `@driftguard/proxy` public API surface.
 */

export * from "./types.js";
export {
  ALLOWED_RUNTIME_POLICY_KEYS,
  DEFAULT_CONFIG,
  MAX_ADMIN_POLICY_BODY_BYTES,
  MAX_CANDIDATE_TIMEOUT_MS,
  MAX_QUEUE_WAIT_MS,
  MIN_ADMIN_TOKEN_LENGTH,
  normalizeProxyConfig,
  validateRuntimePolicyPatch,
  validateUpstreamUrl,
} from "./config.js";
export {
  STATIC_HOP_BY_HOP_HEADERS,
  collectConnectionTokens,
  constantTimeBearerMatch,
  generateTraceKey,
  hasPrototypePollutionKey,
  isCompressedEncoding,
  isHopByHopHeader,
  isIdempotentMethod,
  isJsonContentType,
  isLoopbackHost,
  normalizePathForTrace,
  sanitizeOutboundResponseHeaders,
  selectRouteBucket,
  stripQueryAndFragment,
  validateInboundRequest,
} from "./http-utils.js";
export { createStructuredLogger } from "./logger.js";
export { ProxyMetrics, formatPrometheusMetrics } from "./metrics.js";
export { ShadowQueue } from "./shadow-queue.js";
export { BoundedTraceSink } from "./trace-sink.js";
export {
  IdempotencyGuard,
  MAX_IDEMPOTENCY_MAX_ENTRIES,
  MAX_IDEMPOTENCY_TTL_MS,
  MIN_IDEMPOTENCY_MAX_ENTRIES,
  MIN_IDEMPOTENCY_TTL_MS,
  extractIdempotencyKey,
  hasMethodOverrideHeader,
  type IdempotencyGuardOptions,
  type IdempotencyGuardSnapshot,
  type IdempotencyKeyResult,
  type IdempotencyReservationToken,
  type IdempotencyReserveResult,
  type IdempotencyTuple,
} from "./write-guard.js";
export { createProxy } from "./proxy.js";
