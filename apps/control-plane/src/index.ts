/**
 * `@driftguard/control-plane` public API surface.
 */

export { ControlPlaneAppModule } from "./app.module.js";
export {
  AuthService,
  RESERVED_AUTO_GATE_ACTOR,
  type AuthPrincipal,
} from "./auth.service.js";
export {
  createControlPlaneApp,
  type ControlPlaneAppHandle,
} from "./bootstrap.js";
export {
  CONFIG_DEFAULTS,
  CONTROL_PLANE_CONFIG,
  ControlPlaneConfigError,
  DEFAULT_BEARER_SCOPES,
  DEFAULT_HMAC_SCOPES,
  MAX_HMAC_SECRET_LENGTH,
  MAX_PROXY_ADMIN_TOKEN_LENGTH,
  MIN_HMAC_SECRET_LENGTH,
  MIN_PROXY_ADMIN_TOKEN_LENGTH,
  PRINCIPAL_SCOPES,
  loadControlPlaneConfig,
  loadControlPlaneConfigFromEnv,
  type BearerTokenConfig,
  type ControlPlaneConfig,
  type ControlPlaneConfigInput,
  type HmacKeyConfig,
  type NormalizedBearerToken,
  type NormalizedHmacKey,
  type PrincipalScope,
} from "./config.js";
export {
  ControlPlaneController,
  MAX_CONTROL_BODY_BYTES,
} from "./control-plane.controller.js";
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
  MAX_P99_RATIO_NUMERIC,
  MAX_POLICY_P99_RATIO,
  P99_BREACH_REASON_MARKER,
  P99_SPIKE_WATCH_MARKER,
  didPreviousEvaluationBreachP99,
  evaluateGateWindow,
  type GateEvaluationOutcome,
  type GatePolicyThresholds,
  type GateWindowMetrics,
  type PreviousGateEvaluation,
} from "./gate-evaluator.js";
export { GateWorkerService } from "./gate-worker.service.js";
export {
  GateService,
  acquireMigrationGateLock,
  type CreatePolicyInput,
  type EvaluateGateOptions,
  type GateEvaluationResponse,
  type ManualOverrideInput,
  type ManualRollbackInput,
} from "./gate.service.js";
export {
  StructuredLogger,
  extractPgCode,
  scrubLogString,
  type LogLevel,
  type LogSink,
  type StructuredLogEvent,
  type WebhookLogStatus,
} from "./logger.js";
export {
  BoundedRateLimiter,
  POST_AUTH_RATE_LIMITER,
  PRE_AUTH_RATE_LIMITER,
  type BoundedRateLimiterOptions,
  type RateLimitResult,
} from "./rate-limiter.js";
export {
  MAX_WEBHOOK_RESPONSE_BYTES,
  RollbackWebhookClient,
  type RollbackWebhookResult,
  type RollbackWebhookStatus,
} from "./rollback-webhook.js";
