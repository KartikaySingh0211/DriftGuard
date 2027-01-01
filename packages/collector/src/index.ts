/**
 * `@driftguard/collector` public API surface.
 */

export {
  CHANNEL_NAME_PATTERN,
  COLLECTOR_DEFAULTS,
  CollectorConfigError,
  DEFAULT_NOTIFY_CHANNEL,
  MAX_CHANNELS,
  MAX_HMAC_SECRET_LENGTH,
  MIN_HMAC_SECRET_LENGTH,
  loadCollectorConfig,
  loadCollectorConfigFromEnv,
  toPgClientConfig,
  type CollectorConfig,
  type CollectorConfigInput,
  type NormalizedDbConfig,
} from "./config.js";
export {
  CollectorLogger,
  extractSafePgCode,
  type CollectorLogEvent,
  type CollectorLogLevel,
  type CollectorLogSink,
} from "./logger.js";
export {
  MAX_COLUMN_COUNT,
  MAX_NOTIFY_PAYLOAD_BYTES,
  computeMutationEventKey,
  parseNotifyPayload,
  type NotifyRejectReason,
  type ParseNotifyResult,
} from "./payload.js";
export {
  CollectorIngestSink,
  MAX_RESPONSE_DISCARD_BYTES,
  MAX_SAFE_INGEST_BYTES,
  type CollectorIngestSinkOptions,
  type CollectorSinkSnapshot,
} from "./ingest-sink.js";
export {
  createCollector,
  type CollectorHandle,
  type CollectorMetrics,
  type CollectorNotificationMessage,
  type CollectorOptions,
  type CollectorPgClient,
} from "./collector.js";
