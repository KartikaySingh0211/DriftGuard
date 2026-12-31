/**
 * Public TypeScript interfaces and types for `@driftguard/proxy`.
 */

import type {
  HttpMethod,
  JsonValue,
  SideEffectMode,
  TrafficMode,
} from "@driftguard/contracts";

export type DropPolicy = "drop_newest" | "drop_oldest";

export type RouteDecision = "baseline_only" | "shadow" | "canary";

export type FaultCode =
  | "TIMEOUT"
  | "RESET"
  | "ABORTED"
  | "OVERSIZED"
  | "QUEUE_FULL"
  | "QUEUE_STALE"
  | "CONCURRENCY_LIMIT"
  | "UPSTREAM_ERROR"
  | "BAD_ENCODING";

export type LogLevel = "debug" | "info" | "warn" | "error";

export interface LogEntry {
  timestamp: string;
  level: LogLevel;
  event: string;
  migrationId?: string | undefined;
  traceKey?: string | undefined;
  mode?: RouteDecision | undefined;
  routePattern?: string | undefined;
  faultCode?: FaultCode | undefined;
  status?: number | undefined;
  latencyMs?: number | undefined;
  queueDepth?: number | undefined;
  dropCount?: number | undefined;
  changedFields?: string[] | undefined;
  actor?: string | undefined;
  requestId?: string | undefined;
}

export interface StructuredLogger {
  debug(event: string, fields?: Omit<LogEntry, "timestamp" | "level" | "event">): void;
  info(event: string, fields?: Omit<LogEntry, "timestamp" | "level" | "event">): void;
  warn(event: string, fields?: Omit<LogEntry, "timestamp" | "level" | "event">): void;
  error(event: string, fields?: Omit<LogEntry, "timestamp" | "level" | "event">): void;
}

export interface ValidatedUpstream {
  readonly url: URL;
  readonly origin: string;
  readonly host: string;
  readonly hostname: string;
  readonly port: number;
  readonly protocol: "http:" | "https:";
}

export interface TraceSinkSide {
  status: number;
  latencyMs: number;
  body: JsonValue | null;
  bodyTruncated: boolean;
  faultCode?: FaultCode | undefined;
}

export interface TraceSinkEvent {
  traceKey: string;
  routePattern: string;
  httpMethod: HttpMethod;
  mode: TrafficMode;
  idempotencyKey?: string | null | undefined;
  sideEffectMode: SideEffectMode;
  capturedAt: string;
  baseline?: TraceSinkSide | undefined;
  candidate?: TraceSinkSide | undefined;
  capturedHeaders: Record<string, string> | null;
  redactionApplied: true;
  redactionVersion: string;
  redactedFieldCount: number;
  faultCode?: FaultCode | undefined;
}

export interface CorrelationSink {
  enqueue(event: TraceSinkEvent): boolean;
  snapshot(): TraceSinkSnapshot;
  close(): Promise<void>;
}

export interface TraceSinkSnapshot {
  enqueued: number;
  dropped: number;
  flushed: number;
  exportErrors: number;
  currentDepth: number;
  currentBytes: number;
}

export interface ShadowQueueSnapshot {
  enqueued: number;
  started: number;
  completed: number;
  droppedNewest: number;
  droppedOldest: number;
  droppedStale: number;
  droppedConcurrency: number;
  timedOut: number;
  failed: number;
  skippedNonIdempotent: number;
  skippedOversized: number;
  skippedEncoding: number;
  currentDepth: number;
  currentBytes: number;
  inFlight: number;
}

export interface StatusClassCounts {
  s2xx: number;
  s3xx: number;
  s4xx: number;
  s5xx: number;
  other: number;
}

export interface ProxyMetricsSnapshot {
  uptimeMs: number;
  shuttingDown: boolean;
  requestsTotal: number;
  rejectedRequests: number;
  baselineRequests: number;
  shadowEligible: number;
  canaryRequests: number;
  baselineErrors: number;
  baselineResponses: StatusClassCounts;
  baselineLatencyCount: number;
  baselineLatencySumMs: number;
  baselineLatencyMaxMs: number;
  canaryErrors: number;
  canaryResponses: StatusClassCounts;
  policyUpdatesTotal: number;
  adminAuthFailuresTotal: number;
  skippedDuplicateWrite: number;
  skippedMissingIdempotencyKey: number;
  skippedInvalidIdempotencyKey: number;
  skippedConflictingIdempotencyKey: number;
  skippedIdempotencyCacheFull: number;
  skippedMethodOverride: number;
  shadowIsolatedWrites: number;
  shadow: ShadowQueueSnapshot;
  sink: TraceSinkSnapshot;
}

export interface RuntimePolicy {
  readonly shadowPercent: number;
  readonly canaryPercent: number;
  readonly candidateTimeoutMs: number;
  readonly dropPolicy: DropPolicy;
  readonly maxQueueWaitMs: number;
}

export interface PolicySnapshot extends RuntimePolicy {
  readonly baselineOrigin: string;
  readonly candidateOrigin: string;
  readonly allowNonIdempotentShadow: boolean;
  readonly allowLiveWrites: boolean;
  readonly sideEffectMode: SideEffectMode;
  readonly maxShadowQueueSize: number;
  readonly maxShadowQueueBytes: number;
  readonly maxInFlightShadow: number;
  readonly maxShadowRequestBytes: number;
  readonly maxCandidateResponseBytes: number;
  readonly idempotencyMaxEntries: number;
  readonly idempotencyTtlMs: number;
  readonly trustProxy: boolean;
}

export interface ProxyConfig {
  baselineUrl: string;
  candidateUrl: string;
  listenHost?: string | undefined;
  listenPort?: number | undefined;
  adminHost?: string | undefined;
  adminPort?: number | undefined;
  adminToken?: string | undefined;
  shadowPercent?: number | undefined;
  canaryPercent?: number | undefined;
  allowNonIdempotentShadow?: boolean | undefined;
  allowLiveWrites?: boolean | undefined;
  sideEffectMode?: SideEffectMode | undefined;
  baselineTimeoutMs?: number | undefined;
  candidateTimeoutMs?: number | undefined;
  maxShadowQueueSize?: number | undefined;
  maxShadowQueueBytes?: number | undefined;
  maxQueueWaitMs?: number | undefined;
  maxInFlightShadow?: number | undefined;
  maxShadowRequestBytes?: number | undefined;
  maxCandidateResponseBytes?: number | undefined;
  idempotencyMaxEntries?: number | undefined;
  idempotencyTtlMs?: number | undefined;
  maxSinkQueueSize?: number | undefined;
  maxSinkQueueBytes?: number | undefined;
  sinkBatchSize?: number | undefined;
  sinkFlushTimeoutMs?: number | undefined;
  maxSocketsPerUpstream?: number | undefined;
  maxFreeSocketsPerUpstream?: number | undefined;
  headersTimeoutMs?: number | undefined;
  requestTimeoutMs?: number | undefined;
  keepAliveTimeoutMs?: number | undefined;
  maxHeaderSize?: number | undefined;
  shutdownTimeoutMs?: number | undefined;
  dropPolicy?: DropPolicy | undefined;
  trustProxy?: boolean | undefined;
  allowLinkLocalForTests?: boolean | undefined;
  allowInsecureIngestForTests?: boolean | undefined;
  migrationId?: string | undefined;
  ingestUrl?: string | undefined;
  ingestKeyId?: string | undefined;
  ingestHmacSecret?: string | undefined;
  onTrace?: ((event: TraceSinkEvent) => void | Promise<void>) | undefined;
  onLog?: ((line: string) => void) | undefined;
}

export interface NormalizedProxyConfig {
  readonly baseline: ValidatedUpstream;
  readonly candidate: ValidatedUpstream;
  readonly listenHost: string;
  readonly listenPort: number;
  readonly adminHost: string;
  readonly adminPort: number;
  readonly adminToken: string | undefined;
  readonly shadowPercent: number;
  readonly canaryPercent: number;
  readonly allowNonIdempotentShadow: boolean;
  readonly allowLiveWrites: boolean;
  readonly sideEffectMode: SideEffectMode;
  readonly baselineTimeoutMs: number;
  readonly candidateTimeoutMs: number;
  readonly maxShadowQueueSize: number;
  readonly maxShadowQueueBytes: number;
  readonly maxQueueWaitMs: number;
  readonly maxInFlightShadow: number;
  readonly maxShadowRequestBytes: number;
  readonly maxCandidateResponseBytes: number;
  readonly idempotencyMaxEntries: number;
  readonly idempotencyTtlMs: number;
  readonly maxSinkQueueSize: number;
  readonly maxSinkQueueBytes: number;
  readonly sinkBatchSize: number;
  readonly sinkFlushTimeoutMs: number;
  readonly maxSocketsPerUpstream: number;
  readonly maxFreeSocketsPerUpstream: number;
  readonly headersTimeoutMs: number;
  readonly requestTimeoutMs: number;
  readonly keepAliveTimeoutMs: number;
  readonly maxHeaderSize: number;
  readonly shutdownTimeoutMs: number;
  readonly dropPolicy: DropPolicy;
  readonly trustProxy: boolean;
  readonly allowLinkLocalForTests: boolean;
  readonly allowInsecureIngestForTests: boolean;
  readonly migrationId: string | undefined;
  readonly ingest: ValidatedUpstream | undefined;
  readonly ingestKeyId: string | undefined;
  readonly ingestHmacSecret: string | undefined;
  readonly onTrace: ((event: TraceSinkEvent) => void | Promise<void>) | undefined;
  readonly onLog: ((line: string) => void) | undefined;
}

export interface ProxyStartResult {
  readonly proxyHost: string;
  readonly proxyPort: number;
  readonly adminHost: string;
  readonly adminPort: number;
}

export interface ProxyInstance {
  start(): Promise<ProxyStartResult>;
  close(): Promise<void>;
  getMetrics(): ProxyMetricsSnapshot;
  getPolicy(): PolicySnapshot;
}

export class ProxyConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ProxyConfigError";
  }
}
