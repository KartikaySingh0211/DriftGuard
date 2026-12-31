/**
 * DriftGuard non-blocking shadow/canary reverse proxy.
 *
 * Architecture:
 *   - Two independent `http.Server` instances: public proxy server and admin server.
 *   - Separate bounded keep-alive `Agent` pools for baseline and candidate upstreams.
 *   - Synchronous baseline streaming with proper backpressure; candidate traffic is
 *     strictly asynchronous via `ShadowQueue` with bounded items/bytes, hard timeout,
 *     and idempotent cleanup (`finalize()`).
 *   - Pre-egress fail-closed redaction (`sanitizeRoutePattern`, `sanitizeHeaders`,
 *     `redactJsonValue`) runs before any trace enters `BoundedTraceSink`.
 *   - Graceful shutdown aborts all shadow work immediately, drains baseline requests
 *     up to `shutdownTimeoutMs`, and destroys upstream agents cleanly.
 */

import { randomUUID } from "node:crypto";
import * as http from "node:http";
import * as https from "node:https";
import type { AddressInfo, Socket } from "node:net";
import { performance } from "node:perf_hooks";
import {
  CONTROL_CHAR_GLOBAL_PATTERN,
  HTTP_METHODS,
  MAX_BODY_PREVIEW_BYTES,
  REDACTION_VERSION,
  redactJsonValue,
  redactStringValue,
  sanitizeHeaders,
  type HttpMethod,
  type JsonValue,
  type SideEffectMode,
} from "@driftguard/contracts";
import {
  MAX_ADMIN_POLICY_BODY_BYTES,
  normalizeProxyConfig,
  validateRuntimePolicyPatch,
} from "./config.js";
import {
  constantTimeBearerMatch,
  generateTraceKey,
  isCompressedEncoding,
  isIdempotentMethod,
  isJsonContentType,
  normalizePathForTrace,
  sanitizeOutboundResponseHeaders,
  selectRouteBucket,
  stripQueryAndFragment,
  validateInboundRequest,
  type ValidatedInboundRequest,
} from "./http-utils.js";
import { createStructuredLogger } from "./logger.js";
import { ProxyMetrics, formatPrometheusMetrics } from "./metrics.js";
import { ShadowQueue, type ShadowTaskStatus } from "./shadow-queue.js";
import { BoundedTraceSink } from "./trace-sink.js";
import {
  IdempotencyGuard,
  extractIdempotencyKey,
  hasMethodOverrideHeader,
  type IdempotencyReservationToken,
} from "./write-guard.js";
import type {
  FaultCode,
  NormalizedProxyConfig,
  PolicySnapshot,
  ProxyConfig,
  ProxyInstance,
  ProxyMetricsSnapshot,
  ProxyStartResult,
  RouteDecision,
  RuntimePolicy,
  TraceSinkEvent,
  TraceSinkSide,
  ValidatedUpstream,
} from "./types.js";

const VALID_HTTP_METHODS: ReadonlySet<string> = new Set<string>(HTTP_METHODS);
const ISOLATED_SHADOW_MODES: ReadonlySet<SideEffectMode> = new Set<SideEffectMode>([
  "isolated",
  "dry_run",
  "mocked",
]);

interface ActiveWriteGuard {
  readonly idempotencyKey: string;
  readonly reservationToken: IdempotencyReservationToken;
  readonly sideEffectMode: SideEffectMode;
}

interface ShadowWriteGuardCallbacks {
  readonly sideEffectMode: SideEffectMode;
  readonly idempotencyKey: string;
  readonly markTransmitted: () => void;
  readonly releaseBeforeTransmit: () => void;
}

function createUpstreamAgent(
  upstream: ValidatedUpstream,
  maxSockets: number,
  maxFreeSockets: number,
  timeoutMs: number,
): http.Agent | https.Agent {
  const options: http.AgentOptions = {
    keepAlive: true,
    maxSockets,
    maxFreeSockets,
    timeout: timeoutMs,
  };
  return upstream.protocol === "https:"
    ? new https.Agent(options)
    : new http.Agent(options);
}

function sendSafeJson(
  res: http.ServerResponse,
  status: number,
  payload: unknown,
  extraHeaders?: Record<string, string>,
): void {
  if (res.writableEnded || res.destroyed) {
    return;
  }
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  const headers: http.OutgoingHttpHeaders = {
    "content-type": "application/json; charset=utf-8",
    "content-length": String(body.byteLength),
    "cache-control": "no-store",
    ...extraHeaders,
  };
  if (!res.headersSent) {
    res.writeHead(status, headers);
  }
  res.end(body);
}

function sendErrorAndCloseIfMidUpload(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  status: number,
  payload: unknown,
): void {
  const midUpload = !req.readableEnded;
  if (!res.headersSent) {
    sendSafeJson(
      res,
      status,
      payload,
      midUpload ? { connection: "close" } : undefined,
    );
  } else if (!res.writableEnded && !res.destroyed) {
    res.destroy();
  }
  if (midUpload && !req.destroyed) {
    if (!res.writableFinished && !res.destroyed) {
      res.once("finish", () => {
        if (!req.destroyed) req.destroy();
      });
    } else {
      req.destroy();
    }
  }
}

function sendSafeClientError(socket: Socket | { writable: boolean; write: (d: string) => boolean; destroy: () => void }): void {
  try {
    if (socket.writable) {
      const body = '{"errorCode":"INVALID_PAYLOAD","message":"Malformed HTTP request"}';
      socket.write(
        `HTTP/1.1 400 Bad Request\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: ${Buffer.byteLength(body, "utf8")}\r\nConnection: close\r\n\r\n${body}`,
      );
    }
  } catch {
    // Ignore socket write errors during malformed request teardown.
  } finally {
    socket.destroy();
  }
}

interface RedactedBodyPreview {
  readonly body: JsonValue | null;
  readonly bodyTruncated: boolean;
  readonly redactedFieldCount: number;
}

function redactJsonPreviewBuffer(
  chunks: Buffer[],
  truncated: boolean,
  isJson: boolean,
  isCompressed: boolean,
): RedactedBodyPreview {
  if (!isJson || isCompressed || truncated || chunks.length === 0) {
    return {
      body: null,
      bodyTruncated: truncated || isCompressed,
      redactedFieldCount: 0,
    };
  }
  try {
    const raw = Buffer.concat(chunks).toString("utf8");
    const parsed: unknown = JSON.parse(raw);
    const result = redactJsonValue(parsed, { maxBytes: MAX_BODY_PREVIEW_BYTES });
    return {
      body: result.value,
      bodyTruncated: result.truncated,
      redactedFieldCount: result.redactedFieldCount,
    };
  } catch {
    // Fail closed: never return or persist raw non-JSON or unparseable body text.
    return {
      body: null,
      bodyTruncated: true,
      redactedFieldCount: 0,
    };
  }
}

function sanitizeActorHeader(raw: string | string[] | undefined): string {
  const value = Array.isArray(raw) ? raw[0] : raw;
  if (typeof value !== "string" || value.trim().length === 0) {
    return "admin";
  }
  const cleaned = redactStringValue(value)
    .value.replace(CONTROL_CHAR_GLOBAL_PATTERN, " ")
    .trim();
  return cleaned.length === 0 ? "admin" : cleaned.slice(0, 128);
}

function readBoundedJsonBody(
  req: http.IncomingMessage,
  maxBytes: number,
): Promise<
  | { ok: true; value: unknown }
  | { ok: false; status: 400 | 413; errorCode: "INVALID_PAYLOAD" | "PAYLOAD_TOO_LARGE"; message: string }
> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    const finish = (
      result:
        | { ok: true; value: unknown }
        | { ok: false; status: 400 | 413; errorCode: "INVALID_PAYLOAD" | "PAYLOAD_TOO_LARGE"; message: string },
    ): void => {
      if (settled) return;
      settled = true;
      resolve(result);
    };

    req.on("data", (chunk: Buffer | string) => {
      if (settled) return;
      const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
      total += buf.byteLength;
      if (total > maxBytes) {
        chunks.length = 0;
        req.resume();
        finish({
          ok: false,
          status: 413,
          errorCode: "PAYLOAD_TOO_LARGE",
          message: `Request body exceeds ${maxBytes} bytes`,
        });
        return;
      }
      chunks.push(buf);
    });

    req.on("error", () => {
      chunks.length = 0;
      finish({
        ok: false,
        status: 400,
        errorCode: "INVALID_PAYLOAD",
        message: "Failed to read request body",
      });
    });

    req.on("end", () => {
      if (settled) return;
      if (total === 0) {
        finish({
          ok: false,
          status: 400,
          errorCode: "INVALID_PAYLOAD",
          message: "Request body is required",
        });
        return;
      }
      try {
        const text = Buffer.concat(chunks).toString("utf8");
        const parsed: unknown = JSON.parse(text);
        finish({ ok: true, value: parsed });
      } catch {
        finish({
          ok: false,
          status: 400,
          errorCode: "INVALID_PAYLOAD",
          message: "Request body must be valid JSON",
        });
      }
    });
  });
}

function createServerWithLimits(
  config: NormalizedProxyConfig,
  handler: http.RequestListener,
): http.Server {
  const server = http.createServer(
    { maxHeaderSize: config.maxHeaderSize },
    handler,
  );
  server.headersTimeout = config.headersTimeoutMs;
  server.requestTimeout = config.requestTimeoutMs;
  server.keepAliveTimeout = config.keepAliveTimeoutMs;
  server.on("clientError", (_err, socket) => {
    sendSafeClientError(socket);
  });
  return server;
}

function trackSockets(server: http.Server): Set<Socket> {
  const sockets = new Set<Socket>();
  server.on("connection", (socket: Socket) => {
    sockets.add(socket);
    socket.on("close", () => {
      sockets.delete(socket);
    });
  });
  return sockets;
}

function closeServerGracefully(
  server: http.Server,
  sockets: Set<Socket>,
  timeoutMs: number,
): Promise<void> {
  if (!server.listening) {
    for (const socket of sockets) {
      socket.destroy();
    }
    sockets.clear();
    return Promise.resolve();
  }

  return new Promise<void>((resolve) => {
    let settled = false;
    const finish = (): void => {
      if (settled) return;
      settled = true;
      clearTimeout(forceTimer);
      resolve();
    };

    const forceTimer = setTimeout(() => {
      for (const socket of sockets) {
        socket.destroy();
      }
      sockets.clear();
      finish();
    }, timeoutMs);
    forceTimer.unref();

    try {
      server.close(() => finish());
      if (typeof server.closeIdleConnections === "function") {
        server.closeIdleConnections();
      }
    } catch {
      finish();
    }
  });
}

function asIngestionHttpMethod(raw: string): HttpMethod | null {
  return VALID_HTTP_METHODS.has(raw) ? (raw as HttpMethod) : null;
}

function countRawHeader(rawHeaders: string[], targetLower: string): number {
  let count = 0;
  for (let i = 0; i < rawHeaders.length; i += 2) {
    const name = rawHeaders[i];
    if (typeof name === "string" && name.toLowerCase() === targetLower) {
      count += 1;
    }
  }
  return count;
}

function faultCodeFromError(err: unknown): FaultCode {
  if (err && typeof err === "object" && "code" in err) {
    const code = (err as { code?: unknown }).code;
    if (code === "ECONNRESET" || code === "EPIPE" || code === "ECONNABORTED") {
      return "RESET";
    }
    if (code === "ETIMEDOUT") {
      return "TIMEOUT";
    }
  }
  return "UPSTREAM_ERROR";
}

function buildTraceEvent(params: {
  traceKey: string;
  routePattern: string;
  httpMethod: HttpMethod;
  mode: "shadow" | "canary";
  idempotencyKey?: string | undefined;
  sideEffectMode: SideEffectMode;
  capturedAt: string;
  rawHeaders: http.IncomingHttpHeaders;
  baseline?: TraceSinkSide | undefined;
  candidate?: TraceSinkSide | undefined;
  baselineRedactedFields?: number | undefined;
  candidateRedactedFields?: number | undefined;
  faultCode?: FaultCode | undefined;
}): TraceSinkEvent {
  const sanitizedHeaders = sanitizeHeaders(params.rawHeaders);
  const redactedFieldCount =
    sanitizedHeaders.redactedFieldCount +
    (params.baselineRedactedFields ?? 0) +
    (params.candidateRedactedFields ?? 0);

  const event: TraceSinkEvent = {
    traceKey: params.traceKey,
    routePattern: params.routePattern,
    httpMethod: params.httpMethod,
    mode: params.mode,
    sideEffectMode: params.sideEffectMode,
    capturedAt: params.capturedAt,
    capturedHeaders: sanitizedHeaders.value,
    redactionApplied: true,
    redactionVersion: REDACTION_VERSION,
    redactedFieldCount,
  };
  if (params.idempotencyKey !== undefined) {
    event.idempotencyKey = params.idempotencyKey;
  }
  if (params.baseline !== undefined) {
    event.baseline = params.baseline;
  }
  if (params.candidate !== undefined) {
    event.candidate = params.candidate;
  }
  if (params.faultCode !== undefined) {
    event.faultCode = params.faultCode;
  }
  return event;
}

/**
 * Create a new DriftGuard proxy instance. Call `start()` to bind sockets and `close()`
 * for graceful shutdown.
 */
export function createProxy(rawConfig: ProxyConfig): ProxyInstance {
  const config = normalizeProxyConfig(rawConfig);
  const logger = createStructuredLogger({
    write: config.onLog,
    migrationId: config.migrationId,
  });
  const metrics = new ProxyMetrics();

  let runtimePolicy: RuntimePolicy = Object.freeze({
    shadowPercent: config.shadowPercent,
    canaryPercent: config.canaryPercent,
    candidateTimeoutMs: config.candidateTimeoutMs,
    dropPolicy: config.dropPolicy,
    maxQueueWaitMs: config.maxQueueWaitMs,
  });

  const shadowQueue = new ShadowQueue({
    maxItems: config.maxShadowQueueSize,
    maxBytes: config.maxShadowQueueBytes,
    maxInFlight: config.maxInFlightShadow,
    maxQueueWaitMs: config.maxQueueWaitMs,
    dropPolicy: config.dropPolicy,
  });

  const traceSink = new BoundedTraceSink({
    maxItems: config.maxSinkQueueSize,
    maxBytes: config.maxSinkQueueBytes,
    batchSize: config.sinkBatchSize,
    flushTimeoutMs: config.sinkFlushTimeoutMs,
    onTrace: config.onTrace,
    ingest: config.ingest,
    migrationId: config.migrationId,
    ingestKeyId: config.ingestKeyId,
    ingestHmacSecret: config.ingestHmacSecret,
  });

  const idempotencyGuard = new IdempotencyGuard({
    maxEntries: config.idempotencyMaxEntries,
    ttlMs: config.idempotencyTtlMs,
  });

  const baselineAgent = createUpstreamAgent(
    config.baseline,
    config.maxSocketsPerUpstream,
    config.maxFreeSocketsPerUpstream,
    config.baselineTimeoutMs,
  );
  const candidateAgent = createUpstreamAgent(
    config.candidate,
    config.maxSocketsPerUpstream,
    config.maxFreeSocketsPerUpstream,
    config.candidateTimeoutMs,
  );

  let shuttingDown = false;
  let started = false;
  let closePromise: Promise<void> | undefined;
  let activeShadowCaptureBytes = 0;

  const previewCaptureLimit = Math.min(
    config.maxCandidateResponseBytes,
    MAX_BODY_PREVIEW_BYTES,
  );

  function getPolicySnapshot(): PolicySnapshot {
    return Object.freeze({
      ...runtimePolicy,
      baselineOrigin: config.baseline.origin,
      candidateOrigin: config.candidate.origin,
      allowNonIdempotentShadow: config.allowNonIdempotentShadow,
      allowLiveWrites: config.allowLiveWrites,
      sideEffectMode: config.sideEffectMode,
      maxShadowQueueSize: config.maxShadowQueueSize,
      maxShadowQueueBytes: config.maxShadowQueueBytes,
      maxInFlightShadow: config.maxInFlightShadow,
      maxShadowRequestBytes: config.maxShadowRequestBytes,
      maxCandidateResponseBytes: config.maxCandidateResponseBytes,
      idempotencyMaxEntries: config.idempotencyMaxEntries,
      idempotencyTtlMs: config.idempotencyTtlMs,
      trustProxy: config.trustProxy,
    });
  }

  function getMetricsSnapshot(): ProxyMetricsSnapshot {
    return metrics.snapshot(
      shuttingDown,
      shadowQueue.snapshot(),
      traceSink.snapshot(),
    );
  }

  /**
   * Execute a single non-blocking shadow request to candidate with hard timeout,
   * AbortController, bounded response capture, and idempotent `finalize()`.
   */
  function executeCandidateShadow(
    inbound: ValidatedInboundRequest,
    shadowBody: Buffer | null,
    traceKey: string,
    routePattern: string,
    timeoutMs: number,
    queueSignal: AbortSignal,
    writeGuard: ShadowWriteGuardCallbacks | undefined,
    onDone: (result: {
      status: ShadowTaskStatus;
      side?: TraceSinkSide | undefined;
      redactedFields: number;
      faultCode?: FaultCode | undefined;
    }) => void,
  ): Promise<ShadowTaskStatus> {
    if (shuttingDown || queueSignal.aborted) {
      writeGuard?.releaseBeforeTransmit();
      onDone({ status: "failed", redactedFields: 0, faultCode: "ABORTED" });
      return Promise.resolve("failed");
    }

    const startMs = performance.now();
    const requestFn =
      config.candidate.protocol === "https:" ? https.request : http.request;

    // Build candidate headers targeting candidate.host (never leak baseline Host header).
    const headers: Record<string, string | string[]> = { ...inbound.headers };
    headers["host"] = config.candidate.host;
    headers["x-driftguard-trace-key"] = traceKey;
    delete headers["x-driftguard-side-effect-mode"];
    delete headers["x-driftguard-dry-run"];
    delete headers["x-driftguard-idempotency-key"];
    if (writeGuard !== undefined) {
      // Hard invariant assertion: isolated shadow writes must never execute under live_canary.
      if (!ISOLATED_SHADOW_MODES.has(writeGuard.sideEffectMode)) {
        writeGuard.releaseBeforeTransmit();
        onDone({ status: "failed", redactedFields: 0, faultCode: "ABORTED" });
        return Promise.resolve("failed");
      }
      headers["x-driftguard-side-effect-mode"] = writeGuard.sideEffectMode;
      if (writeGuard.sideEffectMode === "dry_run") {
        headers["x-driftguard-dry-run"] = "true";
      }
      headers["x-driftguard-idempotency-key"] = writeGuard.idempotencyKey;
    }
    if (shadowBody !== null) {
      headers["content-length"] = String(shadowBody.byteLength);
    } else {
      delete headers["content-length"];
    }

    return new Promise<ShadowTaskStatus>((resolve) => {
      const controller = new AbortController();
      let done = false;
      let timer: NodeJS.Timeout | undefined;
      let candReq: http.ClientRequest | undefined;
      let candRes: http.IncomingMessage | undefined;

      const onQueueAbort = (): void => {
        controller.abort();
        finalize("failed", undefined, 0, "ABORTED");
      };

      const finalize = (
        taskStatus: ShadowTaskStatus,
        side: TraceSinkSide | undefined,
        redactedFields: number,
        faultCode: FaultCode | undefined,
      ): void => {
        if (done) return;
        done = true;
        if (timer !== undefined) {
          clearTimeout(timer);
          timer = undefined;
        }
        queueSignal.removeEventListener("abort", onQueueAbort);
        if (candRes !== undefined && !candRes.destroyed) {
          candRes.destroy();
        }
        if (candReq !== undefined && !candReq.destroyed) {
          candReq.destroy();
        }
        onDone({
          status: taskStatus,
          side,
          redactedFields,
          faultCode,
        });
        if (faultCode !== undefined) {
          logger.debug("shadow_fault", {
            traceKey,
            mode: "shadow",
            routePattern,
            faultCode,
            latencyMs: performance.now() - startMs,
          });
        }
        resolve(taskStatus);
      };

      queueSignal.addEventListener("abort", onQueueAbort, { once: true });

      timer = setTimeout(() => {
        controller.abort();
        finalize("timed_out", undefined, 0, "TIMEOUT");
      }, timeoutMs);
      timer.unref();

      try {
        if (writeGuard !== undefined) {
          // Conservative at-most-once: once we initiate candidate request transmission,
          // keep the idempotency reservation until TTL expires even on timeout/reset.
          writeGuard.markTransmitted();
          metrics.recordShadowIsolatedWrite();
        }
        candReq = requestFn(
          {
            protocol: config.candidate.protocol,
            hostname: config.candidate.hostname,
            port: config.candidate.port,
            method: inbound.method,
            path: inbound.path,
            agent: candidateAgent,
            signal: controller.signal,
            headers,
          },
          (res) => {
            candRes = res;
            const statusCode = res.statusCode ?? 0;
            const compressed = isCompressedEncoding(res.headers["content-encoding"]);
            const isJson = isJsonContentType(res.headers["content-type"]);

            if (compressed) {
              shadowQueue.recordSkip("encoding");
            }

            const chunks: Buffer[] = [];
            let totalBytes = 0;

            res.on("error", (err) => {
              if (done) return;
              finalize("failed", undefined, 0, faultCodeFromError(err));
            });

            res.on("aborted", () => {
              if (done) return;
              finalize("failed", undefined, 0, "RESET");
            });

            res.on("close", () => {
              if (done || res.complete) return;
              finalize("failed", undefined, 0, "RESET");
            });

            res.on("data", (chunk: Buffer | string) => {
              if (done) return;
              const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
              totalBytes += buf.byteLength;
              if (totalBytes > config.maxCandidateResponseBytes) {
                chunks.length = 0;
                shadowQueue.recordSkip("oversized");
                finalize(
                  "failed",
                  {
                    status: statusCode,
                    latencyMs: Math.round((performance.now() - startMs) * 100) / 100,
                    body: null,
                    bodyTruncated: true,
                    faultCode: "OVERSIZED",
                  },
                  0,
                  "OVERSIZED",
                );
                return;
              }
              if (isJson && !compressed && totalBytes <= previewCaptureLimit) {
                chunks.push(buf);
              }
            });

            res.on("end", () => {
              if (done) return;
              const latencyMs = Math.round((performance.now() - startMs) * 100) / 100;
              const preview = redactJsonPreviewBuffer(
                chunks,
                totalBytes > previewCaptureLimit,
                isJson,
                compressed,
              );
              chunks.length = 0;
              finalize(
                "completed",
                {
                  status: statusCode,
                  latencyMs,
                  body: preview.body,
                  bodyTruncated: preview.bodyTruncated,
                },
                preview.redactedFieldCount,
                undefined,
              );
            });
          },
        );

        candReq.on("error", (err) => {
          if (done) return;
          if (controller.signal.aborted) {
            finalize("timed_out", undefined, 0, "TIMEOUT");
            return;
          }
          finalize("failed", undefined, 0, faultCodeFromError(err));
        });

        if (shadowBody !== null && shadowBody.byteLength > 0) {
          candReq.end(shadowBody);
        } else {
          candReq.end();
        }
      } catch (err) {
        finalize("failed", undefined, 0, faultCodeFromError(err));
      }
    });
  }

  /**
   * Forward synchronously to candidate (canary mode only, after write-safety check).
   */
  function handleCanaryRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    inbound: ValidatedInboundRequest,
    traceKey: string,
    routePattern: string,
    policy: RuntimePolicy,
    startMs: number,
    capturedAt: string,
  ): void {
    metrics.recordCanaryRequest();
    const requestFn =
      config.candidate.protocol === "https:" ? https.request : http.request;
    const headers: Record<string, string | string[]> = { ...inbound.headers };
    headers["host"] = config.candidate.host;
    headers["x-driftguard-trace-key"] = traceKey;

    let done = false;
    let timer: NodeJS.Timeout | undefined;
    let candReq: http.ClientRequest | undefined;
    let candRes: http.IncomingMessage | undefined;
    let reqWaitingDrain = false;
    let resWaitingDrain = false;
    const controller = new AbortController();

    const cleanup = (): void => {
      reqWaitingDrain = false;
      resWaitingDrain = false;
      if (timer !== undefined) {
        clearTimeout(timer);
        timer = undefined;
      }
      if (candRes !== undefined && !candRes.destroyed) {
        candRes.destroy();
      }
      if (candReq !== undefined && !candReq.destroyed) {
        candReq.destroy();
      }
    };

    const failResponse = (
      httpStatus: 502 | 504,
      errorCode: "UPSTREAM_TIMEOUT" | "UPSTREAM_ERROR",
      faultCode: FaultCode,
    ): void => {
      if (done) return;
      done = true;
      metrics.recordCanaryError();
      cleanup();
      sendErrorAndCloseIfMidUpload(req, res, httpStatus, {
        errorCode,
        message:
          httpStatus === 504
            ? "Candidate upstream timed out"
            : "Candidate upstream error",
        requestId: traceKey,
      });
      const ingestionMethod = asIngestionHttpMethod(inbound.method);
      if (ingestionMethod !== null) {
        traceSink.enqueue(
          buildTraceEvent({
            traceKey,
            routePattern,
            httpMethod: ingestionMethod,
            mode: "canary",
            sideEffectMode: config.sideEffectMode,
            capturedAt,
            rawHeaders: req.headers,
            faultCode,
          }),
        );
      }
    };

    timer = setTimeout(() => {
      controller.abort();
      failResponse(504, "UPSTREAM_TIMEOUT", "TIMEOUT");
    }, policy.candidateTimeoutMs);
    timer.unref();

    res.on("close", () => {
      if (!res.writableEnded && !done) {
        done = true;
        controller.abort();
        cleanup();
      }
    });

    try {
      candReq = requestFn(
        {
          protocol: config.candidate.protocol,
          hostname: config.candidate.hostname,
          port: config.candidate.port,
          method: inbound.method,
          path: inbound.path,
          agent: candidateAgent,
          signal: controller.signal,
          headers,
        },
        (upstreamRes) => {
          candRes = upstreamRes;
          const statusCode = upstreamRes.statusCode ?? 502;
          const responseHeaders = sanitizeOutboundResponseHeaders(
            upstreamRes.rawHeaders,
          );
          const isJson = isJsonContentType(upstreamRes.headers["content-type"]);
          const isCompressed = isCompressedEncoding(
            upstreamRes.headers["content-encoding"],
          );
          const previewChunks: Buffer[] = [];
          let previewBytes = 0;
          let previewTruncated = false;

          upstreamRes.on("error", (err) => {
            failResponse(502, "UPSTREAM_ERROR", faultCodeFromError(err));
          });

          upstreamRes.on("aborted", () => {
            failResponse(502, "UPSTREAM_ERROR", "RESET");
          });

          upstreamRes.on("close", () => {
            if (!done && !upstreamRes.complete) {
              failResponse(502, "UPSTREAM_ERROR", "RESET");
            }
          });

          if (!res.headersSent) {
            res.writeHead(statusCode, responseHeaders);
          }

          upstreamRes.on("data", (chunk: Buffer | string) => {
            const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
            if (isJson && !isCompressed && !previewTruncated) {
              if (previewBytes + buf.byteLength <= previewCaptureLimit) {
                previewChunks.push(buf);
                previewBytes += buf.byteLength;
              } else {
                previewTruncated = true;
                previewChunks.length = 0;
              }
            }
            if (!res.destroyed && !res.writableEnded) {
              if (!res.write(buf) && !resWaitingDrain) {
                resWaitingDrain = true;
                upstreamRes.pause();
                res.once("drain", () => {
                  resWaitingDrain = false;
                  if (!upstreamRes.destroyed && !done) upstreamRes.resume();
                });
              }
            }
          });

          upstreamRes.on("end", () => {
            if (done) return;
            done = true;
            resWaitingDrain = false;
            reqWaitingDrain = false;
            if (timer !== undefined) {
              clearTimeout(timer);
              timer = undefined;
            }
            const latencyMs = Math.round((performance.now() - startMs) * 100) / 100;
            metrics.recordCanaryResponse(statusCode);
            if (!res.writableEnded && !res.destroyed) {
              res.end();
            }
            const preview = redactJsonPreviewBuffer(
              previewChunks,
              previewTruncated,
              isJson,
              isCompressed,
            );
            previewChunks.length = 0;
            const ingestionMethod = asIngestionHttpMethod(inbound.method);
            if (ingestionMethod !== null) {
              traceSink.enqueue(
                buildTraceEvent({
                  traceKey,
                  routePattern,
                  httpMethod: ingestionMethod,
                  mode: "canary",
                  sideEffectMode: config.sideEffectMode,
                  capturedAt,
                  rawHeaders: req.headers,
                  candidate: {
                    status: statusCode,
                    latencyMs,
                    body: preview.body,
                    bodyTruncated: preview.bodyTruncated,
                  },
                  candidateRedactedFields: preview.redactedFieldCount,
                }),
              );
            }
          });
        },
      );

      candReq.on("error", (err) => {
        if (controller.signal.aborted) {
          failResponse(504, "UPSTREAM_TIMEOUT", "TIMEOUT");
          return;
        }
        failResponse(502, "UPSTREAM_ERROR", faultCodeFromError(err));
      });

      req.on("data", (chunk: Buffer | string) => {
        if (done || candReq === undefined || candReq.destroyed) return;
        if (!candReq.write(chunk) && !reqWaitingDrain) {
          reqWaitingDrain = true;
          req.pause();
          candReq.once("drain", () => {
            reqWaitingDrain = false;
            if (!req.destroyed && !done) req.resume();
          });
        }
      });

      req.on("end", () => {
        if (candReq !== undefined && !candReq.destroyed && !candReq.writableEnded) {
          candReq.end();
        }
      });

      req.on("error", () => {
        failResponse(502, "UPSTREAM_ERROR", "RESET");
      });
    } catch (err) {
      failResponse(502, "UPSTREAM_ERROR", faultCodeFromError(err));
    }
  }

  /**
   * Forward synchronously to baseline (streaming with backpressure) and optionally
   * tee a bounded shadow copy into `ShadowQueue`.
   */
  function handleBaselineRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    inbound: ValidatedInboundRequest,
    traceKey: string,
    routePattern: string,
    shadowSelected: boolean,
    writeGuard: ActiveWriteGuard | undefined,
    policy: RuntimePolicy,
    startMs: number,
    capturedAt: string,
  ): void {
    metrics.recordBaselineRequest(shadowSelected);

    const requestFn =
      config.baseline.protocol === "https:" ? https.request : http.request;

    // Correlation state so both baseline and shadow results are emitted once.
    // If shadow is not selected (or is dropped immediately), emit when baseline finishes.
    let baselineSettled = false;
    let shadowSettled = !shadowSelected;
    let traceEmitted = false;
    let shadowEnqueued = false;
    let shadowTransmitted = false;
    let reservationReleased = false;
    let baselineSide: TraceSinkSide | undefined;
    let baselineRedactedFields = 0;
    let candidateSide: TraceSinkSide | undefined;
    let candidateRedactedFields = 0;
    let shadowFaultCode: FaultCode | undefined;

    const releaseReservationOnce = (): void => {
      if (writeGuard === undefined || shadowTransmitted || reservationReleased) {
        return;
      }
      reservationReleased = true;
      idempotencyGuard.release(writeGuard.reservationToken);
    };

    const markShadowTransmitted = (): void => {
      shadowTransmitted = true;
    };

    const maybeEmitTrace = (): void => {
      if (!shadowSelected || traceEmitted || !baselineSettled || !shadowSettled) {
        return;
      }
      const ingestionMethod = asIngestionHttpMethod(inbound.method);
      if (ingestionMethod === null) {
        traceEmitted = true;
        return;
      }
      traceEmitted = true;
      const sideEffectMode: SideEffectMode =
        config.sideEffectMode === "live_canary" ? "isolated" : config.sideEffectMode;
      traceSink.enqueue(
        buildTraceEvent({
          traceKey,
          routePattern,
          httpMethod: ingestionMethod,
          mode: "shadow",
          idempotencyKey: writeGuard?.idempotencyKey,
          sideEffectMode,
          capturedAt,
          rawHeaders: req.headers,
          baseline: baselineSide,
          candidate: candidateSide,
          baselineRedactedFields,
          candidateRedactedFields,
          faultCode: shadowFaultCode,
        }),
      );
    };

    const markShadowDone = (faultCode?: FaultCode): void => {
      if (shadowSettled) return;
      shadowSettled = true;
      if (faultCode !== undefined) {
        shadowFaultCode = faultCode;
      }
      maybeEmitTrace();
    };

    const shadowReqChunks: Buffer[] = [];
    let shadowReqBytes = 0;
    let shadowCaptureAborted = !shadowSelected;

    const releaseShadowCapture = (): void => {
      if (shadowReqBytes > 0) {
        activeShadowCaptureBytes = Math.max(0, activeShadowCaptureBytes - shadowReqBytes);
        shadowReqBytes = 0;
      }
      shadowReqChunks.length = 0;
    };

    if (
      shadowSelected &&
      inbound.contentLength !== null &&
      inbound.contentLength > config.maxShadowRequestBytes
    ) {
      shadowCaptureAborted = true;
      releaseReservationOnce();
      shadowQueue.recordSkip("oversized");
      markShadowDone("OVERSIZED");
    }

    let baselineDone = false;
    let baselineTimer: NodeJS.Timeout | undefined;
    let baselineReq: http.ClientRequest | undefined;
    let baselineRes: http.IncomingMessage | undefined;
    let reqWaitingDrain = false;
    let resWaitingDrain = false;

    const cleanupBaseline = (): void => {
      reqWaitingDrain = false;
      resWaitingDrain = false;
      if (baselineTimer !== undefined) {
        clearTimeout(baselineTimer);
        baselineTimer = undefined;
      }
      if (baselineRes !== undefined && !baselineRes.destroyed) {
        baselineRes.destroy();
      }
      if (baselineReq !== undefined && !baselineReq.destroyed) {
        baselineReq.destroy();
      }
    };

    const failBaseline = (
      httpStatus: 502 | 504,
      errorCode: "UPSTREAM_TIMEOUT" | "UPSTREAM_ERROR",
      faultCode: FaultCode,
    ): void => {
      if (baselineDone) return;
      baselineDone = true;
      metrics.recordBaselineError();
      cleanupBaseline();
      if (!shadowCaptureAborted) {
        shadowCaptureAborted = true;
        releaseShadowCapture();
        if (!shadowEnqueued) {
          releaseReservationOnce();
        }
        markShadowDone(faultCode);
      }
      sendErrorAndCloseIfMidUpload(req, res, httpStatus, {
        errorCode,
        message:
          httpStatus === 504
            ? "Baseline upstream timed out"
            : "Baseline upstream error",
        requestId: traceKey,
      });
      baselineSettled = true;
      baselineSide = {
        status: httpStatus,
        latencyMs: Math.round((performance.now() - startMs) * 100) / 100,
        body: null,
        bodyTruncated: true,
        faultCode,
      };
      maybeEmitTrace();
    };

    baselineTimer = setTimeout(() => {
      failBaseline(504, "UPSTREAM_TIMEOUT", "TIMEOUT");
    }, config.baselineTimeoutMs);
    baselineTimer.unref();

    req.on("close", () => {
      if (!req.readableEnded && !shadowCaptureAborted) {
        shadowCaptureAborted = true;
        releaseShadowCapture();
        if (!shadowEnqueued) {
          releaseReservationOnce();
        }
        markShadowDone("ABORTED");
      }
    });

    res.on("close", () => {
      if (!res.writableEnded && !baselineDone) {
        baselineDone = true;
        cleanupBaseline();
        if (!shadowCaptureAborted) {
          shadowCaptureAborted = true;
          releaseShadowCapture();
          if (!shadowEnqueued) {
            releaseReservationOnce();
          }
          markShadowDone("ABORTED");
        }
        baselineSettled = true;
        if (shadowFaultCode === undefined) {
          shadowFaultCode = "ABORTED";
        }
        maybeEmitTrace();
      }
    });

    try {
      baselineReq = requestFn(
        {
          protocol: config.baseline.protocol,
          hostname: config.baseline.hostname,
          port: config.baseline.port,
          method: inbound.method,
          path: inbound.path,
          agent: baselineAgent,
          headers: inbound.headers,
        },
        (upstreamRes) => {
          baselineRes = upstreamRes;
          const statusCode = upstreamRes.statusCode ?? 502;
          const responseHeaders = sanitizeOutboundResponseHeaders(
            upstreamRes.rawHeaders,
          );
          const isJson =
            shadowSelected && isJsonContentType(upstreamRes.headers["content-type"]);
          const isCompressed = isCompressedEncoding(
            upstreamRes.headers["content-encoding"],
          );
          const previewChunks: Buffer[] = [];
          let previewBytes = 0;
          let previewTruncated = false;

          upstreamRes.on("error", (err) => {
            failBaseline(502, "UPSTREAM_ERROR", faultCodeFromError(err));
          });

          upstreamRes.on("aborted", () => {
            failBaseline(502, "UPSTREAM_ERROR", "RESET");
          });

          upstreamRes.on("close", () => {
            if (!baselineDone && !upstreamRes.complete) {
              failBaseline(502, "UPSTREAM_ERROR", "RESET");
            }
          });

          if (!res.headersSent) {
            res.writeHead(statusCode, responseHeaders);
          }

          upstreamRes.on("data", (chunk: Buffer | string) => {
            const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
            if (isJson && !isCompressed && !previewTruncated) {
              if (previewBytes + buf.byteLength <= previewCaptureLimit) {
                previewChunks.push(buf);
                previewBytes += buf.byteLength;
              } else {
                previewTruncated = true;
                previewChunks.length = 0;
              }
            }
            if (!res.destroyed && !res.writableEnded) {
              if (!res.write(buf) && !resWaitingDrain) {
                resWaitingDrain = true;
                upstreamRes.pause();
                res.once("drain", () => {
                  resWaitingDrain = false;
                  if (!upstreamRes.destroyed && !baselineDone) upstreamRes.resume();
                });
              }
            }
          });

          upstreamRes.on("end", () => {
            if (baselineDone) return;
            baselineDone = true;
            resWaitingDrain = false;
            reqWaitingDrain = false;
            if (baselineTimer !== undefined) {
              clearTimeout(baselineTimer);
              baselineTimer = undefined;
            }
            const latencyMs = Math.round((performance.now() - startMs) * 100) / 100;
            metrics.recordBaselineResponse(statusCode, latencyMs);
            if (!res.writableEnded && !res.destroyed) {
              res.end();
            }
            if (shadowSelected) {
              const preview = redactJsonPreviewBuffer(
                previewChunks,
                previewTruncated,
                isJson,
                isCompressed,
              );
              previewChunks.length = 0;
              baselineSide = {
                status: statusCode,
                latencyMs,
                body: preview.body,
                bodyTruncated: preview.bodyTruncated,
              };
              baselineRedactedFields = preview.redactedFieldCount;
              baselineSettled = true;
              maybeEmitTrace();
            }
          });
        },
      );

      baselineReq.on("error", (err) => {
        failBaseline(502, "UPSTREAM_ERROR", faultCodeFromError(err));
      });

      // Stream inbound body to baseline synchronously with backpressure;
      // tee at most `maxShadowRequestBytes` into a bounded shadow buffer.
      req.on("data", (chunk: Buffer | string) => {
        const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
        if (!shadowCaptureAborted) {
          const nextReqBytes = shadowReqBytes + buf.byteLength;
          if (nextReqBytes > config.maxShadowRequestBytes) {
            shadowCaptureAborted = true;
            releaseShadowCapture();
            releaseReservationOnce();
            shadowQueue.recordSkip("oversized");
            markShadowDone("OVERSIZED");
          } else if (
            activeShadowCaptureBytes + buf.byteLength > config.maxShadowQueueBytes ||
            (policy.dropPolicy === "drop_newest" &&
              !shadowQueue.hasCapacity(nextReqBytes))
          ) {
            shadowCaptureAborted = true;
            releaseShadowCapture();
            releaseReservationOnce();
            shadowQueue.recordDropNewest();
            markShadowDone("QUEUE_FULL");
          } else {
            shadowReqChunks.push(buf);
            shadowReqBytes = nextReqBytes;
            activeShadowCaptureBytes += buf.byteLength;
          }
        }
        if (baselineReq !== undefined && !baselineReq.destroyed && !baselineReq.writableEnded) {
          if (!baselineReq.write(buf) && !reqWaitingDrain) {
            reqWaitingDrain = true;
            req.pause();
            baselineReq.once("drain", () => {
              reqWaitingDrain = false;
              if (!req.destroyed && !baselineDone) req.resume();
            });
          }
        }
      });

      req.on("end", () => {
        if (
          baselineReq !== undefined &&
          !baselineReq.destroyed &&
          !baselineReq.writableEnded
        ) {
          baselineReq.end();
        }

        if (shadowSelected && !shadowCaptureAborted) {
          const shadowBody =
            shadowReqChunks.length > 0 ? Buffer.concat(shadowReqChunks) : null;
          const enqueueBytes = shadowBody === null ? 0 : shadowBody.byteLength;
          releaseShadowCapture();
          shadowEnqueued = true;

          const enqueueResult = shadowQueue.enqueue({
            byteSize: enqueueBytes,
            onDrop: (faultCode) => {
              releaseReservationOnce();
              markShadowDone(faultCode);
            },
            run: (signal) =>
              executeCandidateShadow(
                inbound,
                shadowBody,
                traceKey,
                routePattern,
                policy.candidateTimeoutMs,
                signal,
                writeGuard === undefined
                  ? undefined
                  : {
                      sideEffectMode: writeGuard.sideEffectMode,
                      idempotencyKey: writeGuard.idempotencyKey,
                      markTransmitted: markShadowTransmitted,
                      releaseBeforeTransmit: releaseReservationOnce,
                    },
                (outcome) => {
                  candidateSide = outcome.side;
                  candidateRedactedFields = outcome.redactedFields;
                  markShadowDone(outcome.faultCode);
                },
              ),
          });
          if (!enqueueResult.accepted) {
            releaseReservationOnce();
            markShadowDone(enqueueResult.faultCode);
          }
        }
      });

      req.on("error", () => {
        if (!shadowCaptureAborted) {
          shadowCaptureAborted = true;
          releaseShadowCapture();
          if (!shadowEnqueued) {
            releaseReservationOnce();
          }
          markShadowDone("RESET");
        }
        failBaseline(502, "UPSTREAM_ERROR", "RESET");
      });
    } catch (err) {
      releaseShadowCapture();
      if (!shadowEnqueued) {
        releaseReservationOnce();
      }
      markShadowDone("UPSTREAM_ERROR");
      failBaseline(502, "UPSTREAM_ERROR", faultCodeFromError(err));
    }
  }

  // -------------------------------------------------------------------------
  // Public Proxy Server
  // -------------------------------------------------------------------------
  const proxyServer = createServerWithLimits(config, (req, res) => {
    metrics.recordRequest();

    // Attach centralized inbound req/res error handlers. Handler-level logic
    // sets `handlerOwnsReqError = true` so pre-routing teardown never races
    // with upstream error/trace accounting.
    let handlerOwnsReqError = false;
    req.on("error", () => {
      if (!handlerOwnsReqError && !res.destroyed && !res.writableEnded) {
        res.destroy();
      }
    });
    res.on("error", () => {
      if (!req.destroyed) {
        req.destroy();
      }
    });

    if (shuttingDown) {
      metrics.recordRejected();
      sendSafeJson(res, 503, {
        errorCode: "INTERNAL_ERROR",
        message: "Proxy is shutting down",
      });
      return;
    }

    const traceKey = generateTraceKey();
    const validation = validateInboundRequest(
      req,
      config.baseline,
      config.trustProxy,
      traceKey,
    );
    if (!validation.ok) {
      metrics.recordRejected();
      sendSafeJson(res, 400, {
        errorCode: "INVALID_PAYLOAD",
        message: "Invalid HTTP request",
        requestId: traceKey,
      });
      return;
    }

    const inbound = validation.value;
    const routePattern = normalizePathForTrace(req.url);
    const startMs = performance.now();
    const capturedAt = new Date().toISOString();
    const policy = runtimePolicy;

    const initialBucket: RouteDecision = selectRouteBucket(
      traceKey,
      policy.shadowPercent,
      policy.canaryPercent,
    );
    const methodOverride = hasMethodOverrideHeader(req.rawHeaders);
    const idempotent = isIdempotentMethod(inbound.method);

    // Enforce non-idempotent & method-override write-path safety invariants.
    // Skip labels are strictly mutually exclusive per request.
    let finalRoute: RouteDecision = initialBucket;
    let writeGuard: ActiveWriteGuard | undefined;
    if (methodOverride) {
      // Unconditionally fail closed on method-override headers even if
      // allowNonIdempotentShadow is true (prevents GET+override bypassing DELETE dedup).
      if (initialBucket !== "baseline_only") {
        metrics.recordSkippedMethodOverride();
      }
      finalRoute = "baseline_only";
    } else if (!idempotent) {
      if (
        initialBucket === "canary" &&
        config.allowLiveWrites &&
        config.sideEffectMode === "live_canary"
      ) {
        finalRoute = "canary";
      } else if (
        initialBucket === "shadow" &&
        config.allowNonIdempotentShadow &&
        ISOLATED_SHADOW_MODES.has(config.sideEffectMode)
      ) {
        const idemResult = extractIdempotencyKey(req.rawHeaders);
        if (!idemResult.ok) {
          if (idemResult.reason === "CONFLICTING_IDEMPOTENCY_KEY") {
            metrics.recordSkippedConflictingIdempotencyKey();
          } else {
            metrics.recordSkippedInvalidIdempotencyKey();
          }
          finalRoute = "baseline_only";
        } else if (idemResult.key === null) {
          metrics.recordSkippedMissingIdempotencyKey();
          finalRoute = "baseline_only";
        } else {
          const reserveResult = idempotencyGuard.reserve({
            migrationId: config.migrationId,
            method: inbound.method,
            pathname: inbound.targetUrl.pathname,
            idempotencyKey: idemResult.key,
          });
          if (reserveResult.status === "duplicate") {
            metrics.recordSkippedDuplicateWrite();
            finalRoute = "baseline_only";
          } else if (reserveResult.status === "cache_full") {
            metrics.recordSkippedIdempotencyCacheFull();
            finalRoute = "baseline_only";
          } else {
            writeGuard = {
              idempotencyKey: idemResult.key,
              reservationToken: reserveResult.token,
              sideEffectMode: config.sideEffectMode,
            };
            finalRoute = "shadow";
          }
        }
      } else {
        if (initialBucket !== "baseline_only") {
          shadowQueue.recordSkip("non_idempotent");
        }
        finalRoute = "baseline_only";
      }
    }

    handlerOwnsReqError = true;
    if (finalRoute === "canary") {
      handleCanaryRequest(
        req,
        res,
        inbound,
        traceKey,
        routePattern,
        policy,
        startMs,
        capturedAt,
      );
      return;
    }

    handleBaselineRequest(
      req,
      res,
      inbound,
      traceKey,
      routePattern,
      finalRoute === "shadow",
      writeGuard,
      policy,
      startMs,
      capturedAt,
    );
  });

  // -------------------------------------------------------------------------
  // Admin Server (separate listener, default 127.0.0.1)
  // -------------------------------------------------------------------------
  const adminServer = createServerWithLimits(config, (req, res) => {
    const requestId = `adm-${randomUUID()}`;
    req.on("error", () => {
      if (!res.destroyed && !res.writableEnded) res.destroy();
    });
    res.on("error", () => {
      if (!req.destroyed) req.destroy();
    });

    if (config.adminToken !== undefined) {
      const authHeaderCount = Array.isArray(req.rawHeaders)
        ? countRawHeader(req.rawHeaders, "authorization")
        : 0;
      if (
        authHeaderCount !== 1 ||
        !constantTimeBearerMatch(req.headers["authorization"], config.adminToken)
      ) {
        metrics.recordAdminAuthFailure();
        sendSafeJson(
          res,
          401,
          {
            errorCode: "UNAUTHORIZED",
            message: "Valid bearer token required",
            requestId,
          },
          { "www-authenticate": "Bearer" },
        );
        return;
      }
    }

    const rawUrl = req.url ?? "";
    if (
      rawUrl.search(CONTROL_CHAR_GLOBAL_PATTERN) !== -1 ||
      !rawUrl.startsWith("/")
    ) {
      sendSafeJson(res, 400, {
        errorCode: "INVALID_PAYLOAD",
        message: "Invalid admin request path",
        requestId,
      });
      return;
    }
    const pathname = stripQueryAndFragment(rawUrl);
    const method = (req.method ?? "").toUpperCase();

    if (pathname === "/healthz") {
      if (method !== "GET") {
        sendSafeJson(res, 405, {
          errorCode: "INVALID_PAYLOAD",
          message: "Method not allowed",
          requestId,
        });
        return;
      }
      sendSafeJson(res, 200, {
        status: "ok",
        shuttingDown,
        uptimeMs: Math.max(0, getMetricsSnapshot().uptimeMs),
      });
      return;
    }

    if (pathname === "/metrics") {
      if (method !== "GET") {
        sendSafeJson(res, 405, {
          errorCode: "INVALID_PAYLOAD",
          message: "Method not allowed",
          requestId,
        });
        return;
      }
      const snapshot = getMetricsSnapshot();
      const accept = req.headers["accept"];
      if (typeof accept === "string" && accept.toLowerCase().includes("application/json")) {
        sendSafeJson(res, 200, snapshot);
        return;
      }
      if (res.headersSent || res.writableEnded || res.destroyed) {
        return;
      }
      const body = Buffer.from(formatPrometheusMetrics(snapshot), "utf8");
      res.writeHead(200, {
        "content-type": "text/plain; version=0.0.4; charset=utf-8",
        "content-length": String(body.byteLength),
        "cache-control": "no-store",
      });
      res.end(body);
      return;
    }

    if (pathname === "/policy") {
      if (method === "GET") {
        sendSafeJson(res, 200, getPolicySnapshot());
        return;
      }
      if (method === "PUT") {
        if (!isJsonContentType(req.headers["content-type"])) {
          sendSafeJson(res, 415, {
            errorCode: "UNSUPPORTED_MEDIA_TYPE",
            message: "Content-Type must be application/json",
            requestId,
          });
          return;
        }
        const actor = sanitizeActorHeader(req.headers["x-driftguard-actor"]);
        readBoundedJsonBody(req, MAX_ADMIN_POLICY_BODY_BYTES)
          .then((bodyResult) => {
            if (!bodyResult.ok) {
              if (bodyResult.status === 413) {
                sendErrorAndCloseIfMidUpload(req, res, 413, {
                  errorCode: bodyResult.errorCode,
                  message: bodyResult.message,
                  requestId,
                });
                return;
              }
              sendSafeJson(res, bodyResult.status, {
                errorCode: bodyResult.errorCode,
                message: bodyResult.message,
                requestId,
              });
              return;
            }
            const patchResult = validateRuntimePolicyPatch(
              bodyResult.value,
              runtimePolicy,
              config,
            );
            if (!patchResult.ok) {
              sendSafeJson(res, patchResult.status, {
                errorCode: patchResult.errorCode,
                message: patchResult.message,
                requestId,
              });
              return;
            }
            // Atomic runtime policy update.
            runtimePolicy = patchResult.policy;
            shadowQueue.updateRuntimeLimits({
              dropPolicy: runtimePolicy.dropPolicy,
              maxQueueWaitMs: runtimePolicy.maxQueueWaitMs,
            });
            metrics.recordPolicyUpdate();
            logger.info("policy_updated", {
              changedFields: patchResult.changedFields,
              actor,
              requestId,
            });
            sendSafeJson(res, 200, getPolicySnapshot());
          })
          .catch(() => {
            logger.error("policy_update_failed", { actor, requestId });
            sendSafeJson(res, 500, {
              errorCode: "INTERNAL_ERROR",
              message: "Failed to apply policy update",
              requestId,
            });
          });
        return;
      }
      sendSafeJson(res, 405, {
        errorCode: "INVALID_PAYLOAD",
        message: "Method not allowed",
        requestId,
      });
      return;
    }

    sendSafeJson(res, 404, {
      errorCode: "INVALID_PAYLOAD",
      message: "Admin route not found",
      requestId,
    });
  });

  const proxySockets = trackSockets(proxyServer);
  const adminSockets = trackSockets(adminServer);

  async function listenServer(
    server: http.Server,
    host: string,
    port: number,
  ): Promise<AddressInfo> {
    return new Promise<AddressInfo>((resolve, reject) => {
      const onError = (err: Error): void => {
        server.off("listening", onListening);
        reject(err);
      };
      const onListening = (): void => {
        server.off("error", onError);
        const addr = server.address();
        if (addr === null || typeof addr === "string") {
          reject(new Error("Unexpected server address type"));
          return;
        }
        resolve(addr);
      };
      server.once("error", onError);
      server.once("listening", onListening);
      server.listen(port, host);
    });
  }

  async function start(): Promise<ProxyStartResult> {
    if (started) {
      throw new Error("Proxy instance has already been started");
    }
    started = true;
    try {
      const proxyAddr = await listenServer(
        proxyServer,
        config.listenHost,
        config.listenPort,
      );
      const adminAddr = await listenServer(
        adminServer,
        config.adminHost,
        config.adminPort,
      );
      logger.info("proxy_started", {
        mode: "baseline_only",
        queueDepth: 0,
        dropCount: 0,
      });
      return {
        proxyHost: proxyAddr.address,
        proxyPort: proxyAddr.port,
        adminHost: adminAddr.address,
        adminPort: adminAddr.port,
      };
    } catch (err) {
      await close();
      throw err;
    }
  }

  function close(): Promise<void> {
    if (closePromise !== undefined) {
      return closePromise;
    }
    shuttingDown = true;
    shadowQueue.abortAll();

    closePromise = (async () => {
      await Promise.all([
        closeServerGracefully(proxyServer, proxySockets, config.shutdownTimeoutMs),
        closeServerGracefully(adminServer, adminSockets, config.shutdownTimeoutMs),
      ]);
      baselineAgent.destroy();
      candidateAgent.destroy();
      await traceSink.close();
      logger.info("proxy_stopped");
    })();
    return closePromise;
  }

  return {
    start,
    close,
    getMetrics: getMetricsSnapshot,
    getPolicy: getPolicySnapshot,
  };
}
