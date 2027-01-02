/**
 * Live PostgreSQL `LISTEN/NOTIFY` collector daemon for `@driftguard/collector`.
 *
 * Reliability & security invariants:
 *   - Dedicated single-flight `pg.Client` connection manager per authenticated side
 *     (`baseline`, optional `candidate`). Never mixes provenance across connections.
 *   - Attaches `error`, `end`, and `notification` listeners strictly BEFORE `connect()`.
 *   - Issues defensively quoted `LISTEN "${channel}"` only after allowlist + regex check.
 *   - Periodic keepalive `SELECT 1` with hard timeout; single-flight teardown +
 *     bounded exponential backoff with jitter reconnect on disconnect or failure.
 *   - Periodic `correlator.flushExpired()` sweep ensures unmatched events are never
 *     stranded waiting for new traffic.
 *   - Logs explicit warning on reconnect noting PostgreSQL `LISTEN/NOTIFY` is non-durable.
 *   - Deterministic `stop()` stops timers/reconnects, issues `UNLISTEN`, ends PG clients,
 *     flushes all pending correlator buckets, and drains the sink under `shutdownTimeoutMs`.
 */

import type { RuntimeSide } from "@driftguard/contracts";
import { DbMutationCorrelator, type CorrelatorSnapshot } from "@driftguard/emitter";
import pg from "pg";
import {
  CHANNEL_NAME_PATTERN,
  toPgClientConfig,
  type CollectorConfig,
  type NormalizedDbConfig,
} from "./config.js";
import { CollectorIngestSink, type CollectorSinkSnapshot } from "./ingest-sink.js";
import { CollectorLogger, extractSafePgCode } from "./logger.js";
import { parseNotifyPayload } from "./payload.js";

export interface CollectorNotificationMessage {
  readonly channel: string;
  readonly payload?: string | undefined;
}

export interface CollectorPgClient {
  connect(): Promise<unknown>;
  query(text: string): Promise<unknown>;
  end(): Promise<void>;
  on(event: "notification", listener: (msg: CollectorNotificationMessage) => void): unknown;
  on(event: "error", listener: (err: unknown) => void): unknown;
  on(event: "end", listener: () => void): unknown;
  removeAllListeners?(): unknown;
}

export interface CollectorOptions {
  readonly logger?: CollectorLogger | undefined;
  readonly sink?: CollectorIngestSink | undefined;
  readonly clientFactory?: ((cfg: pg.ClientConfig) => CollectorPgClient) | undefined;
  readonly nowMs?: (() => number) | undefined;
  readonly random?: (() => number) | undefined;
}

export interface CollectorMetrics {
  readonly received: number;
  readonly droppedUnlistedChannel: number;
  readonly droppedInvalidPayload: number;
  readonly runtimeSideSpoofRejected: number;
  readonly droppedQueueFull: number;
  readonly reconnectCount: number;
  readonly suppressedReconnectGraceDrift: number;
  readonly correlatorFlushed: number;
  readonly baselineConnected: boolean;
  readonly candidateConnected: boolean;
  readonly correlator: CorrelatorSnapshot;
  readonly sink: CollectorSinkSnapshot;
}

export interface CollectorHandle {
  start(): Promise<void>;
  stop(): Promise<void>;
  flushNow(): Promise<void>;
  getMetrics(): CollectorMetrics;
}

interface SideManagerState {
  readonly side: RuntimeSide;
  readonly dbConfig: NormalizedDbConfig;
  client: CollectorPgClient | null;
  connected: boolean;
  connecting: boolean;
  keepaliveInFlight: boolean;
  connectionEpoch: number;
  reconnectAttempt: number;
  pendingReconnectReason: string | null;
  pendingReconnectPgCode: string | undefined;
  reconnectTimer: ReturnType<typeof setTimeout> | undefined;
  keepaliveTimer: ReturnType<typeof setInterval> | undefined;
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(
      () => {
        if (settled) {
          return;
        }
        settled = true;
        reject(new Error(`${label}_TIMEOUT`));
      },
      Math.max(1, timeoutMs),
    );
    timer.unref();

    promise.then(
      (val) => {
        if (settled) {
          return;
        }
        settled = true;
        clearTimeout(timer);
        resolve(val);
      },
      (err: unknown) => {
        if (settled) {
          return;
        }
        settled = true;
        clearTimeout(timer);
        reject(err);
      },
    );
  });
}

function quoteChannelIdentifier(channel: string, allowedChannels: ReadonlySet<string>): string {
  if (!allowedChannels.has(channel) || !CHANNEL_NAME_PATTERN.test(channel)) {
    throw new Error("Refusing to LISTEN/UNLISTEN unlisted PostgreSQL channel identifier.");
  }
  return `"${channel}"`;
}

export function createCollector(
  config: CollectorConfig,
  options?: CollectorOptions,
): CollectorHandle {
  const logger = options?.logger ?? new CollectorLogger();
  const nowMs = options?.nowMs ?? (() => Date.now());
  const random = options?.random ?? (() => Math.random());
  const sink =
    options?.sink ??
    new CollectorIngestSink(config, {
      logger,
      nowMs,
      random,
    });
  const clientFactory =
    options?.clientFactory ?? ((cfg: pg.ClientConfig): CollectorPgClient => new pg.Client(cfg));

  const allowedChannels: ReadonlySet<string> = new Set(config.channels);
  const correlator = new DbMutationCorrelator({
    maxEntries: config.correlatorMaxEntries,
    ttlMs: config.correlatorTtlMs,
    maxEventsPerKey: config.correlatorMaxEventsPerKey,
    clock: nowMs,
  });

  const sides: SideManagerState[] = [
    {
      side: "baseline",
      dbConfig: config.baselineDb,
      client: null,
      connected: false,
      connecting: false,
      keepaliveInFlight: false,
      connectionEpoch: 0,
      reconnectAttempt: 0,
      pendingReconnectReason: null,
      pendingReconnectPgCode: undefined,
      reconnectTimer: undefined,
      keepaliveTimer: undefined,
    },
  ];
  if (config.candidateDb !== undefined) {
    sides.push({
      side: "candidate",
      dbConfig: config.candidateDb,
      client: null,
      connected: false,
      connecting: false,
      keepaliveInFlight: false,
      connectionEpoch: 0,
      reconnectAttempt: 0,
      pendingReconnectReason: null,
      pendingReconnectPgCode: undefined,
      reconnectTimer: undefined,
      keepaliveTimer: undefined,
    });
  }

  let started = false;
  let stopped = false;
  let sweepTimer: ReturnType<typeof setInterval> | undefined;

  interface OutageInterval {
    readonly startMs: number;
    endMs: number;
  }

  const MAX_OUTAGE_INTERVALS = 64;
  const outageIntervals: OutageInterval[] = [];
  const openSideOutages = new Map<RuntimeSide, OutageInterval>();

  let received = 0;
  let droppedUnlistedChannel = 0;
  let droppedInvalidPayload = 0;
  let runtimeSideSpoofRejected = 0;
  let droppedQueueFull = 0;
  let reconnectCount = 0;
  let suppressedReconnectGraceDrift = 0;
  let correlatorFlushed = 0;

  const pruneOutageIntervals = (currentMs: number): void => {
    const retentionMs = Math.max(config.correlatorTtlMs, config.reconnectGraceMs) * 2 + 60_000;
    let i = 0;
    while (i < outageIntervals.length) {
      const interval = outageIntervals[i];
      if (
        interval !== undefined &&
        Number.isFinite(interval.endMs) &&
        currentMs - interval.endMs > retentionMs
      ) {
        outageIntervals.splice(i, 1);
      } else {
        i += 1;
      }
    }
    while (outageIntervals.length > MAX_OUTAGE_INTERVALS) {
      const dropIndex = outageIntervals.findIndex((item) => Number.isFinite(item.endMs));
      if (dropIndex === -1) {
        break;
      }
      outageIntervals.splice(dropIndex, 1);
    }
  };

  const markSideOutageStarted = (side: RuntimeSide): void => {
    if (config.reconnectGraceMs <= 0) {
      return;
    }
    if (openSideOutages.has(side)) {
      return;
    }
    const startMs = nowMs();
    pruneOutageIntervals(startMs);
    const interval: OutageInterval = { startMs, endMs: Number.POSITIVE_INFINITY };
    openSideOutages.set(side, interval);
    outageIntervals.push(interval);
  };

  const markSideOutageRecovered = (side: RuntimeSide): void => {
    const interval = openSideOutages.get(side);
    if (interval === undefined) {
      return;
    }
    const recoveredAtMs = nowMs();
    interval.endMs = recoveredAtMs + config.reconnectGraceMs;
    openSideOutages.delete(side);
    pruneOutageIntervals(recoveredAtMs);
  };

  const didWaitOverlapOutage = (waitStartMs: number, waitEndMs: number): boolean => {
    if (config.reconnectGraceMs <= 0) {
      return false;
    }
    const safeStartMs = Math.min(waitStartMs, waitEndMs);
    const safeEndMs = Math.max(waitStartMs, waitEndMs);
    for (const interval of outageIntervals) {
      if (safeStartMs <= interval.endMs && safeEndMs >= interval.startMs) {
        return true;
      }
    }
    return false;
  };

  const emitCorrelated = (events: readonly Parameters<typeof sink.enqueue>[0][]): void => {
    if (events.length === 0) {
      return;
    }
    const currentMs = nowMs();
    pruneOutageIntervals(currentMs);
    const toSend: Parameters<typeof sink.enqueue>[0][] = [];

    for (const event of events) {
      const waitStartMs = event.waitingSinceMs ?? currentMs;
      if (
        event.correlationStatus === "unmatched" &&
        event.driftAgainstBaseline === true &&
        didWaitOverlapOutage(waitStartMs, currentMs)
      ) {
        suppressedReconnectGraceDrift += 1;
        logger.emit({
          level: "warn",
          event: "correlator_unmatched_during_reconnect_grace",
          migrationId: config.migrationId,
          side: event.runtimeSide,
          reasonCode: "RECONNECT_DEGRADED_HOLD",
          suppressedReconnectGraceDrift,
          nonDurableGapPossible: true,
        });
        toSend.push(
          Object.freeze({
            ...event,
            driftAgainstBaseline: false,
            correlationStatus: "reconnect_degraded" as const,
          }),
        );
        continue;
      }
      toSend.push(event);
    }

    if (toSend.length === 0) {
      return;
    }
    const accepted = sink.enqueueMany(toSend);
    const dropped = toSend.length - accepted;
    if (dropped > 0) {
      droppedQueueFull += dropped;
    }
    correlatorFlushed += toSend.length;
  };

  const handleNotification = (side: RuntimeSide, msg: CollectorNotificationMessage): void => {
    if (stopped) {
      return;
    }
    received += 1;

    const parsed = parseNotifyPayload(
      msg.channel,
      msg.payload,
      side,
      allowedChannels,
      config.migrationId,
    );

    if (!parsed.ok) {
      if (parsed.reasonCode === "UNLISTED_CHANNEL") {
        droppedUnlistedChannel += 1;
      } else if (parsed.reasonCode === "RUNTIME_SIDE_MISMATCH") {
        runtimeSideSpoofRejected += 1;
      } else {
        droppedInvalidPayload += 1;
      }
      logger.emit({
        level: "warn",
        event: "notify_payload_rejected",
        migrationId: config.migrationId,
        side,
        reasonCode: parsed.reasonCode,
      });
      return;
    }

    const result = correlator.ingest(parsed.value);
    if (!result.accepted) {
      droppedInvalidPayload += 1;
      return;
    }
    emitCorrelated(result.emitted);
  };

  const clearSideTimers = (state: SideManagerState): void => {
    if (state.keepaliveTimer !== undefined) {
      clearInterval(state.keepaliveTimer);
      state.keepaliveTimer = undefined;
    }
    if (state.reconnectTimer !== undefined) {
      clearTimeout(state.reconnectTimer);
      state.reconnectTimer = undefined;
    }
  };

  const endClientQuietly = async (
    client: CollectorPgClient | null,
    timeoutMs: number,
  ): Promise<void> => {
    if (client === null) {
      return;
    }
    try {
      await withTimeout(client.end(), timeoutMs, "PG_END");
    } catch {
      // Ignore teardown errors; socket may already be dead.
    } finally {
      client.removeAllListeners?.();
      client.on("error", () => {
        // Swallow late errors from already-ended clients to prevent uncaught exceptions.
      });
    }
  };

  const computeBackoffMs = (attempt: number): number => {
    const exp = Math.min(
      config.reconnectMaxMs,
      config.reconnectInitialMs * 2 ** Math.max(0, attempt),
    );
    return Math.max(10, Math.round(exp * (0.5 + 0.5 * random())));
  };

  const scheduleReconnect = (
    state: SideManagerState,
    reasonCode: string,
    pgCode?: string,
  ): void => {
    if (stopped || state.reconnectTimer !== undefined) {
      return;
    }
    if (state.connecting) {
      if (state.pendingReconnectReason === null) {
        state.pendingReconnectReason = reasonCode;
        state.pendingReconnectPgCode = pgCode;
      }
      return;
    }
    reconnectCount += 1;
    markSideOutageStarted(state.side);
    const backoffMs = computeBackoffMs(state.reconnectAttempt);
    state.reconnectAttempt += 1;

    logger.emit({
      level: "warn",
      event: "pg_reconnecting",
      migrationId: config.migrationId,
      side: state.side,
      reasonCode,
      pgCode,
      backoffMs,
      reconnectCount,
      nonDurableGapPossible: true,
    });

    state.reconnectTimer = setTimeout(() => {
      state.reconnectTimer = undefined;
      if (stopped) {
        return;
      }
      void connectSide(state);
    }, backoffMs);
    state.reconnectTimer.unref();
  };

  const handleDisconnect = (
    state: SideManagerState,
    epoch: number,
    reasonCode: string,
    pgCode?: string,
  ): void => {
    if (epoch !== state.connectionEpoch || stopped) {
      return;
    }
    // Advance epoch immediately so duplicate error/end events for this client are no-ops.
    state.connectionEpoch += 1;
    const staleClient = state.client;
    state.client = null;
    state.connected = false;
    state.keepaliveInFlight = false;
    if (state.keepaliveTimer !== undefined) {
      clearInterval(state.keepaliveTimer);
      state.keepaliveTimer = undefined;
    }
    void endClientQuietly(staleClient, Math.min(1_000, config.keepaliveTimeoutMs));
    if (state.connecting) {
      state.pendingReconnectReason = state.pendingReconnectReason ?? reasonCode;
      state.pendingReconnectPgCode = state.pendingReconnectPgCode ?? pgCode;
      return;
    }
    scheduleReconnect(state, reasonCode, pgCode);
  };

  const startKeepalive = (state: SideManagerState, epoch: number): void => {
    if (state.keepaliveTimer !== undefined) {
      clearInterval(state.keepaliveTimer);
    }
    state.keepaliveTimer = setInterval(() => {
      if (
        stopped ||
        !state.connected ||
        state.connectionEpoch !== epoch ||
        state.keepaliveInFlight ||
        state.client === null
      ) {
        return;
      }
      state.keepaliveInFlight = true;
      const client = state.client;
      withTimeout(client.query("SELECT 1"), config.keepaliveTimeoutMs, "PG_KEEPALIVE")
        .then(() => {
          if (state.connectionEpoch === epoch) {
            state.keepaliveInFlight = false;
          }
        })
        .catch((err: unknown) => {
          if (state.connectionEpoch === epoch) {
            state.keepaliveInFlight = false;
            handleDisconnect(state, epoch, "KEEPALIVE_FAILED", extractSafePgCode(err));
          }
        });
    }, config.keepaliveIntervalMs);
    state.keepaliveTimer.unref();
  };

  const connectSide = async (state: SideManagerState): Promise<boolean> => {
    if (stopped || state.connecting || state.connected) {
      return state.connected;
    }
    state.connecting = true;
    state.pendingReconnectReason = null;
    state.pendingReconnectPgCode = undefined;
    const epoch = state.connectionEpoch + 1;
    state.connectionEpoch = epoch;

    const client = clientFactory(
      toPgClientConfig(state.dbConfig, Math.min(10_000, config.keepaliveTimeoutMs)),
    );
    state.client = client;

    // Attach listeners strictly BEFORE connect().
    client.on("notification", (msg) => {
      if (state.connectionEpoch !== epoch || stopped) {
        return;
      }
      handleNotification(state.side, msg);
    });
    client.on("error", (err) => {
      handleDisconnect(state, epoch, "PG_CLIENT_ERROR", extractSafePgCode(err));
    });
    client.on("end", () => {
      handleDisconnect(state, epoch, "PG_CLIENT_END");
    });

    try {
      await withTimeout(
        client.connect(),
        Math.min(10_000, config.keepaliveTimeoutMs + 2_000),
        "PG_CONNECT",
      );
      if (stopped || state.connectionEpoch !== epoch) {
        if (!stopped && state.pendingReconnectReason === null) {
          state.pendingReconnectReason = "PG_CONNECT_ABORTED";
        }
        if (state.client === client) {
          state.client = null;
          state.connected = false;
        }
        await endClientQuietly(client, 1_000);
        return false;
      }

      for (const channel of config.channels) {
        const quoted = quoteChannelIdentifier(channel, allowedChannels);
        await withTimeout(client.query(`LISTEN ${quoted}`), config.keepaliveTimeoutMs, "PG_LISTEN");
      }

      if (stopped || state.connectionEpoch !== epoch) {
        if (!stopped && state.pendingReconnectReason === null) {
          state.pendingReconnectReason = "PG_CONNECT_ABORTED";
        }
        if (state.client === client) {
          state.client = null;
          state.connected = false;
        }
        await endClientQuietly(client, 1_000);
        return false;
      }

      state.connected = true;
      state.reconnectAttempt = 0;
      if (reconnectCount >= 1) {
        markSideOutageRecovered(state.side);
      }
      startKeepalive(state, epoch);

      logger.emit({
        level: "info",
        event: "pg_listening",
        migrationId: config.migrationId,
        side: state.side,
        channelCount: config.channels.length,
      });
      return true;
    } catch (err) {
      const pgCode = extractSafePgCode(err);
      if (state.connectionEpoch === epoch) {
        state.connectionEpoch += 1;
        state.client = null;
        state.connected = false;
      }
      await endClientQuietly(client, 1_000);
      if (!stopped && state.client === null) {
        state.pendingReconnectReason = state.pendingReconnectReason ?? "PG_CONNECT_FAILED";
        state.pendingReconnectPgCode = state.pendingReconnectPgCode ?? pgCode;
      }
      return false;
    } finally {
      state.connecting = false;
      if (
        !stopped &&
        state.client === null &&
        (state.pendingReconnectReason !== null || state.connectionEpoch !== epoch)
      ) {
        const reason = state.pendingReconnectReason ?? "PG_CONNECT_ABORTED";
        const pgCode = state.pendingReconnectPgCode;
        state.pendingReconnectReason = null;
        state.pendingReconnectPgCode = undefined;
        scheduleReconnect(state, reason, pgCode);
      }
    }
  };

  const getMetrics = (): CollectorMetrics => {
    const baselineState = sides[0];
    const candidateState = sides[1];
    return {
      received,
      droppedUnlistedChannel,
      droppedInvalidPayload,
      runtimeSideSpoofRejected,
      droppedQueueFull,
      reconnectCount,
      suppressedReconnectGraceDrift,
      correlatorFlushed,
      baselineConnected: baselineState?.connected ?? false,
      candidateConnected: candidateState?.connected ?? false,
      correlator: correlator.snapshot(),
      sink: sink.snapshot(),
    };
  };

  const start = async (): Promise<void> => {
    if (started) {
      return;
    }
    started = true;
    stopped = false;

    const sweepIntervalMs = Math.max(100, Math.min(Math.floor(config.correlatorTtlMs / 2), 5_000));
    sweepTimer = setInterval(() => {
      if (stopped) {
        return;
      }
      emitCorrelated(correlator.flushExpired());
    }, sweepIntervalMs);
    sweepTimer.unref();

    const results = await Promise.all(sides.map((state) => connectSide(state)));
    const baselineConnected = results[0] === true;

    logger.emit({
      level: baselineConnected ? "info" : "warn",
      event: "collector_started",
      migrationId: config.migrationId,
      reconnectCount,
    });
  };

  const flushNow = async (): Promise<void> => {
    emitCorrelated(correlator.flushExpired());
    await sink.flush();
  };

  const stop = async (): Promise<void> => {
    if (stopped) {
      return;
    }
    stopped = true;
    const deadlineMs = nowMs() + config.shutdownTimeoutMs;

    if (sweepTimer !== undefined) {
      clearInterval(sweepTimer);
      sweepTimer = undefined;
    }

    for (const state of sides) {
      clearSideTimers(state);
      state.connectionEpoch += 1;
      const client = state.client;
      state.client = null;
      state.connected = false;
      state.connecting = false;
      state.pendingReconnectReason = null;
      state.pendingReconnectPgCode = undefined;
      state.keepaliveInFlight = false;

      if (client !== null) {
        for (const channel of config.channels) {
          const budgetMs = deadlineMs - nowMs();
          if (budgetMs <= 0) {
            break;
          }
          const remainingMs = Math.min(500, budgetMs);
          try {
            const quoted = quoteChannelIdentifier(channel, allowedChannels);
            await withTimeout(client.query(`UNLISTEN ${quoted}`), remainingMs, "PG_UNLISTEN");
          } catch {
            // Best-effort UNLISTEN during shutdown.
          }
        }
        const endTimeoutMs = Math.max(50, Math.min(1_000, deadlineMs - nowMs()));
        await endClientQuietly(client, endTimeoutMs);
      }
    }

    // Flush all remaining unmatched correlator entries into the sink before draining.
    emitCorrelated(correlator.flushAll());

    const sinkRemainingMs = Math.max(50, deadlineMs - nowMs());
    await sink.close(sinkRemainingMs);

    const metrics = getMetrics();
    logger.emit({
      level: "info",
      event: "collector_stopped",
      migrationId: config.migrationId,
      received: metrics.received,
      droppedQueueFull: metrics.droppedQueueFull,
      droppedUnlistedChannel: metrics.droppedUnlistedChannel,
      droppedInvalidPayload: metrics.droppedInvalidPayload,
      runtimeSideSpoofRejected: metrics.runtimeSideSpoofRejected,
      reconnectCount: metrics.reconnectCount,
      suppressedReconnectGraceDrift: metrics.suppressedReconnectGraceDrift,
      correlatorFlushed: metrics.correlatorFlushed,
      sinkExportErrors: metrics.sink.exportErrors,
      sinkExportedBatches: metrics.sink.exportedBatches,
    });
  };

  return {
    start,
    stop,
    flushNow,
    getMetrics,
  };
}
