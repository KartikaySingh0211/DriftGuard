#!/usr/bin/env node
/**
 * Reproducible multi-thousand-request proxy overhead load benchmark for `@driftguard/proxy`.
 *
 * Runs three modes sequentially over loopback (`127.0.0.1:0`) with keep-alive HTTP agents:
 *   1. direct_baseline       - Client -> local HTTP baseline server directly
 *   2. proxied_baseline_only - Client -> `@driftguard/proxy` (`shadowPercent: 0`)
 *   3. proxied_shadow_100    - Client -> `@driftguard/proxy` (`shadowPercent: 100`,
 *                              healthy candidate + pre-egress redaction + HMAC batch sink)
 *
 * Writes a sanitized JSON report (no hostnames, usernames, absolute paths, or secrets)
 * to `docs/benchmarks/proxy-load-overhead.json` and prints a summary table to stdout.
 *
 * Usage:
 *   node packages/proxy/scripts/load-overhead-benchmark.mjs \
 *     [--requests <100..100000>] [--concurrency <1..200>] [--warmup <0..10000>] \
 *     [--candidate-delay-ms <0..50>] [--out <path>] [--no-write] [--json]
 */

import { randomBytes, timingSafeEqual } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import http from "node:http";
import os from "node:os";
import { dirname, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import { AUTH_HEADERS, computeHmacSignature } from "@driftguard/contracts";
import { createProxy } from "../dist/index.js";

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const DEFAULT_OUT_PATH = resolve(SCRIPT_DIR, "../../../docs/benchmarks/proxy-load-overhead.json");

const DEFAULT_REQUESTS = 3_000;
const MIN_REQUESTS = 100;
const MAX_REQUESTS = 100_000;

const DEFAULT_CONCURRENCY = 25;
const MIN_CONCURRENCY = 1;
const MAX_CONCURRENCY = 200;

const DEFAULT_WARMUP = 300;
const MIN_WARMUP = 0;
const MAX_WARMUP = 10_000;

const DEFAULT_CANDIDATE_DELAY_MS = 0;
const MIN_CANDIDATE_DELAY_MS = 0;
const MAX_CANDIDATE_DELAY_MS = 50;

const MAX_MOCK_INGEST_BYTES = 2 * 1024 * 1024;
const BENCHMARK_MIGRATION_ID = "00000000-0000-4000-8000-000000000001";
const BENCHMARK_INGEST_KEY_ID = "bench-load-key";

const SYNTHETIC_ORDER_PAYLOAD = JSON.stringify({
  id: "ord-10001",
  status: "confirmed",
  currency: "USD",
  totalCents: 4299,
  customerEmail: "bench@example.invalid",
  items: [
    { sku: "sku-alpha", qty: 2, unitPriceCents: 1500 },
    { sku: "sku-beta", qty: 1, unitPriceCents: 1299 },
  ],
  metadata: {
    region: "us-east-1",
    tier: "standard",
  },
});
const SYNTHETIC_ORDER_BYTES = Buffer.from(SYNTHETIC_ORDER_PAYLOAD, "utf8");

function round2(value) {
  return Math.round(value * 100) / 100;
}

function round3(value) {
  return Math.round(value * 1000) / 1000;
}

function bytesToMiB(bytes) {
  return round2(bytes / (1024 * 1024));
}

function parseBoundedInt(raw, flag, min, max) {
  if (raw === undefined || !/^[0-9]+$/.test(raw)) {
    throw new Error(`Invalid integer for ${flag}: expected ${min}..${max}`);
  }
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new Error(`${flag} must be an integer between ${min} and ${max}`);
  }
  return value;
}

function parseCliArgs(argv) {
  let requests = DEFAULT_REQUESTS;
  let concurrency = DEFAULT_CONCURRENCY;
  let warmup = DEFAULT_WARMUP;
  let candidateDelayMs = DEFAULT_CANDIDATE_DELAY_MS;
  let outPath = DEFAULT_OUT_PATH;
  let writeReport = true;
  let jsonOnly = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--requests") {
      requests = parseBoundedInt(argv[i + 1], "--requests", MIN_REQUESTS, MAX_REQUESTS);
      i += 1;
    } else if (arg === "--concurrency") {
      concurrency = parseBoundedInt(argv[i + 1], "--concurrency", MIN_CONCURRENCY, MAX_CONCURRENCY);
      i += 1;
    } else if (arg === "--warmup") {
      warmup = parseBoundedInt(argv[i + 1], "--warmup", MIN_WARMUP, MAX_WARMUP);
      i += 1;
    } else if (arg === "--candidate-delay-ms") {
      candidateDelayMs = parseBoundedInt(
        argv[i + 1],
        "--candidate-delay-ms",
        MIN_CANDIDATE_DELAY_MS,
        MAX_CANDIDATE_DELAY_MS,
      );
      i += 1;
    } else if (arg === "--out") {
      const next = argv[i + 1];
      if (!next) {
        throw new Error("Missing value for --out");
      }
      outPath = resolve(next);
      i += 1;
    } else if (arg === "--no-write") {
      writeReport = false;
    } else if (arg === "--json") {
      jsonOnly = true;
    } else if (arg === "--help" || arg === "-h") {
      process.stdout.write(
        "Usage: node packages/proxy/scripts/load-overhead-benchmark.mjs " +
          "[--requests <100..100000>] [--concurrency <1..200>] [--warmup <0..10000>] " +
          "[--candidate-delay-ms <0..50>] [--out <path>] [--no-write] [--json]\n",
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  return { requests, concurrency, warmup, candidateDelayMs, outPath, writeReport, jsonOnly };
}

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return round2(sorted[idx]);
}

function delay(ms) {
  return new Promise((resolvePromise) => {
    const t = setTimeout(resolvePromise, ms);
    t.unref();
  });
}

function listen(server) {
  return new Promise((resolvePromise, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      const addr = server.address();
      resolvePromise(addr.port);
    });
  });
}

function closeServer(server, sockets) {
  return new Promise((resolvePromise) => {
    for (const socket of sockets) {
      socket.destroy();
    }
    sockets.clear();
    if (!server.listening) {
      resolvePromise();
      return;
    }
    server.close(() => resolvePromise());
    if (typeof server.closeIdleConnections === "function") {
      server.closeIdleConnections();
    }
  });
}

function trackSockets(server) {
  const sockets = new Set();
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });
  return sockets;
}

function createOrderServer(activeTimers, delayMs = 0) {
  const server = http.createServer((_req, res) => {
    const writeResponse = () => {
      if (res.destroyed || res.writableEnded) return;
      res.writeHead(200, {
        "content-type": "application/json",
        "content-length": String(SYNTHETIC_ORDER_BYTES.byteLength),
      });
      res.end(SYNTHETIC_ORDER_BYTES);
    };

    if (delayMs <= 0) {
      writeResponse();
      return;
    }

    const timer = setTimeout(() => {
      activeTimers.delete(timer);
      writeResponse();
    }, delayMs);
    timer.unref();
    activeTimers.add(timer);
    res.on("close", () => {
      clearTimeout(timer);
      activeTimers.delete(timer);
    });
  });

  return { server, sockets: trackSockets(server) };
}

function safeCompareSignature(expectedHex, providedHex) {
  if (typeof providedHex !== "string") return false;
  const expectedBuf = Buffer.from(expectedHex, "utf8");
  const providedBuf = Buffer.from(providedHex, "utf8");
  if (expectedBuf.byteLength !== providedBuf.byteLength) return false;
  return timingSafeEqual(expectedBuf, providedBuf);
}

function createMockIngestServer(expectedKeyId, hmacSecret) {
  const stats = {
    batchesReceived: 0,
    tracesReceived: 0,
    bytesReceived: 0,
    totalRedactedFields: 0,
    invalidHmacBatches: 0,
    invalidPayloadBatches: 0,
    unredactedTraces: 0,
  };

  const server = http.createServer((req, res) => {
    if (req.method !== "POST" || req.url !== "/v1/ingest/correlation") {
      res.writeHead(404, { "content-type": "application/json", "content-length": "21" });
      res.end('{"error":"not_found"}');
      return;
    }

    const chunks = [];
    let totalBytes = 0;
    let oversized = false;

    req.on("data", (chunk) => {
      if (oversized) return;
      totalBytes += chunk.byteLength;
      if (totalBytes > MAX_MOCK_INGEST_BYTES) {
        oversized = true;
        chunks.length = 0;
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", () => {
      if (oversized) {
        stats.invalidPayloadBatches += 1;
        res.writeHead(413, { "content-type": "application/json", "content-length": "21" });
        res.end('{"error":"too_large"}');
        return;
      }

      const bodyBuf = Buffer.concat(chunks);
      const keyId = req.headers[AUTH_HEADERS.KEY_ID];
      const timestamp = req.headers[AUTH_HEADERS.TIMESTAMP];
      const signature = req.headers[AUTH_HEADERS.SIGNATURE];

      if (
        typeof keyId !== "string" ||
        keyId !== expectedKeyId ||
        typeof timestamp !== "string" ||
        typeof signature !== "string"
      ) {
        stats.invalidHmacBatches += 1;
        res.writeHead(401, { "content-type": "application/json", "content-length": "24" });
        res.end('{"error":"unauthorized"}');
        return;
      }

      const expectedSig = computeHmacSignature(hmacSecret, timestamp, keyId, bodyBuf);
      if (!safeCompareSignature(expectedSig, signature)) {
        stats.invalidHmacBatches += 1;
        res.writeHead(401, { "content-type": "application/json", "content-length": "24" });
        res.end('{"error":"unauthorized"}');
        return;
      }

      let parsed;
      try {
        parsed = JSON.parse(bodyBuf.toString("utf8"));
      } catch {
        stats.invalidPayloadBatches += 1;
        res.writeHead(400, { "content-type": "application/json", "content-length": "24" });
        res.end('{"error":"invalid_json"}');
        return;
      }

      const traces = Array.isArray(parsed?.traces) ? parsed.traces : null;
      if (!traces) {
        stats.invalidPayloadBatches += 1;
        res.writeHead(400, { "content-type": "application/json", "content-length": "27" });
        res.end('{"error":"invalid_payload"}');
        return;
      }

      stats.batchesReceived += 1;
      stats.tracesReceived += traces.length;
      stats.bytesReceived += bodyBuf.byteLength;
      for (const trace of traces) {
        if (trace?.redactionApplied !== true) {
          stats.unredactedTraces += 1;
        }
        if (typeof trace?.redactedFieldCount === "number" && trace.redactedFieldCount > 0) {
          stats.totalRedactedFields += trace.redactedFieldCount;
        }
      }

      res.writeHead(202, {
        "content-type": "application/json",
        "content-length": "17",
      });
      res.end('{"accepted":true}');
    });

    req.on("error", () => {
      if (!res.destroyed && !res.writableEnded) {
        res.destroy();
      }
    });
  });

  return { server, sockets: trackSockets(server), stats };
}

function sendGet(agent, port, path, authHeaderValue, requestId) {
  return new Promise((resolvePromise) => {
    const start = performance.now();
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port,
        method: "GET",
        path,
        agent,
        timeout: 5_000,
        headers: {
          accept: "application/json",
          authorization: authHeaderValue,
          "x-request-id": requestId,
        },
      },
      (res) => {
        res.resume();
        res.on("end", () => {
          resolvePromise({
            ok: res.statusCode === 200,
            latencyMs: performance.now() - start,
          });
        });
        res.on("error", () => {
          resolvePromise({ ok: false, latencyMs: performance.now() - start });
        });
      },
    );
    req.on("timeout", () => {
      req.destroy();
      resolvePromise({ ok: false, latencyMs: performance.now() - start });
    });
    req.on("error", () => {
      resolvePromise({ ok: false, latencyMs: performance.now() - start });
    });
    req.end();
  });
}

async function runLoad(agent, port, totalRequests, concurrency, authHeaderValue, label) {
  const latencies = new Array(totalRequests);
  let errors = 0;
  let nextIndex = 0;
  const wallStart = performance.now();

  async function worker() {
    while (true) {
      const idx = nextIndex;
      nextIndex += 1;
      if (idx >= totalRequests) return;
      const result = await sendGet(
        agent,
        port,
        `/v1/orders/${idx}?view=summary`,
        authHeaderValue,
        `bench-${label}-${idx}`,
      );
      latencies[idx] = result.latencyMs;
      if (!result.ok) {
        errors += 1;
      }
    }
  }

  const workerCount = Math.min(concurrency, Math.max(1, totalRequests));
  const workers = [];
  for (let i = 0; i < workerCount; i += 1) {
    workers.push(worker());
  }
  await Promise.all(workers);

  const durationMs = performance.now() - wallStart;
  latencies.sort((a, b) => a - b);
  return { latencies, errors, durationMs };
}

async function waitForProxyIdle(proxy, maxWaitMs = 4_000) {
  const deadline = performance.now() + maxWaitMs;
  while (performance.now() < deadline) {
    const snap = proxy.getMetrics();
    if (
      snap.shadow.inFlight === 0 &&
      snap.shadow.currentDepth === 0 &&
      snap.sink.currentDepth === 0
    ) {
      return true;
    }
    await delay(25);
  }
  return false;
}

function deltaShadow(before, after) {
  return {
    enqueued: after.enqueued - before.enqueued,
    started: after.started - before.started,
    completed: after.completed - before.completed,
    timedOut: after.timedOut - before.timedOut,
    failed: after.failed - before.failed,
    droppedNewest: after.droppedNewest - before.droppedNewest,
    droppedOldest: after.droppedOldest - before.droppedOldest,
    droppedStale: after.droppedStale - before.droppedStale,
    droppedConcurrency: after.droppedConcurrency - before.droppedConcurrency,
    skippedOversized: after.skippedOversized - before.skippedOversized,
  };
}

function deltaSink(before, after) {
  return {
    enqueued: after.enqueued - before.enqueued,
    flushed: after.flushed - before.flushed,
    dropped: after.dropped - before.dropped,
    exportErrors: after.exportErrors - before.exportErrors,
  };
}

function deltaIngest(before, after) {
  return {
    batchesReceived: after.batchesReceived - before.batchesReceived,
    tracesReceived: after.tracesReceived - before.tracesReceived,
    bytesReceived: after.bytesReceived - before.bytesReceived,
    totalRedactedFields: after.totalRedactedFields - before.totalRedactedFields,
    invalidHmacBatches: after.invalidHmacBatches - before.invalidHmacBatches,
    invalidPayloadBatches: after.invalidPayloadBatches - before.invalidPayloadBatches,
    unredactedTraces: after.unredactedTraces - before.unredactedTraces,
  };
}

function buildModeResult(mode, requests, concurrency, load, rssStartBytes, rssEndBytes) {
  const durationMs = round2(load.durationMs);
  const rps = load.durationMs > 0 ? round2((requests / load.durationMs) * 1000) : 0;
  return {
    mode,
    requests,
    concurrency,
    errors: load.errors,
    durationMs,
    rps,
    minMs: load.latencies.length > 0 ? round2(load.latencies[0]) : 0,
    p50Ms: percentile(load.latencies, 50),
    p95Ms: percentile(load.latencies, 95),
    p99Ms: percentile(load.latencies, 99),
    maxMs: percentile(load.latencies, 100),
    rssStartMiB: bytesToMiB(rssStartBytes),
    rssEndMiB: bytesToMiB(rssEndBytes),
    rssDeltaMiB: bytesToMiB(rssEndBytes - rssStartBytes),
  };
}

function computeOverhead(target, baseline) {
  return {
    p50DeltaMs: round2(target.p50Ms - baseline.p50Ms),
    p95DeltaMs: round2(target.p95Ms - baseline.p95Ms),
    p99DeltaMs: round2(target.p99Ms - baseline.p99Ms),
    p99DeltaPct:
      baseline.p99Ms > 0 ? round2(((target.p99Ms - baseline.p99Ms) / baseline.p99Ms) * 100) : null,
    throughputRatio: baseline.rps > 0 ? round3(target.rps / baseline.rps) : null,
  };
}

function formatSummaryTable(modes, overhead) {
  const lines = [
    "| Mode | Reqs | Conc | Err | RPS | min (ms) | p50 (ms) | p95 (ms) | p99 (ms) | max (ms) | RSS delta (MiB) |",
    "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
  ];
  for (const m of modes) {
    const rssDeltaStr = `${m.rssDeltaMiB >= 0 ? "+" : ""}${m.rssDeltaMiB}`;
    lines.push(
      `| ${m.mode} | ${m.requests} | ${m.concurrency} | ${m.errors} | ${m.rps} | ${m.minMs} | ${m.p50Ms} | ${m.p95Ms} | ${m.p99Ms} | ${m.maxMs} | ${rssDeltaStr} |`,
    );
  }
  lines.push("");
  lines.push("Overhead vs direct_baseline:");
  lines.push(
    `  proxied_baseline_only: p50=${overhead.proxiedBaselineOnlyVsDirect.p50DeltaMs >= 0 ? "+" : ""}${overhead.proxiedBaselineOnlyVsDirect.p50DeltaMs}ms, ` +
      `p95=${overhead.proxiedBaselineOnlyVsDirect.p95DeltaMs >= 0 ? "+" : ""}${overhead.proxiedBaselineOnlyVsDirect.p95DeltaMs}ms, ` +
      `p99=${overhead.proxiedBaselineOnlyVsDirect.p99DeltaMs >= 0 ? "+" : ""}${overhead.proxiedBaselineOnlyVsDirect.p99DeltaMs}ms ` +
      `(${overhead.proxiedBaselineOnlyVsDirect.p99DeltaPct ?? "n/a"}%), ` +
      `throughputRatio=${overhead.proxiedBaselineOnlyVsDirect.throughputRatio ?? "n/a"}x`,
  );
  lines.push(
    `  proxied_shadow_100:    p50=${overhead.proxiedShadow100VsDirect.p50DeltaMs >= 0 ? "+" : ""}${overhead.proxiedShadow100VsDirect.p50DeltaMs}ms, ` +
      `p95=${overhead.proxiedShadow100VsDirect.p95DeltaMs >= 0 ? "+" : ""}${overhead.proxiedShadow100VsDirect.p95DeltaMs}ms, ` +
      `p99=${overhead.proxiedShadow100VsDirect.p99DeltaMs >= 0 ? "+" : ""}${overhead.proxiedShadow100VsDirect.p99DeltaMs}ms ` +
      `(${overhead.proxiedShadow100VsDirect.p99DeltaPct ?? "n/a"}%), ` +
      `throughputRatio=${overhead.proxiedShadow100VsDirect.throughputRatio ?? "n/a"}x`,
  );
  const shadowMode = modes.find((m) => m.mode === "proxied_shadow_100");
  if (shadowMode?.sink && shadowMode?.ingest) {
    lines.push(
      `  shadow_pipeline:       shadowCompleted=${shadowMode.shadow.completed}, ` +
        `sinkEnqueued=${shadowMode.sink.enqueued}, sinkFlushed=${shadowMode.sink.flushed}, ` +
        `sinkDropped=${shadowMode.sink.dropped}, exportErrors=${shadowMode.sink.exportErrors}, ` +
        `ingestBatches=${shadowMode.ingest.batchesReceived}, ingestTraces=${shadowMode.ingest.tracesReceived}, ` +
        `redactedFields=${shadowMode.ingest.totalRedactedFields}, invalidHmac=${shadowMode.ingest.invalidHmacBatches}`,
    );
  }
  return lines.join("\n");
}

async function main() {
  const opts = parseCliArgs(process.argv.slice(2));
  const activeTimers = new Set();
  const ephemeralIngestSecret = randomBytes(32).toString("hex");
  const ephemeralAuthHeader = `Bearer ${randomBytes(16).toString("hex")}`;

  const baseline = createOrderServer(activeTimers, 0);
  const candidate = createOrderServer(activeTimers, opts.candidateDelayMs);
  const ingest = createMockIngestServer(BENCHMARK_INGEST_KEY_ID, ephemeralIngestSecret);

  const clientAgent = new http.Agent({
    keepAlive: true,
    maxSockets: opts.concurrency * 2,
    maxFreeSockets: opts.concurrency,
  });

  let baselineOnlyProxy = null;
  let shadowProxy = null;

  const modes = [];
  const startedAt = new Date().toISOString();

  try {
    const [baselinePort, candidatePort, ingestPort] = await Promise.all([
      listen(baseline.server),
      listen(candidate.server),
      listen(ingest.server),
    ]);

    // 1. direct_baseline
    if (opts.warmup > 0) {
      await runLoad(
        clientAgent,
        baselinePort,
        opts.warmup,
        opts.concurrency,
        ephemeralAuthHeader,
        "direct-warmup",
      );
    }
    const directRssStart = process.memoryUsage().rss;
    const directLoad = await runLoad(
      clientAgent,
      baselinePort,
      opts.requests,
      opts.concurrency,
      ephemeralAuthHeader,
      "direct",
    );
    const directRssEnd = process.memoryUsage().rss;
    const directResult = buildModeResult(
      "direct_baseline",
      opts.requests,
      opts.concurrency,
      directLoad,
      directRssStart,
      directRssEnd,
    );
    modes.push(directResult);

    // 2. proxied_baseline_only (shadowPercent: 0)
    baselineOnlyProxy = createProxy({
      baselineUrl: `http://127.0.0.1:${baselinePort}`,
      candidateUrl: `http://127.0.0.1:${candidatePort}`,
      listenHost: "127.0.0.1",
      listenPort: 0,
      adminHost: "127.0.0.1",
      adminPort: 0,
      shadowPercent: 0,
      onLog: () => {},
    });
    const baselineOnlyStarted = await baselineOnlyProxy.start();

    if (opts.warmup > 0) {
      await runLoad(
        clientAgent,
        baselineOnlyStarted.proxyPort,
        opts.warmup,
        opts.concurrency,
        ephemeralAuthHeader,
        "proxy-base-warmup",
      );
    }
    const proxyBaseBefore = baselineOnlyProxy.getMetrics();
    const proxyBaseRssStart = process.memoryUsage().rss;
    const proxyBaseLoad = await runLoad(
      clientAgent,
      baselineOnlyStarted.proxyPort,
      opts.requests,
      opts.concurrency,
      ephemeralAuthHeader,
      "proxy-base",
    );
    const proxyBaseRssEnd = process.memoryUsage().rss;
    const proxyBaseAfter = baselineOnlyProxy.getMetrics();
    const proxyBaseResult = {
      ...buildModeResult(
        "proxied_baseline_only",
        opts.requests,
        opts.concurrency,
        proxyBaseLoad,
        proxyBaseRssStart,
        proxyBaseRssEnd,
      ),
      shadow: deltaShadow(proxyBaseBefore.shadow, proxyBaseAfter.shadow),
      sink: deltaSink(proxyBaseBefore.sink, proxyBaseAfter.sink),
    };
    modes.push(proxyBaseResult);

    await baselineOnlyProxy.close();
    baselineOnlyProxy = null;

    // 3. proxied_shadow_100 (shadowPercent: 100 + redaction + HMAC-signed batch flush)
    shadowProxy = createProxy({
      baselineUrl: `http://127.0.0.1:${baselinePort}`,
      candidateUrl: `http://127.0.0.1:${candidatePort}`,
      listenHost: "127.0.0.1",
      listenPort: 0,
      adminHost: "127.0.0.1",
      adminPort: 0,
      shadowPercent: 100,
      migrationId: BENCHMARK_MIGRATION_ID,
      ingestUrl: `http://127.0.0.1:${ingestPort}`,
      ingestKeyId: BENCHMARK_INGEST_KEY_ID,
      ingestHmacSecret: ephemeralIngestSecret,
      onLog: () => {},
    });
    const shadowStarted = await shadowProxy.start();

    if (opts.warmup > 0) {
      await runLoad(
        clientAgent,
        shadowStarted.proxyPort,
        opts.warmup,
        opts.concurrency,
        ephemeralAuthHeader,
        "proxy-shadow-warmup",
      );
      await waitForProxyIdle(shadowProxy, 4_000);
    }

    const shadowBefore = shadowProxy.getMetrics();
    const ingestBefore = { ...ingest.stats };
    const shadowRssStart = process.memoryUsage().rss;
    const shadowLoad = await runLoad(
      clientAgent,
      shadowStarted.proxyPort,
      opts.requests,
      opts.concurrency,
      ephemeralAuthHeader,
      "proxy-shadow",
    );
    const shadowRssEnd = process.memoryUsage().rss;

    // Allow in-flight shadow work and periodic sink flush timer to settle before final counters.
    const drainedCleanly = await waitForProxyIdle(shadowProxy, 4_000);
    const shadowAfter = shadowProxy.getMetrics();
    const ingestAfter = { ...ingest.stats };
    const shadowPolicy = shadowProxy.getPolicy();

    const shadowResult = {
      ...buildModeResult(
        "proxied_shadow_100",
        opts.requests,
        opts.concurrency,
        shadowLoad,
        shadowRssStart,
        shadowRssEnd,
      ),
      drainedCleanly,
      shadow: deltaShadow(shadowBefore.shadow, shadowAfter.shadow),
      sink: deltaSink(shadowBefore.sink, shadowAfter.sink),
      ingest: deltaIngest(ingestBefore, ingestAfter),
    };
    modes.push(shadowResult);

    const finishedAt = new Date().toISOString();

    const overhead = {
      proxiedBaselineOnlyVsDirect: computeOverhead(proxyBaseResult, directResult),
      proxiedShadow100VsDirect: computeOverhead(shadowResult, directResult),
    };

    const failures = [];
    for (const modeResult of modes) {
      if (modeResult.errors > 0) {
        failures.push(`${modeResult.mode}: errors=${modeResult.errors}`);
      }
    }
    if (shadowResult.ingest.invalidHmacBatches > 0) {
      failures.push(
        `proxied_shadow_100: invalidHmacBatches=${shadowResult.ingest.invalidHmacBatches}`,
      );
    }
    if (shadowResult.ingest.invalidPayloadBatches > 0) {
      failures.push(
        `proxied_shadow_100: invalidPayloadBatches=${shadowResult.ingest.invalidPayloadBatches}`,
      );
    }
    if (shadowResult.ingest.unredactedTraces > 0) {
      failures.push(`proxied_shadow_100: unredactedTraces=${shadowResult.ingest.unredactedTraces}`);
    }

    const report = {
      schemaVersion: "1.0.0",
      benchmark: "proxy-load-overhead",
      scope: "single_process_loopback",
      startedAt,
      finishedAt,
      environment: {
        nodeVersion: process.version,
        platform: process.platform,
        arch: process.arch,
        cpuCount: os.cpus().length,
      },
      config: {
        requestsPerMode: opts.requests,
        warmupPerMode: opts.warmup,
        concurrency: opts.concurrency,
        candidateDelayMs: opts.candidateDelayMs,
        responsePayloadBytes: SYNTHETIC_ORDER_BYTES.byteLength,
        dropPolicy: shadowPolicy.dropPolicy,
        candidateTimeoutMs: shadowPolicy.candidateTimeoutMs,
        maxShadowQueueSize: shadowPolicy.maxShadowQueueSize,
        maxShadowQueueBytes: shadowPolicy.maxShadowQueueBytes,
        maxInFlightShadow: shadowPolicy.maxInFlightShadow,
        maxQueueWaitMs: shadowPolicy.maxQueueWaitMs,
      },
      measurementNotes: {
        latencyPercentileMethod: "nearest_rank",
        rssScope:
          "Shared single Node.js process RSS (includes client agent, baseline, candidate, mock ingest, and active proxy instance).",
        drainTiming:
          "durationMs, rps, and rssEndMiB are captured immediately when client requests complete; shadow, sink, and ingest counters are snapshotted after waiting up to 4000ms for queued shadow/sink drain.",
      },
      passed: failures.length === 0,
      failures,
      modes,
      overhead,
    };

    if (opts.writeReport) {
      mkdirSync(dirname(opts.outPath), { recursive: true });
      writeFileSync(opts.outPath, `${JSON.stringify(report, null, 2)}\n`, "utf8");
    }

    if (opts.jsonOnly) {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      process.stdout.write(`${formatSummaryTable(modes, overhead)}\n\n`);
      process.stdout.write(
        `Environment: node=${report.environment.nodeVersion} platform=${report.environment.platform} arch=${report.environment.arch} cpus=${report.environment.cpuCount}\n`,
      );
      process.stdout.write(`Status: ${report.passed ? "PASS" : "FAIL"}\n`);
    }

    if (failures.length > 0) {
      process.stderr.write(`Benchmark failures: ${failures.join("; ")}\n`);
      process.exitCode = 1;
    }
  } finally {
    clientAgent.destroy();
    if (baselineOnlyProxy !== null) {
      await baselineOnlyProxy.close();
    }
    if (shadowProxy !== null) {
      await shadowProxy.close();
    }
    for (const timer of activeTimers) {
      clearTimeout(timer);
    }
    activeTimers.clear();
    await Promise.all([
      closeServer(baseline.server, baseline.sockets),
      closeServer(candidate.server, candidate.sockets),
      closeServer(ingest.server, ingest.sockets),
    ]);
  }
}

main().catch((err) => {
  process.stderr.write(`Benchmark error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exitCode = 1;
});
