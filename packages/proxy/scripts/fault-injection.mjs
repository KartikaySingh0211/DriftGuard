#!/usr/bin/env node
/**
 * Reproducible load & fault-injection isolation benchmark for `@driftguard/proxy`.
 *
 * Scenarios:
 *   1. healthy         - Fast ~2ms 200 JSON candidate response
 *   2. hang            - 10s candidate stall (must trip candidateTimeoutMs)
 *   3. slow_drip       - 1 byte every 100ms (must trip candidateTimeoutMs)
 *   4. http_500_spike  - Immediate 500 JSON error response
 *   5. reset_socket    - Immediate TCP socket.destroy()
 *   6. oversized_body  - 5 MiB candidate response (must cap & abort cleanly)
 *
 * Usage:
 *   node packages/proxy/scripts/fault-injection.mjs [--json] [--out <path>]
 */

import { writeFileSync } from "node:fs";
import http from "node:http";
import { performance } from "node:perf_hooks";
import { createProxy } from "../dist/index.js";

const REQUESTS_PER_SCENARIO = 200;
const CONCURRENCY = 20;
const WARMUP_REQUESTS = 20;
const CANDIDATE_TIMEOUT_MS = 120;
const MAX_SHADOW_QUEUE_SIZE = 64;
const MAX_IN_FLIGHT_SHADOW = 16;
const OVERSIZED_BYTES = 5 * 1024 * 1024;
const OVERSIZED_CHUNK = Buffer.alloc(64 * 1024, 0x61); // 64 KiB of 'a'

const SCENARIOS = [
  "healthy",
  "hang",
  "slow_drip",
  "http_500_spike",
  "reset_socket",
  "oversized_body",
];

function parseCliArgs(argv) {
  let jsonOnly = false;
  let outPath = null;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--json") {
      jsonOnly = true;
    } else if (arg === "--out") {
      const next = argv[i + 1];
      if (!next) {
        throw new Error("Missing value for --out");
      }
      outPath = next;
      i += 1;
    } else if (arg === "--help" || arg === "-h") {
      process.stdout.write(
        "Usage: node scripts/fault-injection.mjs [--json] [--out <path>]\n",
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return { jsonOnly, outPath };
}

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(
    sorted.length - 1,
    Math.max(0, Math.ceil((p / 100) * sorted.length) - 1),
  );
  return Math.round(sorted[idx] * 100) / 100;
}

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      const addr = server.address();
      resolve(addr.port);
    });
  });
}

function closeServer(server, sockets) {
  return new Promise((resolve) => {
    for (const s of sockets) {
      s.destroy();
    }
    sockets.clear();
    if (!server.listening) {
      resolve();
      return;
    }
    server.close(() => resolve());
    if (typeof server.closeIdleConnections === "function") {
      server.closeIdleConnections();
    }
  });
}

function sendProxyGet(agent, port, path) {
  return new Promise((resolve) => {
    const start = performance.now();
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port,
        method: "GET",
        path,
        agent,
        timeout: 5000,
      },
      (res) => {
        res.resume();
        res.on("end", () => {
          resolve({
            ok: res.statusCode === 200,
            status: res.statusCode ?? 0,
            latencyMs: performance.now() - start,
          });
        });
        res.on("error", () => {
          resolve({ ok: false, status: 0, latencyMs: performance.now() - start });
        });
      },
    );
    req.on("timeout", () => {
      req.destroy();
      resolve({ ok: false, status: 0, latencyMs: performance.now() - start });
    });
    req.on("error", () => {
      resolve({ ok: false, status: 0, latencyMs: performance.now() - start });
    });
    req.end();
  });
}

async function runLoad(agent, proxyPort, totalRequests, concurrency) {
  const latencies = [];
  let errors = 0;
  let nextIndex = 0;

  async function worker() {
    while (true) {
      const idx = nextIndex;
      nextIndex += 1;
      if (idx >= totalRequests) return;
      const result = await sendProxyGet(agent, proxyPort, `/v1/orders/${idx}`);
      latencies.push(result.latencyMs);
      if (!result.ok) {
        errors += 1;
      }
    }
  }

  const workers = [];
  for (let i = 0; i < concurrency; i += 1) {
    workers.push(worker());
  }
  await Promise.all(workers);
  latencies.sort((a, b) => a - b);
  return { latencies, errors };
}

function deltaShadow(before, after) {
  return {
    started: after.started - before.started,
    completed: after.completed - before.completed,
    timedOut: after.timedOut - before.timedOut,
    failed: after.failed - before.failed,
    dropped:
      after.droppedNewest -
      before.droppedNewest +
      (after.droppedOldest - before.droppedOldest) +
      (after.droppedStale - before.droppedStale) +
      (after.droppedConcurrency - before.droppedConcurrency),
    skippedOversized: after.skippedOversized - before.skippedOversized,
  };
}

function delay(ms) {
  return new Promise((resolve) => {
    const t = setTimeout(resolve, ms);
    t.unref();
  });
}

async function waitForShadowIdle(proxy, maxWaitMs = 2000) {
  const deadline = performance.now() + maxWaitMs;
  while (performance.now() < deadline) {
    const snap = proxy.getMetrics().shadow;
    if (snap.inFlight === 0 && snap.currentDepth === 0) {
      return;
    }
    await delay(25);
  }
}

function formatMarkdownTable(results, rssStartMb, rssEndMb, rssDeltaMb) {
  const lines = [
    "| Scenario | Reqs | Concurrency | Base Err | Base p50 (ms) | Base p95 (ms) | Base p99 (ms) | Base Max (ms) | Shadow Started | Completed | TimedOut | Failed | Dropped | Skipped Oversized |",
    "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
  ];
  for (const r of results) {
    lines.push(
      `| ${r.scenario} | ${r.requests} | ${r.concurrency} | ${r.baselineErrors} | ${r.baselineP50Ms} | ${r.baselineP95Ms} | ${r.baselineP99Ms} | ${r.baselineMaxMs} | ${r.shadow.started} | ${r.shadow.completed} | ${r.shadow.timedOut} | ${r.shadow.failed} | ${r.shadow.dropped} | ${r.shadow.skippedOversized} |`,
    );
  }
  lines.push("");
  lines.push(
    `RSS: start=${rssStartMb} MiB, end=${rssEndMb} MiB, delta=${rssDeltaMb >= 0 ? "+" : ""}${rssDeltaMb} MiB`,
  );
  return lines.join("\n");
}

async function main() {
  const { jsonOnly, outPath } = parseCliArgs(process.argv.slice(2));
  const activeTimers = new Set();

  const baselineSockets = new Set();
  const baselineServer = http.createServer((_req, res) => {
    const timer = setTimeout(() => {
      activeTimers.delete(timer);
      if (res.destroyed || res.writableEnded) return;
      const body = '{"ok":true,"source":"baseline","totalCents":4200}';
      res.writeHead(200, {
        "content-type": "application/json",
        "content-length": String(Buffer.byteLength(body)),
      });
      res.end(body);
    }, 2);
    timer.unref();
    activeTimers.add(timer);
    res.on("close", () => {
      clearTimeout(timer);
      activeTimers.delete(timer);
    });
  });
  baselineServer.on("connection", (s) => {
    baselineSockets.add(s);
    s.on("close", () => baselineSockets.delete(s));
  });

  let currentMode = "healthy";
  const candidateSockets = new Set();
  const candidateServer = http.createServer((_req, res) => {
    if (currentMode === "healthy") {
      const timer = setTimeout(() => {
        activeTimers.delete(timer);
        if (res.destroyed || res.writableEnded) return;
        const body = '{"ok":true,"source":"candidate","totalCents":4200}';
        res.writeHead(200, {
          "content-type": "application/json",
          "content-length": String(Buffer.byteLength(body)),
        });
        res.end(body);
      }, 2);
      timer.unref();
      activeTimers.add(timer);
      res.on("close", () => {
        clearTimeout(timer);
        activeTimers.delete(timer);
      });
      return;
    }

    if (currentMode === "hang") {
      const timer = setTimeout(() => {
        activeTimers.delete(timer);
        if (!res.destroyed && !res.writableEnded) {
          res.writeHead(200, { "content-type": "application/json" });
          res.end('{"ok":true}');
        }
      }, 10_000);
      timer.unref();
      activeTimers.add(timer);
      res.on("close", () => {
        clearTimeout(timer);
        activeTimers.delete(timer);
      });
      return;
    }

    if (currentMode === "slow_drip") {
      res.writeHead(200, {
        "content-type": "application/json",
        "transfer-encoding": "chunked",
      });
      const interval = setInterval(() => {
        if (res.destroyed || res.writableEnded) {
          clearInterval(interval);
          activeTimers.delete(interval);
          return;
        }
        res.write("{");
      }, 100);
      interval.unref();
      activeTimers.add(interval);
      res.on("close", () => {
        clearInterval(interval);
        activeTimers.delete(interval);
      });
      return;
    }

    if (currentMode === "http_500_spike") {
      const body = '{"error":"candidate_boom"}';
      res.writeHead(500, {
        "content-type": "application/json",
        "content-length": String(Buffer.byteLength(body)),
      });
      res.end(body);
      return;
    }

    if (currentMode === "reset_socket") {
      res.socket?.destroy();
      return;
    }

    if (currentMode === "oversized_body") {
      res.writeHead(200, {
        "content-type": "application/json",
        "content-length": String(OVERSIZED_BYTES),
      });
      let sent = 0;
      const push = () => {
        while (sent < OVERSIZED_BYTES && !res.destroyed && !res.writableEnded) {
          const remaining = OVERSIZED_BYTES - sent;
          const chunk =
            remaining >= OVERSIZED_CHUNK.byteLength
              ? OVERSIZED_CHUNK
              : OVERSIZED_CHUNK.subarray(0, remaining);
          sent += chunk.byteLength;
          if (!res.write(chunk)) {
            res.once("drain", push);
            return;
          }
        }
        if (sent >= OVERSIZED_BYTES && !res.destroyed && !res.writableEnded) {
          res.end();
        }
      };
      push();
    }
  });
  candidateServer.on("connection", (s) => {
    candidateSockets.add(s);
    s.on("close", () => candidateSockets.delete(s));
  });

  const baselinePort = await listen(baselineServer);
  const candidatePort = await listen(candidateServer);

  const proxy = createProxy({
    baselineUrl: `http://127.0.0.1:${baselinePort}`,
    candidateUrl: `http://127.0.0.1:${candidatePort}`,
    listenHost: "127.0.0.1",
    listenPort: 0,
    adminHost: "127.0.0.1",
    adminPort: 0,
    shadowPercent: 100,
    candidateTimeoutMs: CANDIDATE_TIMEOUT_MS,
    maxShadowQueueSize: MAX_SHADOW_QUEUE_SIZE,
    maxInFlightShadow: MAX_IN_FLIGHT_SHADOW,
    dropPolicy: "drop_newest",
    onLog: () => {},
  });

  const started = await proxy.start();
  const clientAgent = new http.Agent({
    keepAlive: true,
    maxSockets: CONCURRENCY * 2,
    maxFreeSockets: CONCURRENCY,
  });

  const results = [];
  let rssStartBytes = 0;
  let rssEndBytes = 0;

  try {
    // Warmup under healthy mode
    currentMode = "healthy";
    await runLoad(clientAgent, started.proxyPort, WARMUP_REQUESTS, 10);
    await waitForShadowIdle(proxy, 2000);
    rssStartBytes = process.memoryUsage().rss;

    for (const scenario of SCENARIOS) {
      currentMode = scenario;
      const before = proxy.getMetrics().shadow;
      const { latencies, errors } = await runLoad(
        clientAgent,
        started.proxyPort,
        REQUESTS_PER_SCENARIO,
        CONCURRENCY,
      );
      // Wait for queued/in-flight shadow work from this scenario to settle
      // before attributing counters to the next scenario.
      await waitForShadowIdle(proxy, 2500);
      const after = proxy.getMetrics().shadow;

      results.push({
        scenario,
        requests: REQUESTS_PER_SCENARIO,
        concurrency: CONCURRENCY,
        baselineErrors: errors,
        baselineP50Ms: percentile(latencies, 50),
        baselineP95Ms: percentile(latencies, 95),
        baselineP99Ms: percentile(latencies, 99),
        baselineMaxMs: percentile(latencies, 100),
        shadow: deltaShadow(before, after),
      });
    }

    rssEndBytes = process.memoryUsage().rss;
  } finally {
    clientAgent.destroy();
    await proxy.close();
    for (const t of activeTimers) {
      clearTimeout(t);
      clearInterval(t);
    }
    activeTimers.clear();
    await Promise.all([
      closeServer(baselineServer, baselineSockets),
      closeServer(candidateServer, candidateSockets),
    ]);
  }

  const rssStartMb = Math.round((rssStartBytes / (1024 * 1024)) * 100) / 100;
  const rssEndMb = Math.round((rssEndBytes / (1024 * 1024)) * 100) / 100;
  const rssDeltaMb = Math.round(((rssEndBytes - rssStartBytes) / (1024 * 1024)) * 100) / 100;

  const healthyResult = results.find((r) => r.scenario === "healthy");
  const p99GuardrailMs =
    Math.round(((healthyResult?.baselineP99Ms ?? 10) * 5 + 50) * 100) / 100;

  const failures = [];
  for (const r of results) {
    if (r.baselineErrors > 0) {
      failures.push(`${r.scenario}: baselineErrors=${r.baselineErrors}`);
    }
    if (r.scenario !== "healthy" && r.baselineP99Ms > p99GuardrailMs) {
      failures.push(
        `${r.scenario}: baselineP99Ms=${r.baselineP99Ms} > guardrail=${p99GuardrailMs}`,
      );
    }
  }

  const summary = {
    nodeVersion: process.version,
    config: {
      requestsPerScenario: REQUESTS_PER_SCENARIO,
      concurrency: CONCURRENCY,
      candidateTimeoutMs: CANDIDATE_TIMEOUT_MS,
      maxShadowQueueSize: MAX_SHADOW_QUEUE_SIZE,
      maxInFlightShadow: MAX_IN_FLIGHT_SHADOW,
      dropPolicy: "drop_newest",
    },
    p99GuardrailMs,
    rssStartMb,
    rssEndMb,
    rssDeltaMb,
    passed: failures.length === 0,
    failures,
    scenarios: results,
  };

  if (outPath !== null) {
    writeFileSync(outPath, `${JSON.stringify(summary, null, 2)}\n`, "utf8");
  }

  if (jsonOnly) {
    process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
  } else {
    process.stdout.write(
      `${formatMarkdownTable(results, rssStartMb, rssEndMb, rssDeltaMb)}\n\n`,
    );
    process.stdout.write(`JSON Summary:\n${JSON.stringify(summary, null, 2)}\n`);
  }

  if (failures.length > 0) {
    process.stderr.write(`Guardrail failure: ${failures.join("; ")}\n`);
    process.exitCode = 1;
  }
}

main().catch((err) => {
  process.stderr.write(`Benchmark error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exitCode = 1;
});
