import assert from "node:assert/strict";
import http from "node:http";
import { describe, it } from "node:test";

import {
  GateWorkerService,
  MAX_P99_RATIO_NUMERIC,
  P99_BREACH_REASON_MARKER,
  P99_SPIKE_WATCH_MARKER,
  RollbackWebhookClient,
  StructuredLogger,
  didPreviousEvaluationBreachP99,
  evaluateGateWindow,
  loadControlPlaneConfig,
} from "../dist/index.js";

const VALID_DB_URL = "postgresql://driftguard_writer:secret_db_pw@127.0.0.1:5432/driftguard";
const VALID_HMAC_SECRET = "super-secret-hmac-value-for-gate-fsm-tests";
const WEBHOOK_TOKEN = "webhook-admin-bearer-secret-token-987654";
const MIGRATION_A = "11111111-1111-4111-8111-111111111111";
const MIGRATION_B = "22222222-2222-4222-8222-222222222222";
const EVAL_ID = "33333333-3333-4333-8333-333333333333";

function defaultPolicy(overrides = {}) {
  return {
    minSampleSize: 50,
    minParityRate: 0.99,
    hardParityFloor: 0.95,
    maxErrorRateDelta: 0.01,
    maxP99Ratio: 1.5,
    maxDbDriftEvents: 0,
    ...overrides,
  };
}

function healthyMetrics(overrides = {}) {
  return {
    sampleCount: 100,
    matchCount: 100,
    baselineErrorCount: 0,
    candidateErrorCount: 0,
    baselineP99Ms: 20,
    candidateP99Ms: 22,
    dbDriftCount: 0,
    ...overrides,
  };
}

function assertNoNaNOrInfinity(outcome) {
  assert.equal(Number.isFinite(Number(outcome.parityRate)), true);
  assert.equal(Number.isFinite(Number(outcome.errorRateDelta)), true);
  assert.equal(/NaN|Infinity/i.test(outcome.parityRate), false);
  assert.equal(/NaN|Infinity/i.test(outcome.errorRateDelta), false);
  if (outcome.p99Ratio !== null) {
    assert.equal(Number.isFinite(Number(outcome.p99Ratio)), true);
    assert.equal(/NaN|Infinity/i.test(outcome.p99Ratio), false);
  }
  assert.equal(/NaN|Infinity/i.test(outcome.reason), false);
}

function startStubServer(handler) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler);
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        server.close();
        reject(new Error("Expected TCP address"));
        return;
      }
      resolve({
        server,
        port: addr.port,
        url: `http://127.0.0.1:${addr.port}`,
        close: () =>
          new Promise((res) => {
            server.closeAllConnections?.();
            server.close(() => res());
          }),
      });
    });
  });
}

describe("gate-evaluator.ts — pure sliding-window FSM", () => {
  it("triggers immediate ROLLBACK on hard DB drift even with sampleCount=0 or below minSampleSize", () => {
    const zeroSample = evaluateGateWindow(
      healthyMetrics({ sampleCount: 0, matchCount: 0, dbDriftCount: 1 }),
      defaultPolicy({ minSampleSize: 100, maxDbDriftEvents: 0 }),
      null,
    );
    assert.equal(zeroSample.decision, "ROLLBACK");
    assert.equal(zeroSample.sampleCount, 0);
    assert.equal(zeroSample.dbDriftCount, 1);
    assert.match(zeroSample.reason, /db_drift_count \(1\) > max_db_drift_events \(0\)/);
    assertNoNaNOrInfinity(zeroSample);

    const lowSample = evaluateGateWindow(
      healthyMetrics({ sampleCount: 5, matchCount: 5, dbDriftCount: 2 }),
      defaultPolicy({ minSampleSize: 100, maxDbDriftEvents: 1 }),
      null,
    );
    assert.equal(lowSample.decision, "ROLLBACK");
    assert.equal(lowSample.sampleCount, 5);
    assert.equal(lowSample.dbDriftCount, 2);
    assertNoNaNOrInfinity(lowSample);
  });

  it("holds with insufficient_samples (never PASS) when sampleCount < minSampleSize and 0 drift", () => {
    const outcome = evaluateGateWindow(
      healthyMetrics({ sampleCount: 49, matchCount: 49, dbDriftCount: 0 }),
      defaultPolicy({ minSampleSize: 50 }),
      null,
    );
    assert.equal(outcome.decision, "HOLD");
    assert.match(outcome.reason, /^insufficient_samples:/);
    assert.equal(outcome.parityRate, "1.0000");
    assertNoNaNOrInfinity(outcome);

    const zero = evaluateGateWindow(
      healthyMetrics({ sampleCount: 0, matchCount: 0, dbDriftCount: 0 }),
      defaultPolicy({ minSampleSize: 1 }),
      null,
    );
    assert.equal(zero.decision, "HOLD");
    assert.equal(zero.parityRate, "0.0000");
    assert.equal(zero.errorRateDelta, "0.0000");
    assertNoNaNOrInfinity(zero);
  });

  it("triggers ROLLBACK on errorRateDelta > maxErrorRateDelta and clamps rates to [0, 1]", () => {
    const breached = evaluateGateWindow(
      healthyMetrics({
        sampleCount: 100,
        matchCount: 100,
        baselineErrorCount: 1,
        candidateErrorCount: 3, // delta 0.02 > 0.01
      }),
      defaultPolicy({ maxErrorRateDelta: 0.01 }),
      null,
    );
    assert.equal(breached.decision, "ROLLBACK");
    assert.equal(breached.errorRateDelta, "0.0200");
    assert.match(
      breached.reason,
      /error_rate_delta \(0\.0200\) > max_error_rate_delta \(0\.0100\)/,
    );
    assertNoNaNOrInfinity(breached);

    // Negative delta (candidate has fewer errors) clamps to 0.0000 and passes
    const improved = evaluateGateWindow(
      healthyMetrics({
        sampleCount: 100,
        matchCount: 100,
        baselineErrorCount: 10,
        candidateErrorCount: 2,
      }),
      defaultPolicy({ maxErrorRateDelta: 0 }),
      null,
    );
    assert.equal(improved.decision, "PASS");
    assert.equal(improved.errorRateDelta, "0.0000");
    assertNoNaNOrInfinity(improved);

    // Out-of-range error counts clamped to sampleCount (rate <= 1)
    const clampedHigh = evaluateGateWindow(
      healthyMetrics({
        sampleCount: 100,
        matchCount: 100,
        baselineErrorCount: 0,
        candidateErrorCount: 999,
      }),
      defaultPolicy({ maxErrorRateDelta: 0.5 }),
      null,
    );
    assert.equal(clampedHigh.decision, "ROLLBACK");
    assert.equal(clampedHigh.errorRateDelta, "1.0000");
    assertNoNaNOrInfinity(clampedHigh);

    // Error rate delta takes priority over hard parity floor breach
    const priority = evaluateGateWindow(
      healthyMetrics({
        sampleCount: 100,
        matchCount: 10,
        baselineErrorCount: 0,
        candidateErrorCount: 20,
      }),
      defaultPolicy({ maxErrorRateDelta: 0.05, hardParityFloor: 0.9 }),
      null,
    );
    assert.equal(priority.decision, "ROLLBACK");
    assert.match(priority.reason, /error_rate_delta/);
  });

  it("enforces hardParityFloor -> ROLLBACK and hardParityFloor <= parityRate < minParityRate -> HOLD", () => {
    const hardBreach = evaluateGateWindow(
      healthyMetrics({ sampleCount: 100, matchCount: 94 }),
      defaultPolicy({ hardParityFloor: 0.95, minParityRate: 0.99 }),
      null,
    );
    assert.equal(hardBreach.decision, "ROLLBACK");
    assert.equal(hardBreach.parityRate, "0.9400");
    assert.match(hardBreach.reason, /hard_parity_floor/);

    // Boundary: parityRate === hardParityFloor is NOT below hard floor -> soft HOLD
    const atHardFloor = evaluateGateWindow(
      healthyMetrics({ sampleCount: 100, matchCount: 95 }),
      defaultPolicy({ hardParityFloor: 0.95, minParityRate: 0.99 }),
      null,
    );
    assert.equal(atHardFloor.decision, "HOLD");
    assert.equal(atHardFloor.parityRate, "0.9500");
    assert.match(atHardFloor.reason, /min_parity_rate/);

    // Boundary: parityRate === minParityRate -> PASS
    const atMinParity = evaluateGateWindow(
      healthyMetrics({ sampleCount: 100, matchCount: 99 }),
      defaultPolicy({ hardParityFloor: 0.95, minParityRate: 0.99 }),
      null,
    );
    assert.equal(atMinParity.decision, "PASS");
    assert.equal(atMinParity.parityRate, "0.9900");

    // matchCount > sampleCount clamps safely to 1.0000
    const clampedMatch = evaluateGateWindow(
      healthyMetrics({ sampleCount: 100, matchCount: 250 }),
      defaultPolicy({ hardParityFloor: 0.95, minParityRate: 0.99 }),
      null,
    );
    assert.equal(clampedMatch.decision, "PASS");
    assert.equal(clampedMatch.parityRate, "1.0000");
  });

  it("implements 2-consecutive-window p99 hysteresis and resets streak on clean recovery", () => {
    const policy = defaultPolicy({ maxP99Ratio: 1.5 });
    const spiky = healthyMetrics({ baselineP99Ms: 10, candidateP99Ms: 20 }); // ratio 2.0
    const clean = healthyMetrics({ baselineP99Ms: 10, candidateP99Ms: 12 }); // ratio 1.2

    // Window 1: first p99 spike -> PASS with p99_spike_watch
    const w1 = evaluateGateWindow(spiky, policy, null);
    assert.equal(w1.decision, "PASS");
    assert.equal(w1.p99Breached, true);
    assert.equal(w1.p99Ratio, "2.000");
    assert.ok(w1.reason.includes(P99_SPIKE_WATCH_MARKER));
    assert.ok(w1.reason.includes(P99_BREACH_REASON_MARKER));

    // Window 2: consecutive spike -> HOLD
    const w2 = evaluateGateWindow(spiky, policy, {
      decision: w1.decision,
      p99Breached: w1.p99Breached,
      p99Ratio: w1.p99Ratio,
      reason: w1.reason,
    });
    assert.equal(w2.decision, "HOLD");
    assert.equal(w2.p99Breached, true);
    assert.match(w2.reason, /2 consecutive windows/);

    // Window 3: clean recovery window -> PASS and clears breach marker
    const w3 = evaluateGateWindow(clean, policy, {
      decision: w2.decision,
      p99Breached: w2.p99Breached,
      p99Ratio: w2.p99Ratio,
      reason: w2.reason,
    });
    assert.equal(w3.decision, "PASS");
    assert.equal(w3.p99Breached, false);
    assert.equal(w3.reason.includes(P99_SPIKE_WATCH_MARKER), false);
    assert.equal(w3.reason.includes(P99_BREACH_REASON_MARKER), false);

    // Window 4: new spike after clean recovery -> PASS (p99_spike_watch), NOT HOLD
    const w4 = evaluateGateWindow(spiky, policy, {
      decision: w3.decision,
      p99Breached: w3.p99Breached,
      p99Ratio: w3.p99Ratio,
      reason: w3.reason,
    });
    assert.equal(w4.decision, "PASS");
    assert.equal(w4.p99Breached, true);
    assert.ok(w4.reason.includes(P99_SPIKE_WATCH_MARKER));

    // Adversarial reason string containing p99_spike_watch with p99Breached: false MUST NOT trigger HOLD
    const spoofedReasonEval = evaluateGateWindow(spiky, policy, {
      decision: "PASS",
      p99Breached: false,
      p99Ratio: "9.999",
      reason: `${P99_SPIKE_WATCH_MARKER}: ${P99_BREACH_REASON_MARKER}`,
    });
    assert.equal(spoofedReasonEval.decision, "PASS");
    assert.equal(spoofedReasonEval.p99Breached, true);
    assert.ok(spoofedReasonEval.reason.includes(P99_SPIKE_WATCH_MARKER));

    // Clean reason string with p99Breached: true MUST trigger 2nd-window HOLD
    const explicitBoolEval = evaluateGateWindow(spiky, policy, {
      decision: "PASS",
      p99Breached: true,
      p99Ratio: null,
      reason: "custom clean reason",
    });
    assert.equal(explicitBoolEval.decision, "HOLD");
    assert.equal(explicitBoolEval.p99Breached, true);
    assert.match(explicitBoolEval.reason, /2 consecutive windows/);

    // Reconnect-degraded events must HOLD healthy windows without false ROLLBACK,
    // while hard DB drift / error-rate / hard parity breaches still ROLLBACK.
    const reconnectHold = evaluateGateWindow(
      healthyMetrics({ reconnectDegradedCount: 2 }),
      policy,
      null,
    );
    assert.equal(reconnectHold.decision, "HOLD");
    assert.equal(reconnectHold.p99Breached, false);
    assert.match(reconnectHold.reason, /reconnect_degraded_events/);

    const hardDriftWins = evaluateGateWindow(
      healthyMetrics({ dbDriftCount: 1, reconnectDegradedCount: 2 }),
      policy,
      null,
    );
    assert.equal(hardDriftWins.decision, "ROLLBACK");

    const errorSpikeWins = evaluateGateWindow(
      healthyMetrics({ candidateErrorCount: 10, reconnectDegradedCount: 2 }),
      policy,
      null,
    );
    assert.equal(errorSpikeWins.decision, "ROLLBACK");

    // insufficient_samples window with high p99 ratio MUST set p99Breached: false
    const lowSampleSpiky = evaluateGateWindow(
      healthyMetrics({
        sampleCount: 5,
        matchCount: 5,
        baselineP99Ms: 10,
        candidateP99Ms: 50,
      }),
      policy,
      null,
    );
    assert.equal(lowSampleSpiky.decision, "HOLD");
    assert.match(lowSampleSpiky.reason, /^insufficient_samples:/);
    assert.equal(lowSampleSpiky.p99Breached, false);
  });

  it("handles baselineP99Ms=0, extreme ratios > 99999.999, and NaN/Infinity without NaN/Infinity output", () => {
    const policy = defaultPolicy({ maxP99Ratio: 1.5 });

    // baseline=0, candidate>0 -> p99Ratio=null, p99Breached=true (1st PASS watch, 2nd HOLD)
    const zeroBasePosCand1 = evaluateGateWindow(
      healthyMetrics({ baselineP99Ms: 0, candidateP99Ms: 15 }),
      policy,
      null,
    );
    assert.equal(zeroBasePosCand1.p99Ratio, null);
    assert.equal(zeroBasePosCand1.p99Breached, true);
    assert.equal(zeroBasePosCand1.decision, "PASS");
    assert.ok(zeroBasePosCand1.reason.includes(P99_SPIKE_WATCH_MARKER));
    assertNoNaNOrInfinity(zeroBasePosCand1);

    const zeroBasePosCand2 = evaluateGateWindow(
      healthyMetrics({ baselineP99Ms: 0, candidateP99Ms: 15 }),
      policy,
      {
        decision: zeroBasePosCand1.decision,
        p99Breached: zeroBasePosCand1.p99Breached,
        p99Ratio: zeroBasePosCand1.p99Ratio,
        reason: zeroBasePosCand1.reason,
      },
    );
    assert.equal(zeroBasePosCand2.p99Ratio, null);
    assert.equal(zeroBasePosCand2.decision, "HOLD");
    assertNoNaNOrInfinity(zeroBasePosCand2);

    // baseline=0, candidate=0 -> p99Ratio=null, p99Breached=false -> PASS
    const zeroBoth = evaluateGateWindow(
      healthyMetrics({ baselineP99Ms: 0, candidateP99Ms: 0 }),
      policy,
      null,
    );
    assert.equal(zeroBoth.p99Ratio, null);
    assert.equal(zeroBoth.p99Breached, false);
    assert.equal(zeroBoth.decision, "PASS");
    assertNoNaNOrInfinity(zeroBoth);

    // Extreme ratio > 99999.999 clamped to NUMERIC(8,3) max
    const extreme = evaluateGateWindow(
      healthyMetrics({ baselineP99Ms: 0.001, candidateP99Ms: 100_000 }),
      policy,
      null,
    );
    assert.equal(extreme.p99Ratio, MAX_P99_RATIO_NUMERIC.toFixed(3));
    assert.equal(extreme.p99Ratio, "99999.999");
    assert.equal(extreme.p99Breached, true);
    assertNoNaNOrInfinity(extreme);

    // NaN / Infinity / negative inputs sanitized cleanly
    const nasty = evaluateGateWindow(
      {
        sampleCount: 100,
        matchCount: Number.NaN,
        baselineErrorCount: Number.NEGATIVE_INFINITY,
        candidateErrorCount: -5,
        baselineP99Ms: Number.POSITIVE_INFINITY,
        candidateP99Ms: Number.NaN,
        dbDriftCount: Number.NaN,
      },
      defaultPolicy({ hardParityFloor: 0.9, minParityRate: 0.95 }),
      null,
    );
    assert.equal(nasty.parityRate, "0.0000");
    assert.equal(nasty.errorRateDelta, "0.0000");
    assert.equal(nasty.p99Ratio, null);
    assert.equal(nasty.dbDriftCount, 0);
    assert.equal(nasty.decision, "ROLLBACK");
    assertNoNaNOrInfinity(nasty);

    // didPreviousEvaluationBreachP99 relies strictly on explicit p99Breached boolean
    assert.equal(didPreviousEvaluationBreachP99(null), false);
    assert.equal(didPreviousEvaluationBreachP99(undefined), false);
    assert.equal(
      didPreviousEvaluationBreachP99({
        decision: "PASS",
        p99Breached: true,
        p99Ratio: null,
        reason: "clean",
      }),
      true,
    );
    assert.equal(
      didPreviousEvaluationBreachP99({
        decision: "PASS",
        p99Breached: false,
        p99Ratio: "9.999",
        reason: `${P99_SPIKE_WATCH_MARKER}: ${P99_BREACH_REASON_MARKER}`,
      }),
      false,
    );
    assert.equal(
      didPreviousEvaluationBreachP99({
        decision: "PASS",
        p99Ratio: "1.600",
        reason: `${P99_SPIKE_WATCH_MARKER}: ${P99_BREACH_REASON_MARKER}`,
      }),
      false,
    );
    assert.equal(
      didPreviousEvaluationBreachP99({
        decision: "HOLD",
        p99Breached: false,
        p99Ratio: "3.500",
        reason: "insufficient_samples: sample_count (2) < min_sample_size (50); p99_ratio=3.500",
      }),
      false,
    );
  });
});

describe("rollback-webhook.ts — outbound PUT /policy invariants", () => {
  it("returns skipped when proxyAdminUrl is unconfigured", async () => {
    const cfg = loadControlPlaneConfig({
      databaseUrl: VALID_DB_URL,
      hmacKeys: [{ keyId: "dg_k1", secret: VALID_HMAC_SECRET, migrationIds: [MIGRATION_A] }],
    });
    const client = new RollbackWebhookClient(cfg);
    assert.deepEqual(await client.triggerRollback(MIGRATION_A, EVAL_ID), {
      status: "skipped",
    });
  });

  it("sends exact PUT /policy JSON, X-DriftGuard-Actor: gate-engine, and Bearer token", async () => {
    let captured;
    const stub = await startStubServer((req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        captured = {
          method: req.method,
          url: req.url,
          actor: req.headers["x-driftguard-actor"],
          migrationId: req.headers["x-driftguard-migration-id"],
          evaluationId: req.headers["x-driftguard-evaluation-id"],
          authorization: req.headers["authorization"],
          contentType: req.headers["content-type"],
          body: Buffer.concat(chunks).toString("utf8"),
        };
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end('{"shadowPercent":0,"canaryPercent":0}');
      });
    });

    try {
      const cfg = loadControlPlaneConfig({
        databaseUrl: VALID_DB_URL,
        hmacKeys: [{ keyId: "dg_k1", secret: VALID_HMAC_SECRET, migrationIds: [MIGRATION_A] }],
        proxyAdminUrl: stub.url,
        proxyAdminToken: WEBHOOK_TOKEN,
        proxyWebhookTimeoutMs: 1_000,
      });
      const client = new RollbackWebhookClient(cfg);
      const res = await client.triggerRollback(MIGRATION_A, EVAL_ID);

      assert.deepEqual(res, { status: "succeeded", httpStatus: 200 });
      assert.deepEqual(captured, {
        method: "PUT",
        url: "/policy",
        actor: "gate-engine",
        migrationId: MIGRATION_A,
        evaluationId: EVAL_ID,
        authorization: `Bearer ${WEBHOOK_TOKEN}`,
        contentType: "application/json",
        body: '{"shadowPercent":0,"canaryPercent":0}',
      });
    } finally {
      await stub.close();
    }
  });

  it("treats 200 OK with oversized (>4096 bytes) truncated response body as failed", async () => {
    const stub = await startStubServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("x".repeat(8_192));
    });

    try {
      const cfg = loadControlPlaneConfig({
        databaseUrl: VALID_DB_URL,
        hmacKeys: [{ keyId: "dg_k1", secret: VALID_HMAC_SECRET, migrationIds: [MIGRATION_A] }],
        proxyAdminUrl: stub.url,
        proxyAdminToken: WEBHOOK_TOKEN,
        proxyWebhookTimeoutMs: 1_000,
      });
      const client = new RollbackWebhookClient(cfg);
      const res = await client.triggerRollback(MIGRATION_A, EVAL_ID);
      assert.deepEqual(res, { status: "failed", httpStatus: 200 });
    } finally {
      await stub.close();
    }
  });

  it("never follows 302 redirects and returns failed without hitting redirect target", async () => {
    let targetHits = 0;
    const targetStub = await startStubServer((_req, res) => {
      targetHits += 1;
      res.writeHead(200);
      res.end("ok");
    });

    let redirectHits = 0;
    const redirectStub = await startStubServer((_req, res) => {
      redirectHits += 1;
      res.writeHead(302, { Location: `${targetStub.url}/stolen` });
      res.end("redirecting");
    });

    try {
      const cfg = loadControlPlaneConfig({
        databaseUrl: VALID_DB_URL,
        hmacKeys: [{ keyId: "dg_k1", secret: VALID_HMAC_SECRET, migrationIds: [MIGRATION_A] }],
        proxyAdminUrl: redirectStub.url,
        proxyAdminToken: WEBHOOK_TOKEN,
        proxyWebhookTimeoutMs: 1_000,
      });
      const client = new RollbackWebhookClient(cfg);
      const res = await client.triggerRollback(MIGRATION_A, EVAL_ID);

      assert.deepEqual(res, { status: "failed", httpStatus: 302 });
      assert.equal(redirectHits, 1);
      assert.equal(targetHits, 0);
    } finally {
      await redirectStub.close();
      await targetStub.close();
    }
  });

  it("times out hanging stub within bound, emits zero retries on hang/500, and leaks zero secrets or body", async () => {
    let hangHits = 0;
    const hangStub = await startStubServer((_req, _res) => {
      hangHits += 1;
      // Intentionally never respond.
    });

    let errHits = 0;
    const errBody = `UPSTREAM_SECRET_DETAIL ${WEBHOOK_TOKEN} stack trace`;
    const errStub = await startStubServer((_req, res) => {
      errHits += 1;
      res.writeHead(500, { "Content-Type": "text/plain" });
      res.end(errBody);
    });

    try {
      const hangCfg = loadControlPlaneConfig({
        databaseUrl: VALID_DB_URL,
        hmacKeys: [{ keyId: "dg_k1", secret: VALID_HMAC_SECRET, migrationIds: [MIGRATION_A] }],
        proxyAdminUrl: hangStub.url,
        proxyAdminToken: WEBHOOK_TOKEN,
        proxyWebhookTimeoutMs: 150,
      });
      const hangClient = new RollbackWebhookClient(hangCfg);
      const started = Date.now();
      const hangRes = await hangClient.triggerRollback(MIGRATION_A, EVAL_ID);
      const elapsed = Date.now() - started;

      assert.deepEqual(hangRes, { status: "failed" });
      assert.equal(hangHits, 1);
      assert.ok(elapsed < 1_000, `Expected bounded timeout, got ${elapsed}ms`);
      assert.equal(JSON.stringify(hangRes).includes(WEBHOOK_TOKEN), false);

      const errCfg = loadControlPlaneConfig({
        databaseUrl: VALID_DB_URL,
        hmacKeys: [{ keyId: "dg_k1", secret: VALID_HMAC_SECRET, migrationIds: [MIGRATION_A] }],
        proxyAdminUrl: errStub.url,
        proxyAdminToken: WEBHOOK_TOKEN,
        proxyWebhookTimeoutMs: 1_000,
      });
      const errClient = new RollbackWebhookClient(errCfg);
      const errRes = await errClient.triggerRollback(MIGRATION_A, EVAL_ID);

      assert.deepEqual(errRes, { status: "failed", httpStatus: 500 });
      assert.equal(errHits, 1);
      const serialized = JSON.stringify(errRes);
      assert.equal(serialized.includes(WEBHOOK_TOKEN), false);
      assert.equal(serialized.includes("UPSTREAM_SECRET_DETAIL"), false);
    } finally {
      await hangStub.close();
      await errStub.close();
    }
  });
});

describe("gate-worker.service.ts — disabled default, single-flight non-overlap, clean drain", () => {
  it("stays disabled when gateEvalIntervalMs=0 (zero queries, zero timers)", async () => {
    let queryCount = 0;
    const logs = [];
    const logger = new StructuredLogger();
    logger.sink = (line) => logs.push(JSON.parse(line));

    const worker = new GateWorkerService(
      { gateEvalIntervalMs: 0, shutdownTimeoutMs: 500 },
      {
        query: async () => {
          queryCount += 1;
          return { rows: [] };
        },
      },
      { evaluateMigrationGate: async () => {} },
      logger,
    );

    worker.onModuleInit();
    await new Promise((r) => setTimeout(r, 40));
    await worker.onModuleDestroy();

    assert.equal(queryCount, 0);
    assert.equal(
      logs.some((l) => l.event === "gate_worker_started"),
      false,
    );
  });

  it("prevents overlapping ticks, isolates per-migration errors, and drains cleanly on shutdown", async () => {
    const logs = [];
    const logger = new StructuredLogger();
    logger.sink = (line) => logs.push(JSON.parse(line));

    let inFlight = 0;
    let maxInFlight = 0;
    const evaluated = [];
    let releaseFirstEval;
    let firstEvalStarted;
    const startedPromise = new Promise((resolve) => {
      firstEvalStarted = resolve;
    });

    const db = {
      query: async () => ({ rows: [{ id: MIGRATION_A }, { id: MIGRATION_B }] }),
    };
    const gateService = {
      evaluateMigrationGate: async (id) => {
        inFlight += 1;
        if (inFlight > maxInFlight) {
          maxInFlight = inFlight;
        }
        evaluated.push(id);
        try {
          if (id === MIGRATION_A && evaluated.length === 1) {
            firstEvalStarted();
            await new Promise((resolve) => {
              releaseFirstEval = resolve;
            });
            throw new Error("simulated migration A failure");
          }
          await new Promise((r) => setTimeout(r, 10));
        } finally {
          inFlight -= 1;
        }
      },
    };

    const worker = new GateWorkerService(
      { gateEvalIntervalMs: 20, shutdownTimeoutMs: 500 },
      db,
      gateService,
      logger,
    );

    const keepAlive = setTimeout(() => {}, 5_000);
    try {
      worker.onModuleInit();
      await startedPromise;

      // Fire overlapping ticks while MIGRATION_A is still running.
      const overlapA = worker.runTick();
      const overlapB = worker.runTick();
      await new Promise((r) => setTimeout(r, 50));

      // Still only 1 evaluation active despite interval ticks + manual calls.
      assert.equal(maxInFlight, 1);
      assert.equal(inFlight, 1);
      assert.deepEqual(evaluated, [MIGRATION_A]);

      // Trigger shutdown while tick is in flight; destroy must wait for drain.
      let destroyDone = false;
      const destroyPromise = worker.onModuleDestroy().then(() => {
        destroyDone = true;
      });
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(destroyDone, false);

      // Release first evaluation -> worker finishes cleanly, stops before next migration or future ticks.
      releaseFirstEval();
      await Promise.all([overlapA, overlapB, destroyPromise]);
      assert.equal(destroyDone, true);
      assert.equal(inFlight, 0);
      assert.equal(
        logs.some(
          (l) => l.event === "gate_worker_migration_failed" && l.migrationId === MIGRATION_A,
        ),
        true,
      );

      const countAfterDestroy = evaluated.length;
      await new Promise((r) => setTimeout(r, 60));
      assert.equal(evaluated.length, countAfterDestroy);
      const startedLog = logs.find((l) => l.event === "gate_worker_started");
      assert.ok(startedLog);
      assert.equal(startedLog.intervalMs, 20);
    } finally {
      clearTimeout(keepAlive);
    }
  });

  it("emits gate_worker_shutdown_timeout warn when in-flight tick outlasts shutdownWaitMs", async () => {
    const logs = [];
    const logger = new StructuredLogger();
    logger.sink = (line) => logs.push(JSON.parse(line));

    let releaseTick;
    let tickStarted;
    const startedPromise = new Promise((resolve) => {
      tickStarted = resolve;
    });

    const worker = new GateWorkerService(
      { gateEvalIntervalMs: 50, shutdownTimeoutMs: 60 },
      { query: async () => ({ rows: [{ id: MIGRATION_A }] }) },
      {
        evaluateMigrationGate: async () => {
          tickStarted();
          await new Promise((resolve) => {
            releaseTick = resolve;
          });
        },
      },
      logger,
    );

    const keepAlive = setTimeout(() => {}, 5_000);
    try {
      worker.onModuleInit();
      await startedPromise;
      await worker.onModuleDestroy();
      releaseTick();
    } finally {
      clearTimeout(keepAlive);
    }

    const startedLog = logs.find((l) => l.event === "gate_worker_started");
    assert.ok(startedLog);
    assert.equal(startedLog.intervalMs, 50);

    const timeoutLog = logs.find((l) => l.event === "gate_worker_shutdown_timeout");
    assert.ok(timeoutLog);
    assert.equal(timeoutLog.level, "warn");
    assert.equal(timeoutLog.intervalMs, 50);
    assert.equal(timeoutLog.durationMs, 60);
  });

  it("continues evaluating MIGRATION_B when MIGRATION_A fails during normal sweep", async () => {
    const logs = [];
    const logger = new StructuredLogger();
    logger.sink = (line) => logs.push(JSON.parse(line));

    const evaluated = [];
    const worker = new GateWorkerService(
      { gateEvalIntervalMs: 0, shutdownTimeoutMs: 500 },
      { query: async () => ({ rows: [{ id: MIGRATION_A }, { id: MIGRATION_B }] }) },
      {
        evaluateMigrationGate: async (id) => {
          evaluated.push(id);
          if (id === MIGRATION_A) {
            throw new Error("boom");
          }
        },
      },
      logger,
    );

    await worker.runTick();
    assert.deepEqual(evaluated, [MIGRATION_A, MIGRATION_B]);
    assert.equal(
      logs.some((l) => l.event === "gate_worker_migration_failed" && l.migrationId === MIGRATION_A),
      true,
    );
  });
});
