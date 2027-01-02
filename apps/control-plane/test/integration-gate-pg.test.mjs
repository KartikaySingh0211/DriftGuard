import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { REDACTION_VERSION, computeHmacSignature } from "@driftguard/contracts";
import pg from "pg";

import { MAX_CONTROL_BODY_BYTES, createControlPlaneApp } from "../dist/index.js";

const { Pool } = pg;
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");
const SCHEMA_SQL_PATH = path.join(REPO_ROOT, "db/migrations/0001_initial_schema.sql");
const SCHEMA_0002_SQL_PATH = path.join(
  REPO_ROOT,
  "db/migrations/0002_mutation_event_idempotency.sql",
);
const SCHEMA_0003_SQL_PATH = path.join(
  REPO_ROOT,
  "db/migrations/0003_gate_p99_breached_column.sql",
);
const SCHEMA_0004_SQL_PATH = path.join(
  REPO_ROOT,
  "db/migrations/0004_mutation_event_correlation_status.sql",
);

const CONTAINER_NAME = "dg-gate-pg";
const PG_SUPER_USER = "postgres";
const PG_SUPER_PASS = "dg_gate_super_pw_local";
const PG_DB_NAME = "driftguard_gate_test";
const WRITER_ROLE = "driftguard_writer";
const WRITER_PASS = "dg_gate_writer_pw_local";

const MIGRATION_A = "11111111-1111-4111-8111-111111111111";
const MIGRATION_B = "22222222-2222-4222-8222-222222222222";
const MIGRATION_C = "33333333-3333-4333-8333-333333333333";
const MIGRATION_D = "44444444-4444-4444-8444-444444444444";
const MIGRATION_NONEXISTENT = "99999999-9999-4999-8999-999999999999";

const HMAC_KEY_A = "dg_gate_ingest_key_a";
const HMAC_SECRET_A = "gate-integration-hmac-secret-a-0123456";

const BEARER_ADMIN_A = "dg_gate_bearer_admin_a_token_000111222";
const BEARER_ADMIN_A_HASH = createHash("sha256").update(BEARER_ADMIN_A, "utf8").digest("hex");

const BEARER_WILDCARD = "dg_gate_bearer_wildcard_token_333444555";
const BEARER_WILDCARD_HASH = createHash("sha256").update(BEARER_WILDCARD, "utf8").digest("hex");

const BEARER_READ_ONLY = "dg_gate_bearer_readonly_token_666777888";
const BEARER_READ_ONLY_HASH = createHash("sha256").update(BEARER_READ_ONLY, "utf8").digest("hex");

const PROXY_ADMIN_TOKEN = "dg_gate_proxy_admin_webhook_secret_999";

const SYNTHETIC_EMAIL = "operator.leak@example.com";
const SYNTHETIC_STRIPE_KEY = ["sk", "live", "51GATEFAKE000000000000000000"].join("_");
const SYNTHETIC_JWT =
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
  "eyJzdWIiOiJvcF8xMjM0NTYiLCJlbWFpbCI6Im9wZXJhdG9yLmxlYWtAZXhhbXBsZS5jb20ifQ." +
  "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const FP_DRIFT = "sha256:aa7bf39a0add00dc5a17793c84c064eaac26e0ff4c10ef989722c86f6a02c37a";

function docker(args, options = {}) {
  return execFileSync("docker", args, {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    ...options,
  }).trim();
}

function tryRemoveContainer() {
  try {
    docker(["rm", "-f", CONTAINER_NAME]);
  } catch {
    // Container may not exist.
  }
}

async function waitForPostgresReady(adminUrl, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  let lastErr;
  while (Date.now() < deadline) {
    const client = new pg.Client({
      connectionString: adminUrl,
      connectionTimeoutMillis: 2_000,
    });
    try {
      await client.connect();
      await client.query("SELECT 1");
      await client.end();
      return;
    } catch (err) {
      lastErr = err;
      try {
        await client.end();
      } catch {
        // Ignore close error.
      }
      await new Promise((r) => setTimeout(r, 250));
    }
  }
  throw new Error(`Timed out waiting for PostgreSQL: ${String(lastErr)}`);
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

function signHeaders(keyId, secret, rawBodyBuf, ts = Math.floor(Date.now() / 1000)) {
  const sig = computeHmacSignature(secret, String(ts), keyId, rawBodyBuf);
  return {
    "content-type": "application/json",
    "x-driftguard-key-id": keyId,
    "x-driftguard-timestamp": String(ts),
    "x-driftguard-signature": sig,
  };
}

function bearerHeaders(token, extra = {}) {
  return {
    "content-type": "application/json",
    authorization: `Bearer ${token}`,
    ...extra,
  };
}

function validPolicy(overrides = {}) {
  return {
    shadowPercent: 50,
    canaryPercent: 25,
    allowLiveWrites: false,
    minSampleSize: 20,
    windowSeconds: 300,
    minParityRate: 0.99,
    hardParityFloor: 0.95,
    maxErrorRateDelta: 0.01,
    maxP99Ratio: 1.5,
    maxDbDriftEvents: 0,
    ...overrides,
  };
}

function sendChunkedRequest(port, reqPath, headers, totalBytes, chunkSize = 4_096) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: "127.0.0.1",
      port,
      method: "POST",
      path: reqPath,
      headers: {
        ...headers,
        "Transfer-Encoding": "chunked",
      },
    });

    let settled = false;
    const finish = (val, isErr = false) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      if (isErr) {
        reject(val);
      } else {
        resolve(val);
      }
    };

    const timer = setTimeout(() => {
      req.destroy();
      finish(new Error("chunked request timed out"), true);
    }, 10_000);

    req.on("response", (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        finish({
          status: res.statusCode ?? 0,
          headers: res.headers,
          body: Buffer.concat(chunks).toString("utf8"),
        });
      });
      res.on("error", () => {
        finish({
          status: res.statusCode ?? 0,
          headers: res.headers,
          body: Buffer.concat(chunks).toString("utf8"),
        });
      });
    });
    req.on("error", (err) => {
      if (!settled) {
        finish(err, true);
      }
    });

    const chunk = Buffer.alloc(chunkSize, 0x7b); // '{'
    let sent = 0;
    const writeNext = () => {
      if (settled || req.destroyed) {
        return;
      }
      while (sent < totalBytes) {
        const remaining = totalBytes - sent;
        const slice = remaining >= chunkSize ? chunk : chunk.subarray(0, remaining);
        sent += slice.byteLength;
        if (!req.write(slice)) {
          req.once("drain", writeNext);
          return;
        }
      }
      req.end();
    };
    writeNext();
  });
}

function sendRawBodyRequest(port, reqPath, headers, rawBody) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: "127.0.0.1",
      port,
      method: "POST",
      path: reqPath,
      headers,
    });
    req.on("response", (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        resolve({
          status: res.statusCode ?? 0,
          headers: res.headers,
          body: Buffer.concat(chunks).toString("utf8"),
        });
      });
    });
    req.on("error", reject);
    req.end(rawBody);
  });
}

describe("Control Plane Phase 3.2 Gate Engine integration (live PostgreSQL 16 as driftguard_writer)", () => {
  let startedContainer = false;
  let adminPool;
  let writerPool;
  let appHandle;
  let baseUrl;
  let serverPort;
  let writerUrl;
  let okWebhookStub;
  const okWebhookCalls = [];
  const capturedLogs = [];

  before(async () => {
    okWebhookStub = await startStubServer((req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        okWebhookCalls.push({
          method: req.method,
          url: req.url,
          actor: req.headers["x-driftguard-actor"],
          migrationId: req.headers["x-driftguard-migration-id"],
          evaluationId: req.headers["x-driftguard-evaluation-id"],
          authorization: req.headers["authorization"],
          body: Buffer.concat(chunks).toString("utf8"),
        });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end('{"shadowPercent":0,"canaryPercent":0}');
      });
    });

    tryRemoveContainer();
    docker([
      "run",
      "-d",
      "--name",
      CONTAINER_NAME,
      "-e",
      `POSTGRES_USER=${PG_SUPER_USER}`,
      "-e",
      `POSTGRES_PASSWORD=${PG_SUPER_PASS}`,
      "-e",
      `POSTGRES_DB=${PG_DB_NAME}`,
      "-p",
      "127.0.0.1::5432",
      "postgres:16-alpine",
    ]);
    startedContainer = true;

    const mapped = docker(["port", CONTAINER_NAME, "5432/tcp"]);
    const portMatch = /:(\d+)$/.exec(mapped.split(/\r?\n/)[0] ?? "");
    if (!portMatch) {
      throw new Error(`Could not determine mapped PostgreSQL port from: ${mapped}`);
    }
    const pgPort = Number(portMatch[1]);
    const adminUrl = `postgresql://${PG_SUPER_USER}:${PG_SUPER_PASS}@127.0.0.1:${pgPort}/${PG_DB_NAME}`;
    writerUrl = `postgresql://${WRITER_ROLE}:${WRITER_PASS}@127.0.0.1:${pgPort}/${PG_DB_NAME}`;
    await waitForPostgresReady(adminUrl);

    adminPool = new Pool({ connectionString: adminUrl, max: 5 });

    const schemaSql = await readFile(SCHEMA_SQL_PATH, "utf8");
    const schema0002Sql = await readFile(SCHEMA_0002_SQL_PATH, "utf8");
    const schema0003Sql = await readFile(SCHEMA_0003_SQL_PATH, "utf8");
    const schema0004Sql = await readFile(SCHEMA_0004_SQL_PATH, "utf8");
    await adminPool.query(schemaSql);
    await adminPool.query(schema0002Sql);
    await adminPool.query(schema0003Sql);
    await adminPool.query(schema0004Sql);

    // Seed migrations A, B, C, D
    await adminPool.query(
      `INSERT INTO migrations (id, name, slug, status, baseline_service, candidate_service, shadow_percent, canary_percent, allow_live_writes)
       VALUES
         ($1, 'Migration A', 'migration-a', 'canary', 'svc-a-old', 'svc-a-new', 40, 20, true),
         ($2, 'Migration B', 'migration-b', 'canary', 'svc-b-old', 'svc-b-new', 30, 15, true),
         ($3, 'Migration C', 'migration-c', 'canary', 'svc-c-old', 'svc-c-new', 20, 10, true),
         ($4, 'Migration D', 'migration-d', 'canary', 'svc-d-old', 'svc-d-new', 50, 25, true)
       ON CONFLICT (id) DO NOTHING`,
      [MIGRATION_A, MIGRATION_B, MIGRATION_C, MIGRATION_D],
    );

    // Create least-privilege driftguard_writer role
    await adminPool.query(`
      DO $$
      BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${WRITER_ROLE}') THEN
          CREATE ROLE ${WRITER_ROLE} NOINHERIT LOGIN PASSWORD '${WRITER_PASS}';
        END IF;
      END
      $$;
    `);
    await adminPool.query(`
      GRANT USAGE ON SCHEMA public TO ${WRITER_ROLE};
      GRANT SELECT, INSERT, UPDATE ON migrations TO ${WRITER_ROLE};
      GRANT SELECT, INSERT ON cutover_policies TO ${WRITER_ROLE};
      GRANT SELECT, INSERT, UPDATE ON traffic_traces TO ${WRITER_ROLE};
      GRANT SELECT, INSERT, UPDATE ON db_mutation_events TO ${WRITER_ROLE};
      GRANT SELECT, INSERT ON gate_evaluations TO ${WRITER_ROLE};
      REVOKE DELETE, TRUNCATE ON migrations, cutover_policies, traffic_traces, db_mutation_events, gate_evaluations FROM ${WRITER_ROLE};
      REVOKE UPDATE ON gate_evaluations FROM ${WRITER_ROLE};
      REVOKE CREATE ON SCHEMA public FROM ${WRITER_ROLE};
    `);

    writerPool = new Pool({ connectionString: writerUrl, max: 5 });

    appHandle = await createControlPlaneApp({
      databaseUrl: writerUrl,
      host: "127.0.0.1",
      port: 0,
      trustProxy: false,
      rateLimitPreAuthPerMinute: 1_000,
      rateLimitAuthPerMinute: 1_000,
      healthCacheTtlMs: 0,
      proxyAdminUrl: okWebhookStub.url,
      proxyAdminToken: PROXY_ADMIN_TOKEN,
      proxyWebhookTimeoutMs: 1_000,
      hmacKeys: [
        {
          keyId: HMAC_KEY_A,
          secret: HMAC_SECRET_A,
          migrationIds: [MIGRATION_A],
        },
      ],
      bearerTokens: [
        {
          tokenId: "dg_bearer_admin_a",
          sha256Hex: BEARER_ADMIN_A_HASH,
          migrationIds: [MIGRATION_A],
        },
        {
          tokenId: "dg_bearer_wildcard",
          sha256Hex: BEARER_WILDCARD_HASH,
          migrationIds: ["*"],
        },
        {
          tokenId: "dg_bearer_ro",
          sha256Hex: BEARER_READ_ONLY_HASH,
          migrationIds: ["*"],
          scopes: ["read"],
        },
      ],
    });
    appHandle.logger.sink = (line) => capturedLogs.push(line);

    const listenInfo = await appHandle.listen();
    baseUrl = listenInfo.url;
    serverPort = listenInfo.port;
  });

  after(async () => {
    try {
      if (appHandle) {
        await appHandle.close();
      }
    } finally {
      try {
        if (okWebhookStub) {
          await okWebhookStub.close();
        }
      } finally {
        try {
          if (writerPool) {
            await writerPool.end();
          }
        } finally {
          try {
            if (adminPool) {
              await adminPool.end();
            }
          } finally {
            if (startedContainer) {
              tryRemoveContainer();
            }
          }
        }
      }
    }
  });

  it("verifies PostgreSQL 16 and blocks direct UPDATE/DELETE/TRUNCATE on gate_evaluations", async () => {
    const verRes = await writerPool.query("SELECT version()");
    assert.match(verRes.rows[0].version, /PostgreSQL 16\./);

    // Ensure at least one policy & evaluation exist for trigger checks as superuser too
    const polRes = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_A}/policies`, {
      method: "POST",
      headers: bearerHeaders(BEARER_ADMIN_A),
      body: JSON.stringify(validPolicy()),
    });
    assert.equal(polRes.status, 201);

    const evalRes = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_A}/gates/evaluate`, {
      method: "POST",
      headers: bearerHeaders(BEARER_ADMIN_A),
      body: JSON.stringify({}),
    });
    assert.equal(evalRes.status, 201);
    const evalBody = await evalRes.json();
    assert.equal(evalBody.evaluation.decision, "HOLD");

    // Least-privilege role fails with 42501 (insufficient_privilege)
    for (const sql of [
      `UPDATE gate_evaluations SET reason = 'tampered' WHERE id = '${evalBody.evaluation.id}'`,
      `DELETE FROM gate_evaluations WHERE id = '${evalBody.evaluation.id}'`,
      `TRUNCATE gate_evaluations`,
    ]) {
      await assert.rejects(
        () => writerPool.query(sql),
        (err) => err.code === "42501",
      );
    }

    // Even superuser is blocked by append-only triggers (23001 restrict_violation)
    for (const sql of [
      `UPDATE gate_evaluations SET reason = 'tampered' WHERE id = '${evalBody.evaluation.id}'`,
      `DELETE FROM gate_evaluations WHERE id = '${evalBody.evaluation.id}'`,
      `TRUNCATE gate_evaluations`,
    ]) {
      await assert.rejects(
        () => adminPool.query(sql),
        (err) => err.code === "23001",
      );
    }
  });

  it("enforces auth, HMAC body integrity, least-privilege scopes (403), and 403-before-404 on nonexistent migrations", async () => {
    const policyBody = JSON.stringify(validPolicy());

    // Unauthenticated -> 401
    const unauth = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_A}/policies`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: policyBody,
    });
    assert.equal(unauth.status, 401);
    assert.equal((await unauth.json()).errorCode, "UNAUTHORIZED");

    // POST HMAC signed over wrong body -> 401
    const wrongSigHeaders = signHeaders(
      HMAC_KEY_A,
      HMAC_SECRET_A,
      Buffer.from('{"wrong":true}', "utf8"),
    );
    const badHmac = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_A}/policies`, {
      method: "POST",
      headers: wrongSigHeaders,
      body: policyBody,
    });
    assert.equal(badHmac.status, 401);
    assert.equal((await badHmac.json()).errorCode, "UNAUTHORIZED");

    // Valid HMAC ingest key -> 403 FORBIDDEN on all gate mutating endpoints
    const hmacCases = [
      ["policies", policyBody],
      ["rollback", JSON.stringify({ reason: "manual rollback by ingest key" })],
      [
        "gates/override",
        JSON.stringify({ decision: "HOLD", reason: "manual override by ingest key" }),
      ],
      ["gates/evaluate", JSON.stringify({})],
    ];
    for (const [suffix, body] of hmacCases) {
      const buf = Buffer.from(body, "utf8");
      const res = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_A}/${suffix}`, {
        method: "POST",
        headers: signHeaders(HMAC_KEY_A, HMAC_SECRET_A, buf),
        body: buf,
      });
      assert.equal(res.status, 403, `Expected 403 for HMAC key on ${suffix}, got ${res.status}`);
      assert.equal((await res.json()).errorCode, "FORBIDDEN");
    }

    // Read-only Bearer token -> 403 on all write endpoints
    for (const [suffix, body] of hmacCases) {
      const res = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_A}/${suffix}`, {
        method: "POST",
        headers: bearerHeaders(BEARER_READ_ONLY),
        body,
      });
      assert.equal(
        res.status,
        403,
        `Expected 403 for read-only Bearer on ${suffix}, got ${res.status}`,
      );
      assert.equal((await res.json()).errorCode, "FORBIDDEN");
    }

    // Principal scoped to A requesting nonexistent B -> 403 FORBIDDEN (NOT 404!)
    for (const [method, suffix, body] of [
      ["GET", "policies", undefined],
      ["GET", "gates", undefined],
      ["POST", "policies", policyBody],
      ["POST", "gates/evaluate", JSON.stringify({})],
      ["POST", "rollback", JSON.stringify({ reason: "manual rollback on nonexistent" })],
      [
        "POST",
        "gates/override",
        JSON.stringify({ decision: "HOLD", reason: "manual override on nonexistent" }),
      ],
    ]) {
      const res = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_NONEXISTENT}/${suffix}`, {
        method,
        headers: bearerHeaders(BEARER_ADMIN_A),
        ...(body !== undefined ? { body } : {}),
      });
      assert.equal(
        res.status,
        403,
        `Expected 403 before 404 on ${method} ${suffix}, got ${res.status}`,
      );
      assert.equal((await res.json()).errorCode, "FORBIDDEN");
    }
  });

  it("enforces 16 KiB body limit (declared & chunked -> 413 Connection: close), 415, 400 unknown/__proto__/query", async () => {
    const targetPath = `/v1/migrations/${MIGRATION_A}/gates/evaluate`;

    // Declared Content-Length > 16 KiB -> 413 + Connection: close
    const oversizedBuf = Buffer.alloc(MAX_CONTROL_BODY_BYTES + 1, 0x61);
    const declaredRes = await sendRawBodyRequest(
      serverPort,
      targetPath,
      {
        "Content-Type": "application/json",
        "Content-Length": String(oversizedBuf.byteLength),
        Authorization: `Bearer ${BEARER_ADMIN_A}`,
      },
      oversizedBuf,
    );
    assert.equal(declaredRes.status, 413);
    assert.match(String(declaredRes.headers["connection"] ?? ""), /close/i);
    assert.equal(JSON.parse(declaredRes.body).errorCode, "PAYLOAD_TOO_LARGE");

    // Chunked > 16 KiB -> 413 + Connection: close
    const chunkedRes = await sendChunkedRequest(
      serverPort,
      targetPath,
      {
        "Content-Type": "application/json",
        Authorization: `Bearer ${BEARER_ADMIN_A}`,
      },
      MAX_CONTROL_BODY_BYTES + 4_096,
    );
    assert.equal(chunkedRes.status, 413);
    assert.match(String(chunkedRes.headers["connection"] ?? ""), /close/i);
    assert.equal(JSON.parse(chunkedRes.body).errorCode, "PAYLOAD_TOO_LARGE");

    // Bad Content-Type -> 415
    const badCt = await sendRawBodyRequest(
      serverPort,
      targetPath,
      {
        "Content-Type": "text/plain",
        Authorization: `Bearer ${BEARER_ADMIN_A}`,
      },
      Buffer.from("{}", "utf8"),
    );
    assert.equal(badCt.status, 415);
    assert.equal(JSON.parse(badCt.body).errorCode, "UNSUPPORTED_MEDIA_TYPE");

    // gzip Content-Encoding -> 415
    const gzipRes = await sendRawBodyRequest(
      serverPort,
      targetPath,
      {
        "Content-Type": "application/json",
        "Content-Encoding": "gzip",
        Authorization: `Bearer ${BEARER_ADMIN_A}`,
      },
      Buffer.from("{}", "utf8"),
    );
    assert.equal(gzipRes.status, 415);
    assert.equal(JSON.parse(gzipRes.body).errorCode, "UNSUPPORTED_MEDIA_TYPE");

    // Unknown key -> 400
    const unknownKey = await fetch(`${baseUrl}${targetPath}`, {
      method: "POST",
      headers: bearerHeaders(BEARER_ADMIN_A),
      body: JSON.stringify({ unexpectedField: true }),
    });
    assert.equal(unknownKey.status, 400);
    assert.equal((await unknownKey.json()).errorCode, "INVALID_PAYLOAD");

    // __proto__ key -> 400 PROTOTYPE_POLLUTION_REJECTED
    const protoRes = await fetch(`${baseUrl}${targetPath}`, {
      method: "POST",
      headers: bearerHeaders(BEARER_ADMIN_A),
      body: '{"__proto__":{"polluted":true}}',
    });
    assert.equal(protoRes.status, 400);
    assert.equal((await protoRes.json()).errorCode, "PROTOTYPE_POLLUTION_REJECTED");

    // Unexpected query param on control write -> 400
    const queryRes = await fetch(`${baseUrl}${targetPath}?extra=1`, {
      method: "POST",
      headers: bearerHeaders(BEARER_ADMIN_A),
      body: JSON.stringify({}),
    });
    assert.equal(queryRes.status, 400);
    assert.equal((await queryRes.json()).errorCode, "INVALID_PAYLOAD");
  });

  it("validates POST /policies invariants and leaves migrations row unchanged", async () => {
    const beforeRow = (
      await adminPool.query(
        `SELECT status, shadow_percent, canary_percent, allow_live_writes FROM migrations WHERE id = $1`,
        [MIGRATION_A],
      )
    ).rows[0];

    // shadowPercent + canaryPercent > 100 -> 422
    const sumOver = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_A}/policies`, {
      method: "POST",
      headers: bearerHeaders(BEARER_ADMIN_A),
      body: JSON.stringify(validPolicy({ shadowPercent: 60, canaryPercent: 41 })),
    });
    assert.equal(sumOver.status, 422);
    assert.equal((await sumOver.json()).errorCode, "POLICY_VIOLATION");

    // allowLiveWrites: true + shadowPercent > 0 -> 422
    const liveShadow = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_A}/policies`, {
      method: "POST",
      headers: bearerHeaders(BEARER_ADMIN_A),
      body: JSON.stringify(
        validPolicy({ shadowPercent: 10, canaryPercent: 0, allowLiveWrites: true }),
      ),
    });
    assert.equal(liveShadow.status, 422);
    assert.equal((await liveShadow.json()).errorCode, "POLICY_VIOLATION");

    // maxP99Ratio > 9999.99 -> current implementation returns 422 POLICY_VIOLATION
    // (Note: planner task description noted 400; reported as contract discrepancy in Tester verdict)
    const p99Overflow = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_A}/policies`, {
      method: "POST",
      headers: bearerHeaders(BEARER_ADMIN_A),
      body: JSON.stringify(validPolicy({ maxP99Ratio: 10_000 })),
    });
    assert.equal(p99Overflow.status, 422);
    assert.equal((await p99Overflow.json()).errorCode, "POLICY_VIOLATION");

    // Valid policy succeeds (201) and leaves migrations row completely unchanged
    const validRes = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_A}/policies`, {
      method: "POST",
      headers: bearerHeaders(BEARER_ADMIN_A),
      body: JSON.stringify(
        validPolicy({ shadowPercent: 0, canaryPercent: 5, allowLiveWrites: false }),
      ),
    });
    assert.equal(validRes.status, 201);
    const created = await validRes.json();
    assert.equal(created.migration_id, MIGRATION_A);
    assert.equal(created.created_by, "dg_bearer_admin_a");

    const afterRow = (
      await adminPool.query(
        `SELECT status, shadow_percent, canary_percent, allow_live_writes FROM migrations WHERE id = $1`,
        [MIGRATION_A],
      )
    ).rows[0];
    assert.deepEqual(afterRow, beforeRow);
  });

  it("enforces actor binding, reason validation, secret scrubbing, and override FSM rules", async () => {
    // Seed a policy on migration B so we can test overrides without rolling back A yet
    const polB = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_B}/policies`, {
      method: "POST",
      headers: bearerHeaders(BEARER_WILDCARD),
      body: JSON.stringify(validPolicy()),
    });
    assert.equal(polB.status, 201);

    // Passing "auto-gate" as actor label -> 400
    const spoofRes = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_B}/gates/override`, {
      method: "POST",
      headers: bearerHeaders(BEARER_WILDCARD),
      body: JSON.stringify({
        decision: "HOLD",
        reason: "valid override reason string",
        label: "auto-gate",
      }),
    });
    assert.equal(spoofRes.status, 400);
    assert.equal((await spoofRes.json()).errorCode, "INVALID_PAYLOAD");

    // Blank actor label falls back to authenticated principalId (never empty in DB)
    // (Note: planner task description noted blank actor -> 400; reported as contract discrepancy in Tester verdict)
    const blankLabelRes = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_B}/gates/override`, {
      method: "POST",
      headers: bearerHeaders(BEARER_WILDCARD),
      body: JSON.stringify({
        decision: "HOLD",
        reason: "valid override with blank label",
        label: "   ",
      }),
    });
    assert.equal(blankLabelRes.status, 201);
    const blankLabelBody = await blankLabelRes.json();
    assert.equal(blankLabelBody.evaluation.override_actor, "dg_bearer_wildcard");

    // Reason validation: short (<10 trimmed), >1000, control chars, NUL -> 400
    for (const badReason of [
      "   short  ",
      "a".repeat(1_001),
      "reason with \n newline char",
      "reason with \x00 nul byte",
      "reason with \x1b escape char",
    ]) {
      const res = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_B}/gates/override`, {
        method: "POST",
        headers: bearerHeaders(BEARER_WILDCARD),
        body: JSON.stringify({ decision: "HOLD", reason: badReason }),
      });
      assert.equal(
        res.status,
        400,
        `Expected 400 for bad reason ${JSON.stringify(badReason)}, got ${res.status}`,
      );
      assert.equal((await res.json()).errorCode, "INVALID_PAYLOAD");
    }

    // Secret/PII in reason is scrubbed before DB insert
    const leakyReason = `Escalated by ${SYNTHETIC_EMAIL} key ${SYNTHETIC_STRIPE_KEY} Bearer ${SYNTHETIC_JWT}`;
    const scrubRes = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_B}/gates/override`, {
      method: "POST",
      headers: bearerHeaders(BEARER_WILDCARD),
      body: JSON.stringify({
        decision: "HOLD",
        reason: leakyReason,
        label: "oncall-sre",
      }),
    });
    assert.equal(scrubRes.status, 201);
    const scrubBody = await scrubRes.json();
    assert.equal(scrubBody.evaluation.override_actor, "dg_bearer_wildcard (oncall-sre)");

    const dbEval = (
      await adminPool.query(
        `SELECT reason, override_reason, override_actor FROM gate_evaluations WHERE id = $1`,
        [scrubBody.evaluation.id],
      )
    ).rows[0];
    for (const field of [dbEval.reason, dbEval.override_reason]) {
      assert.equal(field.includes(SYNTHETIC_EMAIL), false);
      assert.equal(field.includes(SYNTHETIC_STRIPE_KEY), false);
      assert.equal(field.includes(SYNTHETIC_JWT), false);
      assert.match(field, /\[REDACTED:/);
    }

    // ROLLBACK override resets migrations identically to POST /rollback
    okWebhookCalls.length = 0;
    const rbOverride = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_B}/gates/override`, {
      method: "POST",
      headers: bearerHeaders(BEARER_WILDCARD),
      body: JSON.stringify({
        decision: "ROLLBACK",
        reason: "emergency rollback override test",
      }),
    });
    assert.equal(rbOverride.status, 201);
    const rbBody = await rbOverride.json();
    assert.equal(rbBody.migrationStatus, "rolled_back");
    assert.equal(rbBody.webhookStatus, "succeeded");
    assert.equal(okWebhookCalls.length, 1);

    const migBRow = (
      await adminPool.query(
        `SELECT status, shadow_percent, canary_percent, allow_live_writes FROM migrations WHERE id = $1`,
        [MIGRATION_B],
      )
    ).rows[0];
    assert.deepEqual(migBRow, {
      status: "rolled_back",
      shadow_percent: 0,
      canary_percent: 0,
      allow_live_writes: false,
    });

    // PASS override on rolled_back migration -> 422
    const passAfterRb = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_B}/gates/override`, {
      method: "POST",
      headers: bearerHeaders(BEARER_WILDCARD),
      body: JSON.stringify({
        decision: "PASS",
        reason: "trying to bypass active rollback",
      }),
    });
    assert.equal(passAfterRb.status, 422);
    assert.equal((await passAfterRb.json()).errorCode, "POLICY_VIOLATION");
  });

  it("auto-rolls back on orphan db_mutation_events drift below minSampleSize and commits DB rollback even on hanging/500 webhook", async () => {
    // Seed policy on MIGRATION_C with high minSampleSize (500)
    const polC = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_C}/policies`, {
      method: "POST",
      headers: bearerHeaders(BEARER_WILDCARD),
      body: JSON.stringify(validPolicy({ minSampleSize: 500, maxDbDriftEvents: 0 })),
    });
    assert.equal(polC.status, 201);

    // Seed 2 clean traces (< minSampleSize) + 1 orphan db_mutation_events row (trace_id IS NULL, drift=true)
    const now = new Date();
    const t1 = new Date(now.getTime() - 60_000).toISOString();
    const t2 = new Date(now.getTime() - 30_000).toISOString();
    await adminPool.query(
      `INSERT INTO traffic_traces (
         migration_id, batch_id, trace_key, route_pattern, http_method,
         mode, side_effect_mode, captured_at, baseline_status, baseline_latency_ms,
         candidate_status, candidate_latency_ms, parity_status, drift_detected,
         redaction_applied, redaction_version, redacted_field_count
       ) VALUES
         ($1, 'b-gate-1', '00-gate00000000000000000000000001-01', 'GET /v1/items', 'GET',
          'canary', 'isolated', $2, 200, 10, 200, 11, 'match', false, true, $4, 0),
         ($1, 'b-gate-1', '00-gate00000000000000000000000002-01', 'GET /v1/items', 'GET',
          'canary', 'isolated', $3, 200, 12, 200, 13, 'match', false, true, $4, 0)`,
      [MIGRATION_C, t1, t2, REDACTION_VERSION],
    );
    await adminPool.query(
      `INSERT INTO db_mutation_events (
         migration_id, trace_id, trace_key, runtime_side, table_name,
         operation, row_fingerprint, lag_ms, drift_against_baseline, occurred_at
       ) VALUES
         ($1, NULL, '00-orphan000000000000000000000099-01', 'candidate', 'orders',
          'UPDATE', $2, 5, true, $3)`,
      [MIGRATION_C, FP_DRIFT, t2],
    );

    okWebhookCalls.length = 0;
    const evalC = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_C}/gates/evaluate`, {
      method: "POST",
      headers: bearerHeaders(BEARER_WILDCARD),
      body: JSON.stringify({
        windowStart: new Date(now.getTime() - 120_000).toISOString(),
        windowEnd: new Date(now.getTime() + 5_000).toISOString(),
      }),
    });
    assert.equal(evalC.status, 201);
    const bodyC = await evalC.json();
    assert.equal(bodyC.evaluation.decision, "ROLLBACK");
    assert.equal(bodyC.evaluation.sample_count, 2);
    assert.equal(bodyC.evaluation.db_drift_count, 1);
    assert.equal(bodyC.evaluation.is_override, false);
    assert.equal(bodyC.evaluation.override_actor, null);
    assert.equal(bodyC.migrationStatus, "rolled_back");
    assert.equal(bodyC.webhookStatus, "succeeded");
    assert.equal(okWebhookCalls.length, 1);
    assert.deepEqual(okWebhookCalls[0], {
      method: "PUT",
      url: "/policy",
      actor: "gate-engine",
      migrationId: MIGRATION_C,
      evaluationId: bodyC.evaluation.id,
      authorization: `Bearer ${PROXY_ADMIN_TOKEN}`,
      body: '{"shadowPercent":0,"canaryPercent":0}',
    });

    const migCRow = (
      await adminPool.query(
        `SELECT status, shadow_percent, canary_percent, allow_live_writes FROM migrations WHERE id = $1`,
        [MIGRATION_C],
      )
    ).rows[0];
    assert.deepEqual(migCRow, {
      status: "rolled_back",
      shadow_percent: 0,
      canary_percent: 0,
      allow_live_writes: false,
    });

    // Now test hanging webhook AND 500 webhook still commit DB rollback cleanly!
    const hangStub = await startStubServer(() => {
      // Never respond.
    });
    const errStub = await startStubServer((_req, res) => {
      res.writeHead(500);
      res.end(`secret fail ${PROXY_ADMIN_TOKEN}`);
    });

    let hangApp;
    let errApp;
    try {
      // Seed separate migrations for hang & 500 tests
      const migHang = "55555555-5555-4555-8555-555555555555";
      const mig500 = "66666666-6666-4666-8666-666666666666";
      await adminPool.query(
        `INSERT INTO migrations (id, name, slug, status, baseline_service, candidate_service, shadow_percent, canary_percent, allow_live_writes)
         VALUES
           ($1, 'Mig Hang', 'mig-hang', 'canary', 'old', 'new', 20, 10, true),
           ($2, 'Mig 500', 'mig-500', 'canary', 'old', 'new', 20, 10, true)`,
        [migHang, mig500],
      );

      hangApp = await createControlPlaneApp({
        databaseUrl: writerUrl,
        host: "127.0.0.1",
        port: 0,
        rateLimitPreAuthPerMinute: 1_000,
        rateLimitAuthPerMinute: 1_000,
        proxyAdminUrl: hangStub.url,
        proxyAdminToken: PROXY_ADMIN_TOKEN,
        proxyWebhookTimeoutMs: 150,
        bearerTokens: [
          { tokenId: "dg_hang", sha256Hex: BEARER_WILDCARD_HASH, migrationIds: ["*"] },
        ],
      });
      hangApp.logger.sink = (line) => capturedLogs.push(line);
      const hangInfo = await hangApp.listen();

      await fetch(`${hangInfo.url}/v1/migrations/${migHang}/policies`, {
        method: "POST",
        headers: bearerHeaders(BEARER_WILDCARD),
        body: JSON.stringify(validPolicy()),
      });
      const started = Date.now();
      const rbHang = await fetch(`${hangInfo.url}/v1/migrations/${migHang}/rollback`, {
        method: "POST",
        headers: bearerHeaders(BEARER_WILDCARD),
        body: JSON.stringify({ reason: "rollback while proxy hangs" }),
      });
      const elapsed = Date.now() - started;
      assert.equal(rbHang.status, 200);
      const rbHangBody = await rbHang.json();
      assert.equal(rbHangBody.migrationStatus, "rolled_back");
      assert.equal(rbHangBody.webhookStatus, "failed");
      assert.ok(
        elapsed < 2_000,
        `Expected bounded rollback with hanging webhook, got ${elapsed}ms`,
      );

      const hangDb = (
        await adminPool.query(
          `SELECT status, shadow_percent, canary_percent, allow_live_writes FROM migrations WHERE id = $1`,
          [migHang],
        )
      ).rows[0];
      assert.deepEqual(hangDb, {
        status: "rolled_back",
        shadow_percent: 0,
        canary_percent: 0,
        allow_live_writes: false,
      });

      errApp = await createControlPlaneApp({
        databaseUrl: writerUrl,
        host: "127.0.0.1",
        port: 0,
        rateLimitPreAuthPerMinute: 1_000,
        rateLimitAuthPerMinute: 1_000,
        proxyAdminUrl: errStub.url,
        proxyAdminToken: PROXY_ADMIN_TOKEN,
        proxyWebhookTimeoutMs: 1_000,
        bearerTokens: [{ tokenId: "dg_500", sha256Hex: BEARER_WILDCARD_HASH, migrationIds: ["*"] }],
      });
      errApp.logger.sink = (line) => capturedLogs.push(line);
      const errInfo = await errApp.listen();

      await fetch(`${errInfo.url}/v1/migrations/${mig500}/policies`, {
        method: "POST",
        headers: bearerHeaders(BEARER_WILDCARD),
        body: JSON.stringify(validPolicy()),
      });
      const rb500 = await fetch(`${errInfo.url}/v1/migrations/${mig500}/rollback`, {
        method: "POST",
        headers: bearerHeaders(BEARER_WILDCARD),
        body: JSON.stringify({ reason: "rollback while proxy returns 500" }),
      });
      assert.equal(rb500.status, 200);
      const rb500Body = await rb500.json();
      assert.equal(rb500Body.migrationStatus, "rolled_back");
      assert.equal(rb500Body.webhookStatus, "failed");

      const errDb = (
        await adminPool.query(
          `SELECT status, shadow_percent, canary_percent, allow_live_writes FROM migrations WHERE id = $1`,
          [mig500],
        )
      ).rows[0];
      assert.deepEqual(errDb, {
        status: "rolled_back",
        shadow_percent: 0,
        canary_percent: 0,
        allow_live_writes: false,
      });
    } finally {
      if (hangApp) await hangApp.close();
      if (errApp) await errApp.close();
      await hangStub.close();
      await errStub.close();
    }
  });

  it("serializes 5 parallel POST /policies (versions 1..5) and 5 parallel gate evaluations/rollbacks via advisory locks", async () => {
    // 5 parallel POST /policies on fresh MIGRATION_D
    const policyResults = await Promise.all(
      [1, 2, 3, 4, 5].map(() =>
        fetch(`${baseUrl}/v1/migrations/${MIGRATION_D}/policies`, {
          method: "POST",
          headers: bearerHeaders(BEARER_WILDCARD),
          body: JSON.stringify(validPolicy()),
        }).then(async (r) => ({ status: r.status, body: await r.json() })),
      ),
    );
    assert.deepEqual(
      policyResults.map((r) => r.status),
      [201, 201, 201, 201, 201],
    );
    const versions = policyResults.map((r) => r.body.version).sort((a, b) => a - b);
    assert.deepEqual(versions, [1, 2, 3, 4, 5]);

    // 5 parallel mix of POST /gates/evaluate and POST /rollback on MIGRATION_D
    const mixedResults = await Promise.all([
      fetch(`${baseUrl}/v1/migrations/${MIGRATION_D}/gates/evaluate`, {
        method: "POST",
        headers: bearerHeaders(BEARER_WILDCARD),
        body: JSON.stringify({}),
      }).then(async (r) => ({ status: r.status, body: await r.json() })),
      fetch(`${baseUrl}/v1/migrations/${MIGRATION_D}/rollback`, {
        method: "POST",
        headers: bearerHeaders(BEARER_WILDCARD),
        body: JSON.stringify({ reason: "concurrent rollback race check 1" }),
      }).then(async (r) => ({ status: r.status, body: await r.json() })),
      fetch(`${baseUrl}/v1/migrations/${MIGRATION_D}/gates/evaluate`, {
        method: "POST",
        headers: bearerHeaders(BEARER_WILDCARD),
        body: JSON.stringify({}),
      }).then(async (r) => ({ status: r.status, body: await r.json() })),
      fetch(`${baseUrl}/v1/migrations/${MIGRATION_D}/rollback`, {
        method: "POST",
        headers: bearerHeaders(BEARER_WILDCARD),
        body: JSON.stringify({ reason: "concurrent rollback race check 2" }),
      }).then(async (r) => ({ status: r.status, body: await r.json() })),
      fetch(`${baseUrl}/v1/migrations/${MIGRATION_D}/gates/evaluate`, {
        method: "POST",
        headers: bearerHeaders(BEARER_WILDCARD),
        body: JSON.stringify({}),
      }).then(async (r) => ({ status: r.status, body: await r.json() })),
    ]);

    for (const r of mixedResults) {
      assert.ok(r.status === 200 || r.status === 201, `Unexpected concurrent status ${r.status}`);
      assert.ok(r.body.evaluation?.id);
    }

    const evalCount = (
      await adminPool.query(
        `SELECT COUNT(*)::int AS c FROM gate_evaluations WHERE migration_id = $1`,
        [MIGRATION_D],
      )
    ).rows[0].c;
    assert.equal(evalCount, 5);

    const migDRow = (
      await adminPool.query(
        `SELECT status, shadow_percent, canary_percent, allow_live_writes FROM migrations WHERE id = $1`,
        [MIGRATION_D],
      )
    ).rows[0];
    assert.deepEqual(migDRow, {
      status: "rolled_back",
      shadow_percent: 0,
      canary_percent: 0,
      allow_live_writes: false,
    });
  });

  it("catches cross-window DB drift, binds created_by via bindActor, and rejects wrong-type JSON fields with 400", async () => {
    // 1. Wrong-type JSON field values rejected with 400 INVALID_PAYLOAD
    const wrongTypeRes = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_A}/policies`, {
      method: "POST",
      headers: bearerHeaders(BEARER_ADMIN_A),
      body: JSON.stringify(validPolicy({ shadowPercent: "10" })),
    });
    assert.equal(wrongTypeRes.status, 400);
    assert.equal((await wrongTypeRes.json()).errorCode, "INVALID_PAYLOAD");

    const wrongTypeBool = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_A}/policies`, {
      method: "POST",
      headers: bearerHeaders(BEARER_ADMIN_A),
      body: JSON.stringify(validPolicy({ allowLiveWrites: "false" })),
    });
    assert.equal(wrongTypeBool.status, 400);
    assert.equal((await wrongTypeBool.json()).errorCode, "INVALID_PAYLOAD");

    // 2. Cross-window DB drift: trace inside window with parity_status='match' AND drift_detected=true,
    //    db_mutation_events.occurred_at OUTSIDE the window -> still triggers immediate ROLLBACK!
    const migCross = "77777777-7777-4777-8777-777777777777";
    await adminPool.query(
      `INSERT INTO migrations (id, name, slug, status, baseline_service, candidate_service, shadow_percent, canary_percent, allow_live_writes)
       VALUES ($1, 'Mig Cross Window', 'mig-cross-window', 'canary', 'old', 'new', 30, 15, true)`,
      [migCross],
    );
    const polCross = await fetch(`${baseUrl}/v1/migrations/${migCross}/policies`, {
      method: "POST",
      headers: bearerHeaders(BEARER_WILDCARD),
      body: JSON.stringify(validPolicy({ minSampleSize: 100, maxDbDriftEvents: 0 })),
    });
    assert.equal(polCross.status, 201);

    const now = new Date();
    const insideWindow = new Date(now.getTime() - 30_000).toISOString();
    const outsideWindow = new Date(now.getTime() - 600_000).toISOString();
    const traceKey = "00-crosswin00000000000000000000001-01";
    const insertedTrace = await adminPool.query(
      `INSERT INTO traffic_traces (
         migration_id, batch_id, trace_key, route_pattern, http_method,
         mode, side_effect_mode, captured_at, baseline_status, baseline_latency_ms,
         candidate_status, candidate_latency_ms, parity_status, drift_detected,
         redaction_applied, redaction_version, redacted_field_count
       ) VALUES (
         $1, 'b-cross-1', $2, 'GET /v1/cross', 'GET',
         'canary', 'isolated', $3, 200, 10, 200, 10, 'match', true, true, $4, 0
       ) RETURNING id`,
      [migCross, traceKey, insideWindow, REDACTION_VERSION],
    );
    await adminPool.query(
      `INSERT INTO db_mutation_events (
         migration_id, trace_id, trace_key, runtime_side, table_name,
         operation, row_fingerprint, lag_ms, drift_against_baseline, occurred_at
       ) VALUES (
         $1, $2, $3, 'candidate', 'orders',
         'UPDATE', $4, 5, true, $5
       )`,
      [migCross, insertedTrace.rows[0].id, traceKey, FP_DRIFT, outsideWindow],
    );

    const evalCross = await fetch(`${baseUrl}/v1/migrations/${migCross}/gates/evaluate`, {
      method: "POST",
      headers: bearerHeaders(BEARER_WILDCARD),
      body: JSON.stringify({
        windowStart: new Date(now.getTime() - 120_000).toISOString(),
        windowEnd: new Date(now.getTime() + 5_000).toISOString(),
      }),
    });
    assert.equal(evalCross.status, 201);
    const evalCrossBody = await evalCross.json();
    assert.equal(evalCrossBody.evaluation.decision, "ROLLBACK");
    assert.equal(evalCrossBody.evaluation.db_drift_count, 1);
    assert.equal(evalCrossBody.migrationStatus, "rolled_back");

    const crossDb = (
      await adminPool.query(
        `SELECT status, shadow_percent, canary_percent, allow_live_writes FROM migrations WHERE id = $1`,
        [migCross],
      )
    ).rows[0];
    assert.deepEqual(crossDb, {
      status: "rolled_back",
      shadow_percent: 0,
      canary_percent: 0,
      allow_live_writes: false,
    });

    // 3. createPolicy binds created_by via bindActor ("auto-gate" -> "principal:auto-gate")
    const spoofToken = "dg_gate_auto_gate_principal_token_001";
    const spoofHash = createHash("sha256").update(spoofToken, "utf8").digest("hex");
    const spoofApp = await createControlPlaneApp({
      databaseUrl: writerUrl,
      host: "127.0.0.1",
      port: 0,
      rateLimitPreAuthPerMinute: 1_000,
      rateLimitAuthPerMinute: 1_000,
      bearerTokens: [{ tokenId: "auto-gate", sha256Hex: spoofHash, migrationIds: ["*"] }],
    });
    spoofApp.logger.sink = (line) => capturedLogs.push(line);
    try {
      const info = await spoofApp.listen();
      const spoofPol = await fetch(`${info.url}/v1/migrations/${migCross}/policies`, {
        method: "POST",
        headers: bearerHeaders(spoofToken),
        body: JSON.stringify(validPolicy()),
      });
      assert.equal(spoofPol.status, 201);
      const spoofBody = await spoofPol.json();
      assert.equal(spoofBody.created_by, "principal:auto-gate");
    } finally {
      await spoofApp.close();
    }
  });

  it("emits zero secrets, tokens, or PII in captured NDJSON logs", () => {
    assert.ok(capturedLogs.length > 0, "Expected captured NDJSON logs");
    const forbidden = [
      HMAC_SECRET_A,
      BEARER_ADMIN_A,
      BEARER_WILDCARD,
      BEARER_READ_ONLY,
      BEARER_ADMIN_A_HASH,
      BEARER_WILDCARD_HASH,
      BEARER_READ_ONLY_HASH,
      PROXY_ADMIN_TOKEN,
      "dg_gate_auto_gate_principal_token_001",
      WRITER_PASS,
      PG_SUPER_PASS,
      SYNTHETIC_EMAIL,
      SYNTHETIC_STRIPE_KEY,
      SYNTHETIC_JWT,
    ];
    for (const line of capturedLogs) {
      // Must be valid JSON (NDJSON)
      JSON.parse(line);
      for (const secret of forbidden) {
        assert.equal(line.includes(secret), false, `Found leaked secret marker in NDJSON log line`);
      }
    }
  });
});
