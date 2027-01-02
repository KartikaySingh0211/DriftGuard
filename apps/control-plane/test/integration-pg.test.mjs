import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  MAX_INGEST_PAYLOAD_BYTES,
  REDACTION_VERSION,
  computeHmacSignature,
} from "@driftguard/contracts";
import pg from "pg";

import { CorrelationRepository, createControlPlaneApp } from "../dist/index.js";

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

const CONTAINER_NAME = "dg-cp-pg";
const PG_SUPER_USER = "postgres";
const PG_SUPER_PASS = "dg_test_super_pw_local";
const PG_DB_NAME = "driftguard_test";
const WRITER_ROLE = "driftguard_writer";
const WRITER_PASS = "dg_test_writer_pw_local";

const MIGRATION_A = "11111111-1111-4111-8111-111111111111";
const MIGRATION_B = "22222222-2222-4222-8222-222222222222";
const MIGRATION_NONEXISTENT = "99999999-9999-4999-8999-999999999999";

const HMAC_KEY_A = "dg_ingest_key_a";
const HMAC_SECRET_A = "integration-test-hmac-secret-a-012345";
const HMAC_KEY_WILDCARD = "dg_ingest_key_all";
const HMAC_SECRET_WILDCARD = "integration-test-hmac-secret-all-9876";

const BEARER_PLAIN_A = "dg_test_bearer_token_migration_a_0001";
const BEARER_HASH_A = createHash("sha256").update(BEARER_PLAIN_A, "utf8").digest("hex");

const FP_1 = "sha256:037bf39a0add00dc5a17793c84c064eaac26e0ff4c10ef989722c86f6a02c37a";
const FP_2 = "sha256:137bf39a0add00dc5a17793c84c064eaac26e0ff4c10ef989722c86f6a02c37b";

const SYNTHETIC_EMAIL = "alice@example.com";
const SYNTHETIC_STRIPE_KEY = ["sk", "live", "51FAKE0000000000000000000000"].join("_");
const SYNTHETIC_JWT =
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
  "eyJzdWIiOiJ1c2VyXzEyMzQ1NiIsImVtYWlsIjoiYWxpY2VAZXhhbXBsZS5jb20ifQ." +
  "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const SYNTHETIC_BEARER_TEXT = "Bearer eyJFAKE_SECRET_IN_BODY_TOKEN_VALUE_123456";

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

function signHeaders(keyId, secret, rawBodyBuf, timestampSeconds = Math.floor(Date.now() / 1000)) {
  const sig = computeHmacSignature(secret, String(timestampSeconds), keyId, rawBodyBuf);
  return {
    "content-type": "application/json",
    "x-driftguard-key-id": keyId,
    "x-driftguard-timestamp": String(timestampSeconds),
    "x-driftguard-signature": sig,
  };
}

function makeTrace(overrides = {}) {
  return {
    traceKey: "00-default000000000000000000000001-01",
    routePattern: "GET /v1/orders/:id",
    httpMethod: "GET",
    mode: "shadow",
    sideEffectMode: "isolated",
    capturedAt: "2026-12-31T14:00:00.000Z",
    baseline: { status: 200, latencyMs: 12, body: { ok: true, id: 1 } },
    candidate: { status: 200, latencyMs: 15, body: { ok: true, id: 1 } },
    redactionApplied: true,
    redactionVersion: REDACTION_VERSION,
    redactedFieldCount: 0,
    ...overrides,
  };
}

function sendRawHttp(port, rawRequestString) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: "127.0.0.1", port });
    const chunks = [];
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error("raw HTTP request timed out"));
    }, 5_000);

    socket.once("connect", () => {
      socket.write(rawRequestString);
    });
    socket.on("data", (chunk) => {
      chunks.push(chunk);
    });
    socket.once("end", () => {
      clearTimeout(timer);
      const raw = Buffer.concat(chunks).toString("utf8");
      const sepIdx = raw.indexOf("\r\n\r\n");
      const head = sepIdx === -1 ? raw : raw.slice(0, sepIdx);
      const body = sepIdx === -1 ? "" : raw.slice(sepIdx + 4);
      const statusLine = head.split("\r\n")[0] ?? "";
      const match = /HTTP\/\d\.\d (\d{3})/.exec(statusLine);
      resolve({
        status: match ? Number(match[1]) : 0,
        head,
        body,
      });
    });
    socket.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

function sendChunkedOverflow(port, totalBytes, chunkSize = 65_536) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: "127.0.0.1",
      port,
      method: "POST",
      path: "/v1/ingest/correlation",
      headers: {
        "Content-Type": "application/json",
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
      finish(new Error("chunked overflow request timed out"), true);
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

    const chunk = Buffer.alloc(chunkSize, 0x61); // 'a'
    let sent = 0;
    const writeNext = () => {
      if (settled || req.destroyed) {
        return;
      }
      while (sent < totalBytes) {
        const remaining = totalBytes - sent;
        const slice = remaining >= chunkSize ? chunk : chunk.subarray(0, remaining);
        sent += slice.byteLength;
        const ok = req.write(slice);
        if (!ok) {
          req.once("drain", writeNext);
          return;
        }
      }
      req.end();
    };
    writeNext();
  });
}

function assertSecurityHeaders(headers) {
  assert.equal(headers.get("cache-control"), "no-store");
  assert.equal(headers.get("x-content-type-options"), "nosniff");
  assert.equal(headers.get("referrer-policy"), "no-referrer");
  assert.equal(headers.get("x-frame-options"), "DENY");
  assert.equal(headers.get("x-powered-by"), null);
}

describe("Control Plane end-to-end integration (live PostgreSQL 16 as driftguard_writer)", () => {
  let startedContainer = false;
  let adminPool;
  let appHandle;
  let baseUrl;
  let serverPort;
  let writerUrl;
  const capturedLogs = [];

  before(async () => {
    const externalWriterUrl = process.env["DRIFTGUARD_TEST_DATABASE_URL"];
    const externalAdminUrl = process.env["DRIFTGUARD_TEST_ADMIN_DATABASE_URL"];
    let adminUrl;

    if (externalWriterUrl) {
      writerUrl = externalWriterUrl;
      adminUrl = externalAdminUrl ?? externalWriterUrl;
    } else {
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
      adminUrl = `postgresql://${PG_SUPER_USER}:${PG_SUPER_PASS}@127.0.0.1:${pgPort}/${PG_DB_NAME}`;
      writerUrl = `postgresql://${WRITER_ROLE}:${WRITER_PASS}@127.0.0.1:${pgPort}/${PG_DB_NAME}`;
      await waitForPostgresReady(adminUrl);
    }

    adminPool = new Pool({ connectionString: adminUrl, max: 5 });

    // Apply versioned schema as superuser.
    const schemaSql = await readFile(SCHEMA_SQL_PATH, "utf8");
    const schema0002Sql = await readFile(SCHEMA_0002_SQL_PATH, "utf8");
    const schema0003Sql = await readFile(SCHEMA_0003_SQL_PATH, "utf8");
    const schema0004Sql = await readFile(SCHEMA_0004_SQL_PATH, "utf8");
    await adminPool.query(schemaSql);
    await adminPool.query(schema0002Sql);
    await adminPool.query(schema0003Sql);
    await adminPool.query(schema0004Sql);

    // Seed migrations A and B (both allow_live_writes = false).
    await adminPool.query(
      `INSERT INTO migrations (id, name, slug, status, baseline_service, candidate_service, allow_live_writes)
       VALUES
         ($1, 'Migration A', 'migration-a', 'shadow', 'svc-a-old', 'svc-a-new', false),
         ($2, 'Migration B', 'migration-b', 'shadow', 'svc-b-old', 'svc-b-new', false)
       ON CONFLICT (id) DO NOTHING`,
      [MIGRATION_A, MIGRATION_B],
    );

    // Create least-privilege driftguard_writer role (NO DELETE, NO TRUNCATE, NO DDL, NO UPDATE on gate_evaluations).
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

    // Boot NestJS control-plane app on ephemeral 127.0.0.1:0 wired to driftguard_writer.
    appHandle = await createControlPlaneApp({
      databaseUrl: writerUrl,
      host: "127.0.0.1",
      port: 0,
      trustProxy: false,
      rateLimitPreAuthPerMinute: 1_000,
      rateLimitAuthPerMinute: 1_000,
      healthCacheTtlMs: 0,
      hmacKeys: [
        {
          keyId: HMAC_KEY_A,
          secret: HMAC_SECRET_A,
          migrationIds: [MIGRATION_A],
        },
        {
          keyId: HMAC_KEY_WILDCARD,
          secret: HMAC_SECRET_WILDCARD,
          migrationIds: ["*"],
        },
      ],
      bearerTokens: [
        {
          tokenId: "dg_bearer_a",
          sha256Hex: BEARER_HASH_A,
          migrationIds: [MIGRATION_A],
        },
      ],
    });

    // Capture NDJSON log lines emitted by StructuredLogger without modifying prod code.
    appHandle.logger.sink = (line) => {
      capturedLogs.push(line);
    };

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
        if (adminPool) {
          await adminPool.end();
        }
      } finally {
        if (startedContainer) {
          tryRemoveContainer();
        }
      }
    }
  });

  it("enforces least-privilege grants on driftguard_writer role directly in PostgreSQL", async () => {
    const writerPool = new Pool({ connectionString: writerUrl, max: 1 });
    try {
      const verRes = await writerPool.query("SELECT version()");
      assert.match(verRes.rows[0].version, /PostgreSQL 16\./);

      await assert.rejects(
        () => writerPool.query("DELETE FROM traffic_traces"),
        (err) => err.code === "42501", // insufficient_privilege
      );
      await assert.rejects(
        () => writerPool.query("TRUNCATE traffic_traces"),
        (err) => err.code === "42501",
      );
      await assert.rejects(
        () => writerPool.query("UPDATE gate_evaluations SET reason = 'tampered'"),
        (err) => err.code === "42501",
      );
      await assert.rejects(
        () => writerPool.query("CREATE TABLE should_fail (id int)"),
        (err) => err.code === "42501",
      );
    } finally {
      await writerPool.end();
    }
  });

  it("GET /v1/healthz returns 200 { status: 'ok' } with security headers and zero leakage", async () => {
    const res = await fetch(`${baseUrl}/v1/healthz`);
    assert.equal(res.status, 200);
    assertSecurityHeaders(res.headers);
    const body = await res.json();
    assert.deepEqual(body, { status: "ok" });
    const raw = JSON.stringify(body);
    assert.equal(raw.includes("127.0.0.1"), false);
    assert.equal(raw.includes("PostgreSQL"), false);
    assert.equal(raw.includes(WRITER_PASS), false);
  });

  it("enforces raw body size limits (413 declared & chunked), 415 media/encoding, 400 smuggling/UTF-8/JSON/proto/%", async () => {
    // Declared Content-Length > 2 MiB -> 413 with Connection: close
    const declaredBig = await sendRawHttp(
      serverPort,
      `POST /v1/ingest/correlation HTTP/1.1\r\n` +
        `Host: 127.0.0.1:${serverPort}\r\n` +
        `Content-Type: application/json\r\n` +
        `Content-Length: ${MAX_INGEST_PAYLOAD_BYTES + 1}\r\n\r\n`,
    );
    assert.equal(declaredBig.status, 413);
    assert.match(declaredBig.head, /\r\nconnection:\s*close\r\n/i);
    assert.equal(JSON.parse(declaredBig.body).errorCode, "PAYLOAD_TOO_LARGE");

    // Chunked overflow > 2 MiB (34 x 64 KiB) -> 413 JSON envelope cleanly (NOT ECONNRESET)
    const chunkedBig = await sendChunkedOverflow(serverPort, 34 * 65_536);
    assert.equal(chunkedBig.status, 413);
    assert.equal(chunkedBig.headers["connection"], "close");
    assert.equal(JSON.parse(chunkedBig.body).errorCode, "PAYLOAD_TOO_LARGE");

    // Non-application/json -> 415
    const plainRes = await fetch(`${baseUrl}/v1/ingest/correlation`, {
      method: "POST",
      headers: { "content-type": "text/plain" },
      body: "hello",
    });
    assert.equal(plainRes.status, 415);
    assert.equal((await plainRes.json()).errorCode, "UNSUPPORTED_MEDIA_TYPE");

    // Content-Encoding: gzip -> 415
    const gzipRes = await fetch(`${baseUrl}/v1/ingest/correlation`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "content-encoding": "gzip",
      },
      body: "{}",
    });
    assert.equal(gzipRes.status, 415);
    assert.equal((await gzipRes.json()).errorCode, "UNSUPPORTED_MEDIA_TYPE");

    // Conflicting duplicate Content-Length -> 400
    const dupCl = await sendRawHttp(
      serverPort,
      `POST /v1/ingest/correlation HTTP/1.1\r\n` +
        `Host: 127.0.0.1:${serverPort}\r\n` +
        `Content-Type: application/json\r\n` +
        `Content-Length: 2\r\n` +
        `Content-Length: 5\r\n` +
        `Connection: close\r\n\r\n{}`,
    );
    assert.equal(dupCl.status, 400);

    // TE + CL smuggling attempt -> 400
    const teCl = await sendRawHttp(
      serverPort,
      `POST /v1/ingest/correlation HTTP/1.1\r\n` +
        `Host: 127.0.0.1:${serverPort}\r\n` +
        `Content-Type: application/json\r\n` +
        `Content-Length: 2\r\n` +
        `Transfer-Encoding: chunked\r\n` +
        `Connection: close\r\n\r\n0\r\n\r\n`,
    );
    assert.equal(teCl.status, 400);

    // Invalid UTF-8 bytes -> 400
    const badUtf8 = Buffer.from([0x7b, 0xc0, 0xaf, 0x7d]);
    const badUtf8Res = await fetch(`${baseUrl}/v1/ingest/correlation`, {
      method: "POST",
      headers: signHeaders(HMAC_KEY_A, HMAC_SECRET_A, badUtf8),
      body: badUtf8,
    });
    assert.equal(badUtf8Res.status, 400);
    assert.equal((await badUtf8Res.json()).errorCode, "INVALID_PAYLOAD");

    // Malformed JSON -> 400
    const badJson = Buffer.from("{not-json", "utf8");
    const badJsonRes = await fetch(`${baseUrl}/v1/ingest/correlation`, {
      method: "POST",
      headers: signHeaders(HMAC_KEY_A, HMAC_SECRET_A, badJson),
      body: badJson,
    });
    assert.equal(badJsonRes.status, 400);
    assert.equal((await badJsonRes.json()).errorCode, "INVALID_PAYLOAD");

    // Prototype pollution key -> 400
    const protoBuf = Buffer.from(
      `{"migrationId":"${MIGRATION_A}","batchId":"b-proto","traces":[{"__proto__":{"polluted":true}}]}`,
      "utf8",
    );
    const protoRes = await fetch(`${baseUrl}/v1/ingest/correlation`, {
      method: "POST",
      headers: signHeaders(HMAC_KEY_A, HMAC_SECRET_A, protoBuf),
      body: protoBuf,
    });
    assert.equal(protoRes.status, 400);
    assert.equal((await protoRes.json()).errorCode, "PROTOTYPE_POLLUTION_REJECTED");

    // Malformed percent encoding in route param -> 400
    const badPct = await sendRawHttp(
      serverPort,
      `GET /v1/migrations/%E0%A4%A HTTP/1.1\r\n` +
        `Host: 127.0.0.1:${serverPort}\r\n` +
        `Authorization: Bearer ${BEARER_PLAIN_A}\r\n` +
        `Connection: close\r\n\r\n`,
    );
    assert.equal(badPct.status, 400);
  });

  it("enforces strict auth precedence, replay skew, query/cookie rejection, and 403-before-404 migration scoping", async () => {
    const bodyBuf = Buffer.from(
      JSON.stringify({
        migrationId: MIGRATION_A,
        batchId: "batch-auth-01",
        traces: [makeTrace({ traceKey: "00-authcheck000000000000000000001-01" })],
      }),
      "utf8",
    );

    // Typoed X-DriftGuard-Sig + valid Bearer -> 401
    const typoRes = await fetch(`${baseUrl}/v1/ingest/correlation`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${BEARER_PLAIN_A}`,
        "x-driftguard-sig": "v1=" + "a".repeat(64),
      },
      body: bodyBuf,
    });
    assert.equal(typoRes.status, 401);
    assert.equal((await typoRes.json()).errorCode, "UNAUTHORIZED");

    // Expired timestamp (±301s) -> 401
    const now = Math.floor(Date.now() / 1000);
    for (const badTs of [now - 301, now + 301]) {
      const expRes = await fetch(`${baseUrl}/v1/ingest/correlation`, {
        method: "POST",
        headers: signHeaders(HMAC_KEY_A, HMAC_SECRET_A, bodyBuf, badTs),
        body: bodyBuf,
      });
      assert.equal(expRes.status, 401, `Expected 401 for ts=${badTs}`);
    }

    // Bearer in query string -> 401
    const qRes = await fetch(`${baseUrl}/v1/migrations?token=${BEARER_PLAIN_A}`);
    assert.equal(qRes.status, 401);

    // Bearer in cookie -> 401
    const cookieRes = await fetch(`${baseUrl}/v1/migrations`, {
      headers: {
        authorization: `Bearer ${BEARER_PLAIN_A}`,
        cookie: `session=${BEARER_PLAIN_A}`,
      },
    });
    assert.equal(cookieRes.status, 401);

    // Valid HMAC carrying Cookie: token=secret -> 401
    const hmacCookieRes = await fetch(`${baseUrl}/v1/ingest/correlation`, {
      method: "POST",
      headers: {
        ...signHeaders(HMAC_KEY_A, HMAC_SECRET_A, bodyBuf),
        cookie: "token=secret",
      },
      body: bodyBuf,
    });
    assert.equal(hmacCookieRes.status, 401);
    assert.equal((await hmacCookieRes.json()).errorCode, "UNAUTHORIZED");

    // Valid HMAC key scoped to Migration A gets 403 (NOT 404!) on Migration B AND non-existent UUID
    for (const targetId of [MIGRATION_B, MIGRATION_NONEXISTENT]) {
      const getRes = await fetch(`${baseUrl}/v1/migrations/${targetId}`, {
        headers: signHeaders(HMAC_KEY_A, HMAC_SECRET_A, Buffer.alloc(0)),
      });
      assert.equal(getRes.status, 403, `Expected 403 for GET /v1/migrations/${targetId}`);
      assert.equal((await getRes.json()).errorCode, "FORBIDDEN");

      const ingestBuf = Buffer.from(
        JSON.stringify({
          migrationId: targetId,
          batchId: "batch-scope-deny",
          traces: [makeTrace({ traceKey: "00-scopedeny000000000000000000001-01" })],
        }),
        "utf8",
      );
      const postRes = await fetch(`${baseUrl}/v1/ingest/correlation`, {
        method: "POST",
        headers: signHeaders(HMAC_KEY_A, HMAC_SECRET_A, ingestBuf),
        body: ingestBuf,
      });
      assert.equal(postRes.status, 403, `Expected 403 for POST ingest to ${targetId}`);
      assert.equal((await postRes.json()).errorCode, "FORBIDDEN");
    }

    // GET /v1/migrations returns ONLY Migration A for scoped Bearer token
    const listRes = await fetch(`${baseUrl}/v1/migrations`, {
      headers: { authorization: `Bearer ${BEARER_PLAIN_A}` },
    });
    assert.equal(listRes.status, 200);
    const listBody = await listRes.json();
    assert.equal(listBody.migrations.length, 1);
    assert.equal(listBody.migrations[0].id, MIGRATION_A);
  });

  it("re-redacts secrets/PII server-side, bounds diffSummary <= 16 KiB, and emits zero secrets in NDJSON logs", async () => {
    const traceKey = "00-redaction000000000000000000001-01";
    const baselineObj = {};
    const candidateObj = {};
    // Create many differing keys so server-side diffSummary exercises truncation/size cap.
    for (let i = 0; i < 200; i += 1) {
      baselineObj[`field_${String(i).padStart(3, "0")}`] = `baseline_val_${i}_${"b".repeat(40)}`;
      candidateObj[`field_${String(i).padStart(3, "0")}`] = `candidate_val_${i}_${"c".repeat(40)}`;
    }
    baselineObj.email = SYNTHETIC_EMAIL;
    baselineObj.apiKey = SYNTHETIC_STRIPE_KEY;
    baselineObj.note = SYNTHETIC_BEARER_TEXT;
    candidateObj.email = SYNTHETIC_EMAIL;
    candidateObj.token = SYNTHETIC_JWT;

    const payload = {
      migrationId: MIGRATION_A,
      batchId: "batch-redaction-proof-01",
      traces: [
        makeTrace({
          traceKey,
          routePattern: `GET /v1/users/${SYNTHETIC_EMAIL}/key/${SYNTHETIC_STRIPE_KEY}`,
          capturedHeaders: {
            "content-type": "application/json",
            "x-request-id": SYNTHETIC_EMAIL,
          },
          baseline: { status: 200, latencyMs: 10, body: baselineObj },
          candidate: { status: 200, latencyMs: 11, body: candidateObj },
          redactionApplied: true,
          redactionVersion: REDACTION_VERSION,
          redactedFieldCount: 0,
        }),
      ],
    };

    const bodyBuf = Buffer.from(JSON.stringify(payload), "utf8");
    const res = await fetch(`${baseUrl}/v1/ingest/correlation`, {
      method: "POST",
      headers: signHeaders(HMAC_KEY_A, HMAC_SECRET_A, bodyBuf),
      body: bodyBuf,
    });
    assert.equal(res.status, 202);
    const ack = await res.json();
    assert.equal(ack.acceptedTraces, 1);
    assert.equal(ack.deduplicatedTraces, 0);
    assert.equal(ack.acceptedMutations, 0);
    assert.equal(ack.rejectedTraces, 0);

    // Query PostgreSQL directly as superuser to verify zero plaintext PII/secrets persisted.
    const dbRes = await adminPool.query(
      `SELECT
         route_pattern,
         captured_headers::text AS captured_headers_text,
         baseline_body::text AS baseline_body_text,
         candidate_body::text AS candidate_body_text,
         diff_summary::text AS diff_summary_text,
         octet_length(diff_summary::text) AS diff_bytes,
         redacted_field_count
       FROM traffic_traces
       WHERE migration_id = $1 AND trace_key = $2`,
      [MIGRATION_A, traceKey],
    );
    assert.equal(dbRes.rows.length, 1);
    const row = dbRes.rows[0];
    assert.ok(
      row.diff_bytes <= 16_384,
      `diff_summary byte length ${row.diff_bytes} exceeded 16384`,
    );
    assert.ok(row.redacted_field_count > 0);

    const combinedPersisted = [
      row.route_pattern,
      row.captured_headers_text,
      row.baseline_body_text,
      row.candidate_body_text,
      row.diff_summary_text,
    ].join("\n");

    for (const secret of [
      SYNTHETIC_EMAIL,
      SYNTHETIC_STRIPE_KEY,
      SYNTHETIC_JWT,
      "eyJFAKE_SECRET_IN_BODY_TOKEN_VALUE_123456",
      HMAC_SECRET_A,
      BEARER_PLAIN_A,
    ]) {
      assert.equal(
        combinedPersisted.includes(secret),
        false,
        `Plaintext secret/PII leaked into PostgreSQL row: ${secret.slice(0, 12)}...`,
      );
    }

    // Verify captured NDJSON logs contain zero secrets/PII.
    const allLogs = capturedLogs.join("\n");
    for (const secret of [
      SYNTHETIC_EMAIL,
      SYNTHETIC_STRIPE_KEY,
      SYNTHETIC_JWT,
      "eyJFAKE_SECRET_IN_BODY_TOKEN_VALUE_123456",
      HMAC_SECRET_A,
      BEARER_PLAIN_A,
    ]) {
      assert.equal(
        allLogs.includes(secret),
        false,
        `Plaintext secret/PII leaked into NDJSON logs: ${secret.slice(0, 12)}...`,
      );
    }

    // Oversized caller-supplied diffSummary (> 16 KiB) is rejected 400 INVALID_PAYLOAD.
    const bigDiffBuf = Buffer.from(
      JSON.stringify({
        migrationId: MIGRATION_A,
        batchId: "batch-oversized-diff-01",
        traces: [
          makeTrace({
            traceKey: "00-bigdiff00000000000000000000001-01",
            baseline: undefined,
            candidate: undefined,
            diffSummary: { pad: "D".repeat(16_385) },
          }),
        ],
      }),
      "utf8",
    );
    const bigDiffRes = await fetch(`${baseUrl}/v1/ingest/correlation`, {
      method: "POST",
      headers: signHeaders(HMAC_KEY_A, HMAC_SECRET_A, bigDiffBuf),
      body: bigDiffBuf,
    });
    assert.equal(bigDiffRes.status, 400);
    assert.equal((await bigDiffRes.json()).errorCode, "INVALID_PAYLOAD");
  });

  it("enforces policy violations: shadow+live_canary, allow_live_writes=false, and redactionApplied=false (422)", async () => {
    const cases = [
      [
        "shadow_live_canary",
        makeTrace({
          traceKey: "00-policy000000000000000000000001-01",
          mode: "shadow",
          sideEffectMode: "live_canary",
        }),
      ],
      [
        "canary_live_disallowed",
        makeTrace({
          traceKey: "00-policy000000000000000000000002-01",
          mode: "canary",
          sideEffectMode: "live_canary",
        }),
      ],
      [
        "redaction_false",
        makeTrace({
          traceKey: "00-policy000000000000000000000003-01",
          redactionApplied: false,
        }),
      ],
    ];

    for (const [label, trace] of cases) {
      const buf = Buffer.from(
        JSON.stringify({ migrationId: MIGRATION_A, batchId: `batch-${label}`, traces: [trace] }),
        "utf8",
      );
      const res = await fetch(`${baseUrl}/v1/ingest/correlation`, {
        method: "POST",
        headers: signHeaders(HMAC_KEY_A, HMAC_SECRET_A, buf),
        body: buf,
      });
      assert.equal(res.status, 422, `Expected 422 for ${label}`);
      const body = await res.json();
      assert.equal(body.errorCode, "POLICY_VIOLATION");
    }
  });

  it("handles replay idempotency without duplicating traces or doubling db_mutation_events", async () => {
    const tk1 = "00-replay000000000000000000000001-01";
    const tk2 = "00-replay000000000000000000000002-01";
    const batch = {
      migrationId: MIGRATION_A,
      batchId: "batch-replay-01",
      traces: [
        makeTrace({
          traceKey: tk1,
          routePattern: "POST /v1/orders",
          httpMethod: "POST",
          dbMutations: [
            {
              runtimeSide: "baseline",
              tableName: "orders",
              operation: "INSERT",
              rowFingerprint: FP_1,
              lagMs: 3,
              driftAgainstBaseline: false,
            },
          ],
        }),
        makeTrace({
          traceKey: tk2,
          routePattern: "POST /v1/orders",
          httpMethod: "POST",
          dbMutations: [
            {
              runtimeSide: "baseline",
              tableName: "orders",
              operation: "INSERT",
              rowFingerprint: FP_1,
              lagMs: 2,
              driftAgainstBaseline: false,
            },
            {
              runtimeSide: "candidate",
              tableName: "orders",
              operation: "INSERT",
              rowFingerprint: FP_2,
              lagMs: 4,
              driftAgainstBaseline: true,
            },
          ],
        }),
      ],
    };

    const bodyBuf = Buffer.from(JSON.stringify(batch), "utf8");
    const ts = Math.floor(Date.now() / 1000);
    const headers = signHeaders(HMAC_KEY_A, HMAC_SECRET_A, bodyBuf, ts);

    const first = await fetch(`${baseUrl}/v1/ingest/correlation`, {
      method: "POST",
      headers,
      body: bodyBuf,
    });
    assert.equal(first.status, 202);
    const firstJson = await first.json();
    assert.equal(firstJson.acceptedTraces, 2);
    assert.equal(firstJson.deduplicatedTraces, 0);
    assert.equal(firstJson.acceptedMutations, 3);
    assert.equal(firstJson.rejectedTraces, 0);

    // Replay identical batch within ±300s
    const second = await fetch(`${baseUrl}/v1/ingest/correlation`, {
      method: "POST",
      headers,
      body: bodyBuf,
    });
    assert.equal(second.status, 202);
    const secondJson = await second.json();
    assert.equal(secondJson.acceptedTraces, 0);
    assert.equal(secondJson.deduplicatedTraces, 2);
    assert.equal(secondJson.acceptedMutations, 0);
    assert.equal(secondJson.rejectedTraces, 0);

    const traceCount = await adminPool.query(
      `SELECT COUNT(*)::int AS c FROM traffic_traces WHERE migration_id = $1 AND trace_key = ANY($2::text[])`,
      [MIGRATION_A, [tk1, tk2]],
    );
    assert.equal(traceCount.rows[0].c, 2);

    const mutCount = await adminPool.query(
      `SELECT COUNT(*)::int AS c FROM db_mutation_events WHERE migration_id = $1 AND trace_key = ANY($2::text[])`,
      [MIGRATION_A, [tk1, tk2]],
    );
    assert.equal(mutCount.rows[0].c, 3);
  });

  it("backfills out-of-order orphan db_mutation_events, monotonically sets drift_detected=true, and isolates cross-migration orphans", async () => {
    const orphanTraceKey = "00-orphan000000000000000000000001-01";

    // Insert orphan mutation events directly into PG for BOTH migration A and migration B.
    const insA = await adminPool.query(
      `INSERT INTO db_mutation_events (migration_id, trace_id, trace_key, runtime_side, table_name, operation, row_fingerprint, drift_against_baseline)
       VALUES ($1, NULL, $2, 'candidate', 'ledger_entries', 'INSERT', $3, true)
       RETURNING id`,
      [MIGRATION_A, orphanTraceKey, FP_2],
    );
    const insB = await adminPool.query(
      `INSERT INTO db_mutation_events (migration_id, trace_id, trace_key, runtime_side, table_name, operation, row_fingerprint, drift_against_baseline)
       VALUES ($1, NULL, $2, 'candidate', 'ledger_entries', 'INSERT', $3, true)
       RETURNING id`,
      [MIGRATION_B, orphanTraceKey, FP_2],
    );

    const orphanIdA = insA.rows[0].id;
    const orphanIdB = insB.rows[0].id;

    // Ingest matching trace for migration A where HTTP status and body MATCH identically.
    const batch = {
      migrationId: MIGRATION_A,
      batchId: "batch-orphan-backfill-01",
      traces: [
        makeTrace({
          traceKey: orphanTraceKey,
          routePattern: "GET /v1/ledger/:id",
          baseline: { status: 200, latencyMs: 5, body: { balanced: true } },
          candidate: { status: 200, latencyMs: 6, body: { balanced: true } },
          driftDetected: false,
        }),
      ],
    };
    const buf = Buffer.from(JSON.stringify(batch), "utf8");
    const res1 = await fetch(`${baseUrl}/v1/ingest/correlation`, {
      method: "POST",
      headers: signHeaders(HMAC_KEY_A, HMAC_SECRET_A, buf),
      body: buf,
    });
    assert.equal(res1.status, 202);
    const res1Json = await res1.json();
    assert.equal(res1Json.acceptedTraces, 1);
    assert.equal(res1Json.acceptedMutations, 0);

    // Verify trace created with drift_detected = true due to backfilled orphan mutation!
    const traceRes = await adminPool.query(
      `SELECT id, parity_status, drift_detected FROM traffic_traces WHERE migration_id = $1 AND trace_key = $2`,
      [MIGRATION_A, orphanTraceKey],
    );
    assert.equal(traceRes.rows.length, 1);
    const traceIdA = traceRes.rows[0].id;
    assert.equal(traceRes.rows[0].parity_status, "match");
    assert.equal(traceRes.rows[0].drift_detected, true);

    // Orphan A backfilled; Orphan B untouched (NULL)!
    const mutA = await adminPool.query(`SELECT trace_id FROM db_mutation_events WHERE id = $1`, [
      orphanIdA,
    ]);
    assert.equal(mutA.rows[0].trace_id, traceIdA);
    const mutB = await adminPool.query(`SELECT trace_id FROM db_mutation_events WHERE id = $1`, [
      orphanIdB,
    ]);
    assert.equal(mutB.rows[0].trace_id, null);

    // Duplicate retry MUST NOT downgrade drift_detected back to false.
    const res2 = await fetch(`${baseUrl}/v1/ingest/correlation`, {
      method: "POST",
      headers: signHeaders(HMAC_KEY_A, HMAC_SECRET_A, buf),
      body: buf,
    });
    assert.equal(res2.status, 202);
    const res2Json = await res2.json();
    assert.equal(res2Json.deduplicatedTraces, 1);
    assert.equal(res2Json.acceptedMutations, 0);

    const traceAfter = await adminPool.query(
      `SELECT drift_detected FROM traffic_traces WHERE id = $1`,
      [traceIdA],
    );
    assert.equal(traceAfter.rows[0].drift_detected, true);
  });

  it("isolates partial batch failures with SAVEPOINT (no 25P02, no PG error leakage)", async () => {
    const goodKey = "00-savepoint-good-000000000000000-01";
    const badKey = "00-savepoint-bad-0000000000000000-01";
    const constraintName = "chk_test_secret_constraint_name_do_not_leak";

    await adminPool.query(
      `ALTER TABLE traffic_traces ADD CONSTRAINT ${constraintName} CHECK (trace_key <> '${badKey}')`,
    );
    try {
      const batch = {
        migrationId: MIGRATION_A,
        batchId: "batch-savepoint-01",
        traces: [
          makeTrace({ traceKey: goodKey }),
          makeTrace({
            traceKey: badKey,
            dbMutations: [
              {
                runtimeSide: "baseline",
                tableName: "orders",
                operation: "INSERT",
                rowFingerprint: FP_1,
                driftAgainstBaseline: false,
              },
            ],
          }),
        ],
      };
      const buf = Buffer.from(JSON.stringify(batch), "utf8");
      const res = await fetch(`${baseUrl}/v1/ingest/correlation`, {
        method: "POST",
        headers: signHeaders(HMAC_KEY_A, HMAC_SECRET_A, buf),
        body: buf,
      });
      assert.equal(res.status, 202);
      const body = await res.json();
      assert.equal(body.acceptedTraces, 1);
      assert.equal(body.deduplicatedTraces, 0);
      assert.equal(body.acceptedMutations, 0);
      assert.equal(body.rejectedTraces, 1);
      assert.deepEqual(body.errors, [
        { index: 1, traceKey: badKey, errorCode: "POLICY_VIOLATION" },
      ]);
      assert.equal(JSON.stringify(body).includes(constraintName), false);
      assert.equal(JSON.stringify(body).includes("25P02"), false);

      const rows = await adminPool.query(
        `SELECT trace_key FROM traffic_traces WHERE migration_id = $1 AND trace_key = ANY($2::text[])`,
        [MIGRATION_A, [goodKey, badKey]],
      );
      assert.deepEqual(
        rows.rows.map((r) => r.trace_key),
        [goodKey],
      );
    } finally {
      await adminPool.query(
        `ALTER TABLE traffic_traces DROP CONSTRAINT IF EXISTS ${constraintName}`,
      );
    }

    // Also prove mutation constraint failure rolls back trace + mutations cleanly (acceptedMutations = 0).
    const mutBadKey = "00-savepoint-mutbad-0000000000000-01";
    const mutConstraint = "chk_test_mut_rollback_do_not_leak";
    await adminPool.query(
      `ALTER TABLE db_mutation_events ADD CONSTRAINT ${mutConstraint} CHECK (trace_key <> '${mutBadKey}')`,
    );
    try {
      const mutBatch = {
        migrationId: MIGRATION_A,
        batchId: "batch-savepoint-mut-01",
        traces: [
          makeTrace({
            traceKey: mutBadKey,
            dbMutations: [
              {
                runtimeSide: "baseline",
                tableName: "orders",
                operation: "INSERT",
                rowFingerprint: FP_1,
                driftAgainstBaseline: false,
              },
            ],
          }),
        ],
      };
      const buf = Buffer.from(JSON.stringify(mutBatch), "utf8");
      const res = await fetch(`${baseUrl}/v1/ingest/correlation`, {
        method: "POST",
        headers: signHeaders(HMAC_KEY_A, HMAC_SECRET_A, buf),
        body: buf,
      });
      assert.equal(res.status, 202);
      const body = await res.json();
      assert.equal(body.acceptedTraces, 0);
      assert.equal(body.deduplicatedTraces, 0);
      assert.equal(body.acceptedMutations, 0);
      assert.equal(body.rejectedTraces, 1);
      assert.deepEqual(body.errors, [
        { index: 0, traceKey: mutBadKey, errorCode: "POLICY_VIOLATION" },
      ]);
      const tRows = await adminPool.query(
        `SELECT COUNT(*)::int AS c FROM traffic_traces WHERE migration_id = $1 AND trace_key = $2`,
        [MIGRATION_A, mutBadKey],
      );
      assert.equal(tRows.rows[0].c, 0);
      const mRows = await adminPool.query(
        `SELECT COUNT(*)::int AS c FROM db_mutation_events WHERE migration_id = $1 AND trace_key = $2`,
        [MIGRATION_A, mutBadKey],
      );
      assert.equal(mRows.rows[0].c, 0);
    } finally {
      await adminPool.query(
        `ALTER TABLE db_mutation_events DROP CONSTRAINT IF EXISTS ${mutConstraint}`,
      );
    }

    // Also prove NUL-byte failure inside repository SAVEPOINT isolates cleanly.
    const repo = appHandle.app.get(CorrelationRepository);
    const spGood2 = "00-savepoint-nul-ok-0000000000000-01";
    const spBad2 = "00-savepoint-nul-bad-000000000000-01";
    const repoRes = await repo.ingestBatch(
      MIGRATION_A,
      {
        migrationId: MIGRATION_A,
        batchId: "batch-savepoint-nul-01",
        traces: [
          makeTrace({ traceKey: spGood2 }),
          makeTrace({
            traceKey: spBad2,
            baseline: { status: 200, latencyMs: 1, body: { bad: "has\u0000nul" } },
          }),
        ],
      },
      "req-sp-nul",
    );
    assert.equal(repoRes.acceptedTraces, 1);
    assert.equal(repoRes.deduplicatedTraces, 0);
    assert.equal(repoRes.acceptedMutations, 0);
    assert.equal(repoRes.rejectedTraces, 1);
    assert.equal(repoRes.errors?.[0]?.index, 1);
    assert.equal(repoRes.errors?.[0]?.errorCode, "INVALID_PAYLOAD");
  });

  it("handles 5 concurrent identical signed batches with zero deadlocks, duplicates, or doubled mutations", async () => {
    const raceKey = "00-race00000000000000000000000001-01";
    const batch = {
      migrationId: MIGRATION_A,
      batchId: "batch-race-01",
      traces: [
        makeTrace({
          traceKey: raceKey,
          dbMutations: [
            {
              runtimeSide: "baseline",
              tableName: "payments",
              operation: "INSERT",
              rowFingerprint: FP_1,
              driftAgainstBaseline: false,
            },
          ],
        }),
      ],
    };
    const buf = Buffer.from(JSON.stringify(batch), "utf8");
    const headers = signHeaders(HMAC_KEY_A, HMAC_SECRET_A, buf);

    const responses = await Promise.all(
      Array.from({ length: 5 }, () =>
        fetch(`${baseUrl}/v1/ingest/correlation`, {
          method: "POST",
          headers,
          body: buf,
        }).then(async (r) => ({ status: r.status, body: await r.json() })),
      ),
    );

    let acceptedSum = 0;
    let duplicatesSum = 0;
    let mutationsSum = 0;
    let rejectedSum = 0;
    for (const r of responses) {
      assert.equal(r.status, 202);
      acceptedSum += r.body.acceptedTraces;
      duplicatesSum += r.body.deduplicatedTraces;
      mutationsSum += r.body.acceptedMutations;
      rejectedSum += r.body.rejectedTraces;
    }
    assert.equal(acceptedSum, 1);
    assert.equal(duplicatesSum, 4);
    assert.equal(mutationsSum, 1);
    assert.equal(rejectedSum, 0);

    const tCount = await adminPool.query(
      `SELECT COUNT(*)::int AS c FROM traffic_traces WHERE migration_id = $1 AND trace_key = $2`,
      [MIGRATION_A, raceKey],
    );
    assert.equal(tCount.rows[0].c, 1);

    const mCount = await adminPool.query(
      `SELECT COUNT(*)::int AS c FROM db_mutation_events WHERE migration_id = $1 AND trace_key = $2`,
      [MIGRATION_A, raceKey],
    );
    assert.equal(mCount.rows[0].c, 1);
  });

  it("serves read endpoints with strict filtering, validation (SQLi/array pollution -> 400), and accurate drift summary", async () => {
    const authHeader = { authorization: `Bearer ${BEARER_PLAIN_A}` };

    // Ingest a dedicated HTTP mismatch trace so parityStatus=mismatch is explicitly covered.
    const mismatchKey = "00-mismatch0000000000000000000001-01";
    const mismatchBuf = Buffer.from(
      JSON.stringify({
        migrationId: MIGRATION_A,
        batchId: "batch-mismatch-01",
        traces: [
          makeTrace({
            traceKey: mismatchKey,
            routePattern: "GET /v1/invoices/:id",
            baseline: { status: 200, latencyMs: 10, body: { total: 100 } },
            candidate: { status: 500, latencyMs: 25, body: { error: "boom" } },
          }),
        ],
      }),
      "utf8",
    );
    const mismatchIngestRes = await fetch(`${baseUrl}/v1/ingest/correlation`, {
      method: "POST",
      headers: signHeaders(HMAC_KEY_A, HMAC_SECRET_A, mismatchBuf),
      body: mismatchBuf,
    });
    assert.equal(mismatchIngestRes.status, 202);
    const mismatchAck = await mismatchIngestRes.json();
    assert.equal(mismatchAck.acceptedTraces, 1);
    assert.equal(mismatchAck.acceptedMutations, 0);

    // Filtered traces list
    const mismatchRes = await fetch(
      `${baseUrl}/v1/migrations/${MIGRATION_A}/traces?parityStatus=mismatch&driftDetected=true&limit=10&offset=0`,
      { headers: authHeader },
    );
    assert.equal(mismatchRes.status, 200);
    const mismatchBody = await mismatchRes.json();
    assert.equal(mismatchBody.traces.length, 1);
    assert.equal(mismatchBody.traces[0].trace_key, mismatchKey);
    assert.equal(mismatchBody.traces[0].parity_status, "mismatch");
    assert.equal(mismatchBody.traces[0].drift_detected, true);

    // routePattern filter
    const routeRes = await fetch(
      `${baseUrl}/v1/migrations/${MIGRATION_A}/traces?routePattern=${encodeURIComponent("GET /v1/ledger/:id")}`,
      { headers: authHeader },
    );
    assert.equal(routeRes.status, 200);
    const routeBody = await routeRes.json();
    assert.equal(routeBody.traces.length, 1);
    assert.equal(routeBody.traces[0].route_pattern, "GET /v1/ledger/:id");

    // Invalid params, SQLi attempt, qs array pollution, limit > 100 -> 400
    const badQueries = [
      "limit=101",
      "limit=0",
      "parityStatus=bogus",
      "driftDetected=maybe",
      "parityStatus[]=match",
      "parityStatus=match&parityStatus=mismatch",
      `routePattern=${encodeURIComponent("GET /a' OR 1=1 --?x=1")}`,
      "unknown=1",
      "__proto__=polluted",
    ];
    for (const q of badQueries) {
      const r = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_A}/traces?${q}`, {
        headers: authHeader,
      });
      assert.equal(r.status, 400, `Expected 400 for query ?${q}`);
    }

    // Mutations endpoint
    const tk2 = "00-replay000000000000000000000002-01";
    const mutRes = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_A}/traces/${tk2}/mutations`, {
      headers: authHeader,
    });
    assert.equal(mutRes.status, 200);
    const mutBody = await mutRes.json();
    assert.equal(mutBody.mutations.length, 2);

    // Verify CorrelationRepository returns ISO strings (NOT Date instances) for all timestamp columns.
    const repo = appHandle.app.get(CorrelationRepository);
    const isoPattern = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
    const repoMigration = await repo.getMigrationById(MIGRATION_A);
    assert.ok(repoMigration !== null);
    assert.equal(typeof repoMigration.created_at, "string");
    assert.equal(typeof repoMigration.updated_at, "string");
    assert.equal(repoMigration.created_at instanceof Date, false);
    assert.equal(repoMigration.updated_at instanceof Date, false);
    assert.match(repoMigration.created_at, isoPattern);
    assert.match(repoMigration.updated_at, isoPattern);

    const repoTraces = await repo.listTraces(MIGRATION_A, {}, { limit: 1, offset: 0 });
    assert.equal(repoTraces.length, 1);
    assert.equal(typeof repoTraces[0].captured_at, "string");
    assert.equal(typeof repoTraces[0].ingested_at, "string");
    assert.equal(repoTraces[0].captured_at instanceof Date, false);
    assert.equal(repoTraces[0].ingested_at instanceof Date, false);
    assert.match(repoTraces[0].captured_at, isoPattern);
    assert.match(repoTraces[0].ingested_at, isoPattern);

    const repoMuts = await repo.listTraceMutations(MIGRATION_A, tk2);
    assert.equal(repoMuts.length, 2);
    for (const m of repoMuts) {
      assert.equal(typeof m.occurred_at, "string");
      assert.equal(typeof m.ingested_at, "string");
      assert.equal(m.occurred_at instanceof Date, false);
      assert.equal(m.ingested_at instanceof Date, false);
      assert.match(m.occurred_at, isoPattern);
      assert.match(m.ingested_at, isoPattern);
    }

    // Drift summary cross-checked directly against PostgreSQL aggregates
    const summaryRes = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_A}/drift-summary`, {
      headers: authHeader,
    });
    assert.equal(summaryRes.status, 200);
    const summary = await summaryRes.json();

    const expectedTraceCount = await adminPool.query(
      `SELECT COUNT(*)::int AS c FROM traffic_traces WHERE migration_id = $1`,
      [MIGRATION_A],
    );
    const expectedOrphansA = await adminPool.query(
      `SELECT COUNT(*)::int AS c FROM db_mutation_events WHERE migration_id = $1 AND trace_id IS NULL`,
      [MIGRATION_A],
    );
    assert.equal(summary.migrationId, MIGRATION_A);
    assert.equal(summary.totalTraces, expectedTraceCount.rows[0].c);
    assert.equal(summary.uncorrelatedOrphanMutations, expectedOrphansA.rows[0].c);
    assert.equal(summary.uncorrelatedOrphanMutations, 0);

    // Migration B should have its 1 uncorrelated orphan mutation visible to wildcard key.
    const summaryBRes = await fetch(`${baseUrl}/v1/migrations/${MIGRATION_B}/drift-summary`, {
      headers: signHeaders(HMAC_KEY_WILDCARD, HMAC_SECRET_WILDCARD, Buffer.alloc(0)),
    });
    assert.equal(summaryBRes.status, 200);
    const summaryB = await summaryBRes.json();
    assert.equal(summaryB.uncorrelatedOrphanMutations, 1);
  });

  it("enforces rate limiting with 429 RATE_LIMITED and Retry-After header", async () => {
    const limitedApp = await createControlPlaneApp({
      databaseUrl: writerUrl,
      host: "127.0.0.1",
      port: 0,
      trustProxy: false,
      rateLimitPreAuthPerMinute: 2,
      rateLimitAuthPerMinute: 10,
      hmacKeys: [
        {
          keyId: HMAC_KEY_A,
          secret: HMAC_SECRET_A,
          migrationIds: [MIGRATION_A],
        },
      ],
    });
    limitedApp.logger.sink = () => {};

    try {
      const info = await limitedApp.listen();
      const hdrs = signHeaders(HMAC_KEY_A, HMAC_SECRET_A, Buffer.alloc(0));
      const r1 = await fetch(`${info.url}/v1/migrations`, { headers: hdrs });
      const r2 = await fetch(`${info.url}/v1/migrations`, { headers: hdrs });
      const r3 = await fetch(`${info.url}/v1/migrations`, { headers: hdrs });

      assert.equal(r1.status, 200);
      assert.equal(r2.status, 200);
      assert.equal(r3.status, 429);
      const body3 = await r3.json();
      assert.equal(body3.errorCode, "RATE_LIMITED");
      assert.ok(Number(r3.headers.get("retry-after")) >= 1);
    } finally {
      await limitedApp.close();
    }
  });
});
