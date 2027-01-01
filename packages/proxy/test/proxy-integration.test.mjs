import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import http from "node:http";
import net from "node:net";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { afterEach, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";
import { REDACTION_VERSION } from "@driftguard/contracts";
import { createProxy } from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, "../dist/cli.js");

const VALID_ADMIN_TOKEN = "admin-bearer-secret-token-0123456789";
const VALID_INGEST_SECRET = "ingest-hmac-secret-token-9876543210";
const VALID_UUID = "5b7c8b8e-4c6e-4d5e-9d1a-1234567890ab";

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(predicate, timeoutMs = 3000, stepMs = 15) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await sleep(stepMs);
  }
  assert.fail(`Timed out after ${timeoutMs}ms waiting for condition`);
}

function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function httpRequest({
  host = "127.0.0.1",
  port,
  method = "GET",
  path = "/",
  headers = {},
  body = null,
  timeoutMs = 5000,
}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host, port, method, path, headers, timeout: timeoutMs }, (res) => {
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("end", () => {
        resolve({
          statusCode: res.statusCode ?? 0,
          headers: res.headers,
          rawHeaders: res.rawHeaders,
          body: Buffer.concat(chunks),
          text: Buffer.concat(chunks).toString("utf8"),
        });
      });
    });
    req.on("timeout", () => {
      req.destroy(new Error(`Client request timed out after ${timeoutMs}ms`));
    });
    req.on("error", reject);
    if (body !== null) {
      req.end(body);
    } else {
      req.end();
    }
  });
}

function sendRawHttp(port, rawPayload, timeoutMs = 2000) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host: "127.0.0.1", port });
    const chunks = [];
    let settled = false;

    const done = (result, isErr = false) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      if (isErr) reject(result);
      else resolve(result);
    };

    const timer = setTimeout(() => {
      done(Buffer.concat(chunks).toString("utf8"));
    }, timeoutMs);

    socket.on("connect", () => {
      socket.write(rawPayload);
    });
    socket.on("data", (chunk) => chunks.push(chunk));
    socket.on("end", () => done(Buffer.concat(chunks).toString("utf8")));
    socket.on("close", () => done(Buffer.concat(chunks).toString("utf8")));
    socket.on("error", (err) => {
      if (chunks.length > 0) {
        done(Buffer.concat(chunks).toString("utf8"));
      } else {
        done(err, true);
      }
    });
  });
}

describe("DriftGuard proxy integration", () => {
  const cleanups = [];

  function trackServer(server) {
    const sockets = new Set();
    server.on("connection", (socket) => {
      sockets.add(socket);
      socket.on("close", () => sockets.delete(socket));
    });
    cleanups.push(async () => {
      for (const s of sockets) s.destroy();
      sockets.clear();
      if (server.listening) {
        await new Promise((resolve) => server.close(resolve));
      }
    });
    return server;
  }

  async function listenServer(handler) {
    const server = trackServer(http.createServer(handler));
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    return { server, port: addr.port, origin: `http://127.0.0.1:${addr.port}` };
  }

  async function startProxy(config) {
    const proxy = createProxy({
      listenHost: "127.0.0.1",
      listenPort: 0,
      adminHost: "127.0.0.1",
      adminPort: 0,
      shutdownTimeoutMs: 1000,
      ...config,
    });
    const info = await proxy.start();
    cleanups.push(() => proxy.close());
    return { proxy, ...info };
  }

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      await fn();
    }
  });

  it("forwards GET/POST intact and streams oversized request body byte-identically while shadow skips it", async () => {
    const baselineSeen = [];
    const candidateSeen = [];
    const traces = [];

    const baseline = await listenServer((req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const body = Buffer.concat(chunks);
        baselineSeen.push({
          method: req.method,
          url: req.url,
          headers: req.headers,
          bodySize: body.byteLength,
          bodyHash: sha256(body),
        });
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            ok: true,
            method: req.method,
            receivedBytes: body.byteLength,
            hash: sha256(body),
          }),
        );
      });
    });

    const candidate = await listenServer((req, res) => {
      candidateSeen.push({ method: req.method, url: req.url });
      req.resume();
      req.on("end", () => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true, side: "candidate" }));
      });
    });

    const { proxy, proxyPort } = await startProxy({
      baselineUrl: baseline.origin,
      candidateUrl: candidate.origin,
      shadowPercent: 100,
      allowNonIdempotentShadow: true, // specifically to test shadow request body size skipping on large POST
      maxShadowRequestBytes: 1024,
      onTrace: (e) => traces.push(e),
    });

    // Small GET passes through and shadows
    const getRes = await httpRequest({ port: proxyPort, method: "GET", path: "/v1/items?page=2" });
    assert.equal(getRes.statusCode, 200);
    assert.deepEqual(JSON.parse(getRes.text).method, "GET");

    await waitFor(() => traces.length === 1 && candidateSeen.length === 1);

    // Large POST > maxShadowRequestBytes streams intact to baseline, skipped by shadow
    const largePayload = Buffer.alloc(10_000, 0x61); // 10 KiB > 1024 byte shadow cap
    const expectedHash = sha256(largePayload);
    const postRes = await httpRequest({
      port: proxyPort,
      method: "POST",
      path: "/v1/upload",
      headers: {
        "content-type": "application/octet-stream",
        "content-length": String(largePayload.byteLength),
        "idempotency-key": "idem-upload-oversized-001",
      },
      body: largePayload,
    });
    assert.equal(postRes.statusCode, 200);
    const parsedPost = JSON.parse(postRes.text);
    assert.equal(parsedPost.receivedBytes, largePayload.byteLength);
    assert.equal(parsedPost.hash, expectedHash);
    assert.equal(baselineSeen[1].bodyHash, expectedHash);

    await waitFor(() => traces.length === 2);
    assert.equal(candidateSeen.length, 1, "Oversized POST must NOT be forwarded to candidate");
    assert.equal(proxy.getMetrics().shadow.skippedOversized >= 1, true);
    assert.equal(traces[1].faultCode, "OVERSIZED");
  });

  it("rejects SSRF, smuggling targets, duplicate Host, conflicting Content-Length, TE+CL, and CRLF", async () => {
    let baselineHits = 0;
    const baseline = await listenServer((_req, res) => {
      baselineHits += 1;
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"ok":true}');
    });
    const candidate = await listenServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"ok":true}');
    });

    const { proxy, proxyPort } = await startProxy({
      baselineUrl: baseline.origin,
      candidateUrl: candidate.origin,
      shadowPercent: 0,
    });

    const attacks = [
      "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\nConnection: close\r\n\r\n",
      "GET //evil.com/path HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
      "GET /\\evil.com HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
      "OPTIONS * HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
      "GET /ok HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\nConnection: close\r\n\r\n",
      "POST /ok HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello",
      "POST /ok HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nConnection: close\r\n\r\n0\r\n\r\n",
      "GET /ok\rX-Injected: 1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
      "GET /ok\x00evil HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
      "GET /ok HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Bad: a\rb\r\nConnection: close\r\n\r\n",
      "GET /ok\r\nX-Injected: 1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
      "GET /ok\nX-Injected: 1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
      "GET /ok HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Bad: val\x00ue\r\nConnection: close\r\n\r\n",
    ];

    for (const raw of attacks) {
      const resp = await sendRawHttp(proxyPort, raw);
      const statusLine = resp.split("\r\n")[0] ?? "";
      assert.match(
        statusLine,
        /^HTTP\/1\.1 400 /,
        `Expected 400 rejection for attack ${JSON.stringify(raw)}, got ${JSON.stringify(statusLine)}`,
      );
    }

    assert.equal(baselineHits, 0, "None of the malformed/SSRF requests should reach baseline");
    assert.equal(proxy.getMetrics().rejectedRequests >= 4, true);
  });

  it("enforces header hygiene, Host rewrite, trustProxy toggle, and never follows 302 redirects", async () => {
    const baselineHeaders = [];
    const redirectTarget = await listenServer((_req, res) => {
      redirectTargetHit = true;
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"secret":"redirect-target"}');
    });
    let redirectTargetHit = false;

    const baseline = await listenServer((req, res) => {
      baselineHeaders.push(req.headers);
      if (req.url === "/redirect") {
        res.writeHead(302, {
          location: `${redirectTarget.origin}/steal`,
          "content-type": "text/plain",
        });
        res.end("redirecting");
        return;
      }
      res.writeHead(200, {
        "content-type": "application/json",
        connection: "X-Resp-Hop",
        "x-resp-hop": "should-be-stripped",
        "x-safe-resp": "keep-me",
      });
      res.end('{"ok":true}');
    });

    const candidate = await listenServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"ok":true}');
    });

    // trustProxy: false (default)
    const pUntrusted = await startProxy({
      baselineUrl: baseline.origin,
      candidateUrl: candidate.origin,
      trustProxy: false,
      shadowPercent: 0,
    });

    const r1 = await httpRequest({
      port: pUntrusted.proxyPort,
      path: "/headers",
      headers: {
        host: "spoofed.evil.internal",
        connection: "X-Custom-Hop",
        "x-custom-hop": "drop-req-hop",
        "x-driftguard-trace-key": "spoofed-trace-key-attempt",
        "x-driftguard-actor": "spoofed-actor",
        "x-forwarded-for": "1.2.3.4",
        forwarded: "for=1.2.3.4",
        "x-normal-header": "kept",
      },
    });
    assert.equal(r1.statusCode, 200);
    assert.equal(r1.headers["x-resp-hop"], undefined);
    assert.equal(r1.headers["x-safe-resp"], "keep-me");

    const seen1 = baselineHeaders[0];
    assert.equal(seen1["host"], `127.0.0.1:${baseline.port}`);
    assert.equal(seen1["x-custom-hop"], undefined);
    assert.equal(seen1["x-driftguard-actor"], undefined);
    assert.notEqual(seen1["x-driftguard-trace-key"], "spoofed-trace-key-attempt");
    assert.equal(seen1["x-forwarded-for"], undefined);
    assert.equal(seen1["forwarded"], undefined);
    assert.equal(seen1["x-normal-header"], "kept");

    // 302 redirect is returned directly, NOT followed
    const redirRes = await httpRequest({ port: pUntrusted.proxyPort, path: "/redirect" });
    assert.equal(redirRes.statusCode, 302);
    assert.equal(redirRes.headers["location"], `${redirectTarget.origin}/steal`);
    assert.equal(redirectTargetHit, false);

    // trustProxy: true preserves X-Forwarded-* while STILL stripping X-DriftGuard-*
    const pTrusted = await startProxy({
      baselineUrl: baseline.origin,
      candidateUrl: candidate.origin,
      trustProxy: true,
      shadowPercent: 0,
    });
    const r2 = await httpRequest({
      port: pTrusted.proxyPort,
      path: "/headers-trusted",
      headers: {
        "x-forwarded-for": "203.0.113.9",
        "x-driftguard-actor": "still-stripped",
      },
    });
    assert.equal(r2.statusCode, 200);
    const seen2 = baselineHeaders[baselineHeaders.length - 1];
    assert.equal(seen2["x-forwarded-for"], "203.0.113.9");
    assert.equal(seen2["x-driftguard-actor"], undefined);
  });

  it("isolates baseline from candidate reset_socket, hang, slow_drip, 500 spike, oversized body, and gzip bomb", async () => {
    const traces = [];
    const baseline = await listenServer((req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, path: req.url }));
    });

    const candidate = await listenServer((req, res) => {
      if (req.url === "/reset_socket") {
        req.socket.destroy();
        return;
      }
      if (req.url === "/hang") {
        // Never respond
        return;
      }
      if (req.url === "/slow_drip") {
        res.writeHead(200, { "content-type": "application/json" });
        res.write('{"partial":');
        const timer = setInterval(() => {
          if (res.destroyed || res.writableEnded) {
            clearInterval(timer);
            return;
          }
          res.write("1");
        }, 25);
        res.on("close", () => clearInterval(timer));
        return;
      }
      if (req.url === "/http_500_spike") {
        res.writeHead(500, { "content-type": "application/json" });
        res.end('{"error":"boom"}');
        return;
      }
      if (req.url === "/oversized_body") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ data: "X".repeat(20_000) }));
        return;
      }
      if (req.url === "/gzip_bomb") {
        // Valid gzip payload whose decompressed size would be huge (512 KiB zeros)
        const compressed = zlib.gzipSync(Buffer.alloc(512 * 1024, 0x41));
        res.writeHead(200, {
          "content-type": "application/json",
          "content-encoding": "gzip",
          "content-length": String(compressed.byteLength),
        });
        res.end(compressed);
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"ok":true}');
    });

    const { proxy, proxyPort } = await startProxy({
      baselineUrl: baseline.origin,
      candidateUrl: candidate.origin,
      shadowPercent: 100,
      candidateTimeoutMs: 80,
      maxCandidateResponseBytes: 4096,
      onTrace: (e) => traces.push(e),
    });

    const faultPaths = [
      "/reset_socket",
      "/hang",
      "/slow_drip",
      "/http_500_spike",
      "/oversized_body",
      "/gzip_bomb",
    ];

    for (const p of faultPaths) {
      const t0 = performance.now();
      const res = await httpRequest({ port: proxyPort, path: p });
      const elapsed = performance.now() - t0;
      assert.equal(res.statusCode, 200, `Baseline failed on candidate fault ${p}`);
      assert.deepEqual(JSON.parse(res.text), { ok: true, path: p });
      assert.equal(
        elapsed < 150,
        true,
        `Baseline stalled (${elapsed.toFixed(1)}ms) on candidate fault ${p}`,
      );
    }

    await waitFor(() => traces.length === faultPaths.length, 3000);

    const byPath = new Map(traces.map((t) => [t.routePattern, t]));
    assert.equal(byPath.get("/reset_socket").faultCode, "RESET");
    assert.equal(byPath.get("/hang").faultCode, "TIMEOUT");
    assert.equal(byPath.get("/slow_drip").faultCode, "TIMEOUT");
    assert.equal(byPath.get("/http_500_spike").candidate.status, 500);
    assert.equal(byPath.get("/oversized_body").faultCode, "OVERSIZED");
    assert.equal(byPath.get("/oversized_body").candidate.body, null);
    assert.equal(byPath.get("/oversized_body").candidate.bodyTruncated, true);

    const gzipTrace = byPath.get("/gzip_bomb");
    assert.equal(gzipTrace.candidate.body, null);
    assert.equal(gzipTrace.candidate.bodyTruncated, true);
    assert.equal(proxy.getMetrics().shadow.skippedEncoding >= 1, true);
    assert.equal(proxy.getMetrics().baselineErrors, 0);
  });

  it("never sends POST/PUT/PATCH/DELETE to candidate under default safety flags even at 100% shadow/canary", async () => {
    const candidateHits = [];
    const baseline = await listenServer((req, res) => {
      req.resume();
      req.on("end", () => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ side: "baseline", method: req.method }));
      });
    });
    const candidate = await listenServer((req, res) => {
      candidateHits.push({ method: req.method, url: req.url });
      req.resume();
      req.on("end", () => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ side: "candidate", method: req.method }));
      });
    });

    const methods = ["POST", "PUT", "PATCH", "DELETE"];

    for (const cfg of [
      { shadowPercent: 100, canaryPercent: 0 },
      { shadowPercent: 0, canaryPercent: 100 },
    ]) {
      const { proxy, proxyPort } = await startProxy({
        baselineUrl: baseline.origin,
        candidateUrl: candidate.origin,
        allowNonIdempotentShadow: false,
        allowLiveWrites: false,
        ...cfg,
      });

      for (const method of methods) {
        const body = '{"item":"book"}';
        const res = await httpRequest({
          port: proxyPort,
          method,
          path: "/v1/orders",
          headers: {
            "content-type": "application/json",
            "content-length": String(Buffer.byteLength(body, "utf8")),
          },
          body,
        });
        assert.equal(res.statusCode, 200, `${method} should succeed at baseline`);
        assert.deepEqual(JSON.parse(res.text), { side: "baseline", method });
      }

      await sleep(50);
      assert.equal(proxy.getMetrics().shadow.skippedNonIdempotent, 4);
      await proxy.close();
    }

    assert.equal(candidateHits.length, 0, "No non-idempotent write may ever reach candidate");
  });

  it("supports canary GET, returns safe 504 on canary timeout without raw err.message, and leaks no trace on mid-body disconnect", async () => {
    const traces = [];
    const baseline = await listenServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"side":"baseline"}');
    });
    const candidate = await listenServer((req, res) => {
      if (req.url === "/slow-canary") {
        // hang past candidateTimeoutMs
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"side":"canary"}');
    });

    const { proxyPort } = await startProxy({
      baselineUrl: baseline.origin,
      candidateUrl: candidate.origin,
      canaryPercent: 100,
      shadowPercent: 0,
      candidateTimeoutMs: 70,
      onTrace: (e) => traces.push(e),
    });

    // Canary GET works cleanly
    const okRes = await httpRequest({ port: proxyPort, path: "/canary-ok" });
    assert.equal(okRes.statusCode, 200);
    assert.deepEqual(JSON.parse(okRes.text), { side: "canary" });

    // Canary timeout returns safe 504 JSON without internal error details
    const timeoutRes = await httpRequest({ port: proxyPort, path: "/slow-canary" });
    assert.equal(timeoutRes.statusCode, 504);
    const parsedTimeout = JSON.parse(timeoutRes.text);
    assert.equal(parsedTimeout.errorCode, "UPSTREAM_TIMEOUT");
    assert.equal(parsedTimeout.message, "Candidate upstream timed out");
    assert.equal(typeof parsedTimeout.requestId, "string");
    assert.equal(timeoutRes.text.includes("ABORT_ERR"), false);
    assert.equal(timeoutRes.text.includes("ECONN"), false);
    assert.equal(timeoutRes.text.includes("stack"), false);

    // Client disconnect mid-body on shadow-selected POST emits no leaked correlation trace
    const shadowTraces = [];
    const pShadow = await startProxy({
      baselineUrl: baseline.origin,
      candidateUrl: candidate.origin,
      shadowPercent: 100,
      allowNonIdempotentShadow: true,
      onTrace: (e) => shadowTraces.push(e),
    });

    await new Promise((resolve) => {
      const sock = net.connect({ host: "127.0.0.1", port: pShadow.proxyPort }, () => {
        sock.write(
          'POST /half-body HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 500\r\n\r\n{"partial":',
        );
        setTimeout(() => {
          sock.destroy();
          resolve();
        }, 30);
      });
    });

    await sleep(100);
    assert.equal(
      shadowTraces.length,
      0,
      `Expected zero leaked correlation traces after mid-body disconnect, got ${shadowTraces.length}`,
    );
  });

  it("isolates admin server, enforces bearer auth, protects secrets, validates PUT /policy, and emits low-cardinality metrics", async () => {
    const logs = [];
    const baseline = await listenServer((req, res) => {
      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ from: "baseline", path: req.url }));
    });
    const candidate = await listenServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"ok":true}');
    });

    const { proxyPort, adminPort } = await startProxy({
      baselineUrl: baseline.origin,
      candidateUrl: candidate.origin,
      adminToken: VALID_ADMIN_TOKEN,
      migrationId: VALID_UUID,
      ingestUrl: "http://127.0.0.1:19998",
      ingestKeyId: "k-test",
      ingestHmacSecret: VALID_INGEST_SECRET,
      shadowPercent: 10,
      canaryPercent: 0,
      onLog: (line) => logs.push(line),
    });

    // Public proxy port MUST NOT serve admin routes (deterministic: canaryPercent is 0)
    for (const adminPath of ["/healthz", "/metrics", "/policy"]) {
      const pubRes = await httpRequest({ port: proxyPort, path: adminPath });
      assert.equal(pubRes.statusCode, 404);
      assert.deepEqual(JSON.parse(pubRes.text), { from: "baseline", path: adminPath });
    }

    // Admin routes require valid Bearer token
    for (const adminPath of ["/healthz", "/metrics", "/policy"]) {
      const unauth = await httpRequest({ port: adminPort, path: adminPath });
      assert.equal(unauth.statusCode, 401);
      const wrong = await httpRequest({
        port: adminPort,
        path: adminPath,
        headers: { authorization: "Bearer wrong-token-0000000000" },
      });
      assert.equal(wrong.statusCode, 401);
    }

    const authHeaders = { authorization: `Bearer ${VALID_ADMIN_TOKEN}` };

    // Enable canaryPercent: 5 for subsequent PUT /policy validation checks
    const enableCanary = await httpRequest({
      port: adminPort,
      method: "PUT",
      path: "/policy",
      headers: { ...authHeaders, "content-type": "application/json" },
      body: JSON.stringify({ canaryPercent: 5 }),
    });
    assert.equal(enableCanary.statusCode, 200);
    assert.equal(JSON.parse(enableCanary.text).canaryPercent, 5);

    // GET /healthz
    const health = await httpRequest({ port: adminPort, path: "/healthz", headers: authHeaders });
    assert.equal(health.statusCode, 200);
    assert.equal(JSON.parse(health.text).status, "ok");

    // GET /policy never leaks adminToken or ingestHmacSecret
    const polGet = await httpRequest({ port: adminPort, path: "/policy", headers: authHeaders });
    assert.equal(polGet.statusCode, 200);
    assert.equal(polGet.text.includes(VALID_ADMIN_TOKEN), false);
    assert.equal(polGet.text.includes(VALID_INGEST_SECRET), false);
    assert.equal(polGet.text.includes("adminToken"), false);
    assert.equal(polGet.text.includes("ingestHmacSecret"), false);

    // PUT /policy valid atomic update + audit log
    const polPut = await httpRequest({
      port: adminPort,
      method: "PUT",
      path: "/policy",
      headers: {
        ...authHeaders,
        "content-type": "application/json",
        "x-driftguard-actor": "ops-engineer",
      },
      body: JSON.stringify({ shadowPercent: 25, dropPolicy: "drop_oldest" }),
    });
    assert.equal(polPut.statusCode, 200);
    const updated = JSON.parse(polPut.text);
    assert.equal(updated.shadowPercent, 25);
    assert.equal(updated.canaryPercent, 5);
    assert.equal(updated.dropPolicy, "drop_oldest");

    const auditLog = logs
      .map((line) => JSON.parse(line))
      .find((entry) => entry.event === "policy_updated" && entry.actor === "ops-engineer");
    assert.ok(auditLog, "Expected policy_updated audit log entry");
    assert.equal(auditLog.actor, "ops-engineer");
    assert.deepEqual(auditLog.changedFields.sort(), ["dropPolicy", "shadowPercent"]);

    // Reject immutable fields
    for (const field of [
      "baselineUrl",
      "candidateUrl",
      "adminToken",
      "allowLiveWrites",
      "allowNonIdempotentShadow",
      "sideEffectMode",
    ]) {
      const bad = await httpRequest({
        port: adminPort,
        method: "PUT",
        path: "/policy",
        headers: { ...authHeaders, "content-type": "application/json" },
        body: JSON.stringify({ [field]: "mutated" }),
      });
      assert.equal(bad.statusCode, 400, `Expected 400 for immutable field ${field}`);
    }

    // Reject shadowPercent + canaryPercent > 100
    const sumBad = await httpRequest({
      port: adminPort,
      method: "PUT",
      path: "/policy",
      headers: { ...authHeaders, "content-type": "application/json" },
      body: JSON.stringify({ shadowPercent: 98 }),
    });
    assert.equal(sumBad.statusCode, 422);

    // 415 on non-JSON
    const badCt = await httpRequest({
      port: adminPort,
      method: "PUT",
      path: "/policy",
      headers: { ...authHeaders, "content-type": "text/plain" },
      body: '{"shadowPercent":10}',
    });
    assert.equal(badCt.statusCode, 415);

    // 413 on > 16 KiB returns connection: close
    const tooLarge = await httpRequest({
      port: adminPort,
      method: "PUT",
      path: "/policy",
      headers: { ...authHeaders, "content-type": "application/json" },
      body: JSON.stringify({ pad: "A".repeat(17 * 1024) }),
    });
    assert.equal(tooLarge.statusCode, 413);
    assert.equal(tooLarge.headers["connection"], "close");

    // Duplicate Authorization headers (rawHeaders count > 1) rejected with 401
    const dupAuthResp = await sendRawHttp(
      adminPort,
      `GET /policy HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer ${VALID_ADMIN_TOKEN}\r\nAuthorization: Bearer ${VALID_ADMIN_TOKEN}\r\nConnection: close\r\n\r\n`,
    );
    assert.match(dupAuthResp.split("\r\n")[0] ?? "", /^HTTP\/1\.1 401 /);

    // Reject prototype-pollution keys without corrupting active policy
    const protoRes = await httpRequest({
      port: adminPort,
      method: "PUT",
      path: "/policy",
      headers: { ...authHeaders, "content-type": "application/json" },
      body: '{"shadowPercent":99,"__proto__":{"polluted":true}}',
    });
    assert.equal(protoRes.statusCode, 400);
    assert.equal({}.polluted, undefined);

    const polAfter = await httpRequest({ port: adminPort, path: "/policy", headers: authHeaders });
    assert.equal(JSON.parse(polAfter.text).shadowPercent, 25);

    // Hit proxy with secret query string to prove metrics stay low-cardinality
    await httpRequest({
      port: proxyPort,
      path: "/v1/orders/ord_12345?token=SUPER_SECRET_QUERY_TOKEN_999&email=alice@example.com",
    });

    const metricsRes = await httpRequest({
      port: adminPort,
      path: "/metrics",
      headers: authHeaders,
    });
    assert.equal(metricsRes.statusCode, 200);
    assert.match(metricsRes.headers["content-type"], /^text\/plain/);
    const prom = metricsRes.text;
    assert.equal(prom.includes("driftguard_proxy_requests_total"), true);
    assert.equal(prom.includes("ord_12345"), false);
    assert.equal(prom.includes("SUPER_SECRET_QUERY_TOKEN_999"), false);
    assert.equal(prom.includes("alice@example.com"), false);
    assert.equal(prom.includes("dg-"), false);
    assert.equal(prom.includes("?"), false);
    // Only allowed label keys are class= and reason=
    const labelMatches = [...prom.matchAll(/\{([^}]+)\}/g)].map((m) => m[1]);
    for (const labelSet of labelMatches) {
      assert.match(
        labelSet,
        /^(?:class="(?:2xx|3xx|4xx|5xx|other)"|reason="(?:drop_newest|drop_oldest|stale|concurrency|non_idempotent|oversized|encoding|duplicate_write|missing_idempotency_key|invalid_idempotency_key|conflicting_idempotency_key|idempotency_cache_full|method_override)")$/,
      );
    }
  });

  it("redacts headers, query strings, nested JSON secrets/PII, and non-JSON raw text before trace/log egress", async () => {
    const traces = [];
    const logs = [];
    const secretBearer = "SYNTH_BEARER_SECRET_XYZ_987654";
    const secretCookie = "session_id=SYNTH_COOKIE_SECRET_123";
    const secretQuery = "SYNTH_QUERY_TOKEN_ABC_555";
    const secretEmail = "victim.user@example.org";
    const secretPassword = "synthetic-db-password-never-log";
    const secretRawText = "SYNTH_RAW_TEXT_SECRET_TOKEN_777";

    const baseline = await listenServer((req, res) => {
      if (req.url.startsWith("/raw-text")) {
        res.writeHead(200, { "content-type": "text/plain" });
        res.end(`Bearer ${secretRawText} email=${secretEmail}`);
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          orderId: "ord_safe_1",
          nested: {
            password: secretPassword,
            contactEmail: secretEmail,
            token: `Bearer ${secretBearer}`,
          },
        }),
      );
    });
    const candidate = await listenServer((req, res) => {
      if (req.url.startsWith("/raw-text")) {
        res.writeHead(200, { "content-type": "text/plain" });
        res.end(`Bearer ${secretRawText} email=${secretEmail}`);
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          orderId: "ord_safe_1",
          nested: {
            password: secretPassword,
            contactEmail: secretEmail,
            token: `Bearer ${secretBearer}`,
          },
        }),
      );
    });

    const { proxyPort } = await startProxy({
      baselineUrl: baseline.origin,
      candidateUrl: candidate.origin,
      shadowPercent: 100,
      onTrace: (e) => traces.push(e),
      onLog: (line) => logs.push(line),
    });

    const jsonRes = await httpRequest({
      port: proxyPort,
      path: `/v1/profile?token=${secretQuery}&email=${encodeURIComponent(secretEmail)}`,
      headers: {
        authorization: `Bearer ${secretBearer}`,
        cookie: secretCookie,
        "x-request-id": "req-redaction-1",
      },
    });
    assert.equal(jsonRes.statusCode, 200);

    const rawRes = await httpRequest({
      port: proxyPort,
      path: `/raw-text?token=${secretQuery}`,
      headers: {
        authorization: `Bearer ${secretBearer}`,
        cookie: secretCookie,
      },
    });
    assert.equal(rawRes.statusCode, 200);

    await waitFor(() => traces.length === 2);

    const allTracesText = JSON.stringify(traces);
    const allLogsText = logs.join("\n");
    const forbidden = [
      secretBearer,
      secretCookie,
      secretQuery,
      secretEmail,
      secretPassword,
      secretRawText,
      "?",
    ];

    for (const needle of forbidden) {
      assert.equal(
        allTracesText.includes(needle),
        false,
        `Forbidden secret/PII/query substring leaked into traces: ${needle}`,
      );
      assert.equal(
        allLogsText.includes(needle),
        false,
        `Forbidden secret/PII/query substring leaked into logs: ${needle}`,
      );
    }

    for (const trace of traces) {
      assert.equal(trace.redactionApplied, true);
      assert.equal(trace.redactionVersion, REDACTION_VERSION);
      if (trace.capturedHeaders !== null) {
        assert.equal(trace.capturedHeaders["authorization"], undefined);
        assert.equal(trace.capturedHeaders["cookie"], undefined);
      }
    }
    assert.equal(traces[0].capturedHeaders["x-request-id"], "req-redaction-1");
    assert.equal(traces[1].capturedHeaders, null);
    assert.equal(traces[0].baseline.body.orderId, "ord_safe_1");
    assert.equal(traces[0].redactedFieldCount > 0, true);
    assert.equal(traces[1].baseline.body, null);
    assert.equal(traces[1].candidate.body, null);
  });

  it("close() resolves promptly and aborts hanging shadow requests cleanly", async () => {
    let candidateStarted = 0;
    const baseline = await listenServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"ok":true}');
    });
    const candidate = await listenServer((_req, _res) => {
      candidateStarted += 1;
      // Intentionally hang far beyond shutdown
    });

    const proxy = createProxy({
      listenHost: "127.0.0.1",
      listenPort: 0,
      adminHost: "127.0.0.1",
      adminPort: 0,
      baselineUrl: baseline.origin,
      candidateUrl: candidate.origin,
      shadowPercent: 100,
      candidateTimeoutMs: 10_000,
      shutdownTimeoutMs: 500,
    });
    const { proxyPort } = await proxy.start();

    const r = await httpRequest({ port: proxyPort, path: "/trigger-hang" });
    assert.equal(r.statusCode, 200);
    await waitFor(() => candidateStarted === 1);

    const t0 = performance.now();
    await proxy.close();
    const elapsedMs = performance.now() - t0;

    assert.equal(
      elapsedMs < 1000,
      true,
      `Graceful shutdown took too long: ${elapsedMs.toFixed(1)}ms`,
    );
    assert.equal(proxy.getMetrics().shuttingDown, true);
    assert.equal(proxy.getMetrics().shadow.inFlight, 0);
  });

  it("skips shadow capture immediately when Content-Length exceeds maxShadowRequestBytes", async () => {
    const traces = [];
    let candidateHits = 0;
    const baseline = await listenServer((req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ received: Buffer.concat(chunks).byteLength }));
      });
    });
    const candidate = await listenServer((_req, res) => {
      candidateHits += 1;
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"ok":true}');
    });

    const { proxy, proxyPort } = await startProxy({
      baselineUrl: baseline.origin,
      candidateUrl: candidate.origin,
      shadowPercent: 100,
      allowNonIdempotentShadow: true,
      maxShadowRequestBytes: 128,
      onTrace: (e) => traces.push(e),
    });

    // Send declared Content-Length > maxShadowRequestBytes in small 32-byte chunks
    const payload = Buffer.alloc(512, 0x62);
    const res = await httpRequest({
      port: proxyPort,
      method: "POST",
      path: "/declared-oversized",
      headers: {
        "content-type": "application/octet-stream",
        "content-length": String(payload.byteLength),
        "idempotency-key": "idem-declared-oversized-001",
      },
      body: payload,
    });
    assert.equal(res.statusCode, 200);
    assert.deepEqual(JSON.parse(res.text), { received: 512 });

    await waitFor(() => traces.length === 1);
    assert.equal(candidateHits, 0);
    assert.equal(proxy.getMetrics().shadow.skippedOversized, 1);
    assert.equal(traces[0].faultCode, "OVERSIZED");
  });

  it("CLI rejects unknown secret-bearing flag with exit 2 without echoing the secret to stderr", () => {
    const rawSecret = "MY_RAW_SECRET_999";
    const result = spawnSync(process.execPath, [CLI_PATH, `--admin-token=${rawSecret}`], {
      encoding: "utf8",
      timeout: 5000,
    });
    assert.equal(result.status, 2);
    assert.equal(
      result.stderr.includes(rawSecret),
      false,
      `Secret echoed to stderr: ${result.stderr}`,
    );
    assert.equal(
      result.stdout.includes(rawSecret),
      false,
      `Secret echoed to stdout: ${result.stdout}`,
    );
  });
});
