import assert from "node:assert/strict";
import http from "node:http";
import { afterEach, describe, it } from "node:test";
import {
  IdempotencyGuard,
  ProxyConfigError,
  createProxy,
  extractIdempotencyKey,
  hasMethodOverrideHeader,
  normalizeProxyConfig,
  validateRuntimePolicyPatch,
} from "../dist/index.js";

const VALID_UUID_A = "5b7c8b8e-4c6e-4d5e-9d1a-1234567890ab";
const VALID_UUID_B = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const VALID_ADMIN_TOKEN = "admin-bearer-secret-token-0123456789";

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(predicate, timeoutMs = 4000, stepMs = 15) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await sleep(stepMs);
  }
  assert.fail(`Timed out after ${timeoutMs}ms waiting for condition`);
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
    const req = http.request(
      { host, port, method, path, headers, timeout: timeoutMs },
      (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () => {
          const buf = Buffer.concat(chunks);
          resolve({
            statusCode: res.statusCode ?? 0,
            headers: res.headers,
            rawHeaders: res.rawHeaders,
            body: buf,
            text: buf.toString("utf8"),
          });
        });
      },
    );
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

describe("write-guard unit tests", () => {
  describe("extractIdempotencyKey", () => {
    it("returns key: null when no idempotency header is present", () => {
      assert.deepEqual(extractIdempotencyKey([]), { ok: true, key: null });
      assert.deepEqual(
        extractIdempotencyKey(["Host", "127.0.0.1", "Accept", "application/json"]),
        { ok: true, key: null },
      );
    });

    it("accepts single valid Idempotency-Key or X-Idempotency-Key regardless of header casing", () => {
      assert.deepEqual(extractIdempotencyKey(["Idempotency-Key", "req_123:abc.def-456"]), {
        ok: true,
        key: "req_123:abc.def-456",
      });
      assert.deepEqual(extractIdempotencyKey(["x-IDEMPOTENCY-key", "A".repeat(128)]), {
        ok: true,
        key: "A".repeat(128),
      });
    });

    it("accepts identical Idempotency-Key and X-Idempotency-Key pair", () => {
      assert.deepEqual(
        extractIdempotencyKey([
          "Idempotency-Key",
          "same-key-001",
          "X-Idempotency-Key",
          "same-key-001",
        ]),
        { ok: true, key: "same-key-001" },
      );
    });

    it("rejects conflicting pair and duplicate headers (even with identical values)", () => {
      assert.deepEqual(
        extractIdempotencyKey([
          "Idempotency-Key",
          "key-a",
          "X-Idempotency-Key",
          "key-b",
        ]),
        { ok: false, reason: "CONFLICTING_IDEMPOTENCY_KEY" },
      );
      assert.deepEqual(
        extractIdempotencyKey([
          "Idempotency-Key",
          "key-a",
          "idempotency-key",
          "key-b",
        ]),
        { ok: false, reason: "CONFLICTING_IDEMPOTENCY_KEY" },
      );
      assert.deepEqual(
        extractIdempotencyKey([
          "Idempotency-Key",
          "key-a",
          "Idempotency-Key",
          "key-a",
        ]),
        { ok: false, reason: "CONFLICTING_IDEMPOTENCY_KEY" },
      );
      assert.deepEqual(
        extractIdempotencyKey([
          "X-Idempotency-Key",
          "key-a",
          "x-idempotency-key",
          "key-a",
        ]),
        { ok: false, reason: "CONFLICTING_IDEMPOTENCY_KEY" },
      );
    });

    it("rejects empty, oversized, whitespace, invalid chars, control chars, and non-ASCII bytes", () => {
      const invalidValues = [
        "",
        "A".repeat(129),
        " leading-space",
        "trailing-space ",
        "has space",
        "bad/slash",
        "bad@char",
        "bad;semi",
        "bad\r\ninject",
        "bad\nline",
        "bad\rreturn",
        "bad\x00null",
        "bad\x7fdel",
        "bad\x80highbit",
        "café",
      ];
      for (const value of invalidValues) {
        assert.deepEqual(
          extractIdempotencyKey(["Idempotency-Key", value]),
          { ok: false, reason: "INVALID_IDEMPOTENCY_KEY" },
          `Expected rejection for ${JSON.stringify(value)}`,
        );
      }
      // Malformed odd-length rawHeaders fails closed
      assert.deepEqual(extractIdempotencyKey(["Idempotency-Key"]), {
        ok: false,
        reason: "INVALID_IDEMPOTENCY_KEY",
      });
    });
  });

  describe("hasMethodOverrideHeader", () => {
    it("detects override headers case-insensitively", () => {
      assert.equal(hasMethodOverrideHeader(["X-HTTP-Method-Override", "DELETE"]), true);
      assert.equal(hasMethodOverrideHeader(["x-http-method-override", "POST"]), true);
      assert.equal(hasMethodOverrideHeader(["X-Method-Override", "PUT"]), true);
      assert.equal(hasMethodOverrideHeader(["x-method-override", "PATCH"]), true);
      assert.equal(hasMethodOverrideHeader(["X-HTTP-Method", "DELETE"]), true);
      assert.equal(hasMethodOverrideHeader(["x-http-method", "POST"]), true);
    });

    it("returns false for benign headers and fails closed on malformed rawHeaders", () => {
      assert.equal(
        hasMethodOverrideHeader(["Host", "127.0.0.1", "X-Custom-Method", "DELETE"]),
        false,
      );
      assert.equal(hasMethodOverrideHeader([]), false);
      assert.equal(hasMethodOverrideHeader(["X-Dangling"]), true);
    });
  });

  describe("IdempotencyGuard", () => {
    it("prevents delimiter collision, cross-method collision, cross-migration collision, and unredacted path collision", () => {
      const guard = new IdempotencyGuard({ maxEntries: 16, ttlMs: 10_000, clock: () => 0 });

      const r1 = guard.reserve({
        migrationId: VALID_UUID_A,
        method: "POST",
        pathname: "/a:b",
        idempotencyKey: "c",
      });
      const r2 = guard.reserve({
        migrationId: VALID_UUID_A,
        method: "POST",
        pathname: "/a",
        idempotencyKey: "b:c",
      });
      const r3 = guard.reserve({
        migrationId: VALID_UUID_A,
        method: "PUT",
        pathname: "/a:b",
        idempotencyKey: "c",
      });
      const r4 = guard.reserve({
        migrationId: VALID_UUID_B,
        method: "POST",
        pathname: "/a:b",
        idempotencyKey: "c",
      });
      const r5 = guard.reserve({
        migrationId: VALID_UUID_A,
        method: "POST",
        pathname: "/users/alice@example.com",
        idempotencyKey: "idem-user-1",
      });
      const r6 = guard.reserve({
        migrationId: VALID_UUID_A,
        method: "POST",
        pathname: "/users/bob@example.com",
        idempotencyKey: "idem-user-1",
      });

      assert.equal(r1.status, "reserved");
      assert.equal(r2.status, "reserved");
      assert.equal(r3.status, "reserved");
      assert.equal(r4.status, "reserved");
      assert.equal(r5.status, "reserved");
      assert.equal(r6.status, "reserved");
      assert.equal(guard.snapshot().activeEntries, 6);

      // Method normalization is case-insensitive
      const dupCase = guard.reserve({
        migrationId: VALID_UUID_A,
        method: "post",
        pathname: "/a:b",
        idempotencyKey: "c",
      });
      assert.equal(dupCase.status, "duplicate");
      assert.equal(guard.snapshot().deduplicated, 1);
    });

    it("fails closed with cache_full without evicting unexpired entries", () => {
      let now = 100;
      const guard = new IdempotencyGuard({ maxEntries: 2, ttlMs: 5_000, clock: () => now });

      const first = guard.reserve({ method: "POST", pathname: "/1", idempotencyKey: "k1" });
      const second = guard.reserve({ method: "POST", pathname: "/2", idempotencyKey: "k2" });
      assert.equal(first.status, "reserved");
      assert.equal(second.status, "reserved");

      // Third unexpired key must fail closed
      now = 200;
      const third = guard.reserve({ method: "POST", pathname: "/3", idempotencyKey: "k3" });
      assert.deepEqual(third, { status: "cache_full" });

      // Earlier entries remain intact and block duplicates
      assert.deepEqual(
        guard.reserve({ method: "POST", pathname: "/1", idempotencyKey: "k1" }),
        { status: "duplicate" },
      );
      assert.deepEqual(
        guard.reserve({ method: "POST", pathname: "/2", idempotencyKey: "k2" }),
        { status: "duplicate" },
      );
      assert.equal(guard.snapshot().activeEntries, 2);
      assert.equal(guard.snapshot().cacheFull, 1);
      assert.equal(guard.snapshot().deduplicated, 2);
    });

    it("evicts expired head entries cleanly and allows re-reservation after TTL", () => {
      let now = 0;
      const guard = new IdempotencyGuard({ maxEntries: 2, ttlMs: 1_000, clock: () => now });

      assert.equal(guard.reserve({ method: "POST", pathname: "/1", idempotencyKey: "k1" }).status, "reserved");
      now = 500;
      assert.equal(guard.reserve({ method: "POST", pathname: "/2", idempotencyKey: "k2" }).status, "reserved");
      assert.equal(guard.reserve({ method: "POST", pathname: "/3", idempotencyKey: "k3" }).status, "cache_full");

      // At t=1000, entry 1 has expired while entry 2 is still active
      now = 1_000;
      assert.equal(guard.reserve({ method: "POST", pathname: "/3", idempotencyKey: "k3" }).status, "reserved");
      assert.equal(guard.reserve({ method: "POST", pathname: "/2", idempotencyKey: "k2" }).status, "duplicate");
      assert.equal(guard.snapshot().activeEntries, 2);

      // At t=1500, entry 2 expires and can be re-reserved
      now = 1_500;
      assert.equal(guard.reserve({ method: "POST", pathname: "/2", idempotencyKey: "k2" }).status, "reserved");
    });

    it("allows retry after pre-transmit release(token) and blocks duplicate when not released until TTL", () => {
      let now = 0;
      const guard = new IdempotencyGuard({ maxEntries: 4, ttlMs: 2_000, clock: () => now });

      const pre = guard.reserve({ method: "POST", pathname: "/orders", idempotencyKey: "k-pre" });
      assert.equal(pre.status, "reserved");
      assert.equal(guard.release(undefined), false);
      assert.equal(guard.release(pre.token), true);
      assert.equal(guard.release(pre.token), false);

      // Retry succeeds immediately after release
      const retry = guard.reserve({ method: "POST", pathname: "/orders", idempotencyKey: "k-pre" });
      assert.equal(retry.status, "reserved");
      assert.equal(guard.snapshot().released, 1);

      // Transmitted-not-released blocks duplicates until TTL expires
      now = 1_999;
      assert.equal(
        guard.reserve({ method: "POST", pathname: "/orders", idempotencyKey: "k-pre" }).status,
        "duplicate",
      );
      now = 2_000;
      assert.equal(
        guard.reserve({ method: "POST", pathname: "/orders", idempotencyKey: "k-pre" }).status,
        "reserved",
      );
    });

    it("rejects out-of-range constructor options and invalid clock", () => {
      assert.throws(() => new IdempotencyGuard({ maxEntries: 0, ttlMs: 1000 }), RangeError);
      assert.throws(() => new IdempotencyGuard({ maxEntries: 10, ttlMs: 0 }), RangeError);
      assert.throws(() => new IdempotencyGuard({ maxEntries: 1_000_001, ttlMs: 1000 }), RangeError);
      assert.throws(() => new IdempotencyGuard({ maxEntries: 10, ttlMs: 3_600_001 }), RangeError);
      assert.throws(
        () => new IdempotencyGuard({ maxEntries: 10, ttlMs: 1000, clock: "not-a-function" }),
        (err) => err instanceof TypeError || err instanceof RangeError,
      );
    });
  });
});

describe("write-guard proxy integration tests", () => {
  const cleanups = [];

  async function listenServer(handler) {
    const server = http.createServer(handler);
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    cleanups.push(
      () =>
        new Promise((resolve) => {
          server.closeAllConnections?.();
          server.close(() => resolve());
        }),
    );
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
      await cleanups.pop()();
    }
  });

  it("allows exactly 1 candidate write for 10 concurrent identical POSTs with same Idempotency-Key", async () => {
    let baselineHits = 0;
    let candidateHits = 0;

    const baseline = await listenServer((req, res) => {
      req.resume();
      req.on("end", () => {
        baselineHits += 1;
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ side: "baseline", hit: baselineHits }));
      });
    });

    const candidate = await listenServer((req, res) => {
      req.resume();
      req.on("end", () => {
        candidateHits += 1;
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ side: "candidate", hit: candidateHits }));
      });
    });

    const { proxy, proxyPort } = await startProxy({
      baselineUrl: baseline.origin,
      candidateUrl: candidate.origin,
      shadowPercent: 100,
      allowNonIdempotentShadow: true,
      sideEffectMode: "dry_run",
      migrationId: VALID_UUID_A,
    });

    const body = JSON.stringify({ amount: 100 });
    const responses = await Promise.all(
      Array.from({ length: 10 }, () =>
        httpRequest({
          port: proxyPort,
          method: "POST",
          path: "/v1/orders",
          headers: {
            "content-type": "application/json",
            "content-length": String(Buffer.byteLength(body)),
            "idempotency-key": "idem-concurrent-001",
          },
          body,
        }),
      ),
    );

    for (const r of responses) {
      assert.equal(r.statusCode, 200);
    }

    await waitFor(() => proxy.getMetrics().shadow.completed === 1);
    await sleep(50);

    assert.equal(baselineHits, 10);
    assert.equal(candidateHits, 1);
    const metrics = proxy.getMetrics();
    assert.equal(metrics.shadowIsolatedWrites, 1);
    assert.equal(metrics.skippedDuplicateWrite, 9);
  });

  it("injects proxy-owned isolation headers on candidate only and strips spoofed headers on both sides", async () => {
    for (const mode of ["dry_run", "isolated", "mocked"]) {
      const baselineHeadersSeen = [];
      const candidateHeadersSeen = [];

      const baseline = await listenServer((req, res) => {
        baselineHeadersSeen.push({ ...req.headers });
        req.resume();
        req.on("end", () => {
          res.writeHead(200, { "content-type": "application/json" });
          res.end('{"ok":true}');
        });
      });

      const candidate = await listenServer((req, res) => {
        candidateHeadersSeen.push({ ...req.headers });
        req.resume();
        req.on("end", () => {
          res.writeHead(200, { "content-type": "application/json" });
          res.end('{"ok":true}');
        });
      });

      const { proxy, proxyPort } = await startProxy({
        baselineUrl: baseline.origin,
        candidateUrl: candidate.origin,
        shadowPercent: 100,
        allowNonIdempotentShadow: true,
        sideEffectMode: mode,
      });

      const body = '{"ok":true}';
      const res = await httpRequest({
        port: proxyPort,
        method: "POST",
        path: "/v1/payments",
        headers: {
          "content-type": "application/json",
          "content-length": String(Buffer.byteLength(body)),
          "idempotency-key": `idem-hdr-${mode}`,
          // Spoofed client headers that must be stripped
          "x-driftguard-side-effect-mode": "live_canary",
          "x-driftguard-dry-run": "false",
          "x-driftguard-idempotency-key": "spoofed-key",
        },
        body,
      });

      assert.equal(res.statusCode, 200);
      await waitFor(() => candidateHeadersSeen.length === 1);

      const bHdr = baselineHeadersSeen[0];
      assert.equal(bHdr["x-driftguard-side-effect-mode"], undefined);
      assert.equal(bHdr["x-driftguard-dry-run"], undefined);
      assert.equal(bHdr["x-driftguard-idempotency-key"], undefined);

      const cHdr = candidateHeadersSeen[0];
      assert.equal(cHdr["x-driftguard-side-effect-mode"], mode);
      assert.equal(cHdr["x-driftguard-idempotency-key"], `idem-hdr-${mode}`);
      if (mode === "dry_run") {
        assert.equal(cHdr["x-driftguard-dry-run"], "true");
      } else {
        assert.equal(cHdr["x-driftguard-dry-run"], undefined);
      }

      // Close before next mode iteration to keep test tidy
      await proxy.close();
      assert.equal(proxy.getMetrics().shadowIsolatedWrites, 1);
    }
  });

  it("treats GET with method-override headers as non-idempotent and skips in default shadow mode", async () => {
    let baselineHits = 0;
    let candidateHits = 0;

    const baseline = await listenServer((_req, res) => {
      baselineHits += 1;
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"ok":true}');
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
      allowNonIdempotentShadow: false,
    });

    for (const [hdrName, hdrVal] of [
      ["X-HTTP-Method-Override", "DELETE"],
      ["X-Method-Override", "POST"],
      ["X-HTTP-Method", "PATCH"],
    ]) {
      const res = await httpRequest({
        port: proxyPort,
        method: "GET",
        path: "/v1/orders/42",
        headers: { [hdrName]: hdrVal },
      });
      assert.equal(res.statusCode, 200);
    }

    await sleep(60);
    assert.equal(baselineHits, 3);
    assert.equal(candidateHits, 0);
    const metrics = proxy.getMetrics();
    assert.equal(metrics.skippedMethodOverride, 3);
    assert.equal(metrics.shadow.skippedNonIdempotent, 0);
  });

  it("unconditionally blocks method_override even when allowNonIdempotentShadow is true and valid Idempotency-Key is present", async () => {
    let baselineHits = 0;
    let candidateHits = 0;

    const baseline = await listenServer((_req, res) => {
      baselineHits += 1;
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"ok":true}');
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
      sideEffectMode: "dry_run",
    });

    const res = await httpRequest({
      port: proxyPort,
      method: "GET",
      path: "/v1/orders/99",
      headers: {
        "x-http-method-override": "DELETE",
        "idempotency-key": "idem-override-valid-001",
      },
    });
    assert.equal(res.statusCode, 200);

    await sleep(60);
    assert.equal(baselineHits, 1);
    assert.equal(candidateHits, 0);
    const metrics = proxy.getMetrics();
    assert.equal(metrics.skippedMethodOverride, 1);
    assert.equal(metrics.shadow.skippedNonIdempotent, 0);
    assert.equal(metrics.shadowIsolatedWrites, 0);
  });

  it("rejects admin URL control chars consistently across consecutive requests (no stateful /g lastIndex bypass)", async () => {
    const net = await import("node:net");
    const sendRaw = (port, raw) =>
      new Promise((resolve, reject) => {
        const socket = net.connect({ host: "127.0.0.1", port });
        const chunks = [];
        socket.on("connect", () => socket.write(raw));
        socket.on("data", (c) => chunks.push(c));
        socket.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
        socket.on("close", () => resolve(Buffer.concat(chunks).toString("utf8")));
        socket.on("error", reject);
      });

    const baseline = await listenServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"ok":true}');
    });
    const candidate = await listenServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"ok":true}');
    });

    const { adminPort } = await startProxy({
      baselineUrl: baseline.origin,
      candidateUrl: candidate.origin,
      adminToken: VALID_ADMIN_TOKEN,
    });

    // Send 4 consecutive raw requests containing control char \x00 in admin URL
    const rawAttack = `GET /healthz\x00evil HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer ${VALID_ADMIN_TOKEN}\r\nConnection: close\r\n\r\n`;
    for (let i = 0; i < 4; i += 1) {
      const resp = await sendRaw(adminPort, rawAttack);
      const statusLine = resp.split("\r\n")[0] ?? "";
      assert.match(statusLine, /^HTTP\/1\.1 400 /, `Attempt ${i + 1} expected 400, got ${statusLine}`);
    }
  });

  it("fails closed to baseline_only for missing, conflicting, or invalid Idempotency-Key on write methods", async () => {
    let baselineHits = 0;
    let candidateHits = 0;

    const baseline = await listenServer((req, res) => {
      req.resume();
      req.on("end", () => {
        baselineHits += 1;
        res.writeHead(200, { "content-type": "application/json" });
        res.end('{"ok":true}');
      });
    });
    const candidate = await listenServer((req, res) => {
      req.resume();
      req.on("end", () => {
        candidateHits += 1;
        res.writeHead(200, { "content-type": "application/json" });
        res.end('{"ok":true}');
      });
    });

    const { proxy, proxyPort } = await startProxy({
      baselineUrl: baseline.origin,
      candidateUrl: candidate.origin,
      shadowPercent: 100,
      allowNonIdempotentShadow: true,
      sideEffectMode: "dry_run",
    });

    // Missing key on all four non-idempotent methods
    for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
      const res = await httpRequest({
        port: proxyPort,
        method,
        path: "/v1/resource",
        headers: { "content-length": "0" },
      });
      assert.equal(res.statusCode, 200);
    }

    // Conflicting pair
    const conflictRes = await httpRequest({
      port: proxyPort,
      method: "POST",
      path: "/v1/resource",
      headers: {
        "content-length": "0",
        "idempotency-key": "key-one",
        "x-idempotency-key": "key-two",
      },
    });
    assert.equal(conflictRes.statusCode, 200);

    // Invalid key (contains space)
    const invalidRes = await httpRequest({
      port: proxyPort,
      method: "POST",
      path: "/v1/resource",
      headers: {
        "content-length": "0",
        "idempotency-key": "bad key",
      },
    });
    assert.equal(invalidRes.statusCode, 200);

    await sleep(60);
    assert.equal(baselineHits, 6);
    assert.equal(candidateHits, 0);
    const metrics = proxy.getMetrics();
    assert.equal(metrics.skippedMissingIdempotencyKey, 4);
    assert.equal(metrics.skippedInvalidIdempotencyKey, 1);
    assert.equal(metrics.skippedConflictingIdempotencyKey, 1);
    assert.equal(metrics.shadow.skippedNonIdempotent, 0);
    assert.equal(metrics.shadowIsolatedWrites, 0);
  });

  it("fails startup config validation for allowNonIdempotentShadow + live_canary and rejects immutable fields in PUT /policy", async () => {
    assert.throws(
      () =>
        normalizeProxyConfig({
          baselineUrl: "http://127.0.0.1:19991",
          candidateUrl: "http://127.0.0.1:19992",
          allowNonIdempotentShadow: true,
          allowLiveWrites: true,
          sideEffectMode: "live_canary",
          shadowPercent: 0,
        }),
      ProxyConfigError,
    );

    const baseline = await listenServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"ok":true}');
    });
    const candidate = await listenServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"ok":true}');
    });

    const { adminPort } = await startProxy({
      baselineUrl: baseline.origin,
      candidateUrl: candidate.origin,
      adminToken: VALID_ADMIN_TOKEN,
      shadowPercent: 0,
    });

    const immutableFields = {
      allowNonIdempotentShadow: true,
      allowLiveWrites: true,
      sideEffectMode: "dry_run",
      idempotencyMaxEntries: 500,
      idempotencyTtlMs: 5_000,
    };

    for (const [field, value] of Object.entries(immutableFields)) {
      const payload = JSON.stringify({ [field]: value });
      const res = await httpRequest({
        port: adminPort,
        method: "PUT",
        path: "/policy",
        headers: {
          authorization: `Bearer ${VALID_ADMIN_TOKEN}`,
          "content-type": "application/json",
          "content-length": String(Buffer.byteLength(payload)),
        },
        body: payload,
      });
      assert.equal(res.statusCode, 400, `Expected 400 for immutable field ${field}`);
      assert.equal(JSON.parse(res.text).errorCode, "INVALID_PAYLOAD");

      const direct = validateRuntimePolicyPatch(
        { [field]: value },
        {
          shadowPercent: 0,
          canaryPercent: 0,
          candidateTimeoutMs: 250,
          dropPolicy: "drop_newest",
          maxQueueWaitMs: 500,
        },
        { sideEffectMode: "isolated" },
      );
      assert.equal(direct.ok, false);
      assert.equal(direct.status, 400);
    }
  });

  it("releases reservation when shadow task is dropped in queue before transmit, allowing retry", async () => {
    let releaseBlocker;
    const blockerGate = new Promise((resolve) => {
      releaseBlocker = resolve;
    });
    let blockerStarted = 0;
    const candidatePostKeys = [];

    const baseline = await listenServer((req, res) => {
      req.resume();
      req.on("end", () => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end('{"ok":true}');
      });
    });

    const candidate = await listenServer((req, res) => {
      if (req.url === "/block-1") {
        blockerStarted += 1;
        blockerGate.then(() => {
          res.writeHead(200, { "content-type": "application/json" });
          res.end('{"unblocked":true}');
        });
        return;
      }
      if (req.method === "POST") {
        candidatePostKeys.push(req.headers["x-driftguard-idempotency-key"]);
      }
      req.resume();
      req.on("end", () => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end('{"ok":true}');
      });
    });

    const { proxy, proxyPort } = await startProxy({
      baselineUrl: baseline.origin,
      candidateUrl: candidate.origin,
      shadowPercent: 100,
      allowNonIdempotentShadow: true,
      sideEffectMode: "dry_run",
      maxInFlightShadow: 1,
      maxShadowQueueSize: 1,
      dropPolicy: "drop_newest",
      candidateTimeoutMs: 5_000,
    });

    // Occupy the single in-flight slot
    const b1 = await httpRequest({ port: proxyPort, path: "/block-1" });
    assert.equal(b1.statusCode, 200);
    await waitFor(() => blockerStarted === 1);

    // Occupy the single queue slot
    const b2 = await httpRequest({ port: proxyPort, path: "/block-2" });
    assert.equal(b2.statusCode, 200);
    await waitFor(() => proxy.getMetrics().shadow.currentDepth === 1);

    // This POST must be dropped in queue strictly BEFORE transmit -> reservation released
    const postBody = '{"x":1}';
    const droppedRes = await httpRequest({
      port: proxyPort,
      method: "POST",
      path: "/v1/retry-after-drop",
      headers: {
        "content-type": "application/json",
        "content-length": String(Buffer.byteLength(postBody)),
        "idempotency-key": "idem-drop-retry-001",
      },
      body: postBody,
    });
    assert.equal(droppedRes.statusCode, 200);
    assert.equal(proxy.getMetrics().shadow.droppedNewest >= 1, true);
    assert.equal(proxy.getMetrics().skippedDuplicateWrite, 0);
    assert.equal(candidatePostKeys.length, 0);

    // Drain blocker and queued item
    releaseBlocker();
    await waitFor(() => proxy.getMetrics().shadow.inFlight === 0 && proxy.getMetrics().shadow.currentDepth === 0);

    // Retry with the exact same Idempotency-Key must now reach candidate!
    const retryRes = await httpRequest({
      port: proxyPort,
      method: "POST",
      path: "/v1/retry-after-drop",
      headers: {
        "content-type": "application/json",
        "content-length": String(Buffer.byteLength(postBody)),
        "idempotency-key": "idem-drop-retry-001",
      },
      body: postBody,
    });
    assert.equal(retryRes.statusCode, 200);
    await waitFor(() => candidatePostKeys.length === 1);
    assert.deepEqual(candidatePostKeys, ["idem-drop-retry-001"]);
    assert.equal(proxy.getMetrics().skippedDuplicateWrite, 0);
  });

  it("retains reservation when candidate request is transmitted and then times out", async () => {
    let baselineHits = 0;
    let candidateHits = 0;

    const baseline = await listenServer((req, res) => {
      req.resume();
      req.on("end", () => {
        baselineHits += 1;
        res.writeHead(200, { "content-type": "application/json" });
        res.end('{"ok":true}');
      });
    });

    const candidate = await listenServer((req, res) => {
      candidateHits += 1;
      req.resume();
      // Deliberately hang past candidateTimeoutMs without replying
      const timer = setTimeout(() => {
        if (!res.destroyed) {
          res.writeHead(200, { "content-type": "application/json" });
          res.end('{"late":true}');
        }
      }, 2_000);
      timer.unref();
      req.on("close", () => clearTimeout(timer));
    });

    const { proxy, proxyPort } = await startProxy({
      baselineUrl: baseline.origin,
      candidateUrl: candidate.origin,
      shadowPercent: 100,
      allowNonIdempotentShadow: true,
      sideEffectMode: "dry_run",
      candidateTimeoutMs: 80,
      idempotencyTtlMs: 10_000,
    });

    const body = '{"op":"charge"}';
    const r1 = await httpRequest({
      port: proxyPort,
      method: "POST",
      path: "/v1/charges",
      headers: {
        "content-type": "application/json",
        "content-length": String(Buffer.byteLength(body)),
        "idempotency-key": "idem-timeout-keep-001",
      },
      body,
    });
    assert.equal(r1.statusCode, 200);

    await waitFor(() => proxy.getMetrics().shadow.timedOut === 1);
    assert.equal(candidateHits, 1);

    // Retry with same Idempotency-Key after timeout MUST be blocked!
    const r2 = await httpRequest({
      port: proxyPort,
      method: "POST",
      path: "/v1/charges",
      headers: {
        "content-type": "application/json",
        "content-length": String(Buffer.byteLength(body)),
        "idempotency-key": "idem-timeout-keep-001",
      },
      body,
    });
    assert.equal(r2.statusCode, 200);
    await sleep(60);

    assert.equal(baselineHits, 2);
    assert.equal(candidateHits, 1);
    assert.equal(proxy.getMetrics().skippedDuplicateWrite, 1);
    assert.equal(proxy.getMetrics().shadowIsolatedWrites, 1);
  });
});
