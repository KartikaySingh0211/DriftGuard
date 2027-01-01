import assert from "node:assert/strict";
import http from "node:http";
import { describe, it } from "node:test";
import { performUpstreamRequest } from "../dist/upstream-transport.js";
import {
  buildUpstreamUrl,
  inspectParsedJsonSafety,
  isValidIsoTimestamp,
  MAX_ERROR_MESSAGE_LENGTH,
  parseAllowlistedSearchParams,
  parsePaginationParams,
  parseTraceListQuery,
  parseUpstreamErrorEnvelope,
  sanitizeRequestId,
  sanitizeRetryAfterHeader,
  validateConsoleOrigins,
  validateControlPlaneOrigin,
  validateControlPlaneToken,
  validateCreatePolicyBody,
  validateEvaluateGateBody,
  validateManualOverrideBody,
  validateManualRollbackBody,
  validateTraceKeyParam,
  validateUpstreamTimeoutMs,
  validateUuidParam,
  verifyMutatingRequestCsrf,
} from "../dist/validation.js";

const VALID_TOKEN = "a".repeat(32);
const VALID_UUID = "5b7c8b8e-4c6e-4d5e-9d1a-1234567890ab";
const VALID_TRACE_KEY = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

describe("SSRF & env config validation", () => {
  it("accepts loopback http origins and non-loopback https origins", () => {
    assert.deepEqual(validateControlPlaneOrigin("http://127.0.0.1:4000"), {
      ok: true,
      origin: "http://127.0.0.1:4000",
    });
    assert.deepEqual(validateControlPlaneOrigin("http://localhost:4000"), {
      ok: true,
      origin: "http://localhost:4000",
    });
    assert.deepEqual(validateControlPlaneOrigin("http://[::1]:4000"), {
      ok: true,
      origin: "http://[::1]:4000",
    });
    assert.deepEqual(
      validateControlPlaneOrigin("https://cp.internal.example:8443"),
      {
        ok: true,
        origin: "https://cp.internal.example:8443",
      },
    );
  });

  it("rejects non-loopback http, paths, queries, userinfo, metadata, link-local, unspecified, and IPv4-mapped IPv6", () => {
    const blocked = [
      undefined,
      "",
      "http://cp.internal.example",
      "https://user:pass@cp.internal.example",
      "https://@cp.internal.example",
      "https://cp.internal.example/v1",
      "https://cp.internal.example?foo=1",
      "https://cp.internal.example#frag",
      "ftp://127.0.0.1:4000",
      "http://127.0.0.1:0",
      "http://127.0.0.1:70000",
      "http://169.254.169.254",
      "https://169.254.169.254",
      "https://169.254.170.2",
      "https://169.254.170.23",
      "https://100.100.100.200",
      "https://169.254.10.20",
      "https://0.0.0.0:4000",
      "https://0.1.2.3:4000",
      "https://[::]:4000",
      "https://[fe80::1]:4000",
      "https://[fd00:ec2::254]",
      "https://[::ffff:127.0.0.1]:4000",
      "https://[::ffff:169.254.169.254]",
      "https://metadata.google.internal",
      "https://foo.metadata.google.internal",
      "https://metadata.goog",
      "http://2130706433:4000",
      "http://0x7f000001:4000",
      "http://0177.0.0.1:4000",
      "http://127.1:4000",
      "http://127.0.0.1:4000\r\nX-Injected: 1",
    ];
    for (const url of blocked) {
      const res = validateControlPlaneOrigin(url);
      assert.equal(res.ok, false, `Expected blocked URL: ${String(url)}`);
    }
  });

  it("validates token length, whitespace, and control chars", () => {
    assert.equal(validateControlPlaneToken(VALID_TOKEN).ok, true);
    assert.equal(validateControlPlaneToken(undefined).ok, false);
    assert.equal(validateControlPlaneToken("short").ok, false);
    assert.equal(validateControlPlaneToken("a".repeat(513)).ok, false);
    assert.equal(validateControlPlaneToken("a".repeat(20) + " b").ok, false);
    assert.equal(validateControlPlaneToken("a".repeat(20) + "\nb").ok, false);
    assert.equal(validateControlPlaneToken("a".repeat(20) + "\x85b").ok, false);
  });

  it("validates upstream timeout bounds", () => {
    assert.deepEqual(validateUpstreamTimeoutMs(undefined), {
      ok: true,
      timeoutMs: 8000,
    });
    assert.deepEqual(validateUpstreamTimeoutMs("1500"), {
      ok: true,
      timeoutMs: 1500,
    });
    assert.equal(validateUpstreamTimeoutMs("999").ok, false);
    assert.equal(validateUpstreamTimeoutMs("30001").ok, false);
    assert.equal(validateUpstreamTimeoutMs("1.5").ok, false);
    assert.equal(validateUpstreamTimeoutMs("abc").ok, false);
  });

  it("validates console origins list", () => {
    const def = validateConsoleOrigins(undefined);
    assert.equal(def.ok, true);
    if (def.ok) {
      assert.equal(def.origins.has("http://127.0.0.1:3000"), true);
      assert.equal(def.origins.has("http://localhost:3000"), true);
    }
    const custom = validateConsoleOrigins(
      "https://console.internal, https://console2.internal:8443",
    );
    assert.equal(custom.ok, true);
    if (custom.ok) {
      assert.equal(custom.origins.size, 2);
    }
    assert.equal(validateConsoleOrigins("https://console.internal/path").ok, false);
    assert.equal(validateConsoleOrigins("https://console.internal,").ok, false);
    assert.equal(validateConsoleOrigins("http://console.internal").ok, false);
    assert.equal(validateConsoleOrigins("http://10.0.0.5:3000").ok, false);
    assert.equal(validateConsoleOrigins("http://127.0.0.1:3000").ok, true);
    assert.equal(validateConsoleOrigins("http://localhost:3000").ok, true);
    assert.equal(validateConsoleOrigins("http://[::1]:3000").ok, true);
  });
});

describe("CSRF verification", () => {
  const allowed = new Set(["http://127.0.0.1:3000"]);
  const base = {
    secFetchSite: "same-origin",
    origin: "http://127.0.0.1:3000",
    consoleAction: "1",
    contentType: "application/json; charset=utf-8",
    contentEncoding: null,
    allowedOrigins: allowed,
  };

  it("accepts valid same-origin JSON request", () => {
    assert.equal(verifyMutatingRequestCsrf(base).ok, true);
    assert.equal(
      verifyMutatingRequestCsrf({ ...base, secFetchSite: null }).ok,
      true,
    );
    assert.equal(
      verifyMutatingRequestCsrf({ ...base, secFetchSite: "none" }).ok,
      true,
    );
    assert.equal(
      verifyMutatingRequestCsrf({ ...base, contentEncoding: "identity" }).ok,
      true,
    );
  });

  it("rejects cross-site, bad origin, missing action header, and bad media type/encoding", () => {
    assert.equal(
      verifyMutatingRequestCsrf({ ...base, secFetchSite: "cross-site" }).ok,
      false,
    );
    assert.equal(
      verifyMutatingRequestCsrf({ ...base, origin: null }).ok,
      false,
    );
    assert.equal(
      verifyMutatingRequestCsrf({ ...base, origin: "http://evil.example" }).ok,
      false,
    );
    assert.equal(
      verifyMutatingRequestCsrf({
        ...base,
        origin: "http://127.0.0.1:3000/",
      }).ok,
      false,
    );
    assert.equal(
      verifyMutatingRequestCsrf({ ...base, consoleAction: null }).ok,
      false,
    );
    assert.equal(
      verifyMutatingRequestCsrf({ ...base, consoleAction: "true" }).ok,
      false,
    );

    const badCt = verifyMutatingRequestCsrf({
      ...base,
      contentType: "text/plain",
    });
    assert.equal(badCt.ok, false);
    if (!badCt.ok) assert.equal(badCt.httpStatus, 415);

    const dupCt = verifyMutatingRequestCsrf({
      ...base,
      contentType: "application/json, application/json",
    });
    assert.equal(dupCt.ok, false);
    if (!dupCt.ok) assert.equal(dupCt.httpStatus, 415);

    const gzip = verifyMutatingRequestCsrf({
      ...base,
      contentEncoding: "gzip",
    });
    assert.equal(gzip.ok, false);
    if (!gzip.ok) assert.equal(gzip.httpStatus, 415);
  });
});

describe("Params, URL builder, and JSON safety", () => {
  it("validates UUID, traceKey, and requestId", () => {
    assert.equal(validateUuidParam(VALID_UUID, "migrationId").ok, true);
    assert.equal(validateUuidParam("not-a-uuid", "migrationId").ok, false);
    assert.equal(validateTraceKeyParam(VALID_TRACE_KEY).ok, true);
    assert.equal(validateTraceKeyParam("short").ok, false);
    assert.equal(validateTraceKeyParam("a".repeat(15)).ok, false);
    assert.equal(validateTraceKeyParam("a".repeat(16)).ok, true);
    assert.equal(validateTraceKeyParam("a".repeat(128)).ok, true);
    assert.equal(validateTraceKeyParam("a".repeat(129)).ok, false);
    assert.equal(validateTraceKeyParam("abc_def-123:456.789").ok, true);
    assert.equal(validateTraceKeyParam("abc def-123:456.789").ok, false);
    assert.equal(validateTraceKeyParam("../../etc/passwd").ok, false);
    assert.equal(sanitizeRequestId("req-123_abc:1", "fallback"), "req-123_abc:1");
    assert.equal(sanitizeRequestId("bad\r\nid", "fallback"), "fallback");
  });

  it("enforces allowlisted query params and pagination bounds", () => {
    const ok = parseTraceListQuery(
      new URLSearchParams(
        "limit=25&offset=0&parityStatus=mismatch&driftDetected=true&routePattern=POST+%2Fv1%2Forders",
      ),
    );
    assert.equal(ok.ok, true);
    assert.equal(
      parseAllowlistedSearchParams(new URLSearchParams("foo=bar"), new Set()).ok,
      false,
    );
    assert.equal(
      parseAllowlistedSearchParams(
        new URLSearchParams("__proto__=1"),
        new Set(["limit"]),
      ).ok,
      false,
    );
    assert.equal(
      parseAllowlistedSearchParams(
        new URLSearchParams("limit[0]=1"),
        new Set(["limit"]),
      ).ok,
      false,
    );
    assert.equal(
      parseAllowlistedSearchParams(
        new URLSearchParams("limit=1&limit=2"),
        new Set(["limit"]),
      ).ok,
      false,
    );
    assert.equal(
      parsePaginationParams(new Map([["limit", "101"]])).ok,
      false,
    );
    assert.equal(
      parsePaginationParams(new Map([["offset", "100001"]])).ok,
      false,
    );
    assert.equal(
      parseTraceListQuery(new URLSearchParams("routePattern=/orders?x=1")).ok,
      false,
    );
  });

  it("rejects origin escape attempts in buildUpstreamUrl", () => {
    assert.equal(
      buildUpstreamUrl("http://127.0.0.1:4000", "/v1/migrations").ok,
      true,
    );
    assert.equal(
      buildUpstreamUrl("http://127.0.0.1:4000", "//evil.example/steal").ok,
      false,
    );
    assert.equal(
      buildUpstreamUrl("http://127.0.0.1:4000", "relative").ok,
      false,
    );
  });

  it("rejects prototype pollution, NUL bytes, and lone surrogates", () => {
    const polluted = JSON.parse('{"__proto__":{"polluted":true}}');
    const pRes = inspectParsedJsonSafety(polluted);
    assert.equal(pRes.ok, false);
    if (!pRes.ok) assert.equal(pRes.errorCode, "PROTOTYPE_POLLUTION_REJECTED");

    assert.equal(inspectParsedJsonSafety({ nested: "ok\u0000bad" }).ok, false);
    assert.equal(inspectParsedJsonSafety({ nested: "bad\uD800" }).ok, false);
    assert.equal(inspectParsedJsonSafety({ ok: "hello 🌍" }).ok, true);

    const circular = {};
    circular.self = circular;
    assert.equal(inspectParsedJsonSafety(circular).ok, false);

    const nulKey = { ["bad\u0000key"]: "v" };
    assert.equal(inspectParsedJsonSafety(nulKey).ok, false);

    const loneSurrogateKey = { ["bad\uD800key"]: "v" };
    assert.equal(inspectParsedJsonSafety(loneSurrogateKey).ok, false);

    const tooMany = {};
    for (let i = 0; i < 100_005; i += 1) {
      tooMany[`k${i}`] = 1;
    }
    const maxRes = inspectParsedJsonSafety(tooMany);
    assert.equal(maxRes.ok, false);
    if (!maxRes.ok) assert.equal(maxRes.errorCode, "INVALID_PAYLOAD");
  });

  it("parses upstream error envelopes safely without splitting surrogate pairs", () => {
    const withExtra = parseUpstreamErrorEnvelope(
      {
        errorCode: "FORBIDDEN",
        message: "Access denied.",
        requestId: "req-safe-1",
        stack: "SECRET_STACK",
        extra: { leaked: true },
      },
      "fallback-id",
    );
    assert.deepEqual(withExtra, {
      errorCode: "FORBIDDEN",
      message: "Access denied.",
      requestId: "req-safe-1",
    });
    assert.equal(Object.keys(withExtra).length, 3);

    // Put a surrogate pair spanning index 511 and 512
    const boundaryMsg = "a".repeat(MAX_ERROR_MESSAGE_LENGTH - 1) + "😀tail";
    const sliced = parseUpstreamErrorEnvelope(
      {
        errorCode: "INVALID_PAYLOAD",
        message: boundaryMsg,
        requestId: "req-surrogate-1",
      },
      "fallback-id",
    );
    assert.ok(sliced !== null);
    assert.equal(sliced.message.length, MAX_ERROR_MESSAGE_LENGTH - 1);
    assert.equal(sliced.message.endsWith("a"), true);

    // Reject control chars and lone surrogates
    assert.equal(
      parseUpstreamErrorEnvelope(
        {
          errorCode: "INVALID_PAYLOAD",
          message: "bad\nline",
          requestId: "req-ctrl",
        },
        "fallback-id",
      ),
      null,
    );
    assert.equal(
      parseUpstreamErrorEnvelope(
        {
          errorCode: "INVALID_PAYLOAD",
          message: "bad\uD83D",
          requestId: "req-lone",
        },
        "fallback-id",
      ),
      null,
    );
    assert.equal(
      parseUpstreamErrorEnvelope(
        {
          errorCode: "INVALID_PAYLOAD",
          message: "bad\u0000nul",
          requestId: "req-nul",
        },
        "fallback-id",
      ),
      null,
    );
    assert.equal(
      parseUpstreamErrorEnvelope(
        {
          errorCode: "UPSTREAM_ERROR",
          message: "not an upstream code",
          requestId: "req-bad-code",
        },
        "fallback-id",
      ),
      null,
    );
  });

  it("clamps Retry-After header safely", () => {
    assert.equal(sanitizeRetryAfterHeader("12"), "12");
    assert.equal(sanitizeRetryAfterHeader("99999"), "3600");
    assert.equal(sanitizeRetryAfterHeader("0"), null);
    assert.equal(sanitizeRetryAfterHeader("-5"), null);
    assert.equal(sanitizeRetryAfterHeader("Wed, 21 Oct 2015 07:28:00 GMT"), null);
  });
});

describe("Policy, rollback, override, and gate evaluation validators", () => {
  const validPolicy = {
    shadowPercent: 25,
    canaryPercent: 0,
    allowLiveWrites: false,
    minSampleSize: 100,
    windowSeconds: 300,
    minParityRate: 0.99,
    hardParityFloor: 0.95,
    maxErrorRateDelta: 0.01,
    maxP99Ratio: 1.5,
    maxDbDriftEvents: 0,
  };

  it("validates policy cross-column rules", () => {
    assert.equal(validateCreatePolicyBody(validPolicy).ok, true);
    assert.equal(
      validateCreatePolicyBody({
        ...validPolicy,
        shadowPercent: 60,
        canaryPercent: 50,
      }).ok,
      false,
    );
    assert.equal(
      validateCreatePolicyBody({
        ...validPolicy,
        shadowPercent: 10,
        allowLiveWrites: true,
      }).ok,
      false,
    );
    assert.equal(
      validateCreatePolicyBody({
        ...validPolicy,
        minParityRate: 0.9,
        hardParityFloor: 0.95,
      }).ok,
      false,
    );
    assert.equal(
      validateCreatePolicyBody({ ...validPolicy, extra: true }).ok,
      false,
    );
    // Boundary checks
    assert.equal(
      validateCreatePolicyBody({
        ...validPolicy,
        shadowPercent: 0,
        canaryPercent: 100,
        allowLiveWrites: true,
        minSampleSize: 1,
        windowSeconds: 10,
        minParityRate: 0,
        hardParityFloor: 0,
        maxErrorRateDelta: 0,
        maxP99Ratio: 1,
        maxDbDriftEvents: 0,
      }).ok,
      true,
    );
    assert.equal(
      validateCreatePolicyBody({
        ...validPolicy,
        windowSeconds: 86_400,
        maxP99Ratio: 9_999.99,
        maxErrorRateDelta: 1,
        minParityRate: 1,
        hardParityFloor: 1,
      }).ok,
      true,
    );
    assert.equal(
      validateCreatePolicyBody({ ...validPolicy, windowSeconds: 9 }).ok,
      false,
    );
    assert.equal(
      validateCreatePolicyBody({ ...validPolicy, windowSeconds: 86_401 }).ok,
      false,
    );
    assert.equal(
      validateCreatePolicyBody({ ...validPolicy, minSampleSize: 0 }).ok,
      false,
    );
    assert.equal(
      validateCreatePolicyBody({ ...validPolicy, maxP99Ratio: 0.99 }).ok,
      false,
    );
    assert.equal(
      validateCreatePolicyBody({ ...validPolicy, maxP99Ratio: 10_000 }).ok,
      false,
    );
    assert.equal(
      validateCreatePolicyBody({ ...validPolicy, maxDbDriftEvents: -1 }).ok,
      false,
    );
    assert.equal(
      validateCreatePolicyBody({ ...validPolicy, shadowPercent: 1.5 }).ok,
      false,
    );
  });

  it("validates rollback/override reason and blocks reserved 'auto-gate' label", () => {
    assert.equal(
      validateManualRollbackBody({
        reason: "Emergency rollback after DB drift alert.",
        label: "oncall-1",
      }).ok,
      true,
    );
    assert.equal(
      validateManualRollbackBody({ reason: "short" }).ok,
      false,
    );
    assert.equal(
      validateManualRollbackBody({ reason: "a".repeat(9) }).ok,
      false,
    );
    assert.equal(
      validateManualRollbackBody({ reason: "a".repeat(10) }).ok,
      true,
    );
    assert.equal(
      validateManualRollbackBody({ reason: "a".repeat(1_000) }).ok,
      true,
    );
    assert.equal(
      validateManualRollbackBody({ reason: "a".repeat(1_001) }).ok,
      false,
    );
    assert.equal(
      validateManualRollbackBody({
        reason: "Valid rollback reason text.",
        label: "x".repeat(64),
      }).ok,
      true,
    );
    assert.equal(
      validateManualRollbackBody({
        reason: "Valid rollback reason text.",
        label: "x".repeat(65),
      }).ok,
      false,
    );
    assert.equal(
      validateManualRollbackBody({
        reason: "Valid rollback reason text.",
        label: "   ",
      }).ok,
      true,
    );
    assert.equal(
      validateManualRollbackBody({
        reason: "Valid rollback reason text.",
        label: "AUTO-GATE",
      }).ok,
      false,
    );
    assert.equal(
      validateManualOverrideBody({
        decision: "HOLD",
        reason: "Holding cutover during investigation.",
        label: "Auto-Gate",
      }).ok,
      false,
    );
    assert.equal(
      validateManualOverrideBody({
        decision: "PASS",
        reason: "a".repeat(10),
      }).ok,
      true,
    );
    assert.equal(
      validateManualOverrideBody({
        decision: "ROLLBACK",
        reason: "a".repeat(1_000),
      }).ok,
      true,
    );
    assert.equal(
      validateManualOverrideBody({
        decision: "ROLLBACK",
        reason: "a".repeat(1_001),
      }).ok,
      false,
    );
    assert.equal(
      validateManualOverrideBody({
        decision: "INVALID",
        reason: "Holding cutover during investigation.",
      }).ok,
      false,
    );
    assert.equal(
      validateManualRollbackBody({
        reason: "Valid reason\nwith newline",
      }).ok,
      false,
    );
    assert.equal(
      validateManualRollbackBody({
        reason: "Valid reason text.",
        label: "bad\tlabel",
      }).ok,
      false,
    );
    assert.equal(
      validateManualOverrideBody({
        decision: "HOLD",
        reason: "Valid reason text.",
        extra: "nope",
      }).ok,
      false,
    );
  });

  it("validates strict ISO-8601 windows and rejects rollover dates", () => {
    assert.equal(isValidIsoTimestamp("2027-01-01T00:00:00Z"), true);
    assert.equal(isValidIsoTimestamp("2026-02-29T00:00:00Z"), false);
    assert.equal(isValidIsoTimestamp("2026-04-31T00:00:00Z"), false);
    assert.equal(validateEvaluateGateBody({}).ok, true);
    assert.equal(
      validateEvaluateGateBody({
        windowStart: "2027-01-01T00:00:00Z",
        windowEnd: "2027-01-01T01:00:00Z",
      }).ok,
      true,
    );
    assert.equal(
      validateEvaluateGateBody({
        windowStart: "2027-01-01T00:00:00Z",
      }).ok,
      false,
    );
    assert.equal(
      validateEvaluateGateBody({
        windowStart: "2027-01-01T02:00:00Z",
        windowEnd: "2027-01-01T01:00:00Z",
      }).ok,
      false,
    );
    assert.equal(
      validateEvaluateGateBody({
        windowStart: "2027-01-01T00:00:00Z",
        windowEnd: "2027-01-03T00:00:00Z",
      }).ok,
      false,
    );
  });
});

describe("Mock upstream transport security", () => {
  async function withServer(handler, fn) {
    const server = http.createServer(handler);
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    const origin = `http://127.0.0.1:${addr.port}`;
    try {
      await fn(origin);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  }

  it("sends strict allowlisted headers only and never echoes auth on requireAuth=false", async () => {
    let seenHeaders = null;
    await withServer(
      (req, res) => {
        seenHeaders = req.headers;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ migrations: [] }));
      },
      async (origin) => {
        const res = await performUpstreamRequest({
          method: "GET",
          origin,
          token: VALID_TOKEN,
          encodedPath: "/v1/migrations",
          timeoutMs: 2000,
          requestId: "req-check-1",
        });
        assert.equal(res.ok, true);
        assert.equal(seenHeaders["authorization"], `Bearer ${VALID_TOKEN}`);
        assert.equal(seenHeaders["accept"], "application/json");
        assert.equal(seenHeaders["x-request-id"], "req-check-1");
        assert.equal(seenHeaders["cookie"], undefined);
        assert.equal(seenHeaders["x-forwarded-for"], undefined);

        await performUpstreamRequest({
          method: "GET",
          origin,
          token: VALID_TOKEN,
          encodedPath: "/v1/healthz",
          timeoutMs: 2000,
          requireAuth: false,
        });
        assert.equal(seenHeaders["authorization"], undefined);
      },
    );
  });

  it("rejects 3xx redirects without following them", async () => {
    let redirectFollowed = false;
    await withServer(
      (req, res) => {
        if (req.url === "/redirected") {
          redirectFollowed = true;
        }
        res.writeHead(302, { Location: "/redirected" });
        res.end();
      },
      async (origin) => {
        const res = await performUpstreamRequest({
          method: "GET",
          origin,
          token: VALID_TOKEN,
          encodedPath: "/v1/migrations",
          timeoutMs: 2000,
        });
        assert.equal(res.ok, false);
        assert.equal(res.status, 502);
        assert.equal(res.error.errorCode, "UPSTREAM_ERROR");
        assert.equal(redirectFollowed, false);
      },
    );
  });

  it("enforces hard timeout and returns 504 UPSTREAM_TIMEOUT", async () => {
    await withServer(
      (_req, res) => {
        const t = setTimeout(() => {
          if (!res.writableEnded) res.end("{}");
        }, 5000);
        res.on("close", () => clearTimeout(t));
      },
      async (origin) => {
        const res = await performUpstreamRequest({
          method: "GET",
          origin,
          token: VALID_TOKEN,
          encodedPath: "/v1/migrations",
          timeoutMs: 150,
        });
        assert.equal(res.ok, false);
        assert.equal(res.status, 504);
        assert.equal(res.error.errorCode, "UPSTREAM_TIMEOUT");
      },
    );
  });

  it("rejects oversized upstream responses", async () => {
    await withServer(
      (_req, res) => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ pad: "x".repeat(4096) }));
      },
      async (origin) => {
        const res = await performUpstreamRequest({
          method: "GET",
          origin,
          token: VALID_TOKEN,
          encodedPath: "/v1/migrations",
          timeoutMs: 2000,
          maxResponseBytes: 1024,
        });
        assert.equal(res.ok, false);
        assert.equal(res.status, 502);
        assert.equal(res.error.errorCode, "UPSTREAM_ERROR");
      },
    );
  });

  it("rejects premature incomplete upstream response", async () => {
    await withServer(
      (_req, res) => {
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Content-Length": "100",
        });
        res.write('{"partial":');
        res.socket?.destroy();
      },
      async (origin) => {
        const res = await performUpstreamRequest({
          method: "GET",
          origin,
          token: VALID_TOKEN,
          encodedPath: "/v1/migrations",
          timeoutMs: 2000,
        });
        assert.equal(res.ok, false);
        assert.equal(res.status, 502);
        assert.equal(res.error.errorCode, "UPSTREAM_ERROR");
      },
    );
  });

  it("passes through valid SafeErrorEnvelope, masks non-conforming errors, and clamps Retry-After on 429", async () => {
    await withServer(
      (req, res) => {
        if (req.url === "/safe-err") {
          res.writeHead(403, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              errorCode: "FORBIDDEN",
              message: "Missing rollback scope.",
              requestId: "req-up-1",
            }),
          );
        } else if (req.url === "/raw-err") {
          res.writeHead(500, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ stack: "SECRET_STACK_TRACE", db: "pg://pw" }));
        } else if (req.url === "/rate-limit") {
          res.writeHead(429, {
            "Content-Type": "application/json",
            "Retry-After": "99999",
          });
          res.end(
            JSON.stringify({
              errorCode: "RATE_LIMITED",
              message: "Too many requests.",
              requestId: "req-rl-1",
            }),
          );
        } else {
          res.writeHead(503, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ status: "degraded" }));
        }
      },
      async (origin) => {
        const safe = await performUpstreamRequest({
          method: "GET",
          origin,
          token: VALID_TOKEN,
          encodedPath: "/safe-err",
          timeoutMs: 2000,
        });
        assert.equal(safe.ok, false);
        assert.equal(safe.status, 403);
        assert.equal(safe.error.errorCode, "FORBIDDEN");

        const raw = await performUpstreamRequest({
          method: "GET",
          origin,
          token: VALID_TOKEN,
          encodedPath: "/raw-err",
          timeoutMs: 2000,
        });
        assert.equal(raw.ok, false);
        assert.equal(raw.status, 502);
        assert.equal(raw.error.message.includes("SECRET_STACK_TRACE"), false);

        const rl = await performUpstreamRequest({
          method: "GET",
          origin,
          token: VALID_TOKEN,
          encodedPath: "/rate-limit",
          timeoutMs: 2000,
        });
        assert.equal(rl.ok, false);
        assert.equal(rl.status, 429);
        assert.equal(rl.retryAfterSeconds, "3600");

        const degraded = await performUpstreamRequest({
          method: "GET",
          origin,
          token: VALID_TOKEN,
          encodedPath: "/v1/healthz",
          timeoutMs: 2000,
          requireAuth: false,
        });
        assert.equal(degraded.ok, true);
        assert.equal(degraded.status, 503);
        assert.deepEqual(degraded.data, { status: "degraded" });
      },
    );
  });

  it("rejects invalid UTF-8, malformed JSON, empty 200 body, non-healthz 503 degraded, and handles 429 without SafeErrorEnvelope", async () => {
    await withServer(
      (req, res) => {
        if (req.url === "/invalid-utf8") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(Buffer.from([0xff, 0xfe, 0xfd]));
        } else if (req.url === "/malformed-json") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end("{not json");
        } else if (req.url === "/empty-200") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end();
        } else if (req.url === "/other-503") {
          res.writeHead(503, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ status: "degraded" }));
        } else if (req.url === "/bare-429") {
          res.writeHead(429, {
            "Content-Type": "application/json",
            "Retry-After": "15",
          });
          res.end(JSON.stringify({ detail: "slow down" }));
        } else {
          res.writeHead(404, { "Content-Type": "application/json" });
          res.end("{}");
        }
      },
      async (origin) => {
        const badUtf8 = await performUpstreamRequest({
          method: "GET",
          origin,
          token: VALID_TOKEN,
          encodedPath: "/invalid-utf8",
          timeoutMs: 2000,
        });
        assert.equal(badUtf8.ok, false);
        assert.equal(badUtf8.status, 502);
        assert.equal(badUtf8.error.errorCode, "UPSTREAM_ERROR");

        const badJson = await performUpstreamRequest({
          method: "GET",
          origin,
          token: VALID_TOKEN,
          encodedPath: "/malformed-json",
          timeoutMs: 2000,
        });
        assert.equal(badJson.ok, false);
        assert.equal(badJson.status, 502);
        assert.equal(badJson.error.errorCode, "UPSTREAM_ERROR");

        const empty200 = await performUpstreamRequest({
          method: "GET",
          origin,
          token: VALID_TOKEN,
          encodedPath: "/empty-200",
          timeoutMs: 2000,
        });
        assert.equal(empty200.ok, false);
        assert.equal(empty200.status, 502);
        assert.equal(empty200.error.errorCode, "UPSTREAM_ERROR");

        const other503 = await performUpstreamRequest({
          method: "GET",
          origin,
          token: VALID_TOKEN,
          encodedPath: "/other-503",
          timeoutMs: 2000,
        });
        assert.equal(other503.ok, false);
        assert.equal(other503.status, 502);
        assert.equal(other503.error.errorCode, "UPSTREAM_ERROR");

        const bare429 = await performUpstreamRequest({
          method: "GET",
          origin,
          token: VALID_TOKEN,
          encodedPath: "/bare-429",
          timeoutMs: 2000,
        });
        assert.equal(bare429.ok, false);
        assert.equal(bare429.status, 429);
        assert.equal(bare429.error.errorCode, "RATE_LIMITED");
        assert.equal(bare429.retryAfterSeconds, "15");
      },
    );
  });
});
