import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { TRACE_KEY_PATTERN } from "@driftguard/contracts";
import {
  DEFAULT_CONFIG,
  MAX_CANDIDATE_TIMEOUT_MS,
  MAX_QUEUE_WAIT_MS,
  MIN_ADMIN_TOKEN_LENGTH,
  ProxyConfigError,
  collectConnectionTokens,
  constantTimeBearerMatch,
  generateTraceKey,
  hasPrototypePollutionKey,
  isCompressedEncoding,
  isHopByHopHeader,
  isIdempotentMethod,
  isJsonContentType,
  isLoopbackHost,
  normalizePathForTrace,
  normalizeProxyConfig,
  sanitizeOutboundResponseHeaders,
  selectRouteBucket,
  stripQueryAndFragment,
  validateInboundRequest,
  validateRuntimePolicyPatch,
  validateUpstreamUrl,
} from "../dist/index.js";

const VALID_BASELINE = "http://127.0.0.1:4001";
const VALID_CANDIDATE = "http://127.0.0.1:4002";
const VALID_UUID = "5b7c8b8e-4c6e-4d5e-9d1a-1234567890ab";
const VALID_TOKEN = "super-secret-admin-token-012345";

describe("validateUpstreamUrl", () => {
  it("accepts valid http and https origin URLs and freezes result", () => {
    const httpRes = validateUpstreamUrl("http://127.0.0.1:8081", "baselineUrl");
    assert.equal(httpRes.protocol, "http:");
    assert.equal(httpRes.hostname, "127.0.0.1");
    assert.equal(httpRes.port, 8081);
    assert.equal(httpRes.origin, "http://127.0.0.1:8081");
    assert.equal(httpRes.host, "127.0.0.1:8081");
    assert.equal(Object.isFrozen(httpRes), true);

    const httpsDefault = validateUpstreamUrl("https://api.example.com", "candidateUrl");
    assert.equal(httpsDefault.protocol, "https:");
    assert.equal(httpsDefault.port, 443);
    assert.equal(httpsDefault.origin, "https://api.example.com");

    const httpDefault = validateUpstreamUrl("http://api.example.com", "candidateUrl");
    assert.equal(httpDefault.port, 80);
  });

  it("rejects disallowed schemes, userinfo, query, fragment, control chars, and invalid ports", () => {
    const invalidUrls = [
      "",
      "   ",
      null,
      123,
      "not-a-url",
      "file:///etc/passwd",
      "ftp://example.com:21",
      "gopher://127.0.0.1:70",
      "http://user:pass@127.0.0.1:8080",
      "http://user@127.0.0.1:8080",
      "http://:pass@127.0.0.1:8080",
      "http://127.0.0.1:8080?foo=bar",
      "http://127.0.0.1:8080?",
      "http://127.0.0.1:8080#frag",
      "http://127.0.0.1:8080#",
      "http://127.0.0.1:8080\r\nX-Injected: 1",
      "http://127.0.0.1:8080/\x00",
      "http://127.0.0.1:0",
      "http://127.0.0.1:65536",
      "http://127.0.0.1:99999",
      "http://127.0.0.1:abc",
      "http://[::1]:0",
      "http://[::1]:65536",
      "http://[::1]:notaport",
    ];

    for (const url of invalidUrls) {
      assert.throws(
        () => validateUpstreamUrl(url, "upstreamUrl"),
        ProxyConfigError,
        `Expected rejection for ${JSON.stringify(url)}`,
      );
    }
  });

  it("blocks cloud metadata IPs and hostnames even when allowLinkLocalForTests is true", () => {
    const metadataUrls = [
      "http://169.254.169.254",
      "http://169.254.169.254:80",
      "http://169.254.169.254./",
      "http://169.254.170.2",
      "http://100.100.100.200",
      "http://[fd00:ec2::254]",
      "http://[fd00:0ec2:0000:0000:0000:0000:0000:254]",
      "http://metadata.google.internal",
      "http://metadata.google.internal./",
      "http://METADATA.GOOGLE.INTERNAL",
      "http://metadata.goog",
      "http://metadata.goog./",
      "http://[::ffff:169.254.169.254]",
      "http://[::ffff:a9fe:a9fe]",
      "http://[0:0:0:0:0:ffff:169.254.169.254]",
      "http://[0:0:0:0:0:ffff:a9fe:a9fe]",
      "http://[::ffff:169.254.170.2]",
      "http://[::ffff:100.100.100.200]",
    ];

    for (const url of metadataUrls) {
      assert.throws(
        () => validateUpstreamUrl(url, "upstreamUrl", { allowLinkLocalForTests: false }),
        ProxyConfigError,
        `Expected metadata block (default) for ${url}`,
      );
      assert.throws(
        () => validateUpstreamUrl(url, "upstreamUrl", { allowLinkLocalForTests: true }),
        ProxyConfigError,
        `Expected metadata block (even with allowLinkLocalForTests: true) for ${url}`,
      );
    }
  });

  it("blocks link-local addresses by default and allows non-metadata link-local only with allowLinkLocalForTests: true", () => {
    const linkLocalUrls = [
      "http://169.254.1.1:8080",
      "http://[fe80::1]:8080",
      "http://[::ffff:169.254.1.1]:8080",
    ];

    for (const url of linkLocalUrls) {
      assert.throws(
        () => validateUpstreamUrl(url, "upstreamUrl"),
        ProxyConfigError,
        `Expected link-local block by default for ${url}`,
      );
      const allowed = validateUpstreamUrl(url, "upstreamUrl", {
        allowLinkLocalForTests: true,
      });
      assert.equal(allowed.port, 8080);
    }
  });
});

describe("normalizeProxyConfig", () => {
  it("applies safe defaults on minimal loopback config", () => {
    const cfg = normalizeProxyConfig({
      baselineUrl: VALID_BASELINE,
      candidateUrl: VALID_CANDIDATE,
    });
    assert.equal(cfg.listenHost, "127.0.0.1");
    assert.equal(cfg.adminHost, "127.0.0.1");
    assert.equal(cfg.adminToken, undefined);
    assert.equal(cfg.shadowPercent, DEFAULT_CONFIG.shadowPercent);
    assert.equal(cfg.canaryPercent, DEFAULT_CONFIG.canaryPercent);
    assert.equal(cfg.allowNonIdempotentShadow, false);
    assert.equal(cfg.allowLiveWrites, false);
    assert.equal(cfg.sideEffectMode, "isolated");
    assert.equal(cfg.trustProxy, false);
    assert.equal(cfg.allowLinkLocalForTests, false);
    assert.equal(Object.isFrozen(cfg), true);
  });

  it("fails closed on non-loopback adminHost without valid adminToken, allows loopback with optional token", () => {
    for (const nonLoopback of ["0.0.0.0", "::", "10.0.0.5", "192.168.1.10"]) {
      assert.throws(
        () =>
          normalizeProxyConfig({
            baselineUrl: VALID_BASELINE,
            candidateUrl: VALID_CANDIDATE,
            adminHost: nonLoopback,
          }),
        ProxyConfigError,
        `Expected missing adminToken error for adminHost=${nonLoopback}`,
      );
      assert.throws(
        () =>
          normalizeProxyConfig({
            baselineUrl: VALID_BASELINE,
            candidateUrl: VALID_CANDIDATE,
            adminHost: nonLoopback,
            adminToken: "x".repeat(MIN_ADMIN_TOKEN_LENGTH - 1),
          }),
        ProxyConfigError,
        `Expected short adminToken error for adminHost=${nonLoopback}`,
      );
      const ok = normalizeProxyConfig({
        baselineUrl: VALID_BASELINE,
        candidateUrl: VALID_CANDIDATE,
        adminHost: nonLoopback,
        adminToken: "x".repeat(MIN_ADMIN_TOKEN_LENGTH),
      });
      assert.equal(ok.adminHost, nonLoopback);
      assert.equal(ok.adminToken, "x".repeat(MIN_ADMIN_TOKEN_LENGTH));
    }

    for (const loopback of ["127.0.0.1", "localhost", "::1", "[::1]", "::ffff:127.0.0.1"]) {
      const noToken = normalizeProxyConfig({
        baselineUrl: VALID_BASELINE,
        candidateUrl: VALID_CANDIDATE,
        adminHost: loopback,
      });
      assert.equal(noToken.adminToken, undefined);

      // If token IS provided on loopback, it must still satisfy min length & no control chars.
      assert.throws(
        () =>
          normalizeProxyConfig({
            baselineUrl: VALID_BASELINE,
            candidateUrl: VALID_CANDIDATE,
            adminHost: loopback,
            adminToken: "short",
          }),
        ProxyConfigError,
      );
    }

    assert.throws(
      () =>
        normalizeProxyConfig({
          baselineUrl: VALID_BASELINE,
          candidateUrl: VALID_CANDIDATE,
          adminToken: `${VALID_TOKEN}\n`,
        }),
      ProxyConfigError,
    );
  });

  it("enforces percentage sums, integer percentages, and live_canary invariants", () => {
    assert.throws(
      () =>
        normalizeProxyConfig({
          baselineUrl: VALID_BASELINE,
          candidateUrl: VALID_CANDIDATE,
          shadowPercent: 60,
          canaryPercent: 41,
        }),
      ProxyConfigError,
    );

    const exactHundred = normalizeProxyConfig({
      baselineUrl: VALID_BASELINE,
      candidateUrl: VALID_CANDIDATE,
      shadowPercent: 60,
      canaryPercent: 40,
    });
    assert.equal(exactHundred.shadowPercent + exactHundred.canaryPercent, 100);

    for (const badPct of [-1, 101, 12.5, Number.NaN, Number.POSITIVE_INFINITY, "50"]) {
      assert.throws(
        () =>
          normalizeProxyConfig({
            baselineUrl: VALID_BASELINE,
            candidateUrl: VALID_CANDIDATE,
            shadowPercent: badPct,
          }),
        ProxyConfigError,
      );
      assert.throws(
        () =>
          normalizeProxyConfig({
            baselineUrl: VALID_BASELINE,
            candidateUrl: VALID_CANDIDATE,
            canaryPercent: badPct,
          }),
        ProxyConfigError,
      );
    }

    // live_canary with shadowPercent > 0 rejected even when allowLiveWrites: true
    assert.throws(
      () =>
        normalizeProxyConfig({
          baselineUrl: VALID_BASELINE,
          candidateUrl: VALID_CANDIDATE,
          sideEffectMode: "live_canary",
          allowLiveWrites: true,
          shadowPercent: 1,
          canaryPercent: 10,
        }),
      ProxyConfigError,
    );

    // live_canary without allowLiveWrites: true rejected
    assert.throws(
      () =>
        normalizeProxyConfig({
          baselineUrl: VALID_BASELINE,
          candidateUrl: VALID_CANDIDATE,
          sideEffectMode: "live_canary",
          allowLiveWrites: false,
          shadowPercent: 0,
          canaryPercent: 10,
        }),
      ProxyConfigError,
    );

    // Valid live_canary
    const live = normalizeProxyConfig({
      baselineUrl: VALID_BASELINE,
      candidateUrl: VALID_CANDIDATE,
      sideEffectMode: "live_canary",
      allowLiveWrites: true,
      shadowPercent: 0,
      canaryPercent: 10,
    });
    assert.equal(live.sideEffectMode, "live_canary");
    assert.equal(live.allowLiveWrites, true);
  });

  it("rejects prototype-pollution own keys including non-enumerable constructor", () => {
    const withProto = JSON.parse(
      `{"baselineUrl":"${VALID_BASELINE}","candidateUrl":"${VALID_CANDIDATE}","__proto__":{"polluted":true}}`,
    );
    assert.throws(() => normalizeProxyConfig(withProto), ProxyConfigError);

    const withNonEnumConstructor = {
      baselineUrl: VALID_BASELINE,
      candidateUrl: VALID_CANDIDATE,
    };
    Object.defineProperty(withNonEnumConstructor, "constructor", {
      value: { polluted: true },
      enumerable: false,
    });
    assert.equal(hasPrototypePollutionKey(withNonEnumConstructor), true);
    assert.throws(() => normalizeProxyConfig(withNonEnumConstructor), ProxyConfigError);

    const withPrototype = {
      baselineUrl: VALID_BASELINE,
      candidateUrl: VALID_CANDIDATE,
    };
    Object.defineProperty(withPrototype, "prototype", {
      value: {},
      enumerable: false,
    });
    assert.throws(() => normalizeProxyConfig(withPrototype), ProxyConfigError);

    // Nested prototype pollution in config object rejected
    const withNested = {
      baselineUrl: VALID_BASELINE,
      candidateUrl: VALID_CANDIDATE,
      extra: {},
    };
    Object.defineProperty(withNested.extra, "constructor", {
      value: {},
      enumerable: false,
    });
    assert.throws(() => normalizeProxyConfig(withNested), ProxyConfigError);
  });

  it("requires migrationId, ingestKeyId, and ingestHmacSecret when ingestUrl is configured", () => {
    const ingestUrl = "http://127.0.0.1:4100";

    assert.throws(
      () =>
        normalizeProxyConfig({
          baselineUrl: VALID_BASELINE,
          candidateUrl: VALID_CANDIDATE,
          ingestUrl,
        }),
      ProxyConfigError,
    );
    assert.throws(
      () =>
        normalizeProxyConfig({
          baselineUrl: VALID_BASELINE,
          candidateUrl: VALID_CANDIDATE,
          ingestUrl,
          ingestKeyId: "key-1",
          ingestHmacSecret: VALID_TOKEN,
        }),
      ProxyConfigError,
    );
    assert.throws(
      () =>
        normalizeProxyConfig({
          baselineUrl: VALID_BASELINE,
          candidateUrl: VALID_CANDIDATE,
          ingestUrl,
          migrationId: VALID_UUID,
          ingestHmacSecret: VALID_TOKEN,
        }),
      ProxyConfigError,
    );
    assert.throws(
      () =>
        normalizeProxyConfig({
          baselineUrl: VALID_BASELINE,
          candidateUrl: VALID_CANDIDATE,
          ingestUrl,
          migrationId: VALID_UUID,
          ingestKeyId: "key-1",
          ingestHmacSecret: "short",
        }),
      ProxyConfigError,
    );
    assert.throws(
      () =>
        normalizeProxyConfig({
          baselineUrl: VALID_BASELINE,
          candidateUrl: VALID_CANDIDATE,
          ingestUrl,
          migrationId: "not-a-uuid",
          ingestKeyId: "key-1",
          ingestHmacSecret: VALID_TOKEN,
        }),
      ProxyConfigError,
    );
    // Metadata URL also rejected as ingestUrl
    assert.throws(
      () =>
        normalizeProxyConfig({
          baselineUrl: VALID_BASELINE,
          candidateUrl: VALID_CANDIDATE,
          ingestUrl: "http://169.254.169.254",
          migrationId: VALID_UUID,
          ingestKeyId: "key-1",
          ingestHmacSecret: VALID_TOKEN,
        }),
      ProxyConfigError,
    );

    const valid = normalizeProxyConfig({
      baselineUrl: VALID_BASELINE,
      candidateUrl: VALID_CANDIDATE,
      ingestUrl,
      migrationId: VALID_UUID,
      ingestKeyId: "key-1",
      ingestHmacSecret: VALID_TOKEN,
    });
    assert.equal(valid.ingest.origin, ingestUrl);
    assert.equal(valid.migrationId, VALID_UUID);
    assert.equal(valid.ingestKeyId, "key-1");

    // Remote plaintext HTTP ingestUrl rejected by default
    assert.throws(
      () =>
        normalizeProxyConfig({
          baselineUrl: VALID_BASELINE,
          candidateUrl: VALID_CANDIDATE,
          ingestUrl: "http://collector.example.com/v1/ingest/correlation",
          migrationId: VALID_UUID,
          ingestKeyId: "key-1",
          ingestHmacSecret: VALID_TOKEN,
        }),
      ProxyConfigError,
    );

    // Remote plaintext HTTP allowed ONLY with allowInsecureIngestForTests: true
    const insecureAllowed = normalizeProxyConfig({
      baselineUrl: VALID_BASELINE,
      candidateUrl: VALID_CANDIDATE,
      ingestUrl: "http://collector.example.com/v1/ingest/correlation",
      allowInsecureIngestForTests: true,
      migrationId: VALID_UUID,
      ingestKeyId: "key-1",
      ingestHmacSecret: VALID_TOKEN,
    });
    assert.equal(insecureAllowed.ingest.origin, "http://collector.example.com");

    // Remote HTTPS ingestUrl allowed without override
    const httpsRemote = normalizeProxyConfig({
      baselineUrl: VALID_BASELINE,
      candidateUrl: VALID_CANDIDATE,
      ingestUrl: "https://collector.example.com/v1/ingest/correlation",
      migrationId: VALID_UUID,
      ingestKeyId: "key-1",
      ingestHmacSecret: VALID_TOKEN,
    });
    assert.equal(httpsRemote.ingest.protocol, "https:");
  });
});

describe("validateRuntimePolicyPatch", () => {
  const current = Object.freeze({
    shadowPercent: 20,
    canaryPercent: 10,
    candidateTimeoutMs: 250,
    dropPolicy: "drop_newest",
    maxQueueWaitMs: 500,
  });

  it("applies valid partial updates and reports changedFields accurately", () => {
    const res = validateRuntimePolicyPatch(
      { shadowPercent: 40, dropPolicy: "drop_oldest", candidateTimeoutMs: 250 },
      current,
      { sideEffectMode: "isolated" },
    );
    assert.equal(res.ok, true);
    assert.equal(res.policy.shadowPercent, 40);
    assert.equal(res.policy.canaryPercent, 10);
    assert.equal(res.policy.dropPolicy, "drop_oldest");
    assert.equal(res.policy.candidateTimeoutMs, 250);
    assert.deepEqual(res.changedFields.sort(), ["dropPolicy", "shadowPercent"]);
    assert.equal(Object.isFrozen(res.policy), true);
  });

  it("rejects prototype-pollution keys including non-enumerable constructor", () => {
    const protoObj = JSON.parse('{"shadowPercent":10,"__proto__":{"isAdmin":true}}');
    const r1 = validateRuntimePolicyPatch(protoObj, current, { sideEffectMode: "isolated" });
    assert.equal(r1.ok, false);
    assert.equal(r1.status, 400);
    assert.equal(r1.errorCode, "PROTOTYPE_POLLUTION_REJECTED");

    const ctorObj = { shadowPercent: 10 };
    Object.defineProperty(ctorObj, "constructor", { value: {}, enumerable: false });
    const r2 = validateRuntimePolicyPatch(ctorObj, current, { sideEffectMode: "isolated" });
    assert.equal(r2.ok, false);
    assert.equal(r2.status, 400);
    assert.equal(r2.errorCode, "PROTOTYPE_POLLUTION_REJECTED");
  });

  it("rejects immutable/unknown fields, out-of-range values, empty objects, and policy violations", () => {
    const emptyRes = validateRuntimePolicyPatch({}, current, { sideEffectMode: "isolated" });
    assert.equal(emptyRes.ok, false);
    assert.equal(emptyRes.status, 400);

    for (const immutableField of [
      "baselineUrl",
      "candidateUrl",
      "adminToken",
      "allowLiveWrites",
      "allowNonIdempotentShadow",
      "sideEffectMode",
      "unknownField",
    ]) {
      const res = validateRuntimePolicyPatch({ [immutableField]: true }, current, {
        sideEffectMode: "isolated",
      });
      assert.equal(res.ok, false, `Expected rejection for ${immutableField}`);
      assert.equal(res.status, 400);
      assert.equal(res.errorCode, "INVALID_PAYLOAD");
    }

    const sumRes = validateRuntimePolicyPatch(
      { shadowPercent: 95 },
      current, // canaryPercent is 10
      { sideEffectMode: "isolated" },
    );
    assert.equal(sumRes.ok, false);
    assert.equal(sumRes.status, 422);
    assert.equal(sumRes.errorCode, "POLICY_VIOLATION");

    const liveCanaryRes = validateRuntimePolicyPatch(
      { shadowPercent: 1 },
      { ...current, shadowPercent: 0, canaryPercent: 10 },
      { sideEffectMode: "live_canary" },
    );
    assert.equal(liveCanaryRes.ok, false);
    assert.equal(liveCanaryRes.status, 422);
    assert.equal(liveCanaryRes.errorCode, "POLICY_VIOLATION");

    const badTimeout = validateRuntimePolicyPatch(
      { candidateTimeoutMs: MAX_CANDIDATE_TIMEOUT_MS + 1 },
      current,
      { sideEffectMode: "isolated" },
    );
    assert.equal(badTimeout.ok, false);
    assert.equal(badTimeout.status, 400);

    const badWait = validateRuntimePolicyPatch({ maxQueueWaitMs: MAX_QUEUE_WAIT_MS + 1 }, current, {
      sideEffectMode: "isolated",
    });
    assert.equal(badWait.ok, false);
    assert.equal(badWait.status, 400);

    const badDrop = validateRuntimePolicyPatch({ dropPolicy: "drop_random" }, current, {
      sideEffectMode: "isolated",
    });
    assert.equal(badDrop.ok, false);
    assert.equal(badDrop.status, 400);
  });
});

describe("http-utils helpers", () => {
  it("constantTimeBearerMatch validates scheme, rejects control chars/whitespace/wrong lengths", () => {
    assert.equal(constantTimeBearerMatch(`Bearer ${VALID_TOKEN}`, VALID_TOKEN), true);
    assert.equal(constantTimeBearerMatch(`bearer ${VALID_TOKEN}`, VALID_TOKEN), true);
    assert.equal(constantTimeBearerMatch(`BEARER ${VALID_TOKEN}`, VALID_TOKEN), true);
    assert.equal(constantTimeBearerMatch(`Bearer ${VALID_TOKEN}x`, VALID_TOKEN), false);
    assert.equal(constantTimeBearerMatch(`Bearer short`, VALID_TOKEN), false);
    assert.equal(constantTimeBearerMatch(`Basic ${VALID_TOKEN}`, VALID_TOKEN), false);
    assert.equal(constantTimeBearerMatch(`Bearer ${VALID_TOKEN}\r\n`, VALID_TOKEN), false);
    assert.equal(constantTimeBearerMatch(`Bearer ${VALID_TOKEN} extra`, VALID_TOKEN), false);
    assert.equal(constantTimeBearerMatch(["Bearer " + VALID_TOKEN], VALID_TOKEN), false);
    assert.equal(constantTimeBearerMatch(undefined, VALID_TOKEN), false);
    assert.equal(constantTimeBearerMatch("Bearer ", VALID_TOKEN), false);
    assert.equal(constantTimeBearerMatch(`Bearer ${VALID_TOKEN}`, ""), false);
  });

  it("selectRouteBucket is deterministic and respects 0/100 and combined splits", () => {
    const key = "dg-5b7c8b8e-4c6e-4d5e-9d1a-1234567890ab";
    const first = selectRouteBucket(key, 30, 20);
    for (let i = 0; i < 10; i += 1) {
      assert.equal(selectRouteBucket(key, 30, 20), first);
    }

    let canaryCount = 0;
    let shadowCount = 0;
    let baselineCount = 0;
    for (let i = 0; i < 200; i += 1) {
      const k = `dg-00000000-0000-4000-8000-${String(i).padStart(12, "0")}`;
      assert.equal(selectRouteBucket(k, 0, 0), "baseline_only");
      assert.equal(selectRouteBucket(k, 100, 0), "shadow");
      assert.equal(selectRouteBucket(k, 0, 100), "canary");
      const split = selectRouteBucket(k, 40, 20);
      if (split === "canary") canaryCount += 1;
      else if (split === "shadow") shadowCount += 1;
      else baselineCount += 1;
    }
    assert.equal(canaryCount + shadowCount + baselineCount, 200);
    assert.equal(canaryCount > 0 && shadowCount > 0 && baselineCount > 0, true);
  });

  it("isLoopbackHost accurately distinguishes loopback vs non-loopback hosts", () => {
    for (const host of [
      "localhost",
      "LOCALHOST",
      "127.0.0.1",
      "127.255.255.254",
      "::1",
      "[::1]",
      "0:0:0:0:0:0:0:1",
      "::ffff:127.0.0.1",
      "::ffff:7f00:0001",
    ]) {
      assert.equal(isLoopbackHost(host), true, `Expected loopback=true for ${host}`);
    }

    for (const host of [
      "0.0.0.0",
      "::",
      "10.0.0.1",
      "192.168.1.1",
      "169.254.169.254",
      "::ffff:169.254.169.254",
      "example.com",
      "fe80::1%eth0",
      "127.0.0.01",
    ]) {
      assert.equal(isLoopbackHost(host), false, `Expected loopback=false for ${host}`);
    }
  });

  it("generateTraceKey produces unique keys conforming to TRACE_KEY_PATTERN", () => {
    const seen = new Set();
    for (let i = 0; i < 100; i += 1) {
      const key = generateTraceKey();
      assert.match(key, TRACE_KEY_PATTERN);
      assert.equal(seen.has(key), false);
      seen.add(key);
    }
  });

  it("helper utilities handle hop-by-hop headers, encodings, content types, paths, and inbound validation", () => {
    const tokens = collectConnectionTokens(["Keep-Alive, X-Custom-Hop", "x-other-hop"]);
    assert.equal(tokens.has("keep-alive"), true);
    assert.equal(tokens.has("x-custom-hop"), true);
    assert.equal(tokens.has("x-other-hop"), true);
    assert.equal(isHopByHopHeader("x-custom-hop", tokens), true);
    assert.equal(isHopByHopHeader("transfer-encoding", new Set()), true);
    assert.equal(isHopByHopHeader("x-safe", tokens), false);

    assert.equal(isIdempotentMethod("GET"), true);
    assert.equal(isIdempotentMethod("head"), true);
    assert.equal(isIdempotentMethod("OPTIONS"), true);
    assert.equal(isIdempotentMethod("POST"), false);
    assert.equal(isIdempotentMethod("PUT"), false);
    assert.equal(isIdempotentMethod("PATCH"), false);
    assert.equal(isIdempotentMethod("DELETE"), false);

    assert.equal(isCompressedEncoding(undefined), false);
    assert.equal(isCompressedEncoding("identity"), false);
    assert.equal(isCompressedEncoding("gzip"), true);
    assert.equal(isCompressedEncoding(["br"]), true);

    assert.equal(isJsonContentType("application/json"), true);
    assert.equal(isJsonContentType("application/json; charset=utf-8"), true);
    assert.equal(isJsonContentType("application/problem+json"), true);
    assert.equal(isJsonContentType("text/plain"), false);

    assert.equal(stripQueryAndFragment("/v1/a?x=1#y"), "/v1/a");
    assert.equal(
      normalizePathForTrace("/v1/users/alice@example.com?token=secret#frag"),
      "/v1/users/[REDACTED:EMAIL]",
    );

    const sanitizedResp = sanitizeOutboundResponseHeaders([
      "Connection",
      "X-Resp-Hop",
      "X-Resp-Hop",
      "strip-me",
      "Transfer-Encoding",
      "chunked",
      "X-Bad",
      "ok\r\nevil",
      "X-Keep",
      "yes",
    ]);
    assert.equal(sanitizedResp["x-resp-hop"], undefined);
    assert.equal(sanitizedResp["transfer-encoding"], undefined);
    assert.equal(sanitizedResp["x-bad"], undefined);
    assert.equal(sanitizedResp["x-keep"], "yes");

    const upstream = validateUpstreamUrl(VALID_BASELINE, "baselineUrl");
    const http09 = validateInboundRequest(
      { httpVersion: "0.9", method: "GET", url: "/ok", rawHeaders: ["Host", "127.0.0.1"] },
      upstream,
      false,
      "dg-00000000-0000-4000-8000-000000000001",
    );
    assert.equal(http09.ok, false);
    assert.equal(http09.reason, "UNSUPPORTED_HTTP_VERSION");

    const duplicateHost = validateInboundRequest(
      { httpVersion: "1.1", method: "GET", url: "/ok", rawHeaders: ["Host", "a", "Host", "b"] },
      upstream,
      false,
      "dg-00000000-0000-4000-8000-000000000001",
    );
    assert.equal(duplicateHost.ok, false);
    assert.equal(duplicateHost.reason, "DUPLICATE_HOST");

    const conflictingCl = validateInboundRequest(
      {
        httpVersion: "1.1",
        method: "POST",
        url: "/ok",
        rawHeaders: ["Content-Length", "5", "Content-Length", "6"],
      },
      upstream,
      false,
      "dg-00000000-0000-4000-8000-000000000001",
    );
    assert.equal(conflictingCl.ok, false);
    assert.equal(conflictingCl.reason, "CONFLICTING_CONTENT_LENGTH");

    const teAndCl = validateInboundRequest(
      {
        httpVersion: "1.1",
        method: "POST",
        url: "/ok",
        rawHeaders: ["Transfer-Encoding", "chunked", "Content-Length", "5"],
      },
      upstream,
      false,
      "dg-00000000-0000-4000-8000-000000000001",
    );
    assert.equal(teAndCl.ok, false);
    assert.equal(teAndCl.reason, "AMBIGUOUS_FRAMING");

    const invalidTargets = ["http://169.254.169.254/", "//evil.com/path", "/\\evil.com", "*"];
    for (const target of invalidTargets) {
      const res = validateInboundRequest(
        { httpVersion: "1.1", method: "GET", url: target, rawHeaders: ["Host", "127.0.0.1"] },
        upstream,
        false,
        "dg-00000000-0000-4000-8000-000000000001",
      );
      assert.equal(res.ok, false, `Expected invalid target rejection for ${target}`);
      assert.equal(res.reason, "INVALID_REQUEST_TARGET");
    }

    // Prototype-collision header names must never collide with Object.prototype
    const protoReqHeaders = [
      "Host",
      "127.0.0.1",
      "toString",
      "evil-1",
      "constructor",
      "evil-2",
      "valueOf",
      "evil-3",
      "hasOwnProperty",
      "evil-4",
      "__proto__",
      "evil-5",
      "X-Safe",
      "ok",
    ];
    const protoReq = validateInboundRequest(
      { httpVersion: "1.1", method: "GET", url: "/ok", rawHeaders: protoReqHeaders },
      upstream,
      false,
      "dg-00000000-0000-4000-8000-000000000001",
    );
    assert.equal(protoReq.ok, true);
    assert.equal(Object.getPrototypeOf(protoReq.value.headers), null);
    assert.equal(protoReq.value.headers["x-safe"], "ok");
    assert.equal(protoReq.value.headers["constructor"], undefined);
    assert.equal(protoReq.value.headers["__proto__"], undefined);
    assert.equal({}.toString, Object.prototype.toString);
    assert.equal(typeof protoReq.value.headers["tostring"], "string"); // null-proto safe string, never function!

    const protoResp = sanitizeOutboundResponseHeaders([
      "toString",
      "resp-1",
      "constructor",
      "resp-2",
      "valueOf",
      "resp-3",
      "hasOwnProperty",
      "resp-4",
      "__proto__",
      "resp-5",
      "X-Resp-Safe",
      "ok",
    ]);
    assert.equal(Object.getPrototypeOf(protoResp), null);
    assert.equal(protoResp["x-resp-safe"], "ok");
    assert.equal(protoResp["constructor"], undefined);
    assert.equal(protoResp["__proto__"], undefined);
    assert.equal(typeof protoResp["tostring"], "string");
    assert.equal({}.valueOf, Object.prototype.valueOf);
  });
});
