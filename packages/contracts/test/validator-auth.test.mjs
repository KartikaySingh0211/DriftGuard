import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  HMAC_MAX_SKEW_SECONDS,
  MAX_BODY_PREVIEW_BYTES,
  MAX_DB_MUTATIONS_PER_TRACE,
  MAX_INGEST_PAYLOAD_BYTES,
  MAX_INT4,
  MAX_TRACES_PER_BATCH,
  REDACTION_VERSION,
  UNIX_TIMESTAMP_SECONDS_PATTERN,
  buildHmacCanonicalString,
  computeHmacSignature,
  parseAuthMode,
  validateContentTypeAndSize,
  validateIngestionBatch,
  verifyHmacHeaders,
} from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");
const VALID_BATCH_PATH = path.join(REPO_ROOT, "fixtures/ingestion/valid-batch.json");

const VALID_UUID = "5b7c8b8e-4c6e-4d5e-9d1a-1234567890ab";
const VALID_TRACE_KEY = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
const VALID_FP = "sha256:037bf39a0add00dc5a17793c84c064eaac26e0ff4c10ef989722c86f6a02c37a";

function makeMinimalTrace(overrides = {}) {
  return {
    traceKey: VALID_TRACE_KEY,
    routePattern: "GET /v1/orders/:id",
    httpMethod: "GET",
    mode: "shadow",
    sideEffectMode: "isolated",
    capturedAt: "2026-12-31T13:59:58.412Z",
    redactionApplied: true,
    redactionVersion: REDACTION_VERSION,
    redactedFieldCount: 0,
    ...overrides,
  };
}

function makeMinimalBatch(overrides = {}) {
  return {
    migrationId: VALID_UUID,
    batchId: "batch-test-001",
    traces: [makeMinimalTrace()],
    ...overrides,
  };
}

describe("Ingestion validator & content-type/size checks", () => {
  it("accepts fixtures/ingestion/valid-batch.json verbatim", async () => {
    const raw = await readFile(VALID_BATCH_PATH, "utf8");
    const parsed = JSON.parse(raw);
    const result = validateIngestionBatch(parsed, "req-valid-fixture");
    assert.equal(result.ok, true);
    if (result.ok) {
      assert.equal(result.value.migrationId, VALID_UUID);
      assert.equal(result.value.batchId, "batch-2026-12-31T14:00:00Z-01");
      assert.equal(result.value.traces.length, 1);
      assert.equal(result.value.traces[0].dbMutations.length, 2);
      assert.equal(result.value.traces[0].redactionApplied, true);
    }
  });

  it("validateContentTypeAndSize enforces media type and payload byte limits", () => {
    assert.equal(validateContentTypeAndSize("application/json", 128, "req-1").ok, true);
    assert.equal(
      validateContentTypeAndSize(
        "application/json; charset=utf-8",
        MAX_INGEST_PAYLOAD_BYTES,
        "req-2",
      ).ok,
      true,
    );
    assert.equal(
      validateContentTypeAndSize("APPLICATION/JSON; charset=UTF-8", 0, "req-3").ok,
      true,
    );

    const plainText = validateContentTypeAndSize("text/plain", 10, "req-4");
    assert.equal(plainText.ok, false);
    assert.equal(plainText.httpStatus, 415);
    assert.equal(plainText.error.errorCode, "UNSUPPORTED_MEDIA_TYPE");

    const missingCt = validateContentTypeAndSize(undefined, 10, "req-5");
    assert.equal(missingCt.ok, false);
    assert.equal(missingCt.httpStatus, 415);

    const tooLarge = validateContentTypeAndSize(
      "application/json",
      MAX_INGEST_PAYLOAD_BYTES + 1, // 2_097_153
      "req-6",
    );
    assert.equal(tooLarge.ok, false);
    assert.equal(tooLarge.httpStatus, 413);
    assert.equal(tooLarge.error.errorCode, "PAYLOAD_TOO_LARGE");

    for (const badLen of [-1, Number.NaN, Number.POSITIVE_INFINITY, 1.5]) {
      const res = validateContentTypeAndSize("application/json", badLen, "req-bad-len");
      assert.equal(res.ok, false, `Expected failure for rawByteLength=${String(badLen)}`);
      assert.equal(res.httpStatus, 400);
      assert.equal(res.error.errorCode, "INVALID_PAYLOAD");
    }
  });

  it("rejects empty traces (0) and > 200 traces (201) and > 100 dbMutations (101)", () => {
    const empty = validateIngestionBatch(makeMinimalBatch({ traces: [] }), "req-e");
    assert.equal(empty.ok, false);
    assert.equal(empty.httpStatus, 400);

    const traces201 = Array.from({ length: MAX_TRACES_PER_BATCH + 1 }, (_, i) =>
      makeMinimalTrace({ traceKey: `00-tracekey-${String(i).padStart(16, "0")}-01` }),
    );
    const overTraces = validateIngestionBatch(makeMinimalBatch({ traces: traces201 }), "req-t");
    assert.equal(overTraces.ok, false);
    assert.equal(overTraces.httpStatus, 400);

    const muts101 = Array.from({ length: MAX_DB_MUTATIONS_PER_TRACE + 1 }, () => ({
      runtimeSide: "baseline",
      tableName: "orders",
      operation: "INSERT",
      rowFingerprint: VALID_FP,
    }));
    const overMuts = validateIngestionBatch(
      makeMinimalBatch({ traces: [makeMinimalTrace({ dbMutations: muts101 })] }),
      "req-m",
    );
    assert.equal(overMuts.ok, false);
    assert.equal(overMuts.httpStatus, 400);
  });

  it("rejects unknown properties (additionalProperties: false) at every object level", () => {
    const cases = [
      ["envelope", makeMinimalBatch({ extraSecret: "DO_NOT_ECHO_1" })],
      ["trace", makeMinimalBatch({ traces: [makeMinimalTrace({ rawUrl: "DO_NOT_ECHO_2" })] })],
      [
        "side",
        makeMinimalBatch({
          traces: [
            makeMinimalTrace({
              baseline: { status: 200, latencyMs: 5, extra: "DO_NOT_ECHO_3" },
            }),
          ],
        }),
      ],
      [
        "dbMutation",
        makeMinimalBatch({
          traces: [
            makeMinimalTrace({
              dbMutations: [
                {
                  runtimeSide: "baseline",
                  tableName: "orders",
                  operation: "INSERT",
                  rowFingerprint: VALID_FP,
                  rawRow: "DO_NOT_ECHO_4",
                },
              ],
            }),
          ],
        }),
      ],
    ];

    for (const [label, payload] of cases) {
      const res = validateIngestionBatch(payload, `req-unk-${label}`);
      assert.equal(res.ok, false, `Expected unknown property rejection on ${label}`);
      assert.equal(res.httpStatus, 400);
      assert.equal(res.error.errorCode, "INVALID_PAYLOAD");
      const msg = JSON.stringify(res.error);
      assert.equal(msg.includes("DO_NOT_ECHO_"), false, `Error leaked value for ${label}`);
    }
  });

  it("rejects invalid UUID, traceKey, tableName, routePattern, policy violations, forbidden header, and oversized body", () => {
    // Invalid UUID
    assert.equal(validateIngestionBatch(makeMinimalBatch({ migrationId: "not-a-uuid" })).ok, false);

    // Invalid traceKey (too short / forbidden char)
    assert.equal(
      validateIngestionBatch(
        makeMinimalBatch({ traces: [makeMinimalTrace({ traceKey: "short" })] }),
      ).ok,
      false,
    );
    assert.equal(
      validateIngestionBatch(
        makeMinimalBatch({
          traces: [makeMinimalTrace({ traceKey: "00-invalid key with spaces-01" })],
        }),
      ).ok,
      false,
    );

    // Invalid tableName
    assert.equal(
      validateIngestionBatch(
        makeMinimalBatch({
          traces: [
            makeMinimalTrace({
              dbMutations: [
                {
                  runtimeSide: "baseline",
                  tableName: "orders; DROP TABLE users;",
                  operation: "INSERT",
                  rowFingerprint: VALID_FP,
                },
              ],
            }),
          ],
        }),
      ).ok,
      false,
    );

    // routePattern with ?, #, CR, LF
    for (const badRoute of [
      "GET /v1/orders?token=SECRET_LEAK",
      "GET /v1/orders#SECRET_FRAG",
      "GET /v1/orders\r\nX-Injected: true",
      "GET /v1/orders\n",
    ]) {
      const res = validateIngestionBatch(
        makeMinimalBatch({ traces: [makeMinimalTrace({ routePattern: badRoute })] }),
      );
      assert.equal(
        res.ok,
        false,
        `Expected routePattern rejection for ${JSON.stringify(badRoute)}`,
      );
      assert.equal(JSON.stringify(res.error).includes("SECRET_"), false);
    }

    // shadow + live_canary -> 422 POLICY_VIOLATION
    const shadowLive = validateIngestionBatch(
      makeMinimalBatch({
        traces: [makeMinimalTrace({ mode: "shadow", sideEffectMode: "live_canary" })],
      }),
    );
    assert.equal(shadowLive.ok, false);
    assert.equal(shadowLive.httpStatus, 422);
    assert.equal(shadowLive.error.errorCode, "POLICY_VIOLATION");

    // redactionApplied: false -> 422 POLICY_VIOLATION
    const unredacted = validateIngestionBatch(
      makeMinimalBatch({
        traces: [makeMinimalTrace({ redactionApplied: false })],
      }),
    );
    assert.equal(unredacted.ok, false);
    assert.equal(unredacted.httpStatus, 422);
    assert.equal(unredacted.error.errorCode, "POLICY_VIOLATION");

    // Forbidden header in capturedHeaders -> 422 POLICY_VIOLATION without echoing secret
    for (const badHeader of [
      ["Authorization", "Bearer TOP_SECRET_VALUE"],
      ["cOoKiE", "sid=COOKIE_SECRET_VALUE"],
      ["X-Api-Key", "APIKEY_SECRET_VALUE"],
      ["X-DriftGuard-Signature", "v1=" + "a".repeat(64)],
    ]) {
      const [name, value] = badHeader;
      const res = validateIngestionBatch(
        makeMinimalBatch({
          traces: [
            makeMinimalTrace({
              capturedHeaders: { "content-type": "application/json", [name]: value },
            }),
          ],
        }),
      );
      assert.equal(res.ok, false, `Expected forbidden header rejection for ${name}`);
      assert.equal(res.httpStatus, 422);
      assert.equal(res.error.errorCode, "POLICY_VIOLATION");
      const serialized = JSON.stringify(res.error);
      assert.equal(serialized.includes(value), false, `Error leaked header value for ${name}`);
      assert.equal(serialized.includes("SECRET_VALUE"), false);
    }

    // Oversized body preview (> 65536 bytes)
    const oversized = validateIngestionBatch(
      makeMinimalBatch({
        traces: [
          makeMinimalTrace({
            baseline: {
              status: 200,
              latencyMs: 12,
              body: { pad: "Z".repeat(MAX_BODY_PREVIEW_BYTES) },
            },
          }),
        ],
      }),
    );
    assert.equal(oversized.ok, false);
    assert.equal(oversized.httpStatus, 400);
    assert.equal(JSON.stringify(oversized.error).includes("ZZZZ"), false);
  });

  it("rejects nested __proto__, constructor, and prototype keys via JSON.parse", () => {
    const payloads = [
      `{"migrationId":"${VALID_UUID}","batchId":"b1","traces":[{"traceKey":"${VALID_TRACE_KEY}","routePattern":"GET /a","httpMethod":"GET","mode":"shadow","sideEffectMode":"isolated","capturedAt":"2026-12-31T14:00:00Z","redactionApplied":true,"redactionVersion":"1.0.0","redactedFieldCount":0,"baseline":{"status":200,"latencyMs":1,"body":{"nested":{"__proto__":{"polluted":true}}}}}]}`,
      `{"migrationId":"${VALID_UUID}","batchId":"b1","traces":[{"traceKey":"${VALID_TRACE_KEY}","routePattern":"GET /a","httpMethod":"GET","mode":"shadow","sideEffectMode":"isolated","capturedAt":"2026-12-31T14:00:00Z","redactionApplied":true,"redactionVersion":"1.0.0","redactedFieldCount":0,"baseline":{"status":200,"latencyMs":1,"body":{"constructor":{"prototype":{"x":1}}}}}]}`,
      `{"migrationId":"${VALID_UUID}","batchId":"b1","traces":[{"traceKey":"${VALID_TRACE_KEY}","routePattern":"GET /a","httpMethod":"GET","mode":"shadow","sideEffectMode":"isolated","capturedAt":"2026-12-31T14:00:00Z","redactionApplied":true,"redactionVersion":"1.0.0","redactedFieldCount":0,"baseline":{"status":200,"latencyMs":1,"body":{"arr":[{"prototype":{"bad":true}}]}}}]}`,
    ];

    for (const raw of payloads) {
      const parsed = JSON.parse(raw);
      const res = validateIngestionBatch(parsed, "req-proto");
      assert.equal(res.ok, false);
      assert.equal(res.httpStatus, 400);
      assert.equal(res.error.errorCode, "PROTOTYPE_POLLUTION_REJECTED");
    }
  });

  it("rejects non-existent ISO calendar dates (e.g. 2026-02-31T00:00:00Z)", () => {
    const res = validateIngestionBatch(
      makeMinimalBatch({
        traces: [makeMinimalTrace({ capturedAt: "2026-02-31T00:00:00Z" })],
      }),
      "req-bad-date",
    );
    assert.equal(
      res.ok,
      false,
      "Expected non-existent ISO calendar date 2026-02-31T00:00:00Z to be rejected (Date.parse rolls over to 2026-03-03)",
    );
  });

  it("rejects non-existent leap day ISO calendar date (2026-02-29T00:00:00Z)", () => {
    const res = validateIngestionBatch(
      makeMinimalBatch({
        traces: [makeMinimalTrace({ capturedAt: "2026-02-29T00:00:00Z" })],
      }),
      "req-bad-leap",
    );
    assert.equal(
      res.ok,
      false,
      "Expected non-leap-year date 2026-02-29T00:00:00Z to be rejected (Date.parse rolls over to 2026-03-01)",
    );
  });
});

describe("HMAC-SHA256 authentication & strict auth-mode precedence", () => {
  const SECRET = "unit-test-hmac-secret-not-real";
  const KEY_ID = "dg_ingest_test_01";
  const NOW = 1_800_000_000;
  const RAW_BODY = JSON.stringify({ hello: "world" });

  function signedHeaders(
    overrides = {},
    ts = NOW,
    secret = SECRET,
    body = RAW_BODY,
    keyId = KEY_ID,
  ) {
    const sig = computeHmacSignature(secret, String(ts), keyId, body);
    return {
      "X-DriftGuard-Key-Id": keyId,
      "X-DriftGuard-Timestamp": String(ts),
      "X-DriftGuard-Signature": sig,
      ...overrides,
    };
  }

  const lookup = (id) => (id === KEY_ID ? SECRET : null);

  it("builds exact canonical string and verifies valid v1=<64hex> signature", () => {
    assert.equal(
      buildHmacCanonicalString(String(NOW), KEY_ID, RAW_BODY),
      `${NOW}\n${KEY_ID}\n${RAW_BODY}`,
    );

    const headers = signedHeaders();
    const res = verifyHmacHeaders(headers, RAW_BODY, lookup, {
      nowSeconds: NOW,
      requestId: "req-hmac-ok",
    });
    assert.equal(res.ok, true);
    if (res.ok) {
      assert.equal(res.value.keyId, KEY_ID);
      assert.equal(res.value.timestampSeconds, NOW);
    }

    // Buffer input matches string input identically.
    const bufRes = verifyHmacHeaders(headers, Buffer.from(RAW_BODY, "utf8"), lookup, {
      nowSeconds: NOW,
    });
    assert.equal(bufRes.ok, true);

    // Exact replay boundary (±300s) still passes.
    for (const edgeTs of [NOW - HMAC_MAX_SKEW_SECONDS, NOW + HMAC_MAX_SKEW_SECONDS]) {
      const edgeRes = verifyHmacHeaders(signedHeaders({}, edgeTs), RAW_BODY, lookup, {
        nowSeconds: NOW,
      });
      assert.equal(edgeRes.ok, true, `Expected boundary ts=${edgeTs} to pass`);
    }
  });

  it("rejects wrong secret, tampered body, stale/future timestamps, malformed/uppercase sig, and unknown key ID without leaking secrets", () => {
    // Wrong secret
    const wrongSecret = verifyHmacHeaders(
      signedHeaders({}, NOW, "wrong-secret-value"),
      RAW_BODY,
      lookup,
      { nowSeconds: NOW },
    );
    assert.equal(wrongSecret.ok, false);
    assert.equal(wrongSecret.httpStatus, 401);
    assert.equal(JSON.stringify(wrongSecret.error).includes(SECRET), false);

    // Tampered raw body
    const tampered = verifyHmacHeaders(
      signedHeaders(),
      JSON.stringify({ hello: "tampered" }),
      lookup,
      { nowSeconds: NOW },
    );
    assert.equal(tampered.ok, false);
    assert.equal(tampered.httpStatus, 401);

    // Stale (now - 301) and future (now + 301) timestamps
    for (const badTs of [NOW - 301, NOW + 301]) {
      const skew = verifyHmacHeaders(signedHeaders({}, badTs), RAW_BODY, lookup, {
        nowSeconds: NOW,
      });
      assert.equal(skew.ok, false, `Expected ts=${badTs} to fail replay check`);
      assert.equal(skew.httpStatus, 401);
    }

    // Malformed / uppercase signature
    const validSig = computeHmacSignature(SECRET, String(NOW), KEY_ID, RAW_BODY);
    const badSigs = [validSig.toUpperCase(), `v2=${validSig.slice(3)}`, "v1=short", "not-a-sig"];
    for (const sig of badSigs) {
      const res = verifyHmacHeaders(
        signedHeaders({ "X-DriftGuard-Signature": sig }),
        RAW_BODY,
        lookup,
        { nowSeconds: NOW },
      );
      assert.equal(res.ok, false, `Expected bad sig ${sig} to fail`);
      assert.equal(res.httpStatus, 401);
      assert.equal(JSON.stringify(res.error).includes(sig), false);
    }

    // Unknown key ID
    const unknown = verifyHmacHeaders(
      signedHeaders({}, NOW, SECRET, RAW_BODY, "unknown-key-id"),
      RAW_BODY,
      lookup,
      { nowSeconds: NOW },
    );
    assert.equal(unknown.ok, false);
    assert.equal(unknown.httpStatus, 401);
  });

  it("NEVER falls back to Bearer auth when any X-DriftGuard-* header is present", () => {
    const bearer = { Authorization: "Bearer valid-looking-bearer-token" };
    assert.deepEqual(parseAuthMode(bearer), { mode: "bearer", tokenPresent: true });
    assert.deepEqual(parseAuthMode({}), { mode: "none" });

    // Partial HMAC header + Bearer must select HMAC incomplete, NOT Bearer.
    const partialCases = [
      { ...bearer, "X-DriftGuard-Key-Id": KEY_ID },
      { ...bearer, "x-driftguard-timestamp": String(NOW) },
      { ...bearer, "X-DRIFTGUARD-SIGNATURE": "v1=" + "0".repeat(64) },
    ];
    for (const headers of partialCases) {
      const parsed = parseAuthMode(headers);
      assert.equal(parsed.mode, "hmac");
      assert.equal(parsed.complete, false);
      assert.equal(parsed.reason, "INCOMPLETE_HMAC_HEADERS");

      const verifyRes = verifyHmacHeaders(headers, RAW_BODY, lookup, { nowSeconds: NOW });
      assert.equal(verifyRes.ok, false);
      assert.equal(verifyRes.httpStatus, 401);
    }

    // Invalid complete HMAC + Bearer must fail 401, NOT fall back to Bearer.
    const badComplete = signedHeaders({
      ...bearer,
      "X-DriftGuard-Signature": "v1=" + "0".repeat(64),
    });
    const badParsed = parseAuthMode(badComplete);
    assert.equal(badParsed.mode, "hmac");
    assert.equal(badParsed.complete, true);
    const verifyBad = verifyHmacHeaders(badComplete, RAW_BODY, lookup, { nowSeconds: NOW });
    assert.equal(verifyBad.ok, false);
    assert.equal(verifyBad.httpStatus, 401);

    // Arbitrary / typoed X-DriftGuard-* header + valid Bearer must select HMAC mode, NEVER Bearer.
    for (const typoHeader of ["X-DriftGuard-Sig", "x-driftguard-sig", "X-DRIFTGUARD-TYPO-HEADER"]) {
      const typoHeaders = {
        ...bearer,
        [typoHeader]: "v1=" + "a".repeat(64),
      };
      const typoParsed = parseAuthMode(typoHeaders);
      assert.equal(typoParsed.mode, "hmac", `Expected ${typoHeader} to force HMAC mode`);
      assert.equal(typoParsed.complete, false);
      assert.equal(typoParsed.reason, "INCOMPLETE_HMAC_HEADERS");

      const typoVerify = verifyHmacHeaders(typoHeaders, RAW_BODY, lookup, { nowSeconds: NOW });
      assert.equal(typoVerify.ok, false);
      assert.equal(typoVerify.httpStatus, 401);
    }

    // Duplicate/ambiguous HMAC header + Bearer.
    const ambiguous = {
      ...bearer,
      "X-DriftGuard-Key-Id": [KEY_ID, "other"],
      "X-DriftGuard-Timestamp": String(NOW),
      "X-DriftGuard-Signature": "v1=" + "0".repeat(64),
    };
    const ambParsed = parseAuthMode(ambiguous);
    assert.equal(ambParsed.mode, "hmac");
    assert.equal(ambParsed.complete, false);
    assert.equal(ambParsed.reason, "AMBIGUOUS_HMAC_HEADERS");
  });
});

describe("Phase 1.1 fix regression tests (validator & auth)", () => {
  it("rejects April 31 ISO rollover date (2026-04-31T00:00:00Z) and accepts real leap day (2024-02-29T00:00:00Z)", () => {
    const apr31 = validateIngestionBatch(
      makeMinimalBatch({
        traces: [makeMinimalTrace({ capturedAt: "2026-04-31T00:00:00Z" })],
      }),
      "req-apr31",
    );
    assert.equal(apr31.ok, false);
    assert.equal(apr31.httpStatus, 400);

    const leapOk = validateIngestionBatch(
      makeMinimalBatch({
        traces: [makeMinimalTrace({ capturedAt: "2024-02-29T00:00:00Z" })],
      }),
      "req-leap-ok",
    );
    assert.equal(leapOk.ok, true);
  });

  it("rejects non-JSON values (BigInt, NaN, Infinity, undefined, function) with accurate valid-JSON message", () => {
    const badValues = [
      ["BigInt", 123n],
      ["NaN", Number.NaN],
      ["Infinity", Number.POSITIVE_INFINITY],
      ["undefined", undefined],
      ["function", () => 1],
    ];
    for (const [label, val] of badValues) {
      const res = validateIngestionBatch(
        makeMinimalBatch({
          traces: [
            makeMinimalTrace({
              baseline: { status: 200, latencyMs: 5, body: val },
            }),
          ],
        }),
        `req-notjson-${label}`,
      );
      assert.equal(res.ok, false, `Expected rejection for ${label}`);
      assert.equal(res.httpStatus, 400);
      assert.match(res.error.message, /valid JSON value/i);
      assert.equal(res.error.message.includes("exceeds maximum preview size"), false);
    }

    // Top-level diffSummary: undefined also rejected with valid-JSON message.
    const diffUndef = validateIngestionBatch(
      makeMinimalBatch({
        traces: [makeMinimalTrace({ diffSummary: undefined })],
      }),
      "req-diff-undef",
    );
    assert.equal(diffUndef.ok, false);
    assert.equal(diffUndef.httpStatus, 400);
    assert.match(diffUndef.error.message, /valid JSON value/i);
  });

  it("enforces capturedHeaders allowlist, rejects mixed-case duplicates and CRLF, and normalizes allowlisted keys to lowercase", () => {
    // Non-allowlisted headers rejected with 422 POLICY_VIOLATION.
    for (const bad of ["x-custom-foo", "referer"]) {
      const res = validateIngestionBatch(
        makeMinimalBatch({
          traces: [makeMinimalTrace({ capturedHeaders: { [bad]: "val" } })],
        }),
        "req-hdr-not-allowed",
      );
      assert.equal(res.ok, false, `Expected ${bad} to be rejected`);
      assert.equal(res.httpStatus, 422);
      assert.equal(res.error.errorCode, "POLICY_VIOLATION");
    }

    // Mixed-case duplicate rejected.
    const dup = validateIngestionBatch(
      makeMinimalBatch({
        traces: [
          makeMinimalTrace({
            capturedHeaders: {
              "Content-Type": "application/json",
              "content-type": "application/json",
            },
          }),
        ],
      }),
      "req-hdr-dup",
    );
    assert.equal(dup.ok, false);
    assert.equal(dup.httpStatus, 400);

    // CRLF / control char in header value rejected.
    const crlf = validateIngestionBatch(
      makeMinimalBatch({
        traces: [
          makeMinimalTrace({
            capturedHeaders: { "X-Request-Id": "abc\r\nX-Injected: evil" },
          }),
        ],
      }),
      "req-hdr-crlf",
    );
    assert.equal(crlf.ok, false);
    assert.equal(crlf.httpStatus, 400);

    // Mixed-case allowlisted headers normalized to lowercase.
    const norm = validateIngestionBatch(
      makeMinimalBatch({
        traces: [
          makeMinimalTrace({
            capturedHeaders: {
              "Content-Type": "application/json",
              "X-Request-Id": "req-norm-1",
            },
          }),
        ],
      }),
      "req-hdr-norm",
    );
    assert.equal(norm.ok, true);
    if (norm.ok) {
      assert.equal(Object.getPrototypeOf(norm.value.traces[0].capturedHeaders), null);
      assert.deepEqual(
        { ...norm.value.traces[0].capturedHeaders },
        {
          "content-type": "application/json",
          "x-request-id": "req-norm-1",
        },
      );
    }
  });

  it("PROTOTYPE_POLLUTION_REJECTED never echoes attacker key names", () => {
    const sentinel = "sk_live_FAKE_ECHO_TEST";
    const raw = `{"migrationId":"${VALID_UUID}","batchId":"b1","traces":[{"traceKey":"${VALID_TRACE_KEY}","routePattern":"GET /a","httpMethod":"GET","mode":"shadow","sideEffectMode":"isolated","capturedAt":"2026-12-31T14:00:00Z","redactionApplied":true,"redactionVersion":"1.0.0","redactedFieldCount":0,"baseline":{"status":200,"latencyMs":1,"body":{"${sentinel}":{"__proto__":{"polluted":true}}}}}]}`;
    const res = validateIngestionBatch(JSON.parse(raw), "req-proto-no-echo");
    assert.equal(res.ok, false);
    assert.equal(res.httpStatus, 400);
    assert.equal(res.error.errorCode, "PROTOTYPE_POLLUTION_REJECTED");
    assert.equal(JSON.stringify(res.error).includes(sentinel), false);
    assert.equal(JSON.stringify(res.error).includes("__proto__"), false);
  });

  it("rejects whitespace-only routePattern and MAX_INT4 + 1 numeric fields", () => {
    const blankRoute = validateIngestionBatch(
      makeMinimalBatch({ traces: [makeMinimalTrace({ routePattern: "   " })] }),
      "req-blank-route",
    );
    assert.equal(blankRoute.ok, false);
    assert.equal(blankRoute.httpStatus, 400);

    const overLatency = validateIngestionBatch(
      makeMinimalBatch({
        traces: [makeMinimalTrace({ baseline: { status: 200, latencyMs: MAX_INT4 + 1 } })],
      }),
      "req-over-lat",
    );
    assert.equal(overLatency.ok, false);
    assert.equal(overLatency.httpStatus, 400);

    const overLag = validateIngestionBatch(
      makeMinimalBatch({
        traces: [
          makeMinimalTrace({
            dbMutations: [
              {
                runtimeSide: "baseline",
                tableName: "orders",
                operation: "INSERT",
                rowFingerprint: VALID_FP,
                lagMs: MAX_INT4 + 1,
              },
            ],
          }),
        ],
      }),
      "req-over-lag",
    );
    assert.equal(overLag.ok, false);
    assert.equal(overLag.httpStatus, 400);

    const overRedacted = validateIngestionBatch(
      makeMinimalBatch({
        traces: [makeMinimalTrace({ redactedFieldCount: MAX_INT4 + 1 })],
      }),
      "req-over-red",
    );
    assert.equal(overRedacted.ok, false);
    assert.equal(overRedacted.httpStatus, 400);
  });

  it("rejects leading zeros in UNIX timestamp, control chars in HMAC canonical inputs, and DB errors from lookupSecret", () => {
    assert.equal(UNIX_TIMESTAMP_SECONDS_PATTERN.test("001767200000"), false);
    assert.equal(UNIX_TIMESTAMP_SECONDS_PATTERN.test("0"), true);
    assert.equal(UNIX_TIMESTAMP_SECONDS_PATTERN.test("1767200000"), true);

    const verifyLeadingZero = verifyHmacHeaders(
      {
        "X-DriftGuard-Key-Id": "k1",
        "X-DriftGuard-Timestamp": "001800000000",
        "X-DriftGuard-Signature": "v1=" + "a".repeat(64),
      },
      "{}",
      () => "secret",
      { nowSeconds: 1_800_000_000 },
    );
    assert.equal(verifyLeadingZero.ok, false);
    assert.equal(verifyLeadingZero.httpStatus, 401);

    assert.throws(() => buildHmacCanonicalString("1800000000", "key\ninjected", "{}"), RangeError);
    assert.throws(() => buildHmacCanonicalString("1800000000\n", "key", "{}"), RangeError);
    assert.throws(() => buildHmacCanonicalString("", "key", "{}"), RangeError);

    const dbErrMsg = "PG_INTERNAL_PASSWORD_CONN_ERR_12345";
    const verifyThrow = verifyHmacHeaders(
      {
        "X-DriftGuard-Key-Id": "k1",
        "X-DriftGuard-Timestamp": "1800000000",
        "X-DriftGuard-Signature": computeHmacSignature("secret", "1800000000", "k1", "{}"),
      },
      "{}",
      () => {
        throw new Error(dbErrMsg);
      },
      { nowSeconds: 1_800_000_000 },
    );
    assert.equal(verifyThrow.ok, false);
    assert.equal(verifyThrow.httpStatus, 401);
    assert.equal(JSON.stringify(verifyThrow.error).includes(dbErrMsg), false);
  });

  it("accepts a valid dense batch with > 10,000 mutation objects (not falsely flagged as prototype pollution)", () => {
    const traces = Array.from({ length: 110 }, (_, t) =>
      makeMinimalTrace({
        traceKey: `00-dense-${String(t).padStart(20, "0")}-01`,
        dbMutations: Array.from({ length: 100 }, () => ({
          runtimeSide: "baseline",
          tableName: "orders",
          operation: "INSERT",
          rowFingerprint: VALID_FP,
        })),
      }),
    );
    const batch = makeMinimalBatch({ traces });
    // 11,000 mutation objects => > 55,000 AST nodes, well under 100,000 cap.
    const res = validateIngestionBatch(batch, "req-dense-ok");
    assert.equal(res.ok, true);
    if (res.ok) {
      assert.equal(res.value.traces.length, 110);
      assert.equal(res.value.traces[0].dbMutations.length, 100);
    }
  });

  it("fails closed on hostile Proxy ownKeys trap without throwing or leaking error message", () => {
    const secretTrapMsg = "HOSTILE_PROXY_TRAP_SECRET";
    const hostile = new Proxy(
      {},
      {
        ownKeys() {
          throw new Error(secretTrapMsg);
        },
      },
    );
    const res = validateIngestionBatch(hostile, "req-proxy");
    assert.equal(res.ok, false);
    assert.equal(res.httpStatus, 400);
    assert.equal(res.error.errorCode, "INVALID_PAYLOAD");
    assert.equal(JSON.stringify(res.error).includes(secretTrapMsg), false);
  });

  it("validates orphanMutations (standalone, mixed with traces, empty, bad eventKey, extra key, > 500)", () => {
    const validOrphan = {
      eventKey: VALID_FP,
      traceKey: VALID_TRACE_KEY,
      runtimeSide: "baseline",
      tableName: "public.orders",
      operation: "INSERT",
      rowFingerprint: VALID_FP,
      lagMs: 12,
      driftAgainstBaseline: true,
      occurredAt: "2026-12-31T14:00:00.000Z",
    };

    // Standalone orphanMutations without traces
    const standalone = validateIngestionBatch(
      {
        migrationId: VALID_UUID,
        batchId: "collector-batch-001",
        orphanMutations: [validOrphan],
      },
      "req-orphan-standalone",
    );
    assert.equal(standalone.ok, true);
    if (standalone.ok) {
      assert.equal(standalone.value.traces, undefined);
      assert.equal(standalone.value.orphanMutations?.length, 1);
    }

    // Standalone with explicit empty traces array
    const emptyTracesWithOrphan = validateIngestionBatch(
      {
        migrationId: VALID_UUID,
        batchId: "collector-batch-002",
        traces: [],
        orphanMutations: [validOrphan],
      },
      "req-orphan-empty-traces",
    );
    assert.equal(emptyTracesWithOrphan.ok, true);

    // Mixed with traces
    const mixed = validateIngestionBatch(
      makeMinimalBatch({ orphanMutations: [validOrphan] }),
      "req-orphan-mixed",
    );
    assert.equal(mixed.ok, true);
    if (mixed.ok) {
      assert.equal(mixed.value.traces?.length, 1);
      assert.equal(mixed.value.orphanMutations?.length, 1);
    }

    // Both empty -> 400
    const bothEmpty = validateIngestionBatch(
      {
        migrationId: VALID_UUID,
        batchId: "collector-batch-empty",
        traces: [],
        orphanMutations: [],
      },
      "req-orphan-both-empty",
    );
    assert.equal(bothEmpty.ok, false);
    assert.equal(bothEmpty.httpStatus, 400);

    // Missing traces with empty orphanMutations -> 400
    const onlyEmptyOrphans = validateIngestionBatch(
      {
        migrationId: VALID_UUID,
        batchId: "collector-batch-empty-2",
        orphanMutations: [],
      },
      "req-orphan-only-empty",
    );
    assert.equal(onlyEmptyOrphans.ok, false);
    assert.equal(onlyEmptyOrphans.httpStatus, 400);

    // Invalid eventKey -> 400
    const badEventKey = validateIngestionBatch(
      {
        migrationId: VALID_UUID,
        batchId: "collector-batch-bad-key",
        orphanMutations: [{ ...validOrphan, eventKey: "sha256:NOT_HEX" }],
      },
      "req-orphan-bad-key",
    );
    assert.equal(badEventKey.ok, false);
    assert.equal(badEventKey.httpStatus, 400);

    // Extra property -> 400
    const extraKey = validateIngestionBatch(
      {
        migrationId: VALID_UUID,
        batchId: "collector-batch-extra",
        orphanMutations: [{ ...validOrphan, columnCount: 4 }],
      },
      "req-orphan-extra",
    );
    assert.equal(extraKey.ok, false);
    assert.equal(extraKey.httpStatus, 400);

    // Exceeds MAX_ORPHAN_MUTATIONS_PER_BATCH (500) -> 400
    const tooMany = validateIngestionBatch(
      {
        migrationId: VALID_UUID,
        batchId: "collector-batch-too-many",
        orphanMutations: Array.from({ length: 501 }, () => validOrphan),
      },
      "req-orphan-501",
    );
    assert.equal(tooMany.ok, false);
    assert.equal(tooMany.httpStatus, 400);

    // Prototype-pollution key rejected
    const protoRaw = JSON.parse(
      `{"migrationId":"${VALID_UUID}","batchId":"b1","orphanMutations":[{"__proto__":{"polluted":true},"eventKey":"${VALID_FP}","traceKey":"${VALID_TRACE_KEY}","runtimeSide":"baseline","tableName":"orders","operation":"INSERT","rowFingerprint":"${VALID_FP}"}]}`,
    );
    const protoRes = validateIngestionBatch(protoRaw, "req-orphan-proto");
    assert.equal(protoRes.ok, false);
    assert.equal(protoRes.httpStatus, 400);
    assert.equal(protoRes.error.errorCode, "PROTOTYPE_POLLUTION_REJECTED");
  });
});
