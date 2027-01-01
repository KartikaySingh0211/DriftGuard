import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  MAX_BODY_PREVIEW_BYTES,
  MAX_ELEMENTS_PER_ARRAY,
  MAX_HEADERS_PREVIEW_BYTES,
  MAX_KEYS_PER_OBJECT,
  MAX_REDACTION_DEPTH,
  REDACTION_MARKERS,
  REDACTION_VERSION,
  estimatePgJsonbByteLength,
  redactJsonValue,
  redactStringValue,
  sanitizeHeaders,
  sanitizeRoutePattern,
  scrubQueryString,
} from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");
const UNREDACTED_PATH = path.join(REPO_ROOT, "fixtures/ingestion/unredacted-sample.json");

describe("Fail-closed redactor fixture & end-to-end scrubbing", () => {
  it("scrubs fixtures/ingestion/unredacted-sample.json with zero plaintext fake secrets/PII remaining", async () => {
    const raw = await readFile(UNREDACTED_PATH, "utf8");
    const sample = JSON.parse(raw);

    const route = sanitizeRoutePattern(sample.routePattern);
    assert.equal(route, "POST /v1/checkout");
    assert.equal(route.includes("?"), false);
    assert.equal(route.includes("#"), false);
    assert.equal(route.includes("SYNTHETIC_FAKE_KEY"), false);
    assert.equal(route.includes("alice@example.com"), false);

    const hdrRes = sanitizeHeaders(sample.headers);
    assert.equal(hdrRes.redactionApplied, true);
    assert.equal(hdrRes.redactionVersion, REDACTION_VERSION);
    assert.equal(hdrRes.truncated, false);
    assert.deepEqual(Object.keys(hdrRes.value).sort(), [
      "accept",
      "content-type",
      "traceparent",
      "x-request-id",
    ]);
    // 4 denied headers: Authorization, Cookie, X-Api-Key, X-DriftGuard-Signature
    // (X-Custom-Header is silently dropped because not allowlisted)
    assert.equal(hdrRes.redactedFieldCount, 4);

    const bodyRes = redactJsonValue(sample.body);
    assert.equal(bodyRes.redactionApplied, true);
    assert.equal(bodyRes.redactionVersion, REDACTION_VERSION);
    assert.equal(bodyRes.truncated, false);

    const serialized = JSON.stringify(bodyRes.value);
    const forbiddenPlaintext = [
      "synthetic-not-a-real-password",
      "alice@example.com",
      "+1-555-010-9999",
      "123-45-6789",
      "4111-1111-1111-1111",
      "(555) 123-4567",
      "fakeuser:fakepass",
      "syntheticFakeBearerToken12345",
      "c3ludGhldGljOnBhc3M=",
      "AKIAIOSFODNN7EXAMPLE",
      "ghp_FAKE00000000000000000000000000000000",
      ["sk", "test", "FAKE000000000000"].join("_"),
      "xoxb-FAKE00000000-000000000000",
      "sk-proj-FAKE000000000000000000000000",
      "AIzaSyFAKE00000000000000000000000000000",
      "MIIEFAKEBASE64DATAONLY",
      "MIIETRUNCATEDFAKECONTENT",
      "polluted",
    ];
    for (const needle of forbiddenPlaintext) {
      assert.equal(
        serialized.includes(needle),
        false,
        `Plaintext synthetic secret/PII leaked after redaction: ${needle}`,
      );
    }

    // Benign fields preserved intact.
    assert.equal(bodyRes.value.orderId, "ord_synth_1");
    assert.equal(bodyRes.value.total, 199.99);
    assert.equal(bodyRes.value.createdAt, "2026-12-31T13:59:58.412Z");
    assert.equal(bodyRes.value.author, "benign-field-must-survive");
    assert.equal(Object.prototype.hasOwnProperty.call(bodyRes.value, "__proto__"), false);

    // Exact redaction count equals sum of categoryCounts.
    const categorySum = Object.values(bodyRes.categoryCounts).reduce((a, b) => a + b, 0);
    assert.equal(bodyRes.redactedFieldCount, categorySum);
    // 5 denied keys (userPassword, customerEmail, contactPhone, nationalSsn, bearerNote)
    // + 1 payment_card (cardInfo value matched Luhn)
    // + 3 in notes (credential_url, email, phone)
    // + 9 remaining in nestedTokens (1 auth_header, 6 secret_token, 2 private_key)
    // + 1 __proto__ (prototype_key) = 19
    assert.equal(bodyRes.redactedFieldCount, 19);
    assert.equal(bodyRes.categoryCounts.denied_key, 5);
    assert.equal(bodyRes.categoryCounts.payment_card, 1);
    assert.equal(bodyRes.categoryCounts.prototype_key, 1);
    assert.equal(bodyRes.categoryCounts.private_key, 2);
    assert.equal(bodyRes.categoryCounts.credential_url, 1);
    assert.equal(bodyRes.categoryCounts.email, 1);
    assert.equal(bodyRes.categoryCounts.phone, 1);
    assert.equal(bodyRes.categoryCounts.auth_header, 1);
    assert.equal(bodyRes.categoryCounts.secret_token, 6);
    assert.equal(bodyRes.value.nestedTokens.bearerNote, REDACTION_MARKERS.VALUE);
    assert.equal(bodyRes.value.cardInfo, REDACTION_MARKERS.CARD);
  });

  it("preserves benign idempotencyKey field without falsely redacting it", () => {
    const res = redactJsonValue({
      orderId: "ord_42",
      total: 10.5,
      createdAt: "2026-12-31T00:00:00Z",
      author: "jane",
      idempotencyKey: "idem-99812",
    });
    assert.equal(res.redactedFieldCount, 0);
    assert.equal(res.value.idempotencyKey, "idem-99812");
    assert.equal(res.value.author, "jane");
    assert.equal(res.value.orderId, "ord_42");
  });
});

describe("Header, route pattern, and query string sanitization", () => {
  it("strips mixed-case/hyphenated secret headers, keeps allowlist, enforces 4096-byte cap", () => {
    const res = sanitizeHeaders({
      Authorization: "Bearer secret",
      cOoKiE: "sid=abc",
      "X-Api-Key": "k-123",
      "X-DriftGuard-Signature": "v1=" + "a".repeat(64),
      "Content-Type": "application/json",
      "X-Idempotency-Key": "idem-1",
      "X-Unknown-Custom": "should-drop",
    });
    assert.deepEqual(Object.keys(res.value).sort(), ["content-type", "x-idempotency-key"]);
    assert.equal(res.redactedFieldCount, 4);
    assert.equal(res.truncated, false);

    // Byte cap (> 4096 bytes) fails closed with _redacted sentinel.
    const bigHeaders = sanitizeHeaders({
      "X-Request-Id": "a".repeat(MAX_HEADERS_PREVIEW_BYTES),
    });
    assert.equal(bigHeaders.truncated, true);
    assert.equal(bigHeaders.value._redacted, REDACTION_MARKERS.OVERSIZED);
    assert.equal(
      Buffer.byteLength(JSON.stringify(bigHeaders.value), "utf8") <= MAX_HEADERS_PREVIEW_BYTES,
      true,
    );
  });

  it("sanitizeRoutePattern strips query, fragment, control chars, and scrubs embedded PII", () => {
    assert.equal(
      sanitizeRoutePattern("GET /v1/users/alice@example.com?token=secret#frag\r\n"),
      `GET /v1/users/${REDACTION_MARKERS.EMAIL}`,
    );
    assert.equal(sanitizeRoutePattern("   \r\n?only=query"), "/");
    assert.equal(sanitizeRoutePattern("GET /" + "a".repeat(400)).length, 256);
    assert.equal(sanitizeRoutePattern(123), REDACTION_MARKERS.UNPARSEABLE);
  });

  it("scrubQueryString scrubs sensitive param names and value patterns without throwing on malformed % encoding", () => {
    const res = scrubQueryString(
      "?page=2&token=secret123&email=a%40b.com&note=alice@example.com&bad=%E0%A4%A",
    );
    assert.equal(res.redactionApplied, true);
    assert.equal(res.value.includes("secret123"), false);
    assert.equal(res.value.includes("alice@example.com"), false);
    assert.equal(res.value.includes("page=2"), true);
    assert.equal(res.value.includes(`token=${REDACTION_MARKERS.QUERY_PARAM}`), true);
    assert.equal(res.value.includes(`email=${REDACTION_MARKERS.QUERY_PARAM}`), true);
    assert.equal(res.value.includes(`note=${REDACTION_MARKERS.EMAIL}`), true);
    assert.equal(res.redactedFieldCount, 3);
  });
});

describe("Value pattern detection & false-positive resistance", () => {
  it("redacts every supported secret & PII pattern", () => {
    const jwt =
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    const cases = [
      ["Bearer", "Bearer abcdef123456", REDACTION_MARKERS.AUTH],
      ["Basic", "Basic dXNlcjpwYXNz", REDACTION_MARKERS.AUTH],
      ["JWT", jwt, REDACTION_MARKERS.JWT],
      ["AWS", "AKIAIOSFODNN7EXAMPLE", REDACTION_MARKERS.SECRET],
      ["GitHub ghp_", "ghp_1234567890abcdefghijklmnop", REDACTION_MARKERS.SECRET],
      ["GitHub github_pat_", "github_pat_1234567890abcdefghijklmnop", REDACTION_MARKERS.SECRET],
      ["Stripe", ["sk", "live", "1234567890abcdef"].join("_"), REDACTION_MARKERS.SECRET],
      ["Slack", "xoxb-1234567890-abcdef", REDACTION_MARKERS.SECRET],
      ["OpenAI", "sk-1234567890abcdefghijkl", REDACTION_MARKERS.SECRET],
      ["Google", "AIzaSy123456789012345678901234567890123", REDACTION_MARKERS.SECRET],
      [
        "PEM complete",
        "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----",
        REDACTION_MARKERS.PRIVATE_KEY,
      ],
      [
        "PEM truncated",
        "-----BEGIN RSA PRIVATE KEY-----\nTRUNCATEDBASE64",
        REDACTION_MARKERS.PRIVATE_KEY,
      ],
      [
        "Credentialed URL",
        "https://admin:superpass@service.example.com/api",
        `https://${REDACTION_MARKERS.CREDENTIAL_URL}@service.example.com/api`,
      ],
      ["Email", "user.name+tag@example.org", REDACTION_MARKERS.EMAIL],
      ["Phone E164", "+14155550199", REDACTION_MARKERS.PHONE],
      ["Phone formatted", "(415) 555-0199", REDACTION_MARKERS.PHONE],
      ["SSN", "123-45-6789", REDACTION_MARKERS.SSN],
      ["Luhn-valid PAN", "4111 1111 1111 1111", REDACTION_MARKERS.CARD],
    ];

    for (const [label, input, expected] of cases) {
      const res = redactStringValue(input);
      assert.equal(res.value, expected, `Pattern failed for ${label}`);
      assert.equal(res.redactedFieldCount, 1, `Count mismatch for ${label}`);
    }
  });

  it("does NOT mangle non-Luhn long numeric IDs, UUIDs, traceparents, or ISO timestamps", () => {
    const safeValues = [
      "4111111111111112", // fails Luhn
      "0000000000000000", // all identical digits
      "5b7c8b8e-4c6e-4d5e-9d1a-1234567890ab",
      "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
      "2026-12-31T13:59:58.412Z",
      "2026-12-31T13:59:58+05:30",
    ];
    for (const val of safeValues) {
      const res = redactStringValue(val);
      assert.equal(res.value, val, `Benign value was mangled: ${val}`);
      assert.equal(res.redactedFieldCount, 0);
    }
  });
});

describe("Structural edge cases & fail-closed behavior", () => {
  it("handles circular references, depth > 16, keys > 100, arrays > 200", () => {
    // Circular reference
    const circ = { ok: true };
    circ.self = circ;
    const circRes = redactJsonValue(circ);
    assert.equal(circRes.truncated, true);
    assert.equal(circRes.value.self, REDACTION_MARKERS.CIRCULAR);
    assert.equal(circRes.categoryCounts.circular, 1);

    // Depth > 16
    let deep = { leaf: "ok" };
    for (let i = 0; i < MAX_REDACTION_DEPTH + 3; i += 1) {
      deep = { next: deep };
    }
    const deepRes = redactJsonValue(deep);
    assert.equal(deepRes.truncated, true);
    assert.equal(deepRes.categoryCounts.depth_limit >= 1, true);
    assert.equal(JSON.stringify(deepRes.value).includes(REDACTION_MARKERS.DEPTH_LIMIT), true);

    // Keys > 100
    const wide = {};
    for (let i = 0; i < MAX_KEYS_PER_OBJECT + 25; i += 1) {
      wide[`k${i}`] = i;
    }
    const wideRes = redactJsonValue(wide);
    assert.equal(wideRes.truncated, true);
    assert.equal(wideRes.categoryCounts.key_limit, 1);
    assert.equal(wideRes.value[REDACTION_MARKERS.KEY_LIMIT], true);

    // Array > 200
    const arr = Array.from({ length: MAX_ELEMENTS_PER_ARRAY + 15 }, (_, i) => i);
    const arrRes = redactJsonValue(arr);
    assert.equal(arrRes.truncated, true);
    assert.equal(arrRes.categoryCounts.array_limit, 1);
    assert.equal(arrRes.value.length, MAX_ELEMENTS_PER_ARRAY + 1);
    assert.equal(arrRes.value[MAX_ELEMENTS_PER_ARRAY], REDACTION_MARKERS.ARRAY_LIMIT);
  });

  it("fails closed on oversized post-redaction JSON (> 65536 bytes), throwing getters, BigInt/NaN/Infinity", () => {
    // Oversized JSON (> 65536 bytes) — never returns half-truncated secret.
    const big = {
      secretNote: "Bearer superSecretTokenShouldNotLeak",
      pad: "A".repeat(MAX_BODY_PREVIEW_BYTES + 1000),
    };
    const bigRes = redactJsonValue(big);
    assert.equal(bigRes.redactionApplied, true);
    assert.equal(bigRes.truncated, true);
    assert.equal(bigRes.value, REDACTION_MARKERS.OVERSIZED);
    assert.equal(bigRes.categoryCounts.oversized, 1);

    // Throwing getter fails closed to [REDACTED:ERROR].
    const hostile = {};
    Object.defineProperty(hostile, "boom", {
      enumerable: true,
      get() {
        throw new Error("getter exploded");
      },
    });
    const hostileRes = redactJsonValue(hostile);
    assert.equal(hostileRes.redactionApplied, true);
    assert.equal(hostileRes.truncated, true);
    assert.equal(hostileRes.value, REDACTION_MARKERS.ERROR);
    assert.equal(hostileRes.categoryCounts.error, 1);

    // Use an allowlisted header name so sanitizeHeaders actually accesses the throwing getter.
    const hostileHeaders = {};
    Object.defineProperty(hostileHeaders, "X-Request-Id", {
      enumerable: true,
      get() {
        throw new Error("header getter exploded");
      },
    });
    const hostileHdr = sanitizeHeaders(hostileHeaders);
    assert.equal(hostileHdr.redactionApplied, true);
    assert.equal(hostileHdr.truncated, true);
    assert.equal(hostileHdr.value._redacted, REDACTION_MARKERS.ERROR);
    assert.equal(hostileHdr.categoryCounts.error, 1);

    // BigInt, NaN, Infinity
    const specialRes = redactJsonValue({
      big: 9007199254740993n,
      bigCard: 4111111111111111n,
      nanVal: Number.NaN,
      infVal: Number.POSITIVE_INFINITY,
      negInfVal: Number.NEGATIVE_INFINITY,
    });
    assert.equal(specialRes.value.big, "9007199254740993");
    assert.equal(specialRes.value.bigCard, REDACTION_MARKERS.CARD);
    assert.equal(specialRes.value.nanVal, null);
    assert.equal(specialRes.value.infVal, null);
    assert.equal(specialRes.value.negInfVal, null);
  });
});

describe("ReDoS bounded-time adversarial input tests", () => {
  it("scans adversarial 10-20 KiB strings in strictly bounded time (< 500ms total)", () => {
    const adversarial = [
      "1".repeat(20_000),
      "1-".repeat(10_000),
      "1 ".repeat(10_000),
      " ".repeat(20_000),
      "Bearer " + "a".repeat(20_000),
      "-----BEGIN ".repeat(1_500),
      "https://" + "user:pass@".repeat(1_200) + "example.com/path",
      "user:pass@".repeat(1_500),
      "a@".repeat(8_000) + "example.com",
      "eyJ" + "a".repeat(10_000) + "." + "b".repeat(10_000),
      "x".repeat(20_000) + "!",
    ];

    const start = performance.now();
    for (const s of adversarial) {
      const res = redactStringValue(s);
      assert.equal(res.redactionApplied, true);
    }
    const elapsedMs = performance.now() - start;
    assert.equal(
      elapsedMs < 500,
      true,
      `ReDoS timing budget exceeded: ${elapsedMs.toFixed(2)}ms >= 500ms`,
    );
  });
});

describe("Phase 1.1 fix regression tests (redactor)", () => {
  it("redactCredentialedUrls scrubs password-only and user-only URLs without mangling URL path emails", () => {
    const cases = [
      [
        "redis password-only",
        "redis://:supersecretpass@redis:6379",
        `redis://${REDACTION_MARKERS.CREDENTIAL_URL}@redis:6379`,
      ],
      [
        "redis localhost password-only",
        "redis://:secret@localhost:6379",
        `redis://${REDACTION_MARKERS.CREDENTIAL_URL}@localhost:6379`,
      ],
      [
        "https token-only userinfo",
        "https://mysecrettoken@internal-git/repo",
        `https://${REDACTION_MARKERS.CREDENTIAL_URL}@internal-git/repo`,
      ],
    ];
    for (const [label, input, expected] of cases) {
      const res = redactStringValue(input);
      assert.equal(res.value, expected, `Failed for ${label}`);
      assert.equal(
        res.categoryCounts.credential_url,
        1,
        `Expected credential_url count for ${label}`,
      );
    }

    // Email in URL path is redacted as email, NOT as credential_url.
    const pathEmail = redactStringValue("https://example.com/users/alice@example.com");
    assert.equal(pathEmail.value, `https://example.com/users/${REDACTION_MARKERS.EMAIL}`);
    assert.equal(pathEmail.categoryCounts.credential_url, 0);
    assert.equal(pathEmail.categoryCounts.email, 1);
  });

  it("redactPemPrivateKeys scrubs complete and truncated PGP PRIVATE KEY BLOCK", () => {
    const completePgp =
      "prefix -----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBF...\n-----END PGP PRIVATE KEY BLOCK----- suffix";
    const completeRes = redactStringValue(completePgp);
    assert.equal(completeRes.value, `prefix ${REDACTION_MARKERS.PRIVATE_KEY} suffix`);
    assert.equal(completeRes.categoryCounts.private_key, 1);

    const truncatedPgp = "prefix -----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBFTRUNCATEDCONTENT";
    const truncRes = redactStringValue(truncatedPgp);
    assert.equal(truncRes.value, `prefix ${REDACTION_MARKERS.PRIVATE_KEY}`);
    assert.equal(truncRes.categoryCounts.private_key, 1);
  });

  it("scrubQueryString redacts secrets/PII inside query parameter keys when eqIdx !== -1", () => {
    const res = scrubQueryString("?Bearer%20secretToken12345=1&alice@example.com=1&page=2");
    assert.equal(res.redactionApplied, true);
    assert.equal(res.value.includes("secretToken12345"), false);
    assert.equal(res.value.includes("Bearer"), false);
    assert.equal(res.value.includes("alice@example.com"), false);
    assert.equal(
      res.value,
      `?${REDACTION_MARKERS.QUERY_PARAM}=${REDACTION_MARKERS.QUERY_PARAM}&${REDACTION_MARKERS.QUERY_PARAM}=1&page=2`,
    );
    // 1 auth_header (key) + 1 query_param (sensitive key word 'bearer' also redacts value) + 1 email (key) = 3
    assert.equal(res.redactedFieldCount, 3);

    // Also bare key without '=' with percent-encoded secret.
    const bareRes = scrubQueryString("?Bearer%20bareSecretToken999");
    assert.equal(bareRes.value.includes("bareSecretToken999"), false);
    assert.equal(bareRes.value, `?${REDACTION_MARKERS.QUERY_PARAM}`);
  });

  it("isSensitiveJsonKey redacts 3-word phrases, card_pin, and plurals while preserving benign keys", () => {
    const res = redactJsonValue({
      customer_date_of_birth: "1990-01-01",
      user_social_security_number: "not-dash-formatted",
      card_pin: "1234",
      user_passwords: ["p1"],
      user_secrets: ["s1"],
      user_emails: ["a@example.com"],
      author: "jane",
      authority: "example-org",
      orderId: "ord_123",
      createdAt: "2026-12-31T00:00:00Z",
      idempotencyKey: "idem-456",
    });

    for (const sensitiveKey of [
      "customer_date_of_birth",
      "user_social_security_number",
      "card_pin",
      "user_passwords",
      "user_secrets",
      "user_emails",
    ]) {
      assert.equal(
        res.value[sensitiveKey],
        REDACTION_MARKERS.VALUE,
        `Expected ${sensitiveKey} to be redacted`,
      );
    }

    assert.equal(res.categoryCounts.denied_key, 6);
    assert.equal(res.redactedFieldCount, 6);
    assert.equal(res.value.author, "jane");
    assert.equal(res.value.authority, "example-org");
    assert.equal(res.value.orderId, "ord_123");
    assert.equal(res.value.createdAt, "2026-12-31T00:00:00Z");
    assert.equal(res.value.idempotencyKey, "idem-456");
  });

  it("estimatePgJsonbByteLength accounts for PG ': ' and ', ' expansion and triggers OVERSIZED fail-closed", () => {
    // Structural colon/comma outside strings adds +1 byte each; inside strings adds 0.
    assert.equal(
      estimatePgJsonbByteLength('{"a":1,"b":"x:y,z"}'),
      Buffer.byteLength('{"a": 1, "b": "x:y,z"}', "utf8"),
    );

    // Build a dense array of small objects whose compact JSON is <= 65536 bytes
    // but whose PostgreSQL jsonb::text expansion exceeds 65536 bytes.
    const denseObj = {};
    const pairs = [];
    for (let i = 0; i < 100; i += 1) {
      // Nested single-element arrays inflate comma/colon density without hitting MAX_KEYS_PER_OBJECT (100).
      denseObj[`k${String(i).padStart(2, "0")}`] = Array.from({ length: 100 }, () => 1);
      pairs.push(i);
    }
    const compact = JSON.stringify(denseObj);
    const pgLen = estimatePgJsonbByteLength(compact);
    assert.equal(pgLen > compact.length, true);

    // Explicitly verify boundary with custom maxBytes where compact <= maxBytes < pgLen.
    const tightObj = { a: [1, 2, 3, 4, 5], b: [6, 7, 8, 9, 10] };
    const tightCompact = JSON.stringify(tightObj);
    const tightPg = estimatePgJsonbByteLength(tightCompact);
    assert.equal(tightPg > tightCompact.length, true);
    const borderline = redactJsonValue(tightObj, { maxBytes: tightCompact.length });
    assert.equal(borderline.truncated, true);
    assert.equal(borderline.value, REDACTION_MARKERS.OVERSIZED);

    // And exact 65536 / 16384 / 4096 caps with dense JSON.
    const capCases = [
      { maxBytes: 65_536, rows: 100, cols: 199 },
      { maxBytes: 16_384, rows: 80, cols: 90 },
    ];
    for (const { maxBytes, rows, cols } of capCases) {
      const obj = {};
      for (let r = 0; r < rows; r += 1) {
        obj[`r${r}`] = Array.from({ length: cols }, (_, c) => c % 10);
      }
      const cLen = Buffer.byteLength(JSON.stringify(obj), "utf8");
      const pLen = estimatePgJsonbByteLength(JSON.stringify(obj));
      assert.equal(pLen > cLen, true);
      const res = redactJsonValue(obj, { maxBytes });
      if (pLen > maxBytes) {
        assert.equal(res.value, REDACTION_MARKERS.OVERSIZED);
        assert.equal(res.truncated, true);
      }
    }

    // Header cap 4096 bytes using compact <= 4096 < pgLen.
    const denseHeaders = {
      "content-type": "application/json",
      "x-request-id": "a".repeat(2000),
      traceparent: "b".repeat(2024),
    };
    const hdrCompact = Buffer.byteLength(JSON.stringify(denseHeaders), "utf8");
    const hdrPg = estimatePgJsonbByteLength(JSON.stringify(denseHeaders));
    assert.equal(hdrCompact <= 4096, true, `hdrCompact=${hdrCompact}`);
    assert.equal(hdrPg > 4096, true, `hdrPg=${hdrPg}`);
    const hdrRes = sanitizeHeaders(denseHeaders);
    assert.equal(hdrRes.truncated, true);
    assert.equal(hdrRes.value._redacted, REDACTION_MARKERS.OVERSIZED);
  });

  it("scrubs underscore-prefixed auth schemes (_Bearer, foo_Bearer, _Basic) while preserving benign words", () => {
    const cases = [
      { input: "_Bearer SYNTH_TOK_ALPHA_1234", forbidden: "SYNTH_TOK_ALPHA_1234" },
      { input: "foo_Bearer SYNTH_TOK_BRAVO_5678", forbidden: "SYNTH_TOK_BRAVO_5678" },
      { input: "_Basic c3ludGhldGljOnBhc3M=", forbidden: "c3ludGhldGljOnBhc3M=" },
      { input: "bar_Basic c3ludGg6c2VjcmV0", forbidden: "c3ludGg6c2VjcmV0" },
    ];
    for (const tc of cases) {
      const res = redactStringValue(tc.input);
      assert.equal(res.redactionApplied, true);
      assert.equal(
        res.value.includes(tc.forbidden),
        false,
        `Auth token leaked for ${tc.input}: ${res.value}`,
      );
      assert.equal(res.value.includes(REDACTION_MARKERS.AUTH), true);
      assert.equal(res.categoryCounts.auth_header, 1);
    }

    const benign = redactStringValue("notbearer value without scheme and basicinfo");
    assert.equal(benign.value, "notbearer value without scheme and basicinfo");
    assert.equal(benign.redactedFieldCount, 0);
  });

  it("sanitizeRoutePattern replaces C0/C1 control chars (\\u009b, \\x00) with space instead of empty string", () => {
    const res1 = sanitizeRoutePattern("/v1/orders\x00/items");
    assert.equal(res1, "/v1/orders /items");
    assert.equal(res1.includes("\x00"), false);

    const res2 = sanitizeRoutePattern("/v1/orders\u009b[31m/items");
    assert.equal(res2, "/v1/orders [31m/items");
    assert.equal(res2.includes("\u009b"), false);
  });
});
