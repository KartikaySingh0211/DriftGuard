import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, it } from "node:test";
import { computeHmacSignature } from "@driftguard/contracts";

import {
  AuthService,
  BoundedRateLimiter,
  ControlPlaneConfigError,
  ControlPlaneHttpError,
  DEFAULT_BEARER_SCOPES,
  DEFAULT_HMAC_SCOPES,
  DEFAULT_PAGINATION_LIMIT,
  DatabaseService,
  MAX_HMAC_SECRET_LENGTH,
  MAX_PAGINATION_LIMIT,
  MAX_PAGINATION_OFFSET,
  MAX_PROXY_ADMIN_TOKEN_LENGTH,
  MIN_HMAC_SECRET_LENGTH,
  MIN_PROXY_ADMIN_TOKEN_LENGTH,
  PRINCIPAL_SCOPES,
  StructuredLogger,
  assertValidTraceKey,
  assertValidUuid,
  buildRawHeaderMap,
  decodeUtf8Strict,
  extractClientIp,
  loadControlPlaneConfig,
  loadControlPlaneConfigFromEnv,
  parseAllowlistedQueryParams,
  parsePagination,
  rejectNullBytesAndLoneSurrogates,
  toContractHeaderMap,
  validatePreParseHeaders,
} from "../dist/index.js";
import { safeUtf16Slice } from "../dist/logger.js";

const MIGRATION_A = "11111111-1111-4111-8111-111111111111";
const MIGRATION_B = "22222222-2222-4222-8222-222222222222";
const VALID_DB_URL = "postgresql://driftguard_writer:secret_db_pw@127.0.0.1:5432/driftguard";
const VALID_HMAC_KEY_ID = "dg_ingest_key_a";
const VALID_HMAC_SECRET = "super-secret-hmac-value-for-unit-tests-only";
const VALID_BEARER_PLAINTEXT = "dg_bearer_unit_test_token_value_123456";
const VALID_BEARER_HASH = createHash("sha256").update(VALID_BEARER_PLAINTEXT, "utf8").digest("hex");
const VALID_TRACE_KEY = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

function baseConfigInput(overrides = {}) {
  return {
    databaseUrl: VALID_DB_URL,
    hmacKeys: [
      {
        keyId: VALID_HMAC_KEY_ID,
        secret: VALID_HMAC_SECRET,
        migrationIds: [MIGRATION_A],
      },
    ],
    ...overrides,
  };
}

function assertHttpError(fn, expectedStatus, expectedCode) {
  let caught;
  try {
    fn();
  } catch (err) {
    caught = err;
  }
  assert.ok(
    caught instanceof ControlPlaneHttpError,
    `Expected ControlPlaneHttpError, got ${String(caught)}`,
  );
  assert.equal(caught.httpStatus, expectedStatus);
  assert.equal(caught.errorCode, expectedCode);
  return caught;
}

describe("config.ts — fail-closed configuration validation", () => {
  it("accepts valid HMAC and SHA-256 Bearer config and freezes normalized output", () => {
    const cfg = loadControlPlaneConfig(
      baseConfigInput({
        bearerTokens: [
          {
            tokenId: "dg_bearer_01",
            sha256Hex: VALID_BEARER_HASH,
            migrationIds: [MIGRATION_A.toUpperCase(), MIGRATION_A],
          },
        ],
      }),
    );

    assert.equal(Object.isFrozen(cfg), true);
    assert.equal(cfg.hmacKeys.length, 1);
    assert.equal(cfg.bearerTokens.length, 1);
    assert.deepEqual(cfg.bearerTokens[0].migrationIds, [MIGRATION_A]);
    assert.equal(cfg.trustProxy, false);
    assert.equal(cfg.host, "127.0.0.1");
    assert.ok(cfg.keepAliveTimeoutMs < cfg.headersTimeoutMs);
  });

  it("fails closed when DATABASE_URL is missing, blank, wrong scheme, or contains control chars", () => {
    assert.throws(
      () => loadControlPlaneConfigFromEnv({ DRIFTGUARD_HMAC_KEYS_JSON: "[]" }),
      (err) => err instanceof ControlPlaneConfigError && /DATABASE_URL/.test(err.message),
    );

    for (const badUrl of ["", "   ", "mysql://user:pass@localhost/db", `${VALID_DB_URL}\n`]) {
      assert.throws(
        () => loadControlPlaneConfig(baseConfigInput({ databaseUrl: badUrl })),
        (err) => {
          assert.ok(err instanceof ControlPlaneConfigError);
          assert.equal(err.message.includes("secret_db_pw"), false);
          return true;
        },
        `Expected rejection for databaseUrl=${JSON.stringify(badUrl)}`,
      );
    }
  });

  it("fails closed when zero credentials or only disabled credentials are configured", () => {
    assert.throws(
      () => loadControlPlaneConfig({ databaseUrl: VALID_DB_URL }),
      (err) => err instanceof ControlPlaneConfigError,
    );

    assert.throws(
      () =>
        loadControlPlaneConfig({
          databaseUrl: VALID_DB_URL,
          hmacKeys: [],
          bearerTokens: [],
        }),
      (err) => err instanceof ControlPlaneConfigError,
    );

    assert.throws(
      () =>
        loadControlPlaneConfig({
          databaseUrl: VALID_DB_URL,
          hmacKeys: [
            {
              keyId: VALID_HMAC_KEY_ID,
              secret: VALID_HMAC_SECRET,
              migrationIds: [MIGRATION_A],
              disabled: true,
            },
          ],
          bearerTokens: [
            {
              tokenId: "dg_bearer_disabled",
              sha256Hex: VALID_BEARER_HASH,
              migrationIds: [MIGRATION_A],
              disabled: true,
            },
          ],
        }),
      (err) => err instanceof ControlPlaneConfigError,
    );
  });

  it("rejects short/oversized/control-char HMAC secrets without echoing secret", () => {
    const tooShort = "a".repeat(MIN_HMAC_SECRET_LENGTH - 1);
    const tooLong = "b".repeat(MAX_HMAC_SECRET_LENGTH + 1);
    const withCtrl = "valid_secret_prefix\nrest";

    for (const badSecret of [tooShort, tooLong, withCtrl]) {
      assert.throws(
        () =>
          loadControlPlaneConfig(
            baseConfigInput({
              hmacKeys: [
                {
                  keyId: VALID_HMAC_KEY_ID,
                  secret: badSecret,
                  migrationIds: [MIGRATION_A],
                },
              ],
            }),
          ),
        (err) => {
          assert.ok(err instanceof ControlPlaneConfigError);
          assert.equal(err.message.includes(badSecret), false);
          return true;
        },
      );
    }
  });

  it("rejects plaintext Bearer tokens and uppercase SHA-256 digests without echoing values", () => {
    const upperHash = VALID_BEARER_HASH.toUpperCase();
    for (const badHash of [
      VALID_BEARER_PLAINTEXT,
      upperHash,
      "deadbeef",
      `${VALID_BEARER_HASH}0`,
    ]) {
      assert.throws(
        () =>
          loadControlPlaneConfig({
            databaseUrl: VALID_DB_URL,
            bearerTokens: [
              {
                tokenId: "dg_bearer_bad",
                sha256Hex: badHash,
                migrationIds: [MIGRATION_A],
              },
            ],
          }),
        (err) => {
          assert.ok(err instanceof ControlPlaneConfigError);
          assert.equal(err.message.includes(badHash), false);
          return true;
        },
      );
    }
  });

  it("rejects invalid scope UUIDs, empty migrationIds, and duplicate key/token IDs", () => {
    assert.throws(
      () =>
        loadControlPlaneConfig(
          baseConfigInput({
            hmacKeys: [{ keyId: VALID_HMAC_KEY_ID, secret: VALID_HMAC_SECRET, migrationIds: [] }],
          }),
        ),
      ControlPlaneConfigError,
    );

    assert.throws(
      () =>
        loadControlPlaneConfig(
          baseConfigInput({
            hmacKeys: [
              {
                keyId: VALID_HMAC_KEY_ID,
                secret: VALID_HMAC_SECRET,
                migrationIds: ["not-a-valid-uuid"],
              },
            ],
          }),
        ),
      ControlPlaneConfigError,
    );

    assert.throws(
      () =>
        loadControlPlaneConfig(
          baseConfigInput({
            hmacKeys: [
              { keyId: "dup_key", secret: VALID_HMAC_SECRET, migrationIds: [MIGRATION_A] },
              { keyId: "dup_key", secret: `${VALID_HMAC_SECRET}_2`, migrationIds: [MIGRATION_B] },
            ],
          }),
        ),
      ControlPlaneConfigError,
    );

    assert.throws(
      () =>
        loadControlPlaneConfig({
          databaseUrl: VALID_DB_URL,
          bearerTokens: [
            { tokenId: "dup_tok", sha256Hex: VALID_BEARER_HASH, migrationIds: [MIGRATION_A] },
            { tokenId: "dup_tok", sha256Hex: VALID_BEARER_HASH, migrationIds: [MIGRATION_B] },
          ],
        }),
      ControlPlaneConfigError,
    );
  });

  it("rejects keepAliveTimeoutMs >= headersTimeoutMs", () => {
    for (const [keepAlive, headers] of [
      [10_000, 10_000],
      [12_000, 10_000],
    ]) {
      assert.throws(
        () =>
          loadControlPlaneConfig(
            baseConfigInput({
              keepAliveTimeoutMs: keepAlive,
              headersTimeoutMs: headers,
            }),
          ),
        (err) => err instanceof ControlPlaneConfigError && /keepAliveTimeoutMs/.test(err.message),
      );
    }
  });

  it("rejects prototype-pollution keys inside hmacKeys and bearerTokens", () => {
    const pollutedHmac = JSON.parse(
      `[{"keyId":"${VALID_HMAC_KEY_ID}","secret":"${VALID_HMAC_SECRET}","migrationIds":["${MIGRATION_A}"],"__proto__":{"isAdmin":true}}]`,
    );
    assert.throws(
      () => loadControlPlaneConfig(baseConfigInput({ hmacKeys: pollutedHmac })),
      (err) => err instanceof ControlPlaneConfigError && /prototype-pollution/i.test(err.message),
    );

    const pollutedBearer = JSON.parse(
      `[{"tokenId":"dg_tok_1","sha256Hex":"${VALID_BEARER_HASH}","migrationIds":["${MIGRATION_A}"],"constructor":{"prototype":{"evil":true}}}]`,
    );
    assert.throws(
      () => loadControlPlaneConfig({ databaseUrl: VALID_DB_URL, bearerTokens: pollutedBearer }),
      (err) => err instanceof ControlPlaneConfigError && /prototype-pollution/i.test(err.message),
    );
  });

  it("validates principal scopes (defaults, custom least-privilege, deduplication, reject empty/unknown)", () => {
    const cfg = loadControlPlaneConfig(
      baseConfigInput({
        hmacKeys: [
          {
            keyId: "dg_hmac_default",
            secret: VALID_HMAC_SECRET,
            migrationIds: [MIGRATION_A],
          },
          {
            keyId: "dg_hmac_custom",
            secret: VALID_HMAC_SECRET,
            migrationIds: [MIGRATION_A],
            scopes: ["ingest", "ingest"],
          },
        ],
        bearerTokens: [
          {
            tokenId: "dg_bearer_default",
            sha256Hex: VALID_BEARER_HASH,
            migrationIds: [MIGRATION_A],
          },
          {
            tokenId: "dg_bearer_ro",
            sha256Hex: VALID_BEARER_HASH,
            migrationIds: [MIGRATION_A],
            scopes: ["read", "read"],
          },
        ],
      }),
    );

    assert.deepEqual(cfg.hmacKeys[0].scopes, ["ingest", "read"]);
    assert.deepEqual(cfg.hmacKeys[0].scopes, DEFAULT_HMAC_SCOPES);
    assert.deepEqual(cfg.hmacKeys[1].scopes, ["ingest"]);
    assert.deepEqual(cfg.bearerTokens[0].scopes, [
      "read",
      "gate_evaluate",
      "policy_write",
      "rollback",
      "override",
    ]);
    assert.deepEqual(cfg.bearerTokens[0].scopes, DEFAULT_BEARER_SCOPES);
    assert.deepEqual(cfg.bearerTokens[1].scopes, ["read"]);
    assert.ok(PRINCIPAL_SCOPES.includes("rollback"));

    for (const badScopes of [[], ["unknown_scope"], ["read", "admin"], "read", [123], [""]]) {
      assert.throws(
        () =>
          loadControlPlaneConfig(
            baseConfigInput({
              hmacKeys: [
                {
                  keyId: VALID_HMAC_KEY_ID,
                  secret: VALID_HMAC_SECRET,
                  migrationIds: [MIGRATION_A],
                  scopes: badScopes,
                },
              ],
            }),
          ),
        ControlPlaneConfigError,
        `Expected HMAC scopes rejection for ${JSON.stringify(badScopes)}`,
      );

      assert.throws(
        () =>
          loadControlPlaneConfig({
            databaseUrl: VALID_DB_URL,
            bearerTokens: [
              {
                tokenId: "dg_bearer_bad_scope",
                sha256Hex: VALID_BEARER_HASH,
                migrationIds: [MIGRATION_A],
                scopes: badScopes,
              },
            ],
          }),
        ControlPlaneConfigError,
        `Expected Bearer scopes rejection for ${JSON.stringify(badScopes)}`,
      );
    }

    // HMAC keys may ONLY hold ingest/read scopes (never privileged control scopes)
    for (const privilegedScope of ["policy_write", "rollback", "override", "gate_evaluate"]) {
      assert.throws(
        () =>
          loadControlPlaneConfig(
            baseConfigInput({
              hmacKeys: [
                {
                  keyId: VALID_HMAC_KEY_ID,
                  secret: VALID_HMAC_SECRET,
                  migrationIds: [MIGRATION_A],
                  scopes: ["ingest", privilegedScope],
                },
              ],
            }),
          ),
        ControlPlaneConfigError,
        `Expected HMAC scopes rejection for privileged scope ${privilegedScope}`,
      );
    }
  });

  it("enforces proxyAdminUrl SSRF protections, TLS/token requirements, and proxyAdminToken bounds", () => {
    const validToken = "proxy-admin-token-secret-value-012345";

    // Loopback HTTP allowed without token (normalized to origin)
    const loopbackCfg = loadControlPlaneConfig(
      baseConfigInput({ proxyAdminUrl: "http://127.0.0.1:9090" }),
    );
    assert.equal(loopbackCfg.proxyAdminUrl, "http://127.0.0.1:9090");

    const loopbackV6Cfg = loadControlPlaneConfig(
      baseConfigInput({ proxyAdminUrl: "http://[::1]:9090/" }),
    );
    assert.equal(loopbackV6Cfg.proxyAdminUrl, "http://[::1]:9090");

    const localhostCfg = loadControlPlaneConfig(
      baseConfigInput({ proxyAdminUrl: "http://localhost:9090" }),
    );
    assert.equal(localhostCfg.proxyAdminUrl, "http://localhost:9090");

    // Non-loopback HTTPS allowed with token
    const remoteCfg = loadControlPlaneConfig(
      baseConfigInput({
        proxyAdminUrl: "https://proxy-admin.internal:9443",
        proxyAdminToken: validToken,
      }),
    );
    assert.equal(remoteCfg.proxyAdminUrl, "https://proxy-admin.internal:9443");
    assert.equal(remoteCfg.proxyAdminToken, validToken);

    const rejectedUrls = [
      "http://169.254.169.254",
      "http://169.254.169.254.",
      "https://169.254.169.254",
      "http://169.254.170.2",
      "http://100.100.100.200",
      "http://169.254.1.1",
      "http://[::ffff:169.254.169.254]",
      "https://[::ffff:169.254.169.254]",
      "http://metadata.google.internal",
      "http://metadata.google.internal.",
      "http://sub.metadata.google.internal",
      "http://metadata.goog.",
      "http://[fd00:ec2::254]",
      "https://[fd00:ec2::254]",
      "http://[fe80::1]",
      "http://0.0.0.0:9090",
      "http://[::]:9090",
      "http://user:pass@127.0.0.1:9090",
      "http://@127.0.0.1:9090",
      "http://127.0.0.1:9090?foo=bar",
      "http://127.0.0.1:9090?",
      "http://127.0.0.1:9090#frag",
      "http://127.0.0.1:9090#",
      "http://127.0.0.1:9090/policy",
      "file:///etc/passwd",
      "ftp://127.0.0.1:9090",
      "http://proxy-admin.internal:9090",
      "http://10.0.0.5:9090",
      "http://127.0.0.1:9090\n",
      " http://127.0.0.1:9090",
    ];

    for (const badUrl of rejectedUrls) {
      assert.throws(
        () =>
          loadControlPlaneConfig(
            baseConfigInput({
              proxyAdminUrl: badUrl,
              proxyAdminToken: validToken,
            }),
          ),
        (err) => {
          assert.ok(err instanceof ControlPlaneConfigError);
          assert.equal(err.message.includes(validToken), false);
          return true;
        },
        `Expected proxyAdminUrl rejection for ${JSON.stringify(badUrl)}`,
      );
    }

    // Non-loopback HTTPS without proxyAdminToken MUST fail closed
    assert.throws(
      () =>
        loadControlPlaneConfig(
          baseConfigInput({ proxyAdminUrl: "https://proxy-admin.internal:9443" }),
        ),
      (err) => err instanceof ControlPlaneConfigError && /proxyAdminToken/.test(err.message),
    );

    // Metadata IP (including EKS Pod Identity 169.254.170.23) remains blocked even when allowLinkLocalWebhookForTests is true
    for (const metaUrl of [
      "http://169.254.169.254",
      "http://169.254.170.23",
      "http://[::ffff:169.254.169.254]",
      "http://[::ffff:169.254.170.23]",
      "http://[fd00:ec2::254]",
      "http://metadata.google.internal.",
    ]) {
      assert.throws(
        () =>
          loadControlPlaneConfig(
            baseConfigInput({
              proxyAdminUrl: metaUrl,
              proxyAdminToken: validToken,
              allowLinkLocalWebhookForTests: true,
            }),
          ),
        ControlPlaneConfigError,
      );
    }

    // loadControlPlaneConfigFromEnv ignores DRIFTGUARD_ALLOW_LINK_LOCAL_WEBHOOK_FOR_TESTS=true
    assert.throws(
      () =>
        loadControlPlaneConfigFromEnv({
          DATABASE_URL: VALID_DB_URL,
          DRIFTGUARD_HMAC_KEYS_JSON: JSON.stringify([
            { keyId: VALID_HMAC_KEY_ID, secret: VALID_HMAC_SECRET, migrationIds: [MIGRATION_A] },
          ]),
          DRIFTGUARD_PROXY_ADMIN_URL: "https://169.254.1.2:9090",
          DRIFTGUARD_PROXY_ADMIN_TOKEN: validToken,
          DRIFTGUARD_ALLOW_LINK_LOCAL_WEBHOOK_FOR_TESTS: "true",
        }),
      ControlPlaneConfigError,
    );

    // proxyAdminToken bounds and zero-echo guarantee
    for (const badToken of [
      "a".repeat(MIN_PROXY_ADMIN_TOKEN_LENGTH - 1),
      "b".repeat(MAX_PROXY_ADMIN_TOKEN_LENGTH + 1),
      "valid_token_prefix\r\nrest",
    ]) {
      assert.throws(
        () => loadControlPlaneConfig(baseConfigInput({ proxyAdminToken: badToken })),
        (err) => {
          assert.ok(err instanceof ControlPlaneConfigError);
          assert.equal(err.message.includes(badToken), false);
          return true;
        },
      );
    }
  });

  it("validates gateEvalIntervalMs bounds (0 or 10000..300000)", () => {
    assert.equal(
      loadControlPlaneConfig(baseConfigInput({ gateEvalIntervalMs: 0 })).gateEvalIntervalMs,
      0,
    );
    assert.equal(
      loadControlPlaneConfig(baseConfigInput({ gateEvalIntervalMs: 10_000 })).gateEvalIntervalMs,
      10_000,
    );
    assert.equal(
      loadControlPlaneConfig(baseConfigInput({ gateEvalIntervalMs: 300_000 })).gateEvalIntervalMs,
      300_000,
    );

    for (const bad of [-1, 1, 9_999, 300_001, 10_000.5]) {
      assert.throws(
        () => loadControlPlaneConfig(baseConfigInput({ gateEvalIntervalMs: bad })),
        ControlPlaneConfigError,
      );
    }
  });

  it("safeUtf16Slice drops trailing lone high surrogate instead of splitting supplementary characters", () => {
    const emoji = "\u{1F680}"; // 2 UTF-16 code units (rocket)
    const s = `abc${emoji}z`; // indices: a(0) b(1) c(2) high(3) low(4) z(5)
    assert.equal(safeUtf16Slice(s, 4), "abc");
    assert.equal(safeUtf16Slice(s, 5), `abc${emoji}`);
    assert.equal(safeUtf16Slice(s, 0), "");
    assert.equal(safeUtf16Slice(s, 20), s);
  });
});

describe("http-utils.ts — raw header, pre-parse, UTF-8, query, and identifier guards", () => {
  it("buildRawHeaderMap preserves duplicate headers in a null-prototype map", () => {
    const map = buildRawHeaderMap([
      "Content-Type",
      "application/json",
      "X-Test",
      "one",
      "x-test",
      "two",
    ]);
    assert.equal(Object.getPrototypeOf(map), null);
    assert.deepEqual(map["content-type"], ["application/json"]);
    assert.deepEqual(map["x-test"], ["one", "two"]);

    const contractMap = toContractHeaderMap(map);
    assert.equal(Object.getPrototypeOf(contractMap), null);
    assert.equal(contractMap["content-type"], "application/json");
    assert.deepEqual(contractMap["x-test"], ["one", "two"]);
  });

  it("buildRawHeaderMap rejects odd length, control chars, and prototype-pollution keys", () => {
    assertHttpError(() => buildRawHeaderMap(["Content-Type"]), 400, "INVALID_PAYLOAD");
    assertHttpError(() => buildRawHeaderMap(["X-Bad\r\nName", "val"]), 400, "INVALID_PAYLOAD");
    assertHttpError(() => buildRawHeaderMap(["X-Valid", "bad\u0000value"]), 400, "INVALID_PAYLOAD");
    for (const protoKey of ["__proto__", "constructor", "prototype"]) {
      assertHttpError(
        () => buildRawHeaderMap([protoKey, "val"]),
        400,
        "PROTOTYPE_POLLUTION_REJECTED",
      );
    }
  });

  it("validatePreParseHeaders enforces 415, 400, and 413 invariants", () => {
    // Valid JSON + identity encoding
    validatePreParseHeaders(
      buildRawHeaderMap([
        "Content-Type",
        "application/json; charset=utf-8",
        "Content-Encoding",
        "identity",
        "Content-Length",
        "128",
      ]),
      "req-ok",
    );

    // Non-JSON / missing / duplicate Content-Type -> 415
    assertHttpError(
      () => validatePreParseHeaders(buildRawHeaderMap(["Content-Type", "text/plain"]), "r1"),
      415,
      "UNSUPPORTED_MEDIA_TYPE",
    );
    assertHttpError(
      () => validatePreParseHeaders(buildRawHeaderMap([]), "r2"),
      415,
      "UNSUPPORTED_MEDIA_TYPE",
    );
    assertHttpError(
      () =>
        validatePreParseHeaders(
          buildRawHeaderMap([
            "Content-Type",
            "application/json",
            "content-type",
            "application/json",
          ]),
          "r3",
        ),
      415,
      "UNSUPPORTED_MEDIA_TYPE",
    );

    // Non-identity / duplicate Content-Encoding -> 415
    for (const enc of ["gzip", "br", "deflate"]) {
      assertHttpError(
        () =>
          validatePreParseHeaders(
            buildRawHeaderMap(["Content-Type", "application/json", "Content-Encoding", enc]),
            "r-enc",
          ),
        415,
        "UNSUPPORTED_MEDIA_TYPE",
      );
    }
    assertHttpError(
      () =>
        validatePreParseHeaders(
          buildRawHeaderMap([
            "Content-Type",
            "application/json",
            "Content-Encoding",
            "identity",
            "content-encoding",
            "identity",
          ]),
          "r-enc-dup",
        ),
      415,
      "UNSUPPORTED_MEDIA_TYPE",
    );

    // Duplicate / non-numeric Content-Length -> 400
    assertHttpError(
      () =>
        validatePreParseHeaders(
          buildRawHeaderMap([
            "Content-Type",
            "application/json",
            "Content-Length",
            "10",
            "content-length",
            "20",
          ]),
          "r-cl-dup",
        ),
      400,
      "INVALID_PAYLOAD",
    );
    assertHttpError(
      () =>
        validatePreParseHeaders(
          buildRawHeaderMap(["Content-Type", "application/json", "Content-Length", "10abc"]),
          "r-cl-bad",
        ),
      400,
      "INVALID_PAYLOAD",
    );

    // TE + CL conflict -> 400
    assertHttpError(
      () =>
        validatePreParseHeaders(
          buildRawHeaderMap([
            "Content-Type",
            "application/json",
            "Content-Length",
            "10",
            "Transfer-Encoding",
            "chunked",
          ]),
          "r-te-cl",
        ),
      400,
      "INVALID_PAYLOAD",
    );

    // Duplicate / unsupported Transfer-Encoding -> 400
    assertHttpError(
      () =>
        validatePreParseHeaders(
          buildRawHeaderMap(["Content-Type", "application/json", "Transfer-Encoding", "gzip"]),
          "r-te-bad",
        ),
      400,
      "INVALID_PAYLOAD",
    );

    // Declared Content-Length > maxBytes -> 413
    assertHttpError(
      () =>
        validatePreParseHeaders(
          buildRawHeaderMap(["Content-Type", "application/json", "Content-Length", "2097153"]),
          "r-big",
        ),
      413,
      "PAYLOAD_TOO_LARGE",
    );
  });

  it("decodeUtf8Strict accepts valid UTF-8 and rejects invalid byte sequences with 400", () => {
    assert.equal(decodeUtf8Strict(Buffer.from("hello 世界", "utf8")), "hello 世界");
    assertHttpError(() => decodeUtf8Strict(Buffer.from([0xc0, 0xaf])), 400, "INVALID_PAYLOAD");
    assertHttpError(() => decodeUtf8Strict(Buffer.from([0xff, 0xfe])), 400, "INVALID_PAYLOAD");
  });

  it("rejectNullBytesAndLoneSurrogates catches NUL bytes and lone UTF-16 surrogates", () => {
    // Valid surrogate pair (emoji) passes
    rejectNullBytesAndLoneSurrogates({ ok: "driftguard 🚀", nested: ["a", "b"] });

    assertHttpError(
      () => rejectNullBytesAndLoneSurrogates({ a: "before\u0000after" }),
      400,
      "INVALID_PAYLOAD",
    );
    assertHttpError(
      () => rejectNullBytesAndLoneSurrogates({ "bad\u0000key": "ok" }),
      400,
      "INVALID_PAYLOAD",
    );
    assertHttpError(
      () => rejectNullBytesAndLoneSurrogates({ a: "lone-high-\ud800" }),
      400,
      "INVALID_PAYLOAD",
    );
    assertHttpError(
      () => rejectNullBytesAndLoneSurrogates({ a: "lone-low-\udc00" }),
      400,
      "INVALID_PAYLOAD",
    );
    assertHttpError(
      () => rejectNullBytesAndLoneSurrogates({ "\ud83d": "bad-key" }),
      400,
      "INVALID_PAYLOAD",
    );
  });

  it("parseAllowlistedQueryParams rejects unknown, duplicate, bracket, and prototype-pollution params", () => {
    const allowed = new Set(["limit", "offset", "parityStatus"]);
    const parsed = parseAllowlistedQueryParams("/v1/traces?limit=10&parityStatus=match", allowed);
    assert.equal(Object.getPrototypeOf(parsed), null);
    assert.deepEqual({ ...parsed }, { limit: "10", parityStatus: "match" });

    assertHttpError(
      () => parseAllowlistedQueryParams("/v1/traces?unknown=1", allowed),
      400,
      "INVALID_PAYLOAD",
    );
    assertHttpError(
      () => parseAllowlistedQueryParams("/v1/traces?limit=1&limit=2", allowed),
      400,
      "INVALID_PAYLOAD",
    );
    assertHttpError(
      () => parseAllowlistedQueryParams("/v1/traces?limit[]=1", allowed),
      400,
      "INVALID_PAYLOAD",
    );
    assertHttpError(
      () => parseAllowlistedQueryParams("/v1/traces?parityStatus[ne]=match", allowed),
      400,
      "INVALID_PAYLOAD",
    );
    assertHttpError(
      () => parseAllowlistedQueryParams("/v1/traces?__proto__=polluted", allowed),
      400,
      "PROTOTYPE_POLLUTION_REJECTED",
    );
    assertHttpError(
      () => parseAllowlistedQueryParams("/v1/traces?constructor=bad", allowed),
      400,
      "PROTOTYPE_POLLUTION_REJECTED",
    );
    assertHttpError(
      () => parseAllowlistedQueryParams("/v1/traces?prototype=bad", allowed),
      400,
      "PROTOTYPE_POLLUTION_REJECTED",
    );
    assertHttpError(
      () => parseAllowlistedQueryParams("/v1/traces?limit=%E0%A4%A", allowed),
      400,
      "INVALID_PAYLOAD",
    );
  });

  it("parsePagination enforces defaults and 1..100 / 0..100000 bounds", () => {
    assert.deepEqual(parsePagination({}), {
      limit: DEFAULT_PAGINATION_LIMIT,
      offset: 0,
    });
    assert.deepEqual(parsePagination({ limit: "1", offset: "0" }), { limit: 1, offset: 0 });
    assert.deepEqual(
      parsePagination({
        limit: String(MAX_PAGINATION_LIMIT),
        offset: String(MAX_PAGINATION_OFFSET),
      }),
      { limit: MAX_PAGINATION_LIMIT, offset: MAX_PAGINATION_OFFSET },
    );

    for (const bad of ["0", "101", "-1", "1.5", "abc"]) {
      assertHttpError(() => parsePagination({ limit: bad }), 400, "INVALID_PAYLOAD");
    }
    for (const bad of [String(MAX_PAGINATION_OFFSET + 1), "-1", "1.5", "xyz"]) {
      assertHttpError(() => parsePagination({ offset: bad }), 400, "INVALID_PAYLOAD");
    }
  });

  it("assertValidUuid and assertValidTraceKey validate identifiers strictly", () => {
    assert.equal(assertValidUuid(MIGRATION_A.toUpperCase(), "migrationId"), MIGRATION_A);
    assertHttpError(() => assertValidUuid("not-a-uuid", "migrationId"), 400, "INVALID_PAYLOAD");

    assert.equal(assertValidTraceKey(VALID_TRACE_KEY), VALID_TRACE_KEY);
    assertHttpError(() => assertValidTraceKey("short"), 400, "INVALID_PAYLOAD");
    assertHttpError(() => assertValidTraceKey("00-bad key with spaces-01"), 400, "INVALID_PAYLOAD");
  });

  it("extractClientIp ignores X-Forwarded-For when trustProxy is false", () => {
    const fakeReq = { socket: { remoteAddress: "127.0.0.1" } };
    const headers = buildRawHeaderMap(["X-Forwarded-For", "203.0.113.50, 10.0.0.1"]);

    assert.equal(extractClientIp(fakeReq, headers, false), "127.0.0.1");
    assert.equal(extractClientIp(fakeReq, headers, true), "203.0.113.50");

    // Duplicate X-Forwarded-For ignored even when trustProxy is true
    const dupHeaders = buildRawHeaderMap([
      "X-Forwarded-For",
      "203.0.113.50",
      "x-forwarded-for",
      "198.51.100.1",
    ]);
    assert.equal(extractClientIp(fakeReq, dupHeaders, true), "127.0.0.1");
  });
});

describe("rate-limiter.ts — bounded fixed-window limiter", () => {
  it("enforces fixed-window limit and returns retryAfterSeconds >= 1", () => {
    let clock = 1_000;
    const limiter = new BoundedRateLimiter({
      maxPerWindow: 2,
      windowMs: 10_000,
      maxKeys: 10,
      now: () => clock,
    });

    assert.deepEqual(limiter.consume("ip:1"), {
      allowed: true,
      remaining: 1,
      retryAfterSeconds: 0,
    });
    assert.deepEqual(limiter.consume("ip:1"), {
      allowed: true,
      remaining: 0,
      retryAfterSeconds: 0,
    });
    const blocked = limiter.consume("ip:1");
    assert.equal(blocked.allowed, false);
    assert.equal(blocked.remaining, 0);
    assert.equal(blocked.retryAfterSeconds, 10);

    clock += 10_001;
    assert.deepEqual(limiter.consume("ip:1"), {
      allowed: true,
      remaining: 1,
      retryAfterSeconds: 0,
    });
  });

  it("fails closed when maxKeys is saturated without evicting active keys, then frees capacity on expiry", () => {
    let clock = 0;
    const limiter = new BoundedRateLimiter({
      maxPerWindow: 2,
      windowMs: 5_000,
      maxKeys: 2,
      now: () => clock,
    });

    assert.equal(limiter.consume("k1").allowed, true);
    clock = 1_000;
    assert.equal(limiter.consume("k2").allowed, true);
    assert.equal(limiter.size, 2);

    // Third active key is rejected (fails closed) and does NOT evict k1/k2.
    const sat = limiter.consume("k3");
    assert.equal(sat.allowed, false);
    assert.equal(sat.remaining, 0);
    assert.equal(sat.retryAfterSeconds, 4);
    assert.equal(limiter.size, 2);

    // k1 still has its remaining quota (count becomes 2 of 2).
    assert.deepEqual(limiter.consume("k1"), {
      allowed: true,
      remaining: 0,
      retryAfterSeconds: 0,
    });

    // Advance past k1 expiry (5000ms) while k2 (expires at 6000ms) stays active.
    clock = 5_001;
    assert.equal(limiter.consume("k3").allowed, true);
    assert.equal(limiter.size, 2);

    // k2 is still tracked and has 1 remaining request.
    assert.deepEqual(limiter.consume("k2"), {
      allowed: true,
      remaining: 0,
      retryAfterSeconds: 0,
    });
  });

  it("throws RangeError on invalid constructor options", () => {
    assert.throws(
      () => new BoundedRateLimiter({ maxPerWindow: 0, windowMs: 1000, maxKeys: 1 }),
      RangeError,
    );
    assert.throws(
      () => new BoundedRateLimiter({ maxPerWindow: 1, windowMs: 0, maxKeys: 1 }),
      RangeError,
    );
    assert.throws(
      () => new BoundedRateLimiter({ maxPerWindow: 1, windowMs: 1000, maxKeys: 0 }),
      RangeError,
    );
  });
});

describe("auth.service.ts — strict precedence, SHA-256 Bearer, and scope checks", () => {
  const revokedHmacId = "dg_ingest_revoked";
  const revokedHmacSecret = "revoked-hmac-secret-value-for-tests";
  const revokedBearerPlain = "dg_revoked_bearer_token_value_999999";
  const revokedBearerHash = createHash("sha256").update(revokedBearerPlain, "utf8").digest("hex");

  const config = loadControlPlaneConfig({
    databaseUrl: VALID_DB_URL,
    hmacKeys: [
      { keyId: VALID_HMAC_KEY_ID, secret: VALID_HMAC_SECRET, migrationIds: [MIGRATION_A] },
      {
        keyId: revokedHmacId,
        secret: revokedHmacSecret,
        migrationIds: [MIGRATION_A],
        disabled: true,
      },
    ],
    bearerTokens: [
      { tokenId: "dg_bearer_a", sha256Hex: VALID_BEARER_HASH, migrationIds: [MIGRATION_A] },
      {
        tokenId: "dg_bearer_revoked",
        sha256Hex: revokedBearerHash,
        migrationIds: ["*"],
        disabled: true,
      },
    ],
  });

  const auth = new AuthService(config);
  const rawBody = Buffer.from('{"ok":true}', "utf8");

  function signedRawHeaders(keyId, secret, bodyBuf = rawBody, ts = Math.floor(Date.now() / 1000)) {
    const sig = computeHmacSignature(secret, String(ts), keyId, bodyBuf);
    return buildRawHeaderMap([
      "X-DriftGuard-Key-Id",
      keyId,
      "X-DriftGuard-Timestamp",
      String(ts),
      "X-DriftGuard-Signature",
      sig,
    ]);
  }

  it("authenticates valid HMAC and valid SHA-256 Bearer tokens", () => {
    const hmacPrincipal = auth.authenticate(
      signedRawHeaders(VALID_HMAC_KEY_ID, VALID_HMAC_SECRET),
      rawBody,
      "/v1/ingest/correlation",
      "req-hmac",
    );
    assert.deepEqual(hmacPrincipal, {
      principalId: VALID_HMAC_KEY_ID,
      method: "hmac",
      migrationIds: [MIGRATION_A],
      scopes: ["ingest", "read"],
    });

    const bearerHeaders = buildRawHeaderMap(["Authorization", `Bearer ${VALID_BEARER_PLAINTEXT}`]);
    const bearerPrincipal = auth.authenticate(
      bearerHeaders,
      rawBody,
      "/v1/migrations",
      "req-bearer",
    );
    assert.deepEqual(bearerPrincipal, {
      principalId: "dg_bearer_a",
      method: "bearer",
      migrationIds: [MIGRATION_A],
      scopes: ["read", "gate_evaluate", "policy_write", "rollback", "override"],
    });

    // Wrong Bearer token fails 401
    assertHttpError(
      () =>
        auth.authenticate(
          buildRawHeaderMap(["Authorization", "Bearer wrong-token-value"]),
          rawBody,
          "/v1/migrations",
          "req-bearer-bad",
        ),
      401,
      "UNAUTHORIZED",
    );
  });

  it("enforces strict HMAC-over-Bearer precedence even on typoed X-DriftGuard-Sig header", () => {
    const headers = buildRawHeaderMap([
      "Authorization",
      `Bearer ${VALID_BEARER_PLAINTEXT}`,
      "X-DriftGuard-Sig",
      "v1=" + "a".repeat(64),
    ]);
    assertHttpError(
      () => auth.authenticate(headers, rawBody, "/v1/ingest/correlation", "req-typo"),
      401,
      "UNAUTHORIZED",
    );
  });

  it("rejects query-string tokens, cookie tokens, duplicate Authorization headers, and revoked keys", () => {
    const validBearer = buildRawHeaderMap(["Authorization", `Bearer ${VALID_BEARER_PLAINTEXT}`]);

    // Query token
    assertHttpError(
      () =>
        auth.authenticate(
          validBearer,
          rawBody,
          `/v1/migrations?token=${VALID_BEARER_PLAINTEXT}`,
          "r-q",
        ),
      401,
      "UNAUTHORIZED",
    );

    // Cookie token
    const withCookie = buildRawHeaderMap([
      "Authorization",
      `Bearer ${VALID_BEARER_PLAINTEXT}`,
      "Cookie",
      `session=${VALID_BEARER_PLAINTEXT}`,
    ]);
    assertHttpError(
      () => auth.authenticate(withCookie, rawBody, "/v1/migrations", "r-cookie"),
      401,
      "UNAUTHORIZED",
    );

    // Duplicate Authorization
    const dupAuth = buildRawHeaderMap([
      "Authorization",
      `Bearer ${VALID_BEARER_PLAINTEXT}`,
      "authorization",
      `Bearer ${VALID_BEARER_PLAINTEXT}`,
    ]);
    assertHttpError(
      () => auth.authenticate(dupAuth, rawBody, "/v1/migrations", "r-dup-auth"),
      401,
      "UNAUTHORIZED",
    );

    // Revoked HMAC key
    assertHttpError(
      () =>
        auth.authenticate(
          signedRawHeaders(revokedHmacId, revokedHmacSecret),
          rawBody,
          "/v1/ingest/correlation",
          "r-rev-hmac",
        ),
      401,
      "UNAUTHORIZED",
    );

    // Revoked Bearer token
    assertHttpError(
      () =>
        auth.authenticate(
          buildRawHeaderMap(["Authorization", `Bearer ${revokedBearerPlain}`]),
          rawBody,
          "/v1/migrations",
          "r-rev-bearer",
        ),
      401,
      "UNAUTHORIZED",
    );
  });

  it("assertScope enforces least-privilege action scopes and bindActor blocks 'auto-gate'", () => {
    const hmacPrincipal = {
      principalId: VALID_HMAC_KEY_ID,
      method: "hmac",
      migrationIds: [MIGRATION_A],
      scopes: ["ingest", "read"],
    };
    auth.assertScope(hmacPrincipal, "ingest");
    auth.assertScope(hmacPrincipal, "read");
    for (const denied of ["gate_evaluate", "policy_write", "rollback", "override"]) {
      assertHttpError(() => auth.assertScope(hmacPrincipal, denied), 403, "FORBIDDEN");
    }

    assert.equal(auth.bindActor(hmacPrincipal), VALID_HMAC_KEY_ID);
    assert.equal(
      auth.bindActor(hmacPrincipal, "oncall-alice"),
      `${VALID_HMAC_KEY_ID} (oncall-alice)`,
    );
    assertHttpError(() => auth.bindActor(hmacPrincipal, "auto-gate"), 400, "INVALID_PAYLOAD");
    assertHttpError(() => auth.bindActor(hmacPrincipal, "AUTO-GATE"), 400, "INVALID_PAYLOAD");
    assertHttpError(() => auth.bindActor(hmacPrincipal, "auto\x00-gate"), 400, "INVALID_PAYLOAD");
    const scrubbed = auth.bindActor(hmacPrincipal, "alice@example.com");
    assert.equal(scrubbed.includes("alice@example.com"), false);
    assert.match(scrubbed, /\[REDACTED:EMAIL\]/);
  });

  it("assertMigrationScope enforces 403 FORBIDDEN on unauthorized migrations", () => {
    const scopedPrincipal = {
      principalId: VALID_HMAC_KEY_ID,
      method: "hmac",
      migrationIds: [MIGRATION_A],
      scopes: ["ingest", "read"],
    };
    auth.assertMigrationScope(scopedPrincipal, MIGRATION_A);
    auth.assertMigrationScope(scopedPrincipal, MIGRATION_A.toUpperCase());
    assertHttpError(
      () => auth.assertMigrationScope(scopedPrincipal, MIGRATION_B),
      403,
      "FORBIDDEN",
    );

    const wildcardPrincipal = {
      principalId: "dg_admin",
      method: "bearer",
      migrationIds: ["*"],
      scopes: ["read", "gate_evaluate", "policy_write", "rollback", "override"],
    };
    auth.assertMigrationScope(wildcardPrincipal, MIGRATION_B);
  });

  it("rejects valid HMAC request carrying Cookie: token=secret with 401 UNAUTHORIZED", () => {
    const ts = Math.floor(Date.now() / 1000);
    const sig = computeHmacSignature(VALID_HMAC_SECRET, String(ts), VALID_HMAC_KEY_ID, rawBody);
    const headers = buildRawHeaderMap([
      "X-DriftGuard-Key-Id",
      VALID_HMAC_KEY_ID,
      "X-DriftGuard-Timestamp",
      String(ts),
      "X-DriftGuard-Signature",
      sig,
      "Cookie",
      "token=secret",
    ]);
    assertHttpError(
      () => auth.authenticate(headers, rawBody, "/v1/ingest/correlation", "r-hmac-cookie"),
      401,
      "UNAUTHORIZED",
    );
  });
});

describe("database.service.ts — health probe timeout & rejection safety", () => {
  it("resolves false on stalled pool query timeout and swallows late rejection without unhandledRejection", async () => {
    const logs = [];
    const logger = new StructuredLogger();
    logger.sink = (line) => logs.push(JSON.parse(line));

    const cfg = loadControlPlaneConfig(
      baseConfigInput({
        dbConnectionTimeoutMs: 100,
        healthCacheTtlMs: 0,
      }),
    );
    const db = new DatabaseService(cfg, logger);

    let rejectStalled;
    let unhandledCount = 0;
    const keepAlive = setTimeout(() => {}, 5_000);
    const onUnhandled = () => {
      unhandledCount += 1;
    };
    process.on("unhandledRejection", onUnhandled);

    try {
      db.pool.query = () =>
        new Promise((_resolve, reject) => {
          rejectStalled = reject;
        });

      const healthy = await db.checkHealth();
      assert.equal(healthy, false);

      // Simulate late rejection after timeout fired.
      rejectStalled(new Error("late stalled query failure"));
      await new Promise((r) => setTimeout(r, 30));

      assert.equal(unhandledCount, 0);
      assert.ok(
        logs.some(
          (e) => e.event === "db_health_probe_timeout" || e.event === "db_health_probe_failed",
        ),
      );
    } finally {
      clearTimeout(keepAlive);
      process.off("unhandledRejection", onUnhandled);
      await db.onModuleDestroy();
    }
  });
});
