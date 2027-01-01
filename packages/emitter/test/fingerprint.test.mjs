import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import { describe, it } from "node:test";
import { ROW_FINGERPRINT_PATTERN, isSensitiveJsonKey } from "@driftguard/contracts";
import { EmitterConfigError, computeRowFingerprint } from "../dist/index.js";

describe("computeRowFingerprint", () => {
  it("throws EmitterConfigError for missing, empty, or non-array includeColumns", () => {
    const row = { id: 1, status: "paid" };
    assert.throws(() => computeRowFingerprint(row, {}), EmitterConfigError);
    assert.throws(() => computeRowFingerprint(row, { includeColumns: [] }), EmitterConfigError);
    assert.throws(() => computeRowFingerprint(row, { includeColumns: "id" }), EmitterConfigError);
    assert.throws(() => computeRowFingerprint(row, null), EmitterConfigError);
  });

  it("rejects non-ASCII and invalid column identifiers", () => {
    const row = { id: 1 };
    const invalidCols = [
      "",
      "1id",
      "col-name",
      "col.name",
      "col name",
      "café",
      "ключ",
      "a".repeat(64),
      "id;DROP",
      123,
    ];
    for (const col of invalidCols) {
      assert.throws(
        () => computeRowFingerprint(row, { includeColumns: [col] }),
        EmitterConfigError,
        `Expected rejection for column ${JSON.stringify(col)}`,
      );
    }
  });

  it("rejects sensitive/PII column names and matches @driftguard/contracts isSensitiveJsonKey", () => {
    const sensitiveCols = [
      "ssn",
      "email",
      "password",
      "creditCard",
      "apiKey",
      "token",
      "credit_card",
      "api_key",
      "accessToken",
      "phoneNumber",
      "dob",
      "iban",
      "cvv",
      "passportNumber",
      "sessionId",
    ];
    for (const col of sensitiveCols) {
      assert.equal(
        isSensitiveJsonKey(col),
        true,
        `Expected contracts isSensitiveJsonKey("${col}") === true`,
      );
      assert.throws(
        () => computeRowFingerprint({ [col]: "SYNTH_SECRET_VALUE_999" }, { includeColumns: [col] }),
        (err) => {
          assert.ok(err instanceof EmitterConfigError);
          assert.equal(err.message.includes("SYNTH_SECRET_VALUE_999"), false);
          return true;
        },
        `Expected rejection for sensitive column "${col}"`,
      );
    }
  });

  it("rejects prototype-pollution keys (enumerable, non-enumerable, nested, and in includeColumns)", () => {
    for (const key of ["__proto__", "constructor", "prototype"]) {
      assert.throws(
        () => computeRowFingerprint({ id: 1 }, { includeColumns: [key] }),
        EmitterConfigError,
      );

      const topNonEnum = { id: 1 };
      Object.defineProperty(topNonEnum, key, {
        value: { polluted: true },
        enumerable: false,
      });
      assert.throws(
        () => computeRowFingerprint(topNonEnum, { includeColumns: ["id"] }),
        EmitterConfigError,
      );

      const nestedNonEnum = { ok: true };
      Object.defineProperty(nestedNonEnum, key, {
        value: { polluted: true },
        enumerable: false,
      });
      assert.throws(
        () =>
          computeRowFingerprint({ id: 1, meta: nestedNonEnum }, { includeColumns: ["id", "meta"] }),
        EmitterConfigError,
      );
    }

    const protoObj = JSON.parse('{"__proto__":{"polluted":true},"id":1}');
    assert.throws(
      () => computeRowFingerprint(protoObj, { includeColumns: ["id"] }),
      EmitterConfigError,
    );

    // Non-enumerable prototype-pollution key on nested array
    for (const key of ["__proto__", "constructor", "prototype"]) {
      const arr = [1, 2, 3];
      Object.defineProperty(arr, key, {
        value: { polluted: true },
        enumerable: false,
      });
      assert.throws(
        () => computeRowFingerprint({ id: 1, items: arr }, { includeColumns: ["id", "items"] }),
        EmitterConfigError,
      );
    }
  });

  it("rejects NaN, Infinity, -Infinity, undefined, BigInt, function, symbol, circular, sparse array, and Date", () => {
    const circular = {};
    circular.self = circular;
    const sparse = [];
    sparse[1] = "x";

    const invalidValues = [
      NaN,
      Infinity,
      -Infinity,
      undefined,
      BigInt(42),
      () => 1,
      Symbol("x"),
      circular,
      sparse,
      new Date("2026-01-01T00:00:00.000Z"),
    ];

    for (const val of invalidValues) {
      assert.throws(
        () => computeRowFingerprint({ val }, { includeColumns: ["val"] }),
        EmitterConfigError,
      );
    }
  });

  it("normalizes -0 to 0 and preserves strict JSON type distinctions", () => {
    const negZero = computeRowFingerprint({ n: -0 }, { includeColumns: ["n"] });
    const posZero = computeRowFingerprint({ n: 0 }, { includeColumns: ["n"] });
    assert.equal(negZero.rowFingerprint, posZero.rowFingerprint);
    assert.match(negZero.rowFingerprint, ROW_FINGERPRINT_PATTERN);

    const fpNull = computeRowFingerprint({ v: null }, { includeColumns: ["v"] }).rowFingerprint;
    const fpNullStr = computeRowFingerprint(
      { v: "null" },
      { includeColumns: ["v"] },
    ).rowFingerprint;
    const fpOneNum = computeRowFingerprint({ v: 1 }, { includeColumns: ["v"] }).rowFingerprint;
    const fpOneStr = computeRowFingerprint({ v: "1" }, { includeColumns: ["v"] }).rowFingerprint;
    const fpTrueBool = computeRowFingerprint({ v: true }, { includeColumns: ["v"] }).rowFingerprint;
    const fpTrueStr = computeRowFingerprint(
      { v: "true" },
      { includeColumns: ["v"] },
    ).rowFingerprint;
    const fpFalseBool = computeRowFingerprint(
      { v: false },
      { includeColumns: ["v"] },
    ).rowFingerprint;
    const fpZeroNum = computeRowFingerprint({ v: 0 }, { includeColumns: ["v"] }).rowFingerprint;

    assert.notEqual(fpNull, fpNullStr);
    assert.notEqual(fpOneNum, fpOneStr);
    assert.notEqual(fpTrueBool, fpTrueStr);
    assert.notEqual(fpFalseBool, fpZeroNum);
    assert.notEqual(fpNull, fpFalseBool);
  });

  it("deduplicates and sorts columns deterministically, omitting absent properties", () => {
    const a = computeRowFingerprint(
      { id: 7, status: "open", ignoredPii: "alice@example.org" },
      { includeColumns: ["status", "id", "status", "missing_col"] },
    );
    const b = computeRowFingerprint(
      { status: "open", id: 7 },
      { includeColumns: ["id", "status"] },
    );
    assert.equal(a.rowFingerprint, b.rowFingerprint);
    assert.equal(a.columnCount, 2);
    assert.equal(a.algorithm, "sha256");

    const expected = createHash("sha256").update('{"id":7,"status":"open"}', "utf8").digest("hex");
    assert.equal(a.rowFingerprint, `sha256:${expected}`);
    assert.equal(a.canonicalByteLength, Buffer.byteLength('{"id":7,"status":"open"}', "utf8"));
  });

  it("supports keyed HMAC-SHA256 (>= 16 chars), rejects short keys, and leaks zero raw PII/secrets", () => {
    const rawSecret = "super-secret-hmac-key-material-012345";
    const otherSecret = "another-secret-hmac-key-material-99999";
    const rawPii = "SYNTH_RAW_PII_SENTINEL_123456789";

    assert.throws(
      () =>
        computeRowFingerprint({ id: 1 }, { includeColumns: ["id"], hmacSecret: "too-short-15chr" }),
      (err) => {
        assert.ok(err instanceof EmitterConfigError);
        assert.equal(err.message.includes("too-short-15chr"), false);
        return true;
      },
    );
    assert.throws(
      () => computeRowFingerprint({ id: 1 }, { includeColumns: ["id"], hmacSecret: "" }),
      EmitterConfigError,
    );
    assert.throws(
      () =>
        computeRowFingerprint({ id: 1 }, { includeColumns: ["id"], hmacSecret: " ".repeat(24) }),
      EmitterConfigError,
    );
    assert.throws(
      () =>
        computeRowFingerprint(
          { id: 1 },
          { includeColumns: ["id"], hmacSecret: "   short   " + " ".repeat(10) },
        ),
      EmitterConfigError,
    );

    const row = { id: 1, status: rawPii };
    const unkeyed = computeRowFingerprint(row, { includeColumns: ["id", "status"] });
    const keyed1 = computeRowFingerprint(row, {
      includeColumns: ["id", "status"],
      hmacSecret: rawSecret,
    });
    const keyed2 = computeRowFingerprint(row, {
      includeColumns: ["id", "status"],
      hmacSecret: otherSecret,
    });

    assert.equal(unkeyed.algorithm, "sha256");
    assert.equal(keyed1.algorithm, "hmac-sha256");
    assert.equal(keyed2.algorithm, "hmac-sha256");
    assert.match(keyed1.rowFingerprint, ROW_FINGERPRINT_PATTERN);
    assert.notEqual(keyed1.rowFingerprint, unkeyed.rowFingerprint);
    assert.notEqual(keyed1.rowFingerprint, keyed2.rowFingerprint);

    const expectedHmac = createHmac("sha256", rawSecret)
      .update(JSON.stringify({ id: 1, status: rawPii }), "utf8")
      .digest("hex");
    assert.equal(keyed1.rowFingerprint, `sha256:${expectedHmac}`);

    // Result must be frozen and contain zero raw PII or secret values
    assert.equal(Object.isFrozen(keyed1), true);
    const serialized = JSON.stringify(keyed1);
    assert.equal(serialized.includes(rawPii), false);
    assert.equal(serialized.includes(rawSecret), false);
  });

  it("enforces maxBytes and maxDepth bounds", () => {
    assert.throws(
      () => computeRowFingerprint({ s: "x".repeat(100) }, { includeColumns: ["s"], maxBytes: 32 }),
      EmitterConfigError,
    );
    assert.throws(
      () =>
        computeRowFingerprint(
          { nested: { a: { b: { c: 1 } } } },
          { includeColumns: ["nested"], maxDepth: 2 },
        ),
      EmitterConfigError,
    );
  });
});
