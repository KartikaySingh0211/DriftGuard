import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  DiffConfigError,
  MAX_VOLATILE_PATH_LENGTH,
  MAX_VOLATILE_PATH_PATTERNS,
  MAX_VOLATILE_SEGMENT_LENGTH,
  PROTECTED_DIFF_KEYS,
  compileVolatilePaths,
  compareResponses,
  isProtectedDiffKey,
  matchesVolatilePath,
  parseVolatilePath,
} from "../dist/index.js";

describe("volatile path parser, bounds & anti-suppression guard", () => {
  it("parses valid syntax and produces canonical paths", () => {
    const cases = [
      {
        raw: "createdAt",
        canonical: "$.createdAt",
        segments: [{ kind: "property", name: "createdAt" }],
      },
      {
        raw: "meta.timestamp",
        canonical: "$.meta.timestamp",
        segments: [
          { kind: "property", name: "meta" },
          { kind: "property", name: "timestamp" },
        ],
      },
      {
        raw: "items.*.updatedAt",
        canonical: "$.items.*.updatedAt",
        segments: [
          { kind: "property", name: "items" },
          { kind: "wildcard" },
          { kind: "property", name: "updatedAt" },
        ],
      },
      {
        raw: "items[*].id",
        canonical: "$.items[*].id",
        segments: [
          { kind: "property", name: "items" },
          { kind: "array_wildcard" },
          { kind: "property", name: "id" },
        ],
      },
      {
        raw: "$.data.requestId",
        canonical: "$.data.requestId",
        segments: [
          { kind: "property", name: "data" },
          { kind: "property", name: "requestId" },
        ],
      },
      {
        raw: "$[*].id",
        canonical: "$[*].id",
        segments: [{ kind: "array_wildcard" }, { kind: "property", name: "id" }],
      },
      {
        raw: "trace-id_v2",
        canonical: "$.trace-id_v2",
        segments: [{ kind: "property", name: "trace-id_v2" }],
      },
    ];

    for (const tc of cases) {
      const parsed = parseVolatilePath(tc.raw);
      assert.equal(parsed.raw, tc.raw);
      assert.equal(parsed.canonical, tc.canonical);
      assert.deepEqual(parsed.segments, tc.segments);
    }
  });

  it("accepts canonical numeric array indices ($[0].id, items[199].updatedAt), matches exact index only, and rejects invalid/out-of-range indices", () => {
    const rootIdx = parseVolatilePath("$[0].id");
    assert.equal(rootIdx.canonical, "$[0].id");
    assert.deepEqual(rootIdx.segments, [
      { kind: "index", index: 0 },
      { kind: "property", name: "id" },
    ]);
    assert.equal(matchesVolatilePath(rootIdx, [0, "id"]), true);
    assert.equal(matchesVolatilePath(rootIdx, [1, "id"]), false);
    assert.equal(matchesVolatilePath(rootIdx, ["0", "id"]), false);

    const upperBound = parseVolatilePath("items[199].updatedAt");
    assert.equal(upperBound.canonical, "$.items[199].updatedAt");
    assert.equal(matchesVolatilePath(upperBound, ["items", 199, "updatedAt"]), true);
    assert.equal(matchesVolatilePath(upperBound, ["items", 198, "updatedAt"]), false);

    const invalidIndices = [
      "$[01].id",
      "items[-1].id",
      "items[200].id",
      "items[0:2].id",
      "items[abc].id",
    ];
    for (const raw of invalidIndices) {
      assert.throws(
        () => parseVolatilePath(raw),
        (err) => {
          assert.ok(err instanceof DiffConfigError, `Expected DiffConfigError for ${raw}`);
          assert.equal(err.code, "INVALID_VOLATILE_PATH", `Unexpected code ${err.code} for ${raw}`);
          return true;
        },
        `Expected INVALID_VOLATILE_PATH for ${raw}`,
      );
    }

    // Parse-time anti-suppression rejects $[0].* (no explicit property segment).
    assert.throws(
      () => parseVolatilePath("$[0].*"),
      (err) => err instanceof DiffConfigError && err.code === "SUPPRESSED_PROTECTED_PATH",
    );

    // Runtime anti-suppression guard still refuses to strip protected keys total / error
    // for both a compiled items[0].* pattern and a direct $[0].* segment shape.
    const itemsIdxWildcard = parseVolatilePath("items[0].*");
    assert.equal(matchesVolatilePath(itemsIdxWildcard, ["items", 0, "updatedAt"]), true);
    assert.equal(matchesVolatilePath(itemsIdxWildcard, ["items", 0, "total"]), false);
    assert.equal(matchesVolatilePath(itemsIdxWildcard, ["items", 0, "error"]), false);
    assert.equal(matchesVolatilePath(itemsIdxWildcard, ["items", 1, "updatedAt"]), false);

    const rootWildcardShape = {
      raw: "$[0].*",
      canonical: "$[0].*",
      segments: [{ kind: "index", index: 0 }, { kind: "wildcard" }],
    };
    assert.equal(matchesVolatilePath(rootWildcardShape, [0, "updatedAt"]), true);
    assert.equal(matchesVolatilePath(rootWildcardShape, [0, "total"]), false);
    assert.equal(matchesVolatilePath(rootWildcardShape, [0, "error"]), false);
    assert.equal(matchesVolatilePath(rootWildcardShape, [1, "updatedAt"]), false);
  });

  it("rejects malformed syntax", () => {
    const malformed = [
      "",
      "   ",
      " createdAt",
      "createdAt ",
      "items..id",
      ".createdAt",
      "createdAt.",
      "$.",
      "items[",
      "items[]",
      "items[abc]",
      "items[?(@.x==1)]",
      "items[0:2]",
      "items[*",
      "items[*]]",
      "items[*]foo",
      "items.*foo",
      "items.foo bar",
      "items/foo",
      "items\nfoo",
      "items\x00foo",
      "items\x1bfoo",
      "items\x7ffoo",
      "$foo",
      "$..id",
      "$[0",
      "$.[0].id",
      "items.[*].id",
      "items.*. ",
    ];

    for (const raw of malformed) {
      assert.throws(
        () => parseVolatilePath(raw),
        (err) => {
          assert.ok(
            err instanceof DiffConfigError,
            `Expected DiffConfigError for ${JSON.stringify(raw)}`,
          );
          assert.equal(
            err.code,
            "INVALID_VOLATILE_PATH",
            `Unexpected code ${err.code} for ${JSON.stringify(raw)}`,
          );
          return true;
        },
        `Expected rejection for malformed pattern: ${JSON.stringify(raw)}`,
      );
    }
  });

  it("rejects non-string volatile path inputs", () => {
    assert.throws(
      () => parseVolatilePath(/** @type {any} */ (123)),
      (err) => err instanceof DiffConfigError && err.code === "INVALID_VOLATILE_PATH",
    );
    assert.throws(
      () => compileVolatilePaths(/** @type {any} */ ("createdAt")),
      (err) => err instanceof DiffConfigError && err.code === "INVALID_VOLATILE_PATH",
    );
    assert.throws(
      () => compileVolatilePaths([/** @type {any} */ (null)]),
      (err) => err instanceof DiffConfigError && err.code === "INVALID_VOLATILE_PATH",
    );
  });

  it("rejects prototype-pollution segments", () => {
    const polluted = [
      "__proto__",
      "__proto__.polluted",
      "meta.__proto__.x",
      "constructor",
      "constructor.prototype.x",
      "items[*].constructor",
      "prototype",
      "$.data.prototype",
    ];

    for (const raw of polluted) {
      assert.throws(
        () => parseVolatilePath(raw),
        (err) => {
          assert.ok(err instanceof DiffConfigError);
          assert.equal(
            err.code,
            "PROTOTYPE_POLLUTION",
            `Expected PROTOTYPE_POLLUTION for ${raw}, got ${err.code}`,
          );
          return true;
        },
      );
    }
  });

  it("enforces pattern count, pattern length, segment depth, and segment length bounds", () => {
    // Exact max pattern count passes; max + 1 fails.
    const maxPatterns = Array.from(
      { length: MAX_VOLATILE_PATH_PATTERNS },
      (_, i) => `meta.field_${i}`,
    );
    assert.equal(compileVolatilePaths(maxPatterns).length, MAX_VOLATILE_PATH_PATTERNS);

    const tooManyPatterns = [...maxPatterns, "meta.overflow"];
    assert.throws(
      () => compileVolatilePaths(tooManyPatterns),
      (err) => err instanceof DiffConfigError && err.code === "INVALID_VOLATILE_PATH",
    );

    // Exact max pattern length (256) passes; 257 fails.
    // Construct 3 segments of lengths 100 + 1 + 100 + 1 + 54 = 256.
    const exactMaxLen = `${"a".repeat(100)}.${"b".repeat(100)}.${"c".repeat(54)}`;
    assert.equal(exactMaxLen.length, MAX_VOLATILE_PATH_LENGTH);
    assert.equal(parseVolatilePath(exactMaxLen).raw.length, MAX_VOLATILE_PATH_LENGTH);

    const overMaxLen = `${exactMaxLen}d`;
    assert.equal(overMaxLen.length, MAX_VOLATILE_PATH_LENGTH + 1);
    assert.throws(
      () => parseVolatilePath(overMaxLen),
      (err) => err instanceof DiffConfigError && err.code === "INVALID_VOLATILE_PATH",
    );

    // Exact max segment depth (16) passes; 17 fails.
    const maxDepthPath = Array.from({ length: 16 }, (_, i) => `s${i}`).join(".");
    assert.equal(parseVolatilePath(maxDepthPath).segments.length, 16);

    const overDepthPath = Array.from({ length: 17 }, (_, i) => `s${i}`).join(".");
    assert.throws(
      () => parseVolatilePath(overDepthPath),
      (err) => err instanceof DiffConfigError && err.code === "INVALID_VOLATILE_PATH",
    );

    // Exact max segment length (128) passes; 129 fails.
    const exactMaxSeg = "k".repeat(MAX_VOLATILE_SEGMENT_LENGTH);
    assert.equal(parseVolatilePath(exactMaxSeg).raw.length, MAX_VOLATILE_SEGMENT_LENGTH);

    const overMaxSeg = "k".repeat(MAX_VOLATILE_SEGMENT_LENGTH + 1);
    assert.throws(
      () => parseVolatilePath(overMaxSeg),
      (err) => err instanceof DiffConfigError && err.code === "INVALID_VOLATILE_PATH",
    );
  });

  it("rejects root and all-wildcard anti-suppression patterns", () => {
    const forbidden = ["$", "*", "[*]", "$.*", "$[*]", "*.*", "$.*.*", "$[*][*]", "*[*]"];

    for (const raw of forbidden) {
      assert.throws(
        () => parseVolatilePath(raw),
        (err) => {
          assert.ok(err instanceof DiffConfigError, `Expected DiffConfigError for ${raw}`);
          assert.equal(
            err.code,
            "SUPPRESSED_PROTECTED_PATH",
            `Expected SUPPRESSED_PROTECTED_PATH for ${raw}, got ${err.code}: ${err.message}`,
          );
          return true;
        },
        `Expected anti-suppression rejection for ${raw}`,
      );
    }
  });

  it("rejects explicit protected keys and case/delimiter-normalized variants", () => {
    const requiredProtected = [
      "status",
      "status_code",
      "STATUS-CODE",
      "statusCode",
      "http_status",
      "error",
      "errors",
      "error_code",
      "total",
      "TOTAL",
      "amount",
      "balance",
      "currency",
      "driftDetected",
      "drift_detected",
      "parity_status",
      "rowFingerprint",
      "row_fingerprint",
      "redactionApplied",
      "redaction_applied",
      ...PROTECTED_DIFF_KEYS,
    ];

    for (const key of requiredProtected) {
      assert.equal(isProtectedDiffKey(key), true, `Expected '${key}' to be protected`);
      assert.throws(
        () => parseVolatilePath(`$.order.${key}`),
        (err) => {
          assert.ok(err instanceof DiffConfigError);
          assert.equal(
            err.code,
            "SUPPRESSED_PROTECTED_PATH",
            `Expected SUPPRESSED_PROTECTED_PATH for ${key}`,
          );
          return true;
        },
      );
    }

    assert.equal(isProtectedDiffKey(""), false);
    assert.equal(isProtectedDiffKey("updatedAt"), false);
    assert.equal(isProtectedDiffKey("requestId"), false);
    assert.equal(isProtectedDiffKey("orderId"), false);
  });

  it("strips $.order.updatedAt via runtime wildcard $.order.* while refusing to strip $.order.total or $.order.error", () => {
    const pattern = parseVolatilePath("$.order.*");
    assert.equal(matchesVolatilePath(pattern, ["order", "updatedAt"]), true);
    assert.equal(matchesVolatilePath(pattern, ["order", "total"]), false);
    assert.equal(matchesVolatilePath(pattern, ["order", "error"]), false);
    assert.equal(matchesVolatilePath(pattern, ["order", "STATUS-CODE"]), false);
    assert.equal(matchesVolatilePath(pattern, ["order", "balance"]), false);
    assert.equal(matchesVolatilePath(pattern, ["order", "updatedAt", "nested"]), false);

    // End-to-end verification inside compareResponses
    const matchWhenOnlyVolatileDiffers = compareResponses({
      baseline: {
        status: 200,
        body: {
          order: { updatedAt: "2026-01-01T00:00:00Z", total: 100, error: null },
        },
      },
      candidate: {
        status: 200,
        body: {
          order: { updatedAt: "2026-01-02T00:00:00Z", total: 100, error: null },
        },
      },
      config: { volatilePaths: ["$.order.*"] },
    });
    assert.equal(matchWhenOnlyVolatileDiffers.parityStatus, "match");
    assert.equal(matchWhenOnlyVolatileDiffers.driftDetected, false);
    assert.deepEqual(matchWhenOnlyVolatileDiffers.diffSummary.strippedPaths, ["$.order.updatedAt"]);

    const mismatchWhenTotalDiffers = compareResponses({
      baseline: {
        status: 200,
        body: {
          order: { updatedAt: "2026-01-01T00:00:00Z", total: 100, error: null },
        },
      },
      candidate: {
        status: 200,
        body: {
          order: { updatedAt: "2026-01-02T00:00:00Z", total: 99, error: null },
        },
      },
      config: { volatilePaths: ["$.order.*"] },
    });
    assert.equal(mismatchWhenTotalDiffers.parityStatus, "mismatch");
    assert.equal(mismatchWhenTotalDiffers.driftDetected, true);
    assert.deepEqual(mismatchWhenTotalDiffers.diffSummary.strippedPaths, ["$.order.updatedAt"]);
    assert.deepEqual(
      mismatchWhenTotalDiffers.diffSummary.entries.map((e) => ({ path: e.path, kind: e.kind })),
      [{ path: "$.order.total", kind: "value_mismatch" }],
    );

    const mismatchWhenErrorDiffers = compareResponses({
      baseline: {
        status: 200,
        body: {
          order: { updatedAt: "2026-01-01T00:00:00Z", total: 100, error: null },
        },
      },
      candidate: {
        status: 200,
        body: {
          order: { updatedAt: "2026-01-02T00:00:00Z", total: 100, error: "charge_failed" },
        },
      },
      config: { volatilePaths: ["$.order.*"] },
    });
    assert.equal(mismatchWhenErrorDiffers.parityStatus, "mismatch");
    assert.equal(mismatchWhenErrorDiffers.driftDetected, true);
    assert.deepEqual(
      mismatchWhenErrorDiffers.diffSummary.entries.map((e) => ({ path: e.path, kind: e.kind })),
      [{ path: "$.order.error", kind: "type_mismatch" }],
    );
  });
});
