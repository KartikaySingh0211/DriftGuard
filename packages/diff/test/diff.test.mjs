import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { estimatePgJsonbByteLength, validateIngestionBatch } from "@driftguard/contracts";
import { DiffConfigError, compareResponses, diffJsonValues } from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");
const VALID_BATCH_PATH = path.join(REPO_ROOT, "fixtures/ingestion/valid-batch.json");

/**
 * Deterministic xorshift32 PRNG (zero Math.random()).
 */
function createSeededRng(seed) {
  let state = seed >>> 0;
  return () => {
    state ^= (state << 13) >>> 0;
    state ^= state >>> 17;
    state ^= (state << 5) >>> 0;
    return (state >>> 0) / 0x100000000;
  };
}

function shuffleWithRng(items, rng) {
  const copy = items.slice();
  for (let i = copy.length - 1; i > 0; i -= 1) {
    const j = Math.floor(rng() * (i + 1));
    const tmp = copy[i];
    copy[i] = copy[j];
    copy[j] = tmp;
  }
  return copy;
}

function generateFiniteJsonValue(rng, depth = 0) {
  if (depth >= 3) {
    const leafKind = Math.floor(rng() * 5);
    if (leafKind === 0) return null;
    if (leafKind === 1) return rng() < 0.5;
    if (leafKind === 2) return Math.floor((rng() - 0.5) * 2000) / 4;
    if (leafKind === 3) return `str_${Math.floor(rng() * 1000)}`;
    return "";
  }
  const kind = Math.floor(rng() * 6);
  if (kind <= 2) {
    return generateFiniteJsonValue(rng, 3);
  }
  if (kind === 3) {
    const len = Math.floor(rng() * 4);
    const arr = [];
    for (let i = 0; i < len; i += 1) {
      arr.push(generateFiniteJsonValue(rng, depth + 1));
    }
    return arr;
  }
  const keyPool = ["alpha", "Beta", "gamma_1", "z-key", "0_num", "nested", "flag"];
  const picked = shuffleWithRng(keyPool, rng).slice(0, Math.floor(rng() * 5));
  const obj = {};
  for (const key of picked) {
    obj[key] = generateFiniteJsonValue(rng, depth + 1);
  }
  return obj;
}

function permuteKeysDeep(value, rng) {
  if (Array.isArray(value)) {
    return value.map((item) => permuteKeysDeep(item, rng));
  }
  if (value !== null && typeof value === "object") {
    const keys = shuffleWithRng(Object.keys(value), rng);
    const out = {};
    for (const key of keys) {
      out[key] = permuteKeysDeep(value[key], rng);
    }
    return out;
  }
  return value;
}

function makeNonEnumerablePolluted(key, value = "evil") {
  const obj = { ok: true };
  Object.defineProperty(obj, key, {
    value,
    enumerable: false,
    configurable: true,
    writable: true,
  });
  return obj;
}

describe("deterministic semantic comparisons", () => {
  it("matches exact equal responses and reordered keys sorted by UTF-16 code unit order", () => {
    const exact = compareResponses({
      baseline: {
        status: 200,
        body: { id: "ord_1", active: true, total: 42.5, tags: ["a", "b"] },
      },
      candidate: {
        status: 200,
        body: { id: "ord_1", active: true, total: 42.5, tags: ["a", "b"] },
      },
    });
    assert.equal(exact.parityStatus, "match");
    assert.equal(exact.driftDetected, false);
    assert.equal(exact.diffSummary.statusMatch, true);
    assert.equal(exact.diffSummary.totalDiffCount, 0);
    assert.deepEqual(exact.diffSummary.entries, []);

    const reordered = compareResponses({
      baseline: {
        status: 200,
        body: { z: 1, B: 2, a: 3, 0: 4 },
      },
      candidate: {
        status: 200,
        body: { a: 3, 0: 4, z: 1, B: 2 },
      },
    });
    assert.equal(reordered.parityStatus, "match");
    assert.equal(reordered.driftDetected, false);

    // Confirm deterministic UTF-16 code unit ordering: "0" (48) < "B" (66) < "a" (97) < "z" (122)
    const diffOrder = compareResponses({
      baseline: {
        status: 200,
        body: { z: 1, B: 2, a: 3, 0: 4 },
      },
      candidate: {
        status: 200,
        body: { a: 30, 0: 40, z: 10, B: 20 },
      },
    });
    assert.equal(diffOrder.parityStatus, "mismatch");
    assert.deepEqual(
      diffOrder.diffSummary.entries.map((e) => e.path),
      ["$.0", "$.B", "$.a", "$.z"],
    );
  });

  it("distinguishes null vs missing key vs empty string vs false vs 0, and supports treatMissingAsNull", () => {
    const nullVsMissing = compareResponses({
      baseline: { status: 200, body: { field: null } },
      candidate: { status: 200, body: {} },
    });
    assert.equal(nullVsMissing.parityStatus, "mismatch");
    assert.equal(nullVsMissing.driftDetected, true);
    assert.equal(nullVsMissing.diffSummary.entries[0].kind, "extra_key");

    const missingVsNull = compareResponses({
      baseline: { status: 200, body: {} },
      candidate: { status: 200, body: { field: null } },
    });
    assert.equal(missingVsNull.parityStatus, "mismatch");
    assert.equal(missingVsNull.diffSummary.entries[0].kind, "missing_key");

    const treatedEqual = compareResponses({
      baseline: { status: 200, body: { field: null } },
      candidate: { status: 200, body: {} },
      config: { treatMissingAsNull: true },
    });
    assert.equal(treatedEqual.parityStatus, "match");
    assert.equal(treatedEqual.driftDetected, false);

    const treatedEqualReverse = compareResponses({
      baseline: { status: 200, body: {} },
      candidate: { status: 200, body: { field: null } },
      config: { treatMissingAsNull: true },
    });
    assert.equal(treatedEqualReverse.parityStatus, "match");
    assert.equal(treatedEqualReverse.driftDetected, false);

    for (const rhs of ["", false, 0]) {
      const res = compareResponses({
        baseline: { status: 200, body: { field: null } },
        candidate: { status: 200, body: { field: rhs } },
      });
      assert.equal(res.parityStatus, "mismatch");
      assert.equal(res.driftDetected, true);
      assert.equal(res.diffSummary.entries[0].kind, "type_mismatch");

      const resWithOpt = compareResponses({
        baseline: { status: 200, body: { field: null } },
        candidate: { status: 200, body: { field: rhs } },
        config: { treatMissingAsNull: true },
      });
      assert.equal(resWithOpt.parityStatus, "mismatch");
      assert.equal(resWithOpt.diffSummary.entries[0].kind, "type_mismatch");
    }
  });

  it("reports type mismatches, status_mismatch with identical body, missing sides, and dbMutations drift", () => {
    const strVsNum = diffJsonValues("1", 1);
    assert.equal(strVsNum.equal, false);
    assert.equal(strVsNum.diffSummary.entries[0].kind, "type_mismatch");

    const arrVsObj = diffJsonValues([], {});
    assert.equal(arrVsObj.equal, false);
    assert.equal(arrVsObj.diffSummary.entries[0].kind, "type_mismatch");

    const statusMismatch = compareResponses({
      baseline: { status: 200, body: { ok: true } },
      candidate: { status: 500, body: { ok: true } },
    });
    assert.equal(statusMismatch.parityStatus, "mismatch");
    assert.equal(statusMismatch.driftDetected, true);
    assert.equal(statusMismatch.diffSummary.statusMatch, false);
    assert.deepEqual(
      statusMismatch.diffSummary.entries.map((e) => e.kind),
      ["status_mismatch"],
    );

    const baselineOnly = compareResponses({
      baseline: { status: 200, body: { ok: true } },
    });
    assert.equal(baselineOnly.parityStatus, "baseline_only");
    assert.equal(baselineOnly.driftDetected, true);
    assert.equal(baselineOnly.diffSummary.entries[0].kind, "missing_candidate");

    const candidateOnly = compareResponses({
      candidate: { status: 200, body: { ok: true } },
    });
    assert.equal(candidateOnly.parityStatus, "candidate_only");
    assert.equal(candidateOnly.driftDetected, true);
    assert.equal(candidateOnly.diffSummary.entries[0].kind, "missing_baseline");

    const bothMissing = compareResponses({});
    assert.equal(bothMissing.parityStatus, "error");
    assert.equal(bothMissing.driftDetected, true);
    assert.equal(bothMissing.diffSummary.entries[0].kind, "missing_both");

    const dbDrift = compareResponses({
      baseline: { status: 200, body: { ok: true } },
      candidate: { status: 200, body: { ok: true } },
      dbMutations: [
        {
          runtimeSide: "candidate",
          tableName: "public.ledger",
          operation: "INSERT",
          driftAgainstBaseline: true,
        },
      ],
    });
    assert.equal(dbDrift.parityStatus, "match");
    assert.equal(dbDrift.driftDetected, true);
    assert.equal(dbDrift.diffSummary.dbDriftDetected, true);
    assert.equal(dbDrift.diffSummary.entries[0].kind, "db_drift");

    const noDbDrift = compareResponses({
      baseline: { status: 200, body: { ok: true } },
      candidate: { status: 200, body: { ok: true } },
      dbMutations: [
        {
          runtimeSide: "candidate",
          tableName: "public.ledger",
          operation: "INSERT",
          driftAgainstBaseline: false,
        },
      ],
    });
    assert.equal(noDbDrift.parityStatus, "match");
    assert.equal(noDbDrift.driftDetected, false);
    assert.equal(noDbDrift.diffSummary.dbDriftDetected, false);
  });
});

describe("numeric semantics & floating-point edge cases", () => {
  it("handles epsilon, relativeEpsilon, IEEE-754 artifacts, extreme magnitudes, and -0", () => {
    assert.equal(diffJsonValues(0.1 + 0.2, 0.3).equal, false);
    assert.equal(diffJsonValues(0.1 + 0.2, 0.3, { epsilon: 1e-12 }).equal, true);

    assert.equal(diffJsonValues(199.99, 200.0, { epsilon: 0.02 }).equal, true);
    assert.equal(diffJsonValues(199.99, 200.0, { epsilon: 0.001 }).equal, false);

    // relativeEpsilon
    assert.equal(diffJsonValues(1000, 1005, { relativeEpsilon: 0.01 }).equal, true);
    assert.equal(diffJsonValues(1000, 1020, { relativeEpsilon: 0.01 }).equal, false);

    // Overflow safety: Number.MAX_VALUE vs -Number.MAX_VALUE
    const maxVsNegMax = diffJsonValues(Number.MAX_VALUE, -Number.MAX_VALUE, {
      epsilon: 1,
      relativeEpsilon: 0.1,
    });
    assert.equal(maxVsNegMax.equal, false);
    assert.equal(maxVsNegMax.errorCode, undefined);

    const maxVsNegMaxRel2 = diffJsonValues(Number.MAX_VALUE, -Number.MAX_VALUE, {
      relativeEpsilon: 2,
    });
    assert.equal(maxVsNegMaxRel2.equal, true);

    const maxVsNegMaxRel1_99 = diffJsonValues(Number.MAX_VALUE, -Number.MAX_VALUE, {
      relativeEpsilon: 1.99,
    });
    assert.equal(maxVsNegMaxRel1_99.equal, false);

    // Subnormal 0 vs Number.MIN_VALUE (5e-324).
    // Note: JS literal `1e-324` underflows to `0` in IEEE-754 binary64.
    assert.equal(diffJsonValues(0, Number.MIN_VALUE).equal, false);
    assert.equal(diffJsonValues(0, Number.MIN_VALUE, { epsilon: 1e-323 }).equal, true);

    // -0 vs 0
    assert.equal(diffJsonValues(-0, 0).equal, true);
    assert.equal(diffJsonValues(0, -0).equal, true);
  });

  it("handles NaN and Infinity strictly with default mismatch and opt-in match for NaN", () => {
    const nanDefault = diffJsonValues(NaN, NaN);
    assert.equal(nanDefault.equal, false);
    assert.equal(nanDefault.diffSummary.entries[0].kind, "value_mismatch");
    assert.equal(nanDefault.diffSummary.entries[0].baseline, "[NON_FINITE:NaN]");
    assert.equal(nanDefault.diffSummary.entries[0].candidate, "[NON_FINITE:NaN]");

    const nanMatch = diffJsonValues(NaN, NaN, { nanPolicy: "match" });
    assert.equal(nanMatch.equal, true);

    const nanVsNull = diffJsonValues(NaN, null, { nanPolicy: "match" });
    assert.equal(nanVsNull.equal, false);
    assert.equal(nanVsNull.diffSummary.entries[0].kind, "type_mismatch");

    const infNegInf = diffJsonValues(Infinity, -Infinity);
    assert.equal(infNegInf.equal, false);
    assert.equal(infNegInf.diffSummary.entries[0].baseline, "[NON_FINITE:Infinity]");
    assert.equal(infNegInf.diffSummary.entries[0].candidate, "[NON_FINITE:-Infinity]");

    const infInf = diffJsonValues(Infinity, Infinity);
    assert.equal(infInf.equal, true);

    const negInfNegInf = diffJsonValues(-Infinity, -Infinity);
    assert.equal(negInfNegInf.equal, true);

    const infVsNull = diffJsonValues(Infinity, null);
    assert.equal(infVsNull.equal, false);
    assert.equal(infVsNull.diffSummary.entries[0].kind, "type_mismatch");
  });
});

describe("unordered array comparison & Kuhn bipartite matching", () => {
  it("enforces multiset multiplicity so [1,1,2] vs [1,2,2] mismatches", () => {
    const res = diffJsonValues([1, 1, 2], [1, 2, 2], { ignoreArrayOrder: true });
    assert.equal(res.equal, false);
    assert.equal(res.diffSummary.totalDiffCount, 2);
    assert.deepEqual(
      res.diffSummary.entries.map((e) => ({
        kind: e.kind,
        baseline: e.baseline,
        candidate: e.candidate,
      })),
      [
        { kind: "array_element_mismatch", baseline: 1, candidate: undefined },
        { kind: "array_element_mismatch", baseline: undefined, candidate: 2 },
      ],
    );
  });

  it("finds a valid non-transitive epsilon bijection via Kuhn matching where greedy fails", () => {
    // With epsilon = 1.0:
    //   baseline[0] = 0.5 matches candidate[0] = 1.0 AND candidate[1] = 0.0
    //   baseline[1] = 1.9 matches ONLY candidate[0] = 1.0 (|1.9 - 1.0| = 0.9 <= 1.0; |1.9 - 0.0| = 1.9 > 1.0)
    // Direct-index fast pass locks baseline[0]=0.5 <-> candidate[0]=1.0,
    // leaving baseline[1]=1.9 stranded unless Kuhn augments:
    //   baseline[1]=1.9 -> candidate[0]=1.0 -> baseline[0]=0.5 -> candidate[1]=0.0.
    const res = diffJsonValues([0.5, 1.9], [1.0, 0.0], {
      ignoreArrayOrder: true,
      epsilon: 1.0,
    });
    assert.equal(res.equal, true);
    assert.equal(res.diffSummary.totalDiffCount, 0);

    // Control: tighten epsilon to 0.8 so no bijection exists.
    const tight = diffJsonValues([0.5, 1.9], [1.0, 0.0], {
      ignoreArrayOrder: true,
      epsilon: 0.8,
    });
    assert.equal(tight.equal, false);
  });

  it("fails closed to error + driftDetected=true on maxUnorderedArrayLength overflow", () => {
    const oversized = Array.from({ length: 101 }, (_, i) => i);
    const res = compareResponses({
      baseline: { status: 200, body: { items: oversized } },
      candidate: { status: 200, body: { items: oversized.slice().reverse() } },
      config: { ignoreArrayOrder: true },
    });
    assert.equal(res.parityStatus, "error");
    assert.equal(res.driftDetected, true);
    assert.equal(res.diffSummary.errorCode, "LIMIT_EXCEEDED");
    assert.equal(res.diffSummary.entries[0].kind, "limit_exceeded");

    // Also test custom lower maxUnorderedArrayLength
    const customLimit = compareResponses({
      baseline: { status: 200, body: { items: [1, 2, 3, 4] } },
      candidate: { status: 200, body: { items: [4, 3, 2, 1] } },
      config: { ignoreArrayOrder: true, maxUnorderedArrayLength: 3 },
    });
    assert.equal(customLimit.parityStatus, "error");
    assert.equal(customLimit.driftDetected, true);
    assert.equal(customLimit.diffSummary.errorCode, "LIMIT_EXCEEDED");
  });

  it("fails closed on hidden prototype-pollution key and circular reference inside unordered array", () => {
    const pollutedItem = makeNonEnumerablePolluted("constructor");
    const protoRes = compareResponses({
      baseline: { status: 200, body: { items: [{ ok: true }, pollutedItem] } },
      candidate: { status: 200, body: { items: [{ ok: true }, { ok: true }] } },
      config: { ignoreArrayOrder: true },
    });
    assert.equal(protoRes.parityStatus, "error");
    assert.equal(protoRes.driftDetected, true);
    assert.equal(protoRes.diffSummary.errorCode, "PROTOTYPE_POLLUTION");

    const cyclicItem = { name: "loop" };
    cyclicItem.self = cyclicItem;
    const cycleRes = compareResponses({
      baseline: { status: 200, body: { items: [{ name: "a" }, cyclicItem] } },
      candidate: { status: 200, body: { items: [{ name: "a" }, { name: "b" }] } },
      config: { ignoreArrayOrder: true },
    });
    assert.equal(cycleRes.parityStatus, "error");
    assert.equal(cycleRes.driftDetected, true);
    assert.equal(cycleRes.diffSummary.errorCode, "CYCLE_DETECTED");
  });
});

describe("property-style deterministic invariants (seeded PRNG)", () => {
  it("satisfies reflexivity, key-permutation invariance, and symmetry across 200 generated cases", () => {
    const rng = createSeededRng(0x5f3759df);

    for (let i = 0; i < 200; i += 1) {
      const a = generateFiniteJsonValue(rng);
      const b = generateFiniteJsonValue(rng);
      const aPermuted = permuteKeysDeep(a, rng);

      // Reflexivity: x vs x matches for all finite JSON values.
      const refl = compareResponses({
        baseline: { status: 200, body: a },
        candidate: { status: 200, body: structuredClone(a) },
      });
      assert.equal(refl.parityStatus, "match", `Reflexivity failed at iteration ${i}`);
      assert.equal(refl.driftDetected, false);

      // Key-permutation invariance.
      const perm = compareResponses({
        baseline: { status: 200, body: a },
        candidate: { status: 200, body: aPermuted },
      });
      assert.equal(perm.parityStatus, "match", `Key permutation failed at iteration ${i}`);
      assert.equal(perm.driftDetected, false);

      // Symmetry of parityStatus (match / mismatch).
      const ab = compareResponses({
        baseline: { status: 200, body: a },
        candidate: { status: 200, body: b },
      });
      const ba = compareResponses({
        baseline: { status: 200, body: b },
        candidate: { status: 200, body: a },
      });
      assert.equal(ab.parityStatus, ba.parityStatus, `Symmetry failed at iteration ${i}`);
      assert.equal(ab.driftDetected, ba.driftDetected);
    }
  });
});

describe("security, redaction, preview bounds & fail-closed guards", () => {
  it("redacts changed sensitive keys (non-regex values) and nested credentials with zero raw leak", () => {
    const secrets = {
      pwOld: "maple-river-9182-old",
      pwNew: "cedar-stone-7364-new",
      csOld: "client-opaque-alpha-111",
      csNew: "client-opaque-bravo-222",
      pinOld: "4821",
      pinNew: "9034",
      cvvOld: "712",
      cvvNew: "839",
      ssnOld: "notaregexssnalpha",
      ssnNew: "notaregexssnbravo",
      credUserOld: "ops-user-alpha",
      credUserNew: "ops-user-bravo",
      credPassOld: "opaque-cred-pw-one",
      credPassNew: "opaque-cred-pw-two",
    };

    const res = compareResponses({
      baseline: {
        status: 200,
        body: {
          password: secrets.pwOld,
          clientSecret: secrets.csOld,
          pin: secrets.pinOld,
          cvv: secrets.cvvOld,
          ssn: secrets.ssnOld,
          credentials: { username: secrets.credUserOld, pass: secrets.credPassOld },
        },
      },
      candidate: {
        status: 200,
        body: {
          password: secrets.pwNew,
          clientSecret: secrets.csNew,
          pin: secrets.pinNew,
          cvv: secrets.cvvNew,
          ssn: secrets.ssnNew,
          credentials: { username: secrets.credUserNew, pass: secrets.credPassNew },
        },
      },
    });

    assert.equal(res.parityStatus, "mismatch");
    assert.equal(res.driftDetected, true);
    assert.equal(res.diffSummary.totalDiffCount, 7);

    for (const entry of res.diffSummary.entries) {
      assert.equal(entry.baseline, "[REDACTED]");
      assert.equal(entry.candidate, "[REDACTED]");
      assert.equal(entry.message, "Sensitive field differs");
    }

    const serialized = JSON.stringify(res.diffSummary);
    for (const value of Object.values(secrets)) {
      assert.equal(serialized.includes(value), false, `Raw secret leaked: ${value}`);
    }
    // Confirm zero numeric delta leak for pin/cvv
    assert.equal(serialized.includes("4213"), false);
    assert.equal(serialized.includes("127"), false);
  });

  it("scrubs dynamic PII map keys and JWT/AWS/credentialed URL values inside non-sensitive fields", () => {
    const emailKey = "alice.leakcheck@example.invalid";
    const fakeJwt =
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SYNTHETICSIG123456";
    const fakeAws = "AKIAIOSFODNN7EXAMPLE";
    const fakeCredUrl = "https://dbuser:superSecretPass99@db.internal.invalid/orders";

    const res = compareResponses({
      baseline: {
        status: 200,
        body: {
          lookup: { [emailKey]: 1 },
          noteJwt: `tok=${fakeJwt}`,
          noteAws: `key=${fakeAws}`,
          noteUrl: fakeCredUrl,
        },
      },
      candidate: {
        status: 200,
        body: {
          lookup: { [emailKey]: 2 },
          noteJwt: "clean",
          noteAws: "clean",
          noteUrl: "https://db.internal.invalid/orders",
        },
      },
    });

    assert.equal(res.parityStatus, "mismatch");
    const serialized = JSON.stringify(res.diffSummary);
    for (const forbidden of [
      emailKey,
      fakeJwt,
      "SYNTHETICSIG123456",
      fakeAws,
      "dbuser:superSecretPass99",
      "superSecretPass99",
    ]) {
      assert.equal(
        serialized.includes(forbidden),
        false,
        `Leaked sensitive material: ${forbidden}`,
      );
    }
  });

  it("redacts long secrets BEFORE truncating to maxValuePreviewChars (zero prefix leak)", () => {
    const longToken = "Bearer SYNTHETICPREFIXDONOTLEAK9876543210ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const res = compareResponses({
      baseline: { status: 200, body: { info: longToken } },
      candidate: { status: 200, body: { info: "ok" } },
      config: { maxValuePreviewChars: 8 },
    });

    assert.equal(res.parityStatus, "mismatch");
    const preview = res.diffSummary.entries[0].baseline;
    assert.equal(typeof preview, "string");
    assert.ok(
      preview.length <= 8,
      `Expected preview length <= 8, got ${preview.length}: ${preview}`,
    );
    assert.equal(preview.includes("SYNTH"), false);
    assert.equal(preview.includes("Bearer"), false);
    assert.equal(preview.includes("DO"), false);
  });

  it("keeps diffSummary <= maxSummaryBytes (including tiny 256 & dense ':'/',') measured by estimatePgJsonbByteLength", () => {
    const denseBaseline = {};
    const denseCandidate = {};
    for (let i = 0; i < 80; i += 1) {
      denseBaseline[`k${i}`] = { a: i, b: i + 1, c: `v:${i},w` };
      denseCandidate[`k${i}`] = { a: i + 100, b: i + 200, c: `x:${i},y` };
    }

    const res = compareResponses({
      baseline: { status: 200, body: denseBaseline },
      candidate: { status: 200, body: denseCandidate },
      config: { maxSummaryBytes: 256, maxEntries: 100 },
    });

    assert.equal(res.parityStatus, "mismatch");
    assert.equal(res.driftDetected, true);
    assert.equal(res.diffSummary.truncated, true);
    const pgBytes = estimatePgJsonbByteLength(JSON.stringify(res.diffSummary));
    assert.ok(
      pgBytes <= 256,
      `Expected estimatePgJsonbByteLength <= 256, got ${pgBytes} for ${JSON.stringify(res.diffSummary)}`,
    );

    // Test dense ':'/',' string/map keys at default cap check too
    const medium = compareResponses({
      baseline: { status: 200, body: denseBaseline },
      candidate: { status: 200, body: denseCandidate },
      config: { maxSummaryBytes: 512, maxEntries: 100 },
    });
    const mediumPgBytes = estimatePgJsonbByteLength(JSON.stringify(medium.diffSummary));
    assert.ok(
      mediumPgBytes <= 512,
      `Expected estimatePgJsonbByteLength <= 512, got ${mediumPgBytes}`,
    );
  });

  it("produces diffSummary that passes validateIngestionBatch cleanly", async () => {
    const raw = await readFile(VALID_BATCH_PATH, "utf8");
    const batch = JSON.parse(raw);

    const diffResult = compareResponses({
      baseline: {
        status: batch.traces[0].baseline.status,
        body: batch.traces[0].baseline.body,
      },
      candidate: {
        status: batch.traces[0].candidate.status,
        body: batch.traces[0].candidate.body,
      },
      dbMutations: batch.traces[0].dbMutations.map((m) => ({
        driftAgainstBaseline: m.driftAgainstBaseline,
        runtimeSide: m.runtimeSide,
        tableName: m.tableName,
        operation: m.operation,
      })),
      config: { volatilePaths: ["createdAt"], epsilon: 0.001 },
    });

    assert.equal(diffResult.parityStatus, "mismatch");
    assert.equal(diffResult.driftDetected, true);

    batch.traces[0].parityStatus = diffResult.parityStatus;
    batch.traces[0].driftDetected = diffResult.driftDetected;
    batch.traces[0].diffSummary = diffResult.diffSummary;

    const validation = validateIngestionBatch(batch);
    assert.equal(
      validation.ok,
      true,
      `validateIngestionBatch rejected diffSummary: ${JSON.stringify(validation.errors)}`,
    );
  });

  it("fails closed on non-enumerable prototype keys, cycles, Billion-Laughs DAG, depth > 16, key/array limits, and non-JSON types", () => {
    // Non-enumerable own `constructor`
    const ctorObj = makeNonEnumerablePolluted("constructor");
    const ctorRes = compareResponses({
      baseline: { status: 200, body: ctorObj },
      candidate: { status: 200, body: { ok: true } },
    });
    assert.equal(ctorRes.parityStatus, "error");
    assert.equal(ctorRes.driftDetected, true);
    assert.equal(ctorRes.diffSummary.errorCode, "PROTOTYPE_POLLUTION");

    // Non-enumerable own `__proto__`
    const protoObj = makeNonEnumerablePolluted("__proto__");
    const protoRes = compareResponses({
      baseline: { status: 200, body: protoObj },
      candidate: { status: 200, body: { ok: true } },
    });
    assert.equal(protoRes.parityStatus, "error");
    assert.equal(protoRes.driftDetected, true);
    assert.equal(protoRes.diffSummary.errorCode, "PROTOTYPE_POLLUTION");

    // Circular object
    const cyclic = { label: "root" };
    cyclic.self = cyclic;
    const cycleRes = compareResponses({
      baseline: { status: 200, body: cyclic },
      candidate: { status: 200, body: { label: "root" } },
    });
    assert.equal(cycleRes.parityStatus, "error");
    assert.equal(cycleRes.driftDetected, true);
    assert.equal(cycleRes.diffSummary.errorCode, "CYCLE_DETECTED");

    // Billion-Laughs shared-reference DAG (non-cyclic, depth <= 16, exponential expansion)
    let dag = { leaf: "boom" };
    for (let i = 0; i < 12; i += 1) {
      dag = { a: dag, b: dag, c: dag };
    }
    const dagRes = compareResponses({
      baseline: { status: 200, body: dag },
      candidate: { status: 200, body: dag },
      config: { maxNodes: 500 },
    });
    assert.equal(dagRes.parityStatus, "error");
    assert.equal(dagRes.driftDetected, true);
    assert.equal(dagRes.diffSummary.errorCode, "LIMIT_EXCEEDED");
    assert.ok(
      dagRes.diffSummary.entries[0].message.includes("maxNodes"),
      `Expected maxNodes limit message, got: ${dagRes.diffSummary.entries[0].message}`,
    );

    // Depth > 16
    let deep = { end: true };
    for (let i = 0; i < 17; i += 1) {
      deep = { child: deep };
    }
    const depthRes = compareResponses({
      baseline: { status: 200, body: deep },
      candidate: { status: 200, body: deep },
    });
    assert.equal(depthRes.parityStatus, "error");
    assert.equal(depthRes.driftDetected, true);
    assert.equal(depthRes.diffSummary.errorCode, "LIMIT_EXCEEDED");

    // Excessive object keys
    const manyKeys = {};
    for (let i = 0; i < 10; i += 1) {
      manyKeys[`k${i}`] = i;
    }
    const keyLimitRes = compareResponses({
      baseline: { status: 200, body: manyKeys },
      candidate: { status: 200, body: manyKeys },
      config: { maxKeysPerObject: 5 },
    });
    assert.equal(keyLimitRes.parityStatus, "error");
    assert.equal(keyLimitRes.driftDetected, true);
    assert.equal(keyLimitRes.diffSummary.errorCode, "LIMIT_EXCEEDED");

    // Excessive array length
    const longArr = [1, 2, 3, 4, 5, 6];
    const arrLimitRes = compareResponses({
      baseline: { status: 200, body: { arr: longArr } },
      candidate: { status: 200, body: { arr: longArr } },
      config: { maxArrayLength: 5 },
    });
    assert.equal(arrLimitRes.parityStatus, "error");
    assert.equal(arrLimitRes.driftDetected, true);
    assert.equal(arrLimitRes.diffSummary.errorCode, "LIMIT_EXCEEDED");

    // Unsupported non-JSON types
    const unsupportedValues = [
      new Date("2026-01-01T00:00:00Z"),
      /abc/,
      new Map([["a", 1]]),
      new Set([1, 2]),
      42n,
    ];
    for (const val of unsupportedValues) {
      const res = compareResponses({
        baseline: { status: 200, body: { v: val } },
        candidate: { status: 200, body: { v: val } },
      });
      assert.equal(
        res.parityStatus,
        "error",
        `Expected error for ${Object.prototype.toString.call(val)}`,
      );
      assert.equal(res.driftDetected, true);
      assert.equal(res.diffSummary.errorCode, "INTERNAL_ERROR");
    }
  });

  it("rejects invalid DiffConfig options with DiffConfigError", () => {
    assert.throws(
      () => diffJsonValues({}, {}, { unknownKey: true }),
      (err) => err instanceof DiffConfigError && err.code === "INVALID_CONFIG",
    );
    assert.throws(
      () => diffJsonValues({}, {}, { epsilon: -1 }),
      (err) => err instanceof DiffConfigError && err.code === "INVALID_CONFIG",
    );
    assert.throws(
      () => diffJsonValues({}, {}, { epsilon: Infinity }),
      (err) => err instanceof DiffConfigError && err.code === "INVALID_CONFIG",
    );
    assert.throws(
      () => diffJsonValues({}, {}, { maxSummaryBytes: 100 }),
      (err) => err instanceof DiffConfigError && err.code === "INVALID_CONFIG",
    );
    assert.throws(
      () => diffJsonValues({}, {}, { maxDepth: 17 }),
      (err) => err instanceof DiffConfigError && err.code === "INVALID_CONFIG",
    );
  });

  it("replaces control chars (incl. C1 \\u009b) with space so control-char-split secrets do not reassemble or leak", () => {
    const splitStripe = "sk" + "_live_12345\x00678901234567890123";
    const splitCard = "4111\x00111111111111";
    const csiString = "prefix\u009b[31msuffix";

    const res = compareResponses({
      baseline: {
        status: 200,
        body: {
          noteA: splitStripe,
          noteB: splitCard,
          noteC: csiString,
        },
      },
      candidate: {
        status: 200,
        body: {
          noteA: "clean",
          noteB: "clean",
          noteC: "clean",
        },
      },
      config: { maxValuePreviewChars: 24 },
    });

    assert.equal(res.parityStatus, "mismatch");
    const entryA = res.diffSummary.entries.find((e) => e.path === "$.noteA");
    const entryB = res.diffSummary.entries.find((e) => e.path === "$.noteB");
    const entryC = res.diffSummary.entries.find((e) => e.path === "$.noteC");

    assert.equal(typeof entryA.baseline, "string");
    assert.equal(entryA.baseline.includes("\x00"), false);
    assert.equal(entryA.baseline.includes("123456789"), false);
    assert.equal(entryA.baseline.includes(" "), true);

    assert.equal(entryB.baseline, "[REDACTED:CARD]");
    assert.equal(entryB.baseline.includes("\x00"), false);
    assert.equal(entryB.baseline.includes("4111"), false);

    assert.equal(entryC.baseline, "prefix [31msuffix");
    assert.equal(entryC.baseline.includes("\u009b"), false);
  });

  it("fails closed on dbMutations > MAX_DB_MUTATIONS_PER_TRACE (101) and out-of-range HTTP status (99, 600)", () => {
    const tooManyMutations = Array.from({ length: 101 }, () => ({
      driftAgainstBaseline: false,
    }));
    const mutRes = compareResponses({
      baseline: { status: 200, body: { ok: true } },
      candidate: { status: 200, body: { ok: true } },
      dbMutations: tooManyMutations,
    });
    assert.equal(mutRes.parityStatus, "error");
    assert.equal(mutRes.driftDetected, true);
    assert.equal(mutRes.diffSummary.errorCode, "LIMIT_EXCEEDED");

    for (const badStatus of [99, 600]) {
      const bRes = compareResponses({
        baseline: { status: badStatus, body: {} },
        candidate: { status: 200, body: {} },
      });
      assert.equal(bRes.parityStatus, "error", `Expected error for baseline status ${badStatus}`);
      assert.equal(bRes.driftDetected, true);
      assert.equal(bRes.diffSummary.errorCode, "INVALID_CONFIG");

      const cRes = compareResponses({
        baseline: { status: 200, body: {} },
        candidate: { status: badStatus, body: {} },
      });
      assert.equal(cRes.parityStatus, "error", `Expected error for candidate status ${badStatus}`);
      assert.equal(cRes.driftDetected, true);
      assert.equal(cRes.diffSummary.errorCode, "INVALID_CONFIG");
    }
  });

  it("fails closed on hostile throwing getter inside diffJsonValues", () => {
    const hostile = {};
    Object.defineProperty(hostile, "boom", {
      enumerable: true,
      get() {
        throw new Error("SECRET_GETTER_EXCEPTION_LEAK");
      },
    });
    const res = diffJsonValues(hostile, { boom: 1 });
    assert.equal(res.equal, false);
    assert.equal(res.errorCode, "INTERNAL_ERROR");
    assert.equal(JSON.stringify(res.diffSummary).includes("SECRET_GETTER_EXCEPTION_LEAK"), false);
  });

  it("fails closed on non-enumerable __proto__ and cycles inside type_mismatch, extra_key, and missing_key single-sided subtrees", () => {
    // Non-enumerable __proto__ inside extra_key, missing_key, and type_mismatch
    const pollutedSub = makeNonEnumerablePolluted("__proto__");
    const extraProto = compareResponses({
      baseline: { status: 200, body: { onlyBase: pollutedSub } },
      candidate: { status: 200, body: {} },
    });
    assert.equal(extraProto.parityStatus, "error");
    assert.equal(extraProto.driftDetected, true);
    assert.equal(extraProto.diffSummary.errorCode, "PROTOTYPE_POLLUTION");

    const missingProto = compareResponses({
      baseline: { status: 200, body: {} },
      candidate: { status: 200, body: { onlyCand: pollutedSub } },
    });
    assert.equal(missingProto.parityStatus, "error");
    assert.equal(missingProto.driftDetected, true);
    assert.equal(missingProto.diffSummary.errorCode, "PROTOTYPE_POLLUTION");

    const typeMismatchProto = compareResponses({
      baseline: { status: 200, body: { val: pollutedSub } },
      candidate: { status: 200, body: { val: "string-instead" } },
    });
    assert.equal(typeMismatchProto.parityStatus, "error");
    assert.equal(typeMismatchProto.driftDetected, true);
    assert.equal(typeMismatchProto.diffSummary.errorCode, "PROTOTYPE_POLLUTION");

    // Cycle inside type_mismatch, extra_key, and missing_key single-sided subtrees
    const cyclicSub = { tag: "cyc" };
    cyclicSub.self = cyclicSub;

    const extraCycle = compareResponses({
      baseline: { status: 200, body: { onlyBase: cyclicSub } },
      candidate: { status: 200, body: {} },
    });
    assert.equal(extraCycle.parityStatus, "error");
    assert.equal(extraCycle.driftDetected, true);
    assert.equal(extraCycle.diffSummary.errorCode, "CYCLE_DETECTED");

    const missingCycle = compareResponses({
      baseline: { status: 200, body: {} },
      candidate: { status: 200, body: { onlyCand: cyclicSub } },
    });
    assert.equal(missingCycle.parityStatus, "error");
    assert.equal(missingCycle.driftDetected, true);
    assert.equal(missingCycle.diffSummary.errorCode, "CYCLE_DETECTED");

    const typeMismatchCycle = compareResponses({
      baseline: { status: 200, body: { val: cyclicSub } },
      candidate: { status: 200, body: { val: 42 } },
    });
    assert.equal(typeMismatchCycle.parityStatus, "error");
    assert.equal(typeMismatchCycle.driftDetected, true);
    assert.equal(typeMismatchCycle.diffSummary.errorCode, "CYCLE_DETECTED");
  });

  it("propagates strippedTruncated from unordered array probes when > 64 distinct volatile paths are stripped", () => {
    const baseItem = { stable: "same" };
    const candItem = { stable: "same" };
    const volatilePaths = [];
    for (let i = 0; i < 60; i += 1) {
      const k = `vol_${i}`;
      baseItem[k] = `b-${i}`;
      candItem[k] = `c-${i}`;
      volatilePaths.push(`items[*].${k}`);
    }
    const baseItems = [
      { ...baseItem, idKey: "first" },
      { ...baseItem, idKey: "second" },
    ];
    const candItems = [
      { ...candItem, idKey: "second" },
      { ...candItem, idKey: "first" },
    ];

    const res = compareResponses({
      baseline: { status: 200, body: { items: baseItems } },
      candidate: { status: 200, body: { items: candItems } },
      config: { ignoreArrayOrder: true, volatilePaths },
    });

    assert.equal(res.parityStatus, "match");
    assert.equal(res.driftDetected, false);
    assert.equal(res.diffSummary.strippedTruncated, true);
    assert.equal(res.diffSummary.strippedPaths.length, 64);
    assert.equal(res.diffSummary.strippedCount, 120);
  });
});
