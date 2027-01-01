import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { MAX_FIXTURE_FILE_BYTES } from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");
const CLI_PATH = path.join(REPO_ROOT, "packages/diff/dist/cli.js");
const CORE_FIXTURES_PATH = path.join(REPO_ROOT, "fixtures/replay/core-cases.json");

function runCli(args) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    encoding: "utf8",
    timeout: 15_000,
    maxBuffer: 10 * 1024 * 1024,
  });
}

function makeFixture(overrides = {}) {
  return {
    schemaVersion: "1.0.0",
    name: "temp-fixture",
    cases: [
      {
        id: "case-1",
        baseline: { status: 200, body: { ok: true } },
        candidate: { status: 200, body: { ok: true } },
        expect: { parityStatus: "match", driftDetected: false },
      },
    ],
    ...overrides,
  };
}

describe("driftguard-replay CLI", () => {
  let tmpDir;

  before(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "driftguard-replay-test-"));
  });

  after(() => {
    if (tmpDir !== undefined) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  function writeTempFile(name, content) {
    const filePath = path.join(tmpDir, name);
    fs.writeFileSync(filePath, content);
    return filePath;
  }

  it("prints help and exits 0 when invoked with --help alone", () => {
    const res = runCli(["--help"]);
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes("Usage: driftguard-replay"));
    assert.equal(res.stderr, "");
  });

  it("passes fixtures/replay/core-cases.json with --format text (exit 0) and byte-identical --format json", () => {
    const textRun = runCli(["--fixtures", CORE_FIXTURES_PATH, "--format", "text"]);
    assert.equal(textRun.status, 0, `stderr: ${textRun.stderr}`);
    assert.equal(textRun.stderr, "");
    assert.ok(
      textRun.stdout.includes("DriftGuard Replay Report: driftguard-core-semantic-diff-cases"),
    );
    assert.ok(textRun.stdout.includes("0 failed"));

    const jsonRun1 = runCli(["--fixtures", CORE_FIXTURES_PATH, "--format", "json"]);
    const jsonRun2 = runCli(["--fixtures", CORE_FIXTURES_PATH, "--format", "json"]);
    assert.equal(jsonRun1.status, 0, `stderr: ${jsonRun1.stderr}`);
    assert.equal(jsonRun2.status, 0, `stderr: ${jsonRun2.stderr}`);
    assert.equal(jsonRun1.stderr, "");
    assert.equal(jsonRun2.stderr, "");
    assert.equal(
      Buffer.compare(Buffer.from(jsonRun1.stdout, "utf8"), Buffer.from(jsonRun2.stdout, "utf8")),
      0,
      "Two consecutive --format json runs must produce byte-identical stdout",
    );

    const parsed = JSON.parse(jsonRun1.stdout);
    assert.equal(parsed.schemaVersion, "1.0.0");
    assert.equal(parsed.failed, 0);
    assert.equal(parsed.passed, parsed.total);
    assert.ok(parsed.total >= 1);
  });

  it("exits 1 on fixture expectation mismatch", () => {
    const file = writeTempFile(
      "mismatch.json",
      JSON.stringify(
        makeFixture({
          cases: [
            {
              id: "expected-match-but-mismatch",
              baseline: { status: 200, body: { amount: 100 } },
              candidate: { status: 200, body: { amount: 200 } },
              expect: { parityStatus: "match", driftDetected: false },
            },
          ],
        }),
      ),
    );

    const res = runCli(["--fixtures", file, "--format", "json"]);
    assert.equal(res.status, 1, `Expected exit 1, got ${res.status}; stderr=${res.stderr}`);
    assert.equal(res.stderr, "");
    const report = JSON.parse(res.stdout);
    assert.equal(report.total, 1);
    assert.equal(report.passed, 0);
    assert.equal(report.failed, 1);
    assert.equal(report.cases[0].passed, false);
  });

  it("exits 2 on invalid CLI arguments", () => {
    const argCases = [
      { label: "missing required --fixtures", args: [] },
      { label: "unknown flag", args: ["--fixtures", CORE_FIXTURES_PATH, "--bogus"] },
      {
        label: "duplicate --fixtures",
        args: ["--fixtures", CORE_FIXTURES_PATH, "--fixtures", CORE_FIXTURES_PATH],
      },
      {
        label: "duplicate --format",
        args: ["--fixtures", CORE_FIXTURES_PATH, "--format", "json", "--format", "text"],
      },
      {
        label: "duplicate --out",
        args: [
          "--fixtures",
          CORE_FIXTURES_PATH,
          "--out",
          path.join(tmpDir, "a.json"),
          "--out",
          path.join(tmpDir, "b.json"),
        ],
      },
      { label: "positional arg", args: ["--fixtures", CORE_FIXTURES_PATH, "extra.json"] },
      { label: "missing flag value", args: ["--fixtures"] },
      { label: "flag value starting with dash", args: ["--fixtures", "--format", "json"] },
      { label: "bad --format", args: ["--fixtures", CORE_FIXTURES_PATH, "--format", "xml"] },
      {
        label: "--help combined with another flag",
        args: ["--help", "--fixtures", CORE_FIXTURES_PATH],
      },
    ];

    for (const tc of argCases) {
      const res = runCli(tc.args);
      assert.equal(
        res.status,
        2,
        `Expected exit 2 for ${tc.label}, got ${res.status}; stdout=${res.stdout}; stderr=${res.stderr}`,
      );
      assert.equal(res.stdout, "");
      assert.ok(
        res.stderr.startsWith("Error ["),
        `Expected safe error format for ${tc.label}, got: ${res.stderr}`,
      );
    }
  });

  it("exits 2 on invalid JSON, malformed schema, unknown property, non-boolean driftAgainstBaseline, duplicate IDs, prototype pollution, and protected volatile path", () => {
    const badFiles = [
      {
        name: "invalid-json.json",
        content: '{"secret":"DO_NOT_ECHO_SYNTHETIC_SECRET_123", broken',
        forbidden: "DO_NOT_ECHO_SYNTHETIC_SECRET_123",
      },
      {
        name: "malformed-schema.json",
        content: JSON.stringify({ schemaVersion: "2.0.0", name: "bad", cases: [] }),
      },
      {
        name: "unknown-property.json",
        content: JSON.stringify({ ...makeFixture(), unexpectedField: "nope" }),
      },
      {
        name: "non-boolean-drift.json",
        content: JSON.stringify(
          makeFixture({
            cases: [
              {
                id: "bad-db-mut",
                baseline: { status: 200, body: {} },
                candidate: { status: 200, body: {} },
                dbMutations: [{ driftAgainstBaseline: "true" }],
                expect: { parityStatus: "match", driftDetected: false },
              },
            ],
          }),
        ),
      },
      {
        name: "duplicate-ids.json",
        content: JSON.stringify(
          makeFixture({
            cases: [
              {
                id: "dup-id",
                baseline: { status: 200, body: {} },
                candidate: { status: 200, body: {} },
                expect: { parityStatus: "match", driftDetected: false },
              },
              {
                id: "dup-id",
                baseline: { status: 200, body: {} },
                candidate: { status: 200, body: {} },
                expect: { parityStatus: "match", driftDetected: false },
              },
            ],
          }),
        ),
      },
      {
        name: "proto-key.json",
        content:
          '{"schemaVersion":"1.0.0","name":"p","cases":[{"id":"c1","baseline":{"status":200,"body":{"__proto__":{"polluted":true}}},"candidate":{"status":200,"body":{}},"expect":{"parityStatus":"match","driftDetected":false}}]}',
      },
      {
        name: "constructor-key.json",
        content:
          '{"schemaVersion":"1.0.0","name":"p","cases":[{"id":"c1","baseline":{"status":200,"body":{"constructor":{}}},"candidate":{"status":200,"body":{}},"expect":{"parityStatus":"match","driftDetected":false}}]}',
      },
      {
        name: "prototype-key.json",
        content:
          '{"schemaVersion":"1.0.0","name":"p","cases":[{"id":"c1","baseline":{"status":200,"body":{"prototype":{}}},"candidate":{"status":200,"body":{}},"expect":{"parityStatus":"match","driftDetected":false}}]}',
      },
      {
        name: "protected-volatile.json",
        content: JSON.stringify(
          makeFixture({
            defaults: { volatilePaths: ["$.order.total"] },
          }),
        ),
      },
      {
        name: "invalid-utf8.json",
        content: Buffer.from([0x7b, 0xff, 0xfe, 0x7d]),
      },
    ];

    for (const tc of badFiles) {
      const file = writeTempFile(tc.name, tc.content);
      const res = runCli(["--fixtures", file]);
      assert.equal(
        res.status,
        2,
        `Expected exit 2 for ${tc.name}, got ${res.status}; stdout=${res.stdout}; stderr=${res.stderr}`,
      );
      assert.equal(res.stdout, "");
      if (tc.forbidden !== undefined) {
        assert.equal(
          res.stderr.includes(tc.forbidden),
          false,
          `Secret leaked on stderr for ${tc.name}`,
        );
      }
    }
  });

  it("exits 2 on fixture file > 5 MiB, directory target, and --out aliasing --fixtures", () => {
    const oversizedPath = path.join(tmpDir, "oversized.json");
    const fd = fs.openSync(oversizedPath, "w");
    try {
      fs.ftruncateSync(fd, MAX_FIXTURE_FILE_BYTES + 1);
    } finally {
      fs.closeSync(fd);
    }
    const oversizedRes = runCli(["--fixtures", oversizedPath]);
    assert.equal(oversizedRes.status, 2);
    assert.ok(oversizedRes.stderr.includes("LIMIT_EXCEEDED"));
    fs.unlinkSync(oversizedPath);

    const dirRes = runCli(["--fixtures", tmpDir]);
    assert.equal(dirRes.status, 2);
    assert.ok(dirRes.stderr.includes("FIXTURE_IO_ERROR"));

    const validFile = writeTempFile("alias.json", JSON.stringify(makeFixture()));
    const aliasRes = runCli(["--fixtures", validFile, "--out", validFile]);
    assert.equal(aliasRes.status, 2);
    assert.ok(aliasRes.stderr.includes("FIXTURE_IO_ERROR"));

    // Verify original fixture file was not clobbered.
    const intact = JSON.parse(fs.readFileSync(validFile, "utf8"));
    assert.equal(intact.name, "temp-fixture");
  });

  it("scrubs ANSI/control chars and secrets in error paths with zero raw secret/body leakage", () => {
    const secret = "Bearer SYNTHETIC_CLI_ERROR_SECRET_TOKEN_XYZ";
    const ansiProp = `bad\x1b[31m_${secret}`;
    const file = writeTempFile(
      "ansi-error.json",
      JSON.stringify({
        ...makeFixture(),
        [ansiProp]: "SECRET_BODY_VALUE_SHOULD_NOT_APPEAR",
      }),
    );

    const res = runCli(["--fixtures", file]);
    assert.equal(res.status, 2);
    assert.equal(res.stdout, "");
    assert.equal(res.stderr.includes("\x1b"), false, "ANSI escape byte leaked to stderr");
    assert.equal(
      res.stderr.includes("SYNTHETIC_CLI_ERROR_SECRET_TOKEN_XYZ"),
      false,
      "Bearer secret leaked to stderr",
    );
    assert.equal(
      res.stderr.includes("SECRET_BODY_VALUE_SHOULD_NOT_APPEAR"),
      false,
      "Body value leaked to stderr",
    );
  });

  it("writes --out atomically cleanly and leaves zero stray temp files behind", () => {
    const outDir = fs.mkdtempSync(path.join(tmpDir, "out-"));
    const outPath = path.join(outDir, "report.json");

    const res = runCli(["--fixtures", CORE_FIXTURES_PATH, "--format", "json", "--out", outPath]);
    assert.equal(res.status, 0, `stderr: ${res.stderr}`);
    assert.equal(res.stdout, "");
    assert.equal(res.stderr, "");

    const files = fs.readdirSync(outDir);
    assert.deepEqual(
      files,
      ["report.json"],
      `Stray temp files left behind: ${JSON.stringify(files)}`,
    );

    const written = JSON.parse(fs.readFileSync(outPath, "utf8"));
    assert.equal(written.schemaVersion, "1.0.0");
    assert.equal(written.failed, 0);

    // Reject directory as --out target.
    const outDirTargetRes = runCli(["--fixtures", CORE_FIXTURES_PATH, "--out", outDir]);
    assert.equal(outDirTargetRes.status, 2);
    assert.ok(outDirTargetRes.stderr.includes("FIXTURE_IO_ERROR"));
  });

  it("rejects symlinks on both --fixtures and --out when OS permits creating symlinks", (t) => {
    const targetFile = writeTempFile("symlink-target.json", JSON.stringify(makeFixture()));
    const fixtureLink = path.join(tmpDir, "fixtures-link.json");
    const outLink = path.join(tmpDir, "out-link.json");

    try {
      fs.symlinkSync(targetFile, fixtureLink, "file");
      fs.symlinkSync(targetFile, outLink, "file");
    } catch (err) {
      const code = err?.code;
      if (process.platform === "win32" && (code === "EPERM" || code === "EACCES")) {
        t.skip(`Windows environment denied file symlink creation (${code}); privilege required.`);
        return;
      }
      throw err;
    }

    const fixRes = runCli(["--fixtures", fixtureLink]);
    assert.equal(fixRes.status, 2);
    assert.ok(fixRes.stderr.includes("FIXTURE_IO_ERROR"));

    const outRes = runCli(["--fixtures", targetFile, "--out", outLink]);
    assert.equal(outRes.status, 2);
    assert.ok(outRes.stderr.includes("FIXTURE_IO_ERROR"));
  });

  it("exits 2 (LIMIT_EXCEEDED) on oversized flat JSON array fixture (100_001 elements within 5 MiB)", () => {
    const arr = Array.from({ length: 100_001 }, () => 1);
    const json = JSON.stringify(
      makeFixture({
        cases: [
          {
            id: "huge-flat-array",
            baseline: { status: 200, body: arr },
            candidate: { status: 200, body: [1] },
            expect: { parityStatus: "mismatch", driftDetected: true },
          },
        ],
      }),
    );
    assert.ok(Buffer.byteLength(json, "utf8") < MAX_FIXTURE_FILE_BYTES);
    const file = writeTempFile("huge-flat-array.json", json);
    const res = runCli(["--fixtures", file]);
    assert.equal(res.status, 2, `Expected exit 2, got ${res.status}; stderr=${res.stderr}`);
    assert.equal(res.stdout, "");
    assert.ok(res.stderr.includes("LIMIT_EXCEEDED"), `Expected LIMIT_EXCEEDED, got: ${res.stderr}`);
  });

  it("does not echo attacker-controlled unknown property names (sk_live split or _Bearer) on stderr", () => {
    const splitStripeKey = "sk" + "_live_98765\x004321098765432109876";
    const bearerKey = "x_Bearer SYNTHETIC_UNKNOWN_PROP_SECRET_9999";

    for (const [idx, key] of [splitStripeKey, bearerKey].entries()) {
      const payload = { ...makeFixture(), [key]: "ignored" };
      const file = writeTempFile(`unknown-secret-prop-${idx}.json`, JSON.stringify(payload));
      const res = runCli(["--fixtures", file]);
      assert.equal(res.status, 2);
      assert.equal(res.stdout, "");
      assert.equal(res.stderr.includes("98765"), false, `Split stripe key leaked: ${res.stderr}`);
      assert.equal(
        res.stderr.includes("43210987654"),
        false,
        `Split stripe tail leaked: ${res.stderr}`,
      );
      assert.equal(
        res.stderr.includes("SYNTHETIC_UNKNOWN_PROP_SECRET_9999"),
        false,
        `Bearer secret leaked: ${res.stderr}`,
      );
      assert.equal(res.stderr.includes("_Bearer"), false, `Unknown key echoed: ${res.stderr}`);
    }
  });
});
