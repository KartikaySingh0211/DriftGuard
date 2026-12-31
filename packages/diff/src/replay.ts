/**
 * Deterministic fixture replay loader, runner, formatter, and atomic report writer.
 *
 * Security invariants:
 *   - Strict path validation (reject null bytes, control chars, symlinks, non-regular files).
 *   - O_NOFOLLOW fd open + fstat check + bounded read loop (5 MiB cap, TOCTOU-safe).
 *   - Fatal UTF-8 decoding (`TextDecoder("utf-8", { fatal: true })`).
 *   - Iterative `Object.getOwnPropertyNames` prototype-pollution, depth, and node scan.
 *   - Strict schema validation (`additionalProperties: false`, max 1,000 cases, unique IDs).
 *   - Never leaks raw fixture bodies, JSON parse excerpts, or secrets in errors/output.
 *   - Atomic report writes via exclusive O_CREAT|O_EXCL (mode 0o600) temp file + renameSync,
 *     refusing to alias the fixture input file or overwrite symlinks/special files.
 */

import { randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import {
  CONTROL_CHAR_GLOBAL_PATTERN,
  CONTROL_CHAR_PATTERN,
  MAX_DB_MUTATIONS_PER_TRACE,
  MAX_HTTP_STATUS,
  MAX_SAFETY_SCAN_NODES,
  MIN_HTTP_STATUS,
  PROTOTYPE_POLLUTION_KEYS,
  redactStringValue,
} from "@driftguard/contracts";
import { compareResponses, normalizeDiffConfig } from "./diff.js";
import {
  DiffConfigError,
  type DbMutationSummaryInput,
  type DiffConfig,
  type DiffKind,
  type ReplayCaseResult,
  type ReplayExpectation,
  type ReplayFixtureCase,
  type ReplayFixtureSet,
  type ReplayReport,
  type ReplayReportFormat,
  type ResponseSideInput,
} from "./types.js";
import type { ParityStatus } from "@driftguard/contracts";

export const MAX_FIXTURE_FILE_BYTES = 5 * 1024 * 1024; // 5 MiB
export const MAX_FIXTURE_CASES = 1_000 as const;
export const MAX_FIXTURE_JSON_DEPTH = 64 as const;
export const MAX_FIXTURE_JSON_NODES = MAX_SAFETY_SCAN_NODES;

const CASE_ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;

const TOP_LEVEL_KEYS: ReadonlySet<string> = new Set([
  "schemaVersion",
  "name",
  "defaults",
  "cases",
]);

const CASE_KEYS: ReadonlySet<string> = new Set([
  "id",
  "description",
  "baseline",
  "candidate",
  "dbMutations",
  "config",
  "expect",
]);

const SIDE_KEYS: ReadonlySet<string> = new Set(["status", "body"]);

const DB_MUTATION_KEYS: ReadonlySet<string> = new Set([
  "driftAgainstBaseline",
  "runtimeSide",
  "tableName",
  "operation",
]);

const EXPECT_KEYS: ReadonlySet<string> = new Set([
  "parityStatus",
  "driftDetected",
  "expectedDiffKinds",
  "expectedStrippedPaths",
  "maxEntries",
  "expectTruncated",
]);

const OUTPUT_PARITY_STATUS_SET: ReadonlySet<string> = new Set([
  "match",
  "mismatch",
  "error",
  "baseline_only",
  "candidate_only",
]);

const DIFF_KIND_SET: ReadonlySet<string> = new Set<DiffKind>([
  "status_mismatch",
  "missing_baseline",
  "missing_candidate",
  "missing_both",
  "type_mismatch",
  "value_mismatch",
  "missing_key",
  "extra_key",
  "array_length_mismatch",
  "array_element_mismatch",
  "db_drift",
  "limit_exceeded",
  "cycle_detected",
  "prototype_pollution",
  "internal_error",
]);

function scrubReportText(value: string): string {
  // Replace control chars with space (never "") so split secrets cannot be reassembled.
  return redactStringValue(value).value.replace(CONTROL_CHAR_GLOBAL_PATTERN, " ");
}

function assertSafeFilePath(filePath: string, label: string): void {
  if (typeof filePath !== "string" || filePath.length === 0) {
    throw new DiffConfigError(
      "FIXTURE_IO_ERROR",
      `${label} path must be a non-empty string.`,
    );
  }
  if (filePath.includes("\0") || CONTROL_CHAR_PATTERN.test(filePath)) {
    throw new DiffConfigError(
      "FIXTURE_IO_ERROR",
      `${label} path must not contain null bytes or control characters.`,
    );
  }
}

function assertStrictObject(
  value: unknown,
  allowedKeys: ReadonlySet<string>,
  label: string,
): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new DiffConfigError("INVALID_FIXTURE", `${label} must be an object.`);
  }
  const obj = value as Record<string, unknown>;
  const names = Object.getOwnPropertyNames(obj);
  for (let i = 0; i < names.length; i += 1) {
    const key = names[i];
    if (key === undefined) {
      continue;
    }
    if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
      throw new DiffConfigError(
        "PROTOTYPE_POLLUTION",
        `${label} contains forbidden prototype-pollution key.`,
      );
    }
    if (!Object.prototype.propertyIsEnumerable.call(obj, key)) {
      continue;
    }
    if (!allowedKeys.has(key)) {
      throw new DiffConfigError(
        "INVALID_FIXTURE",
        `${label} contains an unexpected property.`,
      );
    }
  }
  return obj;
}

/**
 * Iterative safety scan checking prototype pollution (including non-enumerable own keys),
 * maximum nesting depth, and total visited node count.
 */
function scanParsedJsonSafety(root: unknown): void {
  const stack: Array<{ value: unknown; depth: number }> = [
    { value: root, depth: 0 },
  ];
  let nodes = 0;

  while (stack.length > 0) {
    const frame = stack.pop();
    if (frame === undefined) {
      continue;
    }
    nodes += 1;
    if (nodes > MAX_FIXTURE_JSON_NODES) {
      throw new DiffConfigError(
        "LIMIT_EXCEEDED",
        `Fixture JSON exceeds maximum node count of ${MAX_FIXTURE_JSON_NODES}.`,
      );
    }
    if (frame.depth > MAX_FIXTURE_JSON_DEPTH) {
      throw new DiffConfigError(
        "LIMIT_EXCEEDED",
        `Fixture JSON exceeds maximum depth of ${MAX_FIXTURE_JSON_DEPTH}.`,
      );
    }

    const val = frame.value;
    if (typeof val !== "object" || val === null) {
      continue;
    }

    const names = Object.getOwnPropertyNames(val);
    for (let i = 0; i < names.length; i += 1) {
      const name = names[i];
      if (name === undefined) {
        continue;
      }
      if (PROTOTYPE_POLLUTION_KEYS.has(name)) {
        throw new DiffConfigError(
          "PROTOTYPE_POLLUTION",
          "Fixture JSON contains forbidden prototype-pollution key.",
        );
      }
    }

    if (Array.isArray(val)) {
      for (let i = 0; i < val.length; i += 1) {
        if (nodes + stack.length >= MAX_FIXTURE_JSON_NODES) {
          throw new DiffConfigError(
            "LIMIT_EXCEEDED",
            `Fixture JSON exceeds maximum node count of ${MAX_FIXTURE_JSON_NODES}.`,
          );
        }
        stack.push({ value: val[i], depth: frame.depth + 1 });
      }
    } else {
      const rec = val as Record<string, unknown>;
      for (let i = 0; i < names.length; i += 1) {
        const name = names[i];
        if (
          name !== undefined &&
          Object.prototype.propertyIsEnumerable.call(rec, name)
        ) {
          if (nodes + stack.length >= MAX_FIXTURE_JSON_NODES) {
            throw new DiffConfigError(
              "LIMIT_EXCEEDED",
              `Fixture JSON exceeds maximum node count of ${MAX_FIXTURE_JSON_NODES}.`,
            );
          }
          stack.push({ value: rec[name], depth: frame.depth + 1 });
        }
      }
    }
  }
}

function validateResponseSide(
  raw: unknown,
  label: string,
): ResponseSideInput {
  const obj = assertStrictObject(raw, SIDE_KEYS, label);
  const status = obj["status"];
  if (
    typeof status !== "number" ||
    !Number.isInteger(status) ||
    status < MIN_HTTP_STATUS ||
    status > MAX_HTTP_STATUS
  ) {
    throw new DiffConfigError(
      "INVALID_FIXTURE",
      `${label}.status must be an integer between ${MIN_HTTP_STATUS} and ${MAX_HTTP_STATUS}.`,
    );
  }
  const hasBody = Object.prototype.hasOwnProperty.call(obj, "body");
  if (hasBody) {
    return { status, body: obj["body"] };
  }
  return { status };
}

function validateDbMutations(
  raw: unknown,
  label: string,
): readonly DbMutationSummaryInput[] {
  if (!Array.isArray(raw)) {
    throw new DiffConfigError("INVALID_FIXTURE", `${label} must be an array.`);
  }
  if (raw.length > MAX_DB_MUTATIONS_PER_TRACE) {
    throw new DiffConfigError(
      "LIMIT_EXCEEDED",
      `${label} exceeds maximum of ${MAX_DB_MUTATIONS_PER_TRACE} entries.`,
    );
  }

  const out: DbMutationSummaryInput[] = [];
  for (let i = 0; i < raw.length; i += 1) {
    const item = assertStrictObject(raw[i], DB_MUTATION_KEYS, `${label}[${i}]`);
    const driftFlag = item["driftAgainstBaseline"];
    if (typeof driftFlag !== "boolean") {
      throw new DiffConfigError(
        "INVALID_FIXTURE",
        `${label}[${i}].driftAgainstBaseline must be a boolean.`,
      );
    }

    const entry: DbMutationSummaryInput = { driftAgainstBaseline: driftFlag };
    const runtimeSide = item["runtimeSide"];
    if (runtimeSide !== undefined) {
      if (typeof runtimeSide !== "string" || CONTROL_CHAR_PATTERN.test(runtimeSide)) {
        throw new DiffConfigError(
          "INVALID_FIXTURE",
          `${label}[${i}].runtimeSide must be a string without control characters.`,
        );
      }
      entry.runtimeSide = runtimeSide;
    }
    const tableName = item["tableName"];
    if (tableName !== undefined) {
      if (typeof tableName !== "string" || CONTROL_CHAR_PATTERN.test(tableName)) {
        throw new DiffConfigError(
          "INVALID_FIXTURE",
          `${label}[${i}].tableName must be a string without control characters.`,
        );
      }
      entry.tableName = tableName;
    }
    const operation = item["operation"];
    if (operation !== undefined) {
      if (typeof operation !== "string" || CONTROL_CHAR_PATTERN.test(operation)) {
        throw new DiffConfigError(
          "INVALID_FIXTURE",
          `${label}[${i}].operation must be a string without control characters.`,
        );
      }
      entry.operation = operation;
    }
    out.push(entry);
  }
  return out;
}

function validateExpectation(raw: unknown, label: string): ReplayExpectation {
  const obj = assertStrictObject(raw, EXPECT_KEYS, label);
  const parityStatus = obj["parityStatus"];
  if (
    typeof parityStatus !== "string" ||
    !OUTPUT_PARITY_STATUS_SET.has(parityStatus)
  ) {
    throw new DiffConfigError(
      "INVALID_FIXTURE",
      `${label}.parityStatus must be one of match, mismatch, error, baseline_only, candidate_only.`,
    );
  }
  const driftDetected = obj["driftDetected"];
  if (typeof driftDetected !== "boolean") {
    throw new DiffConfigError(
      "INVALID_FIXTURE",
      `${label}.driftDetected must be a boolean.`,
    );
  }

  const expectation: ReplayExpectation = {
    parityStatus: parityStatus as Exclude<ParityStatus, "pending">,
    driftDetected,
  };

  if (obj["expectedDiffKinds"] !== undefined) {
    const rawKinds = obj["expectedDiffKinds"];
    if (!Array.isArray(rawKinds) || rawKinds.length > 64) {
      throw new DiffConfigError(
        "INVALID_FIXTURE",
        `${label}.expectedDiffKinds must be an array of at most 64 diff kinds.`,
      );
    }
    const kinds: DiffKind[] = [];
    for (let i = 0; i < rawKinds.length; i += 1) {
      const k = rawKinds[i];
      if (typeof k !== "string" || !DIFF_KIND_SET.has(k)) {
        throw new DiffConfigError(
          "INVALID_FIXTURE",
          `${label}.expectedDiffKinds[${i}] is not a valid diff kind.`,
        );
      }
      kinds.push(k as DiffKind);
    }
    expectation.expectedDiffKinds = kinds;
  }

  if (obj["expectedStrippedPaths"] !== undefined) {
    const rawPaths = obj["expectedStrippedPaths"];
    if (!Array.isArray(rawPaths) || rawPaths.length > 64) {
      throw new DiffConfigError(
        "INVALID_FIXTURE",
        `${label}.expectedStrippedPaths must be an array of at most 64 strings.`,
      );
    }
    const paths: string[] = [];
    for (let i = 0; i < rawPaths.length; i += 1) {
      const p = rawPaths[i];
      if (
        typeof p !== "string" ||
        p.length === 0 ||
        p.length > 256 ||
        CONTROL_CHAR_PATTERN.test(p)
      ) {
        throw new DiffConfigError(
          "INVALID_FIXTURE",
          `${label}.expectedStrippedPaths[${i}] must be a non-empty string without control chars.`,
        );
      }
      paths.push(p);
    }
    expectation.expectedStrippedPaths = paths;
  }

  if (obj["maxEntries"] !== undefined) {
    const maxEntries = obj["maxEntries"];
    if (
      typeof maxEntries !== "number" ||
      !Number.isInteger(maxEntries) ||
      maxEntries < 0
    ) {
      throw new DiffConfigError(
        "INVALID_FIXTURE",
        `${label}.maxEntries must be a non-negative integer.`,
      );
    }
    expectation.maxEntries = maxEntries;
  }

  if (obj["expectTruncated"] !== undefined) {
    const expectTruncated = obj["expectTruncated"];
    if (typeof expectTruncated !== "boolean") {
      throw new DiffConfigError(
        "INVALID_FIXTURE",
        `${label}.expectTruncated must be a boolean.`,
      );
    }
    expectation.expectTruncated = expectTruncated;
  }

  return expectation;
}

function validateFixtureSetObject(raw: unknown): ReplayFixtureSet {
  const root = assertStrictObject(raw, TOP_LEVEL_KEYS, "Fixture set");

  if (root["schemaVersion"] !== "1.0.0") {
    throw new DiffConfigError(
      "INVALID_FIXTURE",
      "Fixture set schemaVersion must be '1.0.0'.",
    );
  }

  const name = root["name"];
  if (
    typeof name !== "string" ||
    name.length === 0 ||
    name.length > 128 ||
    CONTROL_CHAR_PATTERN.test(name)
  ) {
    throw new DiffConfigError(
      "INVALID_FIXTURE",
      "Fixture set name must be a non-empty string (<= 128 chars, no control chars).",
    );
  }

  let defaults: DiffConfig | undefined;
  if (root["defaults"] !== undefined) {
    // Validate defaults strictly via normalizeDiffConfig.
    normalizeDiffConfig(root["defaults"] as DiffConfig);
    defaults = root["defaults"] as DiffConfig;
  }

  const rawCases = root["cases"];
  if (!Array.isArray(rawCases)) {
    throw new DiffConfigError(
      "INVALID_FIXTURE",
      "Fixture set cases must be an array.",
    );
  }
  if (rawCases.length === 0 || rawCases.length > MAX_FIXTURE_CASES) {
    throw new DiffConfigError(
      "INVALID_FIXTURE",
      `Fixture set must contain between 1 and ${MAX_FIXTURE_CASES} cases.`,
    );
  }

  const seenIds = new Set<string>();
  const cases: ReplayFixtureCase[] = [];

  for (let i = 0; i < rawCases.length; i += 1) {
    const label = `cases[${i}]`;
    const cObj = assertStrictObject(rawCases[i], CASE_KEYS, label);

    const id = cObj["id"];
    if (typeof id !== "string" || !CASE_ID_PATTERN.test(id)) {
      throw new DiffConfigError(
        "INVALID_FIXTURE",
        `${label}.id must match /^[A-Za-z0-9._:-]{1,128}$/.`,
      );
    }
    if (seenIds.has(id)) {
      throw new DiffConfigError(
        "INVALID_FIXTURE",
        `Duplicate fixture case id '${scrubReportText(id)}'.`,
      );
    }
    seenIds.add(id);

    const parsedCase: ReplayFixtureCase = {
      id,
      expect: validateExpectation(cObj["expect"], `${label}.expect`),
    };

    if (cObj["description"] !== undefined) {
      const desc = cObj["description"];
      if (
        typeof desc !== "string" ||
        desc.length > 512 ||
        CONTROL_CHAR_PATTERN.test(desc)
      ) {
        throw new DiffConfigError(
          "INVALID_FIXTURE",
          `${label}.description must be a string (<= 512 chars, no control chars).`,
        );
      }
      parsedCase.description = desc;
    }

    if (cObj["baseline"] !== undefined) {
      parsedCase.baseline = validateResponseSide(
        cObj["baseline"],
        `${label}.baseline`,
      );
    }
    if (cObj["candidate"] !== undefined) {
      parsedCase.candidate = validateResponseSide(
        cObj["candidate"],
        `${label}.candidate`,
      );
    }
    if (cObj["dbMutations"] !== undefined) {
      parsedCase.dbMutations = validateDbMutations(
        cObj["dbMutations"],
        `${label}.dbMutations`,
      );
    }
    if (cObj["config"] !== undefined) {
      normalizeDiffConfig(cObj["config"] as DiffConfig);
      parsedCase.config = cObj["config"] as DiffConfig;
    }

    cases.push(parsedCase);
  }

  const result: ReplayFixtureSet = {
    schemaVersion: "1.0.0",
    name,
    cases,
  };
  if (defaults !== undefined) {
    result.defaults = defaults;
  }
  return result;
}

/**
 * Safely load, decode (fatal UTF-8), scan, and strictly validate a replay fixture JSON file.
 */
export function loadReplayFixtureFile(filePath: string): ReplayFixtureSet {
  assertSafeFilePath(filePath, "Fixture");

  const resolvedPath = path.resolve(filePath);
  let lstat: fs.Stats;
  try {
    lstat = fs.lstatSync(resolvedPath);
  } catch {
    throw new DiffConfigError(
      "FIXTURE_IO_ERROR",
      "Unable to inspect fixture file.",
    );
  }

  if (lstat.isSymbolicLink()) {
    throw new DiffConfigError(
      "FIXTURE_IO_ERROR",
      "Fixture path must not be a symbolic link.",
    );
  }
  if (!lstat.isFile()) {
    throw new DiffConfigError(
      "FIXTURE_IO_ERROR",
      "Fixture path must refer to a regular file.",
    );
  }

  const noFollow = fs.constants.O_NOFOLLOW ?? 0;
  let fd: number;
  try {
    fd = fs.openSync(resolvedPath, fs.constants.O_RDONLY | noFollow);
  } catch {
    throw new DiffConfigError(
      "FIXTURE_IO_ERROR",
      "Unable to open fixture file safely.",
    );
  }

  let buffer: Buffer;
  try {
    const fstat = fs.fstatSync(fd);
    if (!fstat.isFile()) {
      throw new DiffConfigError(
        "FIXTURE_IO_ERROR",
        "Fixture descriptor is not a regular file.",
      );
    }
    if (fstat.size > MAX_FIXTURE_FILE_BYTES) {
      throw new DiffConfigError(
        "LIMIT_EXCEEDED",
        `Fixture file exceeds maximum size of ${MAX_FIXTURE_FILE_BYTES} bytes.`,
      );
    }

    // Bounded read loop guarding against file growth between fstat and read.
    const chunks: Buffer[] = [];
    let totalRead = 0;
    const readChunkSize = 65_536;
    const scratch = Buffer.allocUnsafe(readChunkSize);

    while (true) {
      const remainingAllowance = MAX_FIXTURE_FILE_BYTES + 1 - totalRead;
      const toRead = Math.min(readChunkSize, remainingAllowance);
      const bytesRead = fs.readSync(fd, scratch, 0, toRead, null);
      if (bytesRead === 0) {
        break;
      }
      totalRead += bytesRead;
      if (totalRead > MAX_FIXTURE_FILE_BYTES) {
        throw new DiffConfigError(
          "LIMIT_EXCEEDED",
          `Fixture file exceeds maximum size of ${MAX_FIXTURE_FILE_BYTES} bytes.`,
        );
      }
      chunks.push(Buffer.from(scratch.subarray(0, bytesRead)));
    }
    buffer = Buffer.concat(chunks, totalRead);
  } finally {
    fs.closeSync(fd);
  }

  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(buffer);
  } catch {
    throw new DiffConfigError(
      "INVALID_FIXTURE",
      "Fixture file is not valid UTF-8.",
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new DiffConfigError(
      "INVALID_FIXTURE",
      "Fixture file contains invalid JSON.",
    );
  }

  scanParsedJsonSafety(parsed);
  return validateFixtureSetObject(parsed);
}

function mergeConfigs(
  defaults: DiffConfig | undefined,
  override: DiffConfig | undefined,
): DiffConfig | undefined {
  if (defaults === undefined && override === undefined) {
    return undefined;
  }
  const merged = Object.create(null) as DiffConfig;
  if (defaults !== undefined) {
    Object.assign(merged, defaults);
  }
  if (override !== undefined) {
    Object.assign(merged, override);
  }
  return merged;
}

/**
 * Execute all cases in a validated replay fixture set deterministically.
 */
export function runReplayFixtureSet(
  fixtureSet: ReplayFixtureSet,
): ReplayReport {
  scanParsedJsonSafety(fixtureSet);
  const validated = validateFixtureSetObject(fixtureSet);

  const cases: ReplayCaseResult[] = [];
  let passed = 0;
  let failed = 0;

  for (let i = 0; i < validated.cases.length; i += 1) {
    const fixtureCase = validated.cases[i];
    if (fixtureCase === undefined) {
      continue;
    }

    const mergedConfig = mergeConfigs(validated.defaults, fixtureCase.config);
    const actual = compareResponses({
      baseline: fixtureCase.baseline,
      candidate: fixtureCase.candidate,
      dbMutations: fixtureCase.dbMutations,
      config: mergedConfig,
    });

    const failures: string[] = [];
    const exp = fixtureCase.expect;

    if (actual.parityStatus !== exp.parityStatus) {
      failures.push(
        `parityStatus expected '${exp.parityStatus}', got '${actual.parityStatus}'`,
      );
    }
    if (actual.driftDetected !== exp.driftDetected) {
      failures.push(
        `driftDetected expected '${exp.driftDetected}', got '${actual.driftDetected}'`,
      );
    }

    if (exp.expectedDiffKinds !== undefined) {
      const actualKinds = new Set(actual.diffSummary.entries.map((e) => e.kind));
      for (let k = 0; k < exp.expectedDiffKinds.length; k += 1) {
        const expectedKind = exp.expectedDiffKinds[k];
        if (expectedKind !== undefined && !actualKinds.has(expectedKind)) {
          failures.push(`missing expected diff kind '${expectedKind}'`);
        }
      }
    }

    if (exp.expectedStrippedPaths !== undefined) {
      const actualStripped = new Set(actual.diffSummary.strippedPaths);
      for (let s = 0; s < exp.expectedStrippedPaths.length; s += 1) {
        const expectedPath = exp.expectedStrippedPaths[s];
        if (expectedPath !== undefined && !actualStripped.has(expectedPath)) {
          failures.push(
            `missing expected stripped path '${scrubReportText(expectedPath)}'`,
          );
        }
      }
    }

    if (
      exp.maxEntries !== undefined &&
      actual.diffSummary.entries.length > exp.maxEntries
    ) {
      failures.push(
        `entries length ${actual.diffSummary.entries.length} exceeded expected maxEntries ${exp.maxEntries}`,
      );
    }

    if (
      exp.expectTruncated !== undefined &&
      actual.diffSummary.truncated !== exp.expectTruncated
    ) {
      failures.push(
        `truncated expected '${exp.expectTruncated}', got '${actual.diffSummary.truncated}'`,
      );
    }

    const casePassed = failures.length === 0;
    if (casePassed) {
      passed += 1;
    } else {
      failed += 1;
    }

    cases.push({
      id: fixtureCase.id,
      passed: casePassed,
      expectedParityStatus: exp.parityStatus,
      actualParityStatus: actual.parityStatus,
      expectedDriftDetected: exp.driftDetected,
      actualDriftDetected: actual.driftDetected,
      failures,
      diffSummary: actual.diffSummary,
    });
  }

  return {
    schemaVersion: "1.0.0",
    fixtureName: validated.name,
    total: cases.length,
    passed,
    failed,
    cases,
  };
}

/**
 * Format a replay report deterministically as scrubbed text or JSON.
 */
export function formatReplayReport(
  report: ReplayReport,
  format: ReplayReportFormat,
): string {
  const scrubbedCases: ReplayCaseResult[] = report.cases.map((c) => ({
    id: scrubReportText(c.id),
    passed: c.passed,
    expectedParityStatus: c.expectedParityStatus,
    actualParityStatus: c.actualParityStatus,
    expectedDriftDetected: c.expectedDriftDetected,
    actualDriftDetected: c.actualDriftDetected,
    failures: c.failures.map((f) => scrubReportText(f)),
    diffSummary: c.diffSummary,
  }));

  const scrubbedReport: ReplayReport = {
    schemaVersion: report.schemaVersion,
    fixtureName: scrubReportText(report.fixtureName),
    total: report.total,
    passed: report.passed,
    failed: report.failed,
    cases: scrubbedCases,
  };

  if (format === "json") {
    return `${JSON.stringify(scrubbedReport, null, 2)}\n`;
  }

  const lines: string[] = [
    `DriftGuard Replay Report: ${scrubbedReport.fixtureName}`,
    `Summary: ${scrubbedReport.passed}/${scrubbedReport.total} passed, ${scrubbedReport.failed} failed`,
  ];

  for (let i = 0; i < scrubbedReport.cases.length; i += 1) {
    const c = scrubbedReport.cases[i];
    if (c === undefined) {
      continue;
    }
    const badge = c.passed ? "PASS" : "FAIL";
    lines.push(
      `[${badge}] ${c.id} (parity=${c.actualParityStatus}, drift=${c.actualDriftDetected}, diffs=${c.diffSummary.totalDiffCount})`,
    );
    for (let j = 0; j < c.failures.length; j += 1) {
      const failure = c.failures[j];
      if (failure !== undefined) {
        lines.push(`  - ${failure}`);
      }
    }
  }

  return `${lines.join("\n")}\n`;
}

function pathsAlias(outPath: string, inputPath: string): boolean {
  const resolvedOut = path.resolve(outPath);
  const resolvedIn = path.resolve(inputPath);
  if (resolvedOut === resolvedIn) {
    return true;
  }

  // Normalize Windows case-insensitivity on resolved path comparison as well.
  if (
    process.platform === "win32" &&
    resolvedOut.toLowerCase() === resolvedIn.toLowerCase()
  ) {
    return true;
  }

  // Check realpath aliasing via parent directories so symlinked dir aliases are blocked.
  try {
    const realOutParent = fs.realpathSync(path.dirname(resolvedOut));
    const realInParent = fs.realpathSync(path.dirname(resolvedIn));
    const canonicalOut = path.join(realOutParent, path.basename(resolvedOut));
    const canonicalIn = path.join(realInParent, path.basename(resolvedIn));
    if (canonicalOut === canonicalIn) {
      return true;
    }
    if (
      process.platform === "win32" &&
      canonicalOut.toLowerCase() === canonicalIn.toLowerCase()
    ) {
      return true;
    }
  } catch {
    // If parent dir doesn't exist yet, fall through to subsequent checks.
  }

  // Check hard-link / inode aliasing when both files exist.
  try {
    const outStat = fs.lstatSync(resolvedOut);
    const inStat = fs.lstatSync(resolvedIn);
    if (outStat.dev !== 0 && outStat.dev === inStat.dev && outStat.ino === inStat.ino) {
      return true;
    }
  } catch {
    // Target does not exist yet or cannot be stat'd here.
  }

  return false;
}

/**
 * Atomically write a replay report using an exclusive temp file (mode 0o600)
 * in the destination directory + `renameSync`. Rejects aliasing the input file,
 * symlinks, directories, and special files.
 */
export function writeReportSafely(
  outPath: string,
  content: string,
  inputPath?: string,
): void {
  assertSafeFilePath(outPath, "Output");

  const resolvedOut = path.resolve(outPath);
  if (inputPath !== undefined && pathsAlias(resolvedOut, inputPath)) {
    throw new DiffConfigError(
      "FIXTURE_IO_ERROR",
      "Output path must not alias the fixture input path.",
    );
  }

  let existingStat: fs.Stats | undefined;
  try {
    existingStat = fs.lstatSync(resolvedOut);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code !== "ENOENT") {
      throw new DiffConfigError(
        "FIXTURE_IO_ERROR",
        "Unable to inspect output path.",
      );
    }
  }

  if (existingStat !== undefined) {
    if (existingStat.isSymbolicLink()) {
      throw new DiffConfigError(
        "FIXTURE_IO_ERROR",
        "Output path must not be a symbolic link.",
      );
    }
    if (!existingStat.isFile()) {
      throw new DiffConfigError(
        "FIXTURE_IO_ERROR",
        "Output path must not refer to a directory or special file.",
      );
    }
  }

  const targetDir = path.dirname(resolvedOut);
  const tmpName = `.driftguard-replay-${process.pid}-${randomBytes(12).toString("hex")}.tmp`;
  const tmpPath = path.join(targetDir, tmpName);
  const noFollow = fs.constants.O_NOFOLLOW ?? 0;

  let fd: number;
  try {
    fd = fs.openSync(
      tmpPath,
      fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | noFollow,
      0o600,
    );
  } catch {
    throw new DiffConfigError(
      "FIXTURE_IO_ERROR",
      "Unable to create temporary output file safely.",
    );
  }

  try {
    const payload = Buffer.from(content, "utf8");
    let offset = 0;
    while (offset < payload.length) {
      const written = fs.writeSync(fd, payload, offset, payload.length - offset);
      if (written <= 0) {
        throw new Error("Zero bytes written to temporary output file.");
      }
      offset += written;
    }
    fs.closeSync(fd);
    fd = -1;
    fs.renameSync(tmpPath, resolvedOut);
  } catch {
    if (fd !== -1) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close error during cleanup.
      }
    }
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // Ignore unlink error during cleanup.
    }
    throw new DiffConfigError(
      "FIXTURE_IO_ERROR",
      "Failed to write replay report atomically.",
    );
  }
}
