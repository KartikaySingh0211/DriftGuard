/**
 * Public TypeScript contracts for `@driftguard/diff` — deterministic semantic
 * JSON diff engine and fixture replay runner.
 */

import type { JsonValue, ParityStatus } from "@driftguard/contracts";

export type NanPolicy = "mismatch" | "match";

export type DiffErrorCode =
  | "INVALID_CONFIG"
  | "INVALID_VOLATILE_PATH"
  | "SUPPRESSED_PROTECTED_PATH"
  | "INVALID_FIXTURE"
  | "FIXTURE_IO_ERROR"
  | "PROTOTYPE_POLLUTION"
  | "LIMIT_EXCEEDED"
  | "CYCLE_DETECTED"
  | "INTERNAL_ERROR";

export class DiffConfigError extends Error {
  public readonly code: DiffErrorCode;

  public constructor(code: DiffErrorCode, message: string) {
    super(message);
    this.name = "DiffConfigError";
    this.code = code;
  }
}

export type VolatilePathSegment =
  | { readonly kind: "property"; readonly name: string }
  | { readonly kind: "wildcard" }
  | { readonly kind: "array_wildcard" }
  | { readonly kind: "index"; readonly index: number };

export interface ParsedVolatilePath {
  readonly raw: string;
  readonly canonical: string;
  readonly segments: readonly VolatilePathSegment[];
}

export interface DiffConfig {
  epsilon?: number | undefined;
  relativeEpsilon?: number | undefined;
  nanPolicy?: NanPolicy | undefined;
  treatMissingAsNull?: boolean | undefined;
  ignoreArrayOrder?: boolean | undefined;
  volatilePaths?: readonly string[] | undefined;
  maxDepth?: number | undefined;
  maxNodes?: number | undefined;
  maxKeysPerObject?: number | undefined;
  maxArrayLength?: number | undefined;
  maxUnorderedArrayLength?: number | undefined;
  maxEntries?: number | undefined;
  maxValuePreviewChars?: number | undefined;
  maxSummaryBytes?: number | undefined;
}

export interface NormalizedDiffConfig {
  readonly epsilon: number;
  readonly relativeEpsilon: number;
  readonly nanPolicy: NanPolicy;
  readonly treatMissingAsNull: boolean;
  readonly ignoreArrayOrder: boolean;
  readonly volatilePaths: readonly string[];
  readonly compiledVolatilePaths: readonly ParsedVolatilePath[];
  readonly maxDepth: number;
  readonly maxNodes: number;
  readonly maxKeysPerObject: number;
  readonly maxArrayLength: number;
  readonly maxUnorderedArrayLength: number;
  readonly maxEntries: number;
  readonly maxValuePreviewChars: number;
  readonly maxSummaryBytes: number;
}

export type DiffKind =
  | "status_mismatch"
  | "missing_baseline"
  | "missing_candidate"
  | "missing_both"
  | "type_mismatch"
  | "value_mismatch"
  | "missing_key"
  | "extra_key"
  | "array_length_mismatch"
  | "array_element_mismatch"
  | "db_drift"
  | "limit_exceeded"
  | "cycle_detected"
  | "prototype_pollution"
  | "internal_error";

export interface DiffEntry {
  path: string;
  kind: DiffKind;
  baseline?: JsonValue | undefined;
  candidate?: JsonValue | undefined;
  message?: string | undefined;
}

export interface BoundedDiffSummary {
  statusMatch: boolean | null;
  dbDriftDetected: boolean;
  entries: DiffEntry[];
  totalDiffCount: number;
  omittedCount: number;
  strippedPaths: string[];
  strippedCount: number;
  strippedTruncated: boolean;
  truncated: boolean;
  errorCode?: DiffErrorCode | undefined;
  redactionApplied: true;
  redactionVersion: string;
}

export interface ResponseSideInput {
  status: number;
  body?: unknown;
}

export interface DbMutationSummaryInput {
  driftAgainstBaseline: boolean;
  runtimeSide?: string | undefined;
  tableName?: string | undefined;
  operation?: string | undefined;
}

export interface TraceComparisonInput {
  baseline?: ResponseSideInput | undefined;
  candidate?: ResponseSideInput | undefined;
  dbMutations?: readonly DbMutationSummaryInput[] | undefined;
  config?: DiffConfig | undefined;
}

export interface TraceComparisonResult {
  parityStatus: ParityStatus;
  driftDetected: boolean;
  diffSummary: BoundedDiffSummary;
}

export interface ReplayExpectation {
  parityStatus: Exclude<ParityStatus, "pending">;
  driftDetected: boolean;
  expectedDiffKinds?: readonly DiffKind[] | undefined;
  expectedStrippedPaths?: readonly string[] | undefined;
  maxEntries?: number | undefined;
  expectTruncated?: boolean | undefined;
}

export interface ReplayFixtureCase {
  id: string;
  description?: string | undefined;
  baseline?: ResponseSideInput | undefined;
  candidate?: ResponseSideInput | undefined;
  dbMutations?: readonly DbMutationSummaryInput[] | undefined;
  config?: DiffConfig | undefined;
  expect: ReplayExpectation;
}

export interface ReplayFixtureSet {
  schemaVersion: "1.0.0";
  name: string;
  defaults?: DiffConfig | undefined;
  cases: readonly ReplayFixtureCase[];
}

export interface ReplayCaseResult {
  id: string;
  passed: boolean;
  expectedParityStatus: ParityStatus;
  actualParityStatus: ParityStatus;
  expectedDriftDetected: boolean;
  actualDriftDetected: boolean;
  failures: string[];
  diffSummary: BoundedDiffSummary;
}

export type ReplayReportFormat = "text" | "json";

export interface ReplayReport {
  schemaVersion: "1.0.0";
  fixtureName: string;
  total: number;
  passed: number;
  failed: number;
  cases: ReplayCaseResult[];
}
