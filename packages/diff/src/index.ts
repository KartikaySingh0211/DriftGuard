/**
 * `@driftguard/diff` public API surface.
 */

export * from "./types.js";
export {
  MAX_VOLATILE_PATH_LENGTH,
  MAX_VOLATILE_PATH_PATTERNS,
  MAX_VOLATILE_SEGMENT_LENGTH,
  PROTECTED_DIFF_KEYS,
  compileVolatilePaths,
  isProtectedDiffKey,
  matchesVolatilePath,
  parseVolatilePath,
} from "./paths.js";
export {
  DEFAULT_MAX_ENTRIES,
  DEFAULT_MAX_NODES,
  DEFAULT_MAX_UNORDERED_ARRAY_LENGTH,
  DEFAULT_MAX_VALUE_PREVIEW_CHARS,
  MAX_ALLOWED_ENTRIES,
  MAX_ALLOWED_VALUE_PREVIEW_CHARS,
  MAX_STRIPPED_PATHS,
  MIN_SUMMARY_BYTES,
  compareResponses,
  diffJsonValues,
  normalizeDiffConfig,
} from "./diff.js";
export {
  MAX_FIXTURE_CASES,
  MAX_FIXTURE_FILE_BYTES,
  MAX_FIXTURE_JSON_DEPTH,
  MAX_FIXTURE_JSON_NODES,
  formatReplayReport,
  loadReplayFixtureFile,
  runReplayFixtureSet,
  writeReportSafely,
} from "./replay.js";
