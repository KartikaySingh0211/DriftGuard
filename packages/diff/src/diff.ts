/**
 * Deterministic semantic JSON diff engine (`@driftguard/diff`).
 *
 * Security & determinism invariants:
 *   - Zero Date.now(), Math.random(), localeCompare, or timezone dependence.
 *   - Prototype-safe containers (`Object.create(null)`) and own-key inspection via
 *     `Object.getOwnPropertyNames` (catches non-enumerable `__proto__`/`constructor`/`prototype`).
 *   - Active ancestor WeakSet cycle detection + hard node/depth/key/array traversal budgets.
 *   - Any cycle, limit breach, or prototype-pollution detection fails closed to
 *     `parityStatus: "error"`, `driftDetected: true` (never `"match"`).
 *   - Context-aware secret/PII redaction AFTER exact comparison (never pre-redacts inputs).
 *     Inside a sensitive subtree, both preview values become `"[REDACTED]"` with zero
 *     deltas, lengths, hashes, prefixes, or suffixes leaked.
 *   - Defense-in-depth byte-budget enforcement matching PostgreSQL `jsonb::text` length.
 */

import {
  CONTROL_CHAR_GLOBAL_PATTERN,
  CONTROL_CHAR_PATTERN,
  MAX_DB_MUTATIONS_PER_TRACE,
  MAX_DIFF_SUMMARY_BYTES,
  MAX_ELEMENTS_PER_ARRAY,
  MAX_HTTP_STATUS,
  MAX_KEYS_PER_OBJECT,
  MAX_REDACTION_DEPTH,
  MIN_HTTP_STATUS,
  PROTOTYPE_POLLUTION_KEYS,
  REDACTION_MARKERS,
  REDACTION_VERSION,
  estimatePgJsonbByteLength,
  isSensitiveJsonKey,
  redactJsonValue,
  redactStringValue,
} from "@driftguard/contracts";
import { compileVolatilePaths, matchesVolatilePath } from "./paths.js";
import {
  DiffConfigError,
  type BoundedDiffSummary,
  type DiffConfig,
  type DiffEntry,
  type DiffErrorCode,
  type DiffKind,
  type NanPolicy,
  type NormalizedDiffConfig,
  type TraceComparisonInput,
  type TraceComparisonResult,
} from "./types.js";
import type { JsonValue, ParityStatus } from "@driftguard/contracts";

export const DEFAULT_MAX_NODES = 50_000 as const;
export const DEFAULT_MAX_UNORDERED_ARRAY_LENGTH = 100 as const;
export const DEFAULT_MAX_ENTRIES = 50 as const;
export const MAX_ALLOWED_ENTRIES = 500 as const;
export const DEFAULT_MAX_VALUE_PREVIEW_CHARS = 128 as const;
export const MAX_ALLOWED_VALUE_PREVIEW_CHARS = 1_024 as const;
export const MIN_SUMMARY_BYTES = 256 as const;
export const MAX_STRIPPED_PATHS = 64 as const;
const MAX_FORMATTED_PATH_CHARS = 512 as const;
const MAX_PATH_SEGMENT_DISPLAY_CHARS = 64 as const;

const MISSING_SENTINEL: unique symbol = Symbol("driftguard.diff.missing");
const SAFE_PATH_IDENT_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

const ALLOWED_CONFIG_KEYS: ReadonlySet<string> = new Set([
  "epsilon",
  "relativeEpsilon",
  "nanPolicy",
  "treatMissingAsNull",
  "ignoreArrayOrder",
  "volatilePaths",
  "maxDepth",
  "maxNodes",
  "maxKeysPerObject",
  "maxArrayLength",
  "maxUnorderedArrayLength",
  "maxEntries",
  "maxValuePreviewChars",
  "maxSummaryBytes",
]);

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function hasPrototypePollutionOwnKey(value: object): boolean {
  const names = Object.getOwnPropertyNames(value);
  for (let i = 0; i < names.length; i += 1) {
    const name = names[i];
    if (name !== undefined && PROTOTYPE_POLLUTION_KEYS.has(name)) {
      return true;
    }
  }
  return false;
}

function isPlainObjectLike(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const tag = Object.prototype.toString.call(value);
  return tag === "[object Object]";
}

function assertPositiveIntInRange(
  name: string,
  value: unknown,
  min: number,
  max: number,
  fallback: number,
): number {
  if (value === undefined) {
    return fallback;
  }
  if (
    typeof value !== "number" ||
    !Number.isInteger(value) ||
    value < min ||
    value > max
  ) {
    throw new DiffConfigError(
      "INVALID_CONFIG",
      `${name} must be an integer between ${min} and ${max}.`,
    );
  }
  return value;
}

function assertFiniteNonNegative(
  name: string,
  value: unknown,
  fallback: number,
): number {
  if (value === undefined) {
    return fallback;
  }
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    throw new DiffConfigError(
      "INVALID_CONFIG",
      `${name} must be a finite number >= 0.`,
    );
  }
  return value;
}

function assertBoolean(
  name: string,
  value: unknown,
  fallback: boolean,
): boolean {
  if (value === undefined) {
    return fallback;
  }
  if (typeof value !== "boolean") {
    throw new DiffConfigError("INVALID_CONFIG", `${name} must be a boolean.`);
  }
  return value;
}

/**
 * Strictly validate and normalize diff configuration.
 * Throws `DiffConfigError` on invalid bounds, unknown keys, prototype pollution,
 * invalid volatile path syntax, or anti-suppression violations.
 */
export function normalizeDiffConfig(config?: DiffConfig): NormalizedDiffConfig {
  if (config === undefined) {
    return {
      epsilon: 0,
      relativeEpsilon: 0,
      nanPolicy: "mismatch",
      treatMissingAsNull: false,
      ignoreArrayOrder: false,
      volatilePaths: [],
      compiledVolatilePaths: [],
      maxDepth: MAX_REDACTION_DEPTH,
      maxNodes: DEFAULT_MAX_NODES,
      maxKeysPerObject: MAX_KEYS_PER_OBJECT,
      maxArrayLength: MAX_ELEMENTS_PER_ARRAY,
      maxUnorderedArrayLength: DEFAULT_MAX_UNORDERED_ARRAY_LENGTH,
      maxEntries: DEFAULT_MAX_ENTRIES,
      maxValuePreviewChars: DEFAULT_MAX_VALUE_PREVIEW_CHARS,
      maxSummaryBytes: MAX_DIFF_SUMMARY_BYTES,
    };
  }

  if (typeof config !== "object" || config === null || Array.isArray(config)) {
    throw new DiffConfigError(
      "INVALID_CONFIG",
      "Diff config must be a plain object.",
    );
  }

  if (hasPrototypePollutionOwnKey(config)) {
    throw new DiffConfigError(
      "PROTOTYPE_POLLUTION",
      "Diff config must not contain prototype-pollution keys.",
    );
  }

  const keys = Object.getOwnPropertyNames(config);
  for (let i = 0; i < keys.length; i += 1) {
    const key = keys[i];
    if (key === undefined) {
      continue;
    }
    if (!Object.prototype.propertyIsEnumerable.call(config, key)) {
      continue;
    }
    if (!ALLOWED_CONFIG_KEYS.has(key)) {
      throw new DiffConfigError(
        "INVALID_CONFIG",
        `Unknown diff config option '${scrubTextInline(key, 64)}'.`,
      );
    }
  }

  const epsilon = assertFiniteNonNegative("epsilon", config.epsilon, 0);
  const relativeEpsilon = assertFiniteNonNegative(
    "relativeEpsilon",
    config.relativeEpsilon,
    0,
  );

  let nanPolicy: NanPolicy = "mismatch";
  if (config.nanPolicy !== undefined) {
    if (config.nanPolicy !== "mismatch" && config.nanPolicy !== "match") {
      throw new DiffConfigError(
        "INVALID_CONFIG",
        "nanPolicy must be 'mismatch' or 'match'.",
      );
    }
    nanPolicy = config.nanPolicy;
  }

  const treatMissingAsNull = assertBoolean(
    "treatMissingAsNull",
    config.treatMissingAsNull,
    false,
  );
  const ignoreArrayOrder = assertBoolean(
    "ignoreArrayOrder",
    config.ignoreArrayOrder,
    false,
  );

  const rawVolatilePaths = config.volatilePaths ?? [];
  const compiledVolatilePaths = compileVolatilePaths(rawVolatilePaths);
  const volatilePaths = compiledVolatilePaths.map((entry) => entry.raw);

  const maxDepth = assertPositiveIntInRange(
    "maxDepth",
    config.maxDepth,
    1,
    MAX_REDACTION_DEPTH,
    MAX_REDACTION_DEPTH,
  );
  const maxNodes = assertPositiveIntInRange(
    "maxNodes",
    config.maxNodes,
    1,
    DEFAULT_MAX_NODES,
    DEFAULT_MAX_NODES,
  );
  const maxKeysPerObject = assertPositiveIntInRange(
    "maxKeysPerObject",
    config.maxKeysPerObject,
    1,
    MAX_KEYS_PER_OBJECT,
    MAX_KEYS_PER_OBJECT,
  );
  const maxArrayLength = assertPositiveIntInRange(
    "maxArrayLength",
    config.maxArrayLength,
    1,
    MAX_ELEMENTS_PER_ARRAY,
    MAX_ELEMENTS_PER_ARRAY,
  );
  const maxUnorderedArrayLength = assertPositiveIntInRange(
    "maxUnorderedArrayLength",
    config.maxUnorderedArrayLength,
    1,
    DEFAULT_MAX_UNORDERED_ARRAY_LENGTH,
    DEFAULT_MAX_UNORDERED_ARRAY_LENGTH,
  );
  const maxEntries = assertPositiveIntInRange(
    "maxEntries",
    config.maxEntries,
    1,
    MAX_ALLOWED_ENTRIES,
    DEFAULT_MAX_ENTRIES,
  );
  const maxValuePreviewChars = assertPositiveIntInRange(
    "maxValuePreviewChars",
    config.maxValuePreviewChars,
    1,
    MAX_ALLOWED_VALUE_PREVIEW_CHARS,
    DEFAULT_MAX_VALUE_PREVIEW_CHARS,
  );
  const maxSummaryBytes = assertPositiveIntInRange(
    "maxSummaryBytes",
    config.maxSummaryBytes,
    MIN_SUMMARY_BYTES,
    MAX_DIFF_SUMMARY_BYTES,
    MAX_DIFF_SUMMARY_BYTES,
  );

  return {
    epsilon,
    relativeEpsilon,
    nanPolicy,
    treatMissingAsNull,
    ignoreArrayOrder,
    volatilePaths,
    compiledVolatilePaths,
    maxDepth,
    maxNodes,
    maxKeysPerObject,
    maxArrayLength,
    maxUnorderedArrayLength,
    maxEntries,
    maxValuePreviewChars,
    maxSummaryBytes,
  };
}

function scrubTextInline(input: string, maxChars: number): string {
  const redacted = redactStringValue(input).value;
  // Replace control chars with space (never "") so split secrets cannot be reassembled.
  const cleaned = redacted.replace(CONTROL_CHAR_GLOBAL_PATTERN, " ");
  if (cleaned.length <= maxChars) {
    return cleaned;
  }
  if (maxChars <= 3) {
    return cleaned.slice(0, maxChars);
  }
  return `${cleaned.slice(0, maxChars - 3)}...`;
}

function formatPath(segments: readonly (string | number)[]): string {
  let out = "$";
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i];
    if (seg === undefined) {
      continue;
    }
    if (typeof seg === "number") {
      out += `[${seg}]`;
    } else {
      const scrubbed = scrubTextInline(seg, MAX_PATH_SEGMENT_DISPLAY_CHARS);
      if (SAFE_PATH_IDENT_PATTERN.test(scrubbed) && !CONTROL_CHAR_PATTERN.test(scrubbed)) {
        out += `.${scrubbed}`;
      } else {
        out += `[${JSON.stringify(scrubbed)}]`;
      }
    }
    if (out.length > MAX_FORMATTED_PATH_CHARS) {
      return `${out.slice(0, MAX_FORMATTED_PATH_CHARS - 14)}...[truncated]`;
    }
  }
  return out;
}

function formatNonSensitivePreview(
  value: unknown,
  maxChars: number,
): JsonValue | undefined {
  if (value === MISSING_SENTINEL || value === undefined) {
    return undefined;
  }
  if (value === null || typeof value === "boolean") {
    return value;
  }
  if (typeof value === "number") {
    if (Number.isNaN(value)) {
      return "[NON_FINITE:NaN]";
    }
    if (value === Infinity) {
      return "[NON_FINITE:Infinity]";
    }
    if (value === -Infinity) {
      return "[NON_FINITE:-Infinity]";
    }
    return value === 0 ? 0 : value;
  }
  if (typeof value === "string") {
    return scrubTextInline(value, maxChars);
  }
  if (Array.isArray(value)) {
    return `[array(len=${value.length})]`;
  }
  if (isPlainObjectLike(value)) {
    let count = 0;
    const names = Object.getOwnPropertyNames(value);
    for (let i = 0; i < names.length; i += 1) {
      const name = names[i];
      if (name !== undefined && Object.prototype.propertyIsEnumerable.call(value, name)) {
        count += 1;
      }
    }
    return `[object(keys=${count})]`;
  }
  return `[${typeof value}]`;
}

function classifyValue(value: unknown): string {
  if (value === MISSING_SENTINEL) {
    return "missing";
  }
  if (value === null) {
    return "null";
  }
  const t = typeof value;
  if (t === "boolean" || t === "number" || t === "string") {
    return t;
  }
  if (Array.isArray(value)) {
    return "array";
  }
  if (isPlainObjectLike(value)) {
    return "object";
  }
  return "unsupported";
}

/**
 * Overflow-safe numeric equality with NaN, Infinity, -0, absolute epsilon, and relative epsilon.
 */
function numbersEqual(
  rawA: number,
  rawB: number,
  epsilon: number,
  relativeEpsilon: number,
  nanPolicy: NanPolicy,
): boolean {
  const a = rawA === 0 ? 0 : rawA;
  const b = rawB === 0 ? 0 : rawB;

  if (Number.isNaN(a) || Number.isNaN(b)) {
    return Number.isNaN(a) && Number.isNaN(b) && nanPolicy === "match";
  }

  if (!Number.isFinite(a) || !Number.isFinite(b)) {
    return a === b;
  }

  if (a === b) {
    return true;
  }

  if (epsilon === 0 && relativeEpsilon === 0) {
    return false;
  }

  const absA = Math.abs(a);
  const absB = Math.abs(b);
  const maxAbs = Math.max(absA, absB);

  // Guard against IEEE-754 overflow when subtracting opposite-signed extreme magnitudes
  // (e.g. Number.MAX_VALUE vs -Number.MAX_VALUE).
  const oppositeSigns = (a >= 0) !== (b >= 0);
  if (oppositeSigns && absA > Number.MAX_VALUE - absB) {
    if (relativeEpsilon >= 2) {
      return true;
    }
    const halfDiff = absA * 0.5 + absB * 0.5;
    const halfAbsTol = epsilon * 0.5;
    const halfRelTol = maxAbs * 0.5 * relativeEpsilon;
    return halfDiff <= Math.max(halfAbsTol, halfRelTol);
  }

  const absDiff = Math.abs(a - b);
  if (absDiff <= epsilon) {
    return true;
  }

  if (relativeEpsilon > 0 && maxAbs > 0) {
    if (relativeEpsilon >= 1 && absDiff <= maxAbs) {
      return true;
    }
    return absDiff / maxAbs <= relativeEpsilon;
  }

  return false;
}

interface DiffContext {
  readonly config: NormalizedDiffConfig;
  readonly baselineAncestors: WeakSet<object>;
  readonly candidateAncestors: WeakSet<object>;
  readonly strippedSet: Set<string>;
  strippedPaths: string[];
  strippedCount: number;
  strippedTruncated: boolean;
  entries: DiffEntry[];
  totalDiffCount: number;
  omittedCount: number;
  truncated: boolean;
  nodesVisited: number;
  fatalErrorCode: DiffErrorCode | undefined;
}

function createDiffContext(config: NormalizedDiffConfig): DiffContext {
  return {
    config,
    baselineAncestors: new WeakSet<object>(),
    candidateAncestors: new WeakSet<object>(),
    strippedSet: new Set<string>(),
    strippedPaths: [],
    strippedCount: 0,
    strippedTruncated: false,
    entries: [],
    totalDiffCount: 0,
    omittedCount: 0,
    truncated: false,
    nodesVisited: 0,
    fatalErrorCode: undefined,
  };
}

function recordFormattedStrippedPath(
  ctx: DiffContext,
  formatted: string,
): void {
  ctx.strippedCount += 1;
  if (ctx.strippedSet.has(formatted)) {
    return;
  }
  ctx.strippedSet.add(formatted);
  if (ctx.strippedPaths.length < MAX_STRIPPED_PATHS) {
    ctx.strippedPaths.push(formatted);
  } else {
    ctx.strippedTruncated = true;
  }
}

function recordStrippedPath(
  ctx: DiffContext,
  segments: readonly (string | number)[],
): void {
  recordFormattedStrippedPath(ctx, formatPath(segments));
}

function recordEntry(
  ctx: DiffContext,
  segments: readonly (string | number)[],
  kind: DiffKind,
  baseline: unknown,
  candidate: unknown,
  inSensitiveSubtree: boolean,
  message?: string,
): void {
  ctx.totalDiffCount += 1;
  if (ctx.entries.length >= ctx.config.maxEntries) {
    ctx.omittedCount += 1;
    ctx.truncated = true;
    return;
  }

  const entry = Object.create(null) as DiffEntry;
  entry.path = formatPath(segments);
  entry.kind = kind;

  if (inSensitiveSubtree) {
    // Strictly scrub both sides with zero deltas, lengths, hashes, or prefixes.
    entry.baseline = REDACTION_MARKERS.VALUE;
    entry.candidate = REDACTION_MARKERS.VALUE;
    entry.message = "Sensitive field differs";
  } else {
    const bPreview = formatNonSensitivePreview(
      baseline,
      ctx.config.maxValuePreviewChars,
    );
    const cPreview = formatNonSensitivePreview(
      candidate,
      ctx.config.maxValuePreviewChars,
    );
    if (bPreview !== undefined) {
      entry.baseline = bPreview;
    }
    if (cPreview !== undefined) {
      entry.candidate = cPreview;
    }
    if (message !== undefined) {
      entry.message = scrubTextInline(message, ctx.config.maxValuePreviewChars);
    }
  }

  ctx.entries.push(entry);
}

function triggerFatal(
  ctx: DiffContext,
  segments: readonly (string | number)[],
  errorCode: DiffErrorCode,
  kind: DiffKind,
  message: string,
): void {
  if (ctx.fatalErrorCode === undefined) {
    ctx.fatalErrorCode = errorCode;
  }
  recordEntry(
    ctx,
    segments,
    kind,
    MISSING_SENTINEL,
    MISSING_SENTINEL,
    false,
    message,
  );
}

function isVolatileSegmentPath(
  config: NormalizedDiffConfig,
  segments: readonly (string | number)[],
): boolean {
  const patterns = config.compiledVolatilePaths;
  for (let i = 0; i < patterns.length; i += 1) {
    const pattern = patterns[i];
    if (pattern !== undefined && matchesVolatilePath(pattern, segments)) {
      return true;
    }
  }
  return false;
}

function extractSortedEnumerableKeys(
  obj: Record<string, unknown>,
  ctx: DiffContext,
  segments: readonly (string | number)[],
): string[] | null {
  if (hasPrototypePollutionOwnKey(obj)) {
    triggerFatal(
      ctx,
      segments,
      "PROTOTYPE_POLLUTION",
      "prototype_pollution",
      "Object contains forbidden prototype-pollution own key.",
    );
    return null;
  }

  const names = Object.getOwnPropertyNames(obj);
  const keys: string[] = [];
  for (let i = 0; i < names.length; i += 1) {
    const name = names[i];
    if (name !== undefined && Object.prototype.propertyIsEnumerable.call(obj, name)) {
      keys.push(name);
    }
  }

  if (keys.length > ctx.config.maxKeysPerObject) {
    triggerFatal(
      ctx,
      segments,
      "LIMIT_EXCEEDED",
      "limit_exceeded",
      `Object exceeds maxKeysPerObject limit of ${ctx.config.maxKeysPerObject}.`,
    );
    return null;
  }

  keys.sort(compareCodeUnits);
  return keys;
}

function visitNodeBudget(
  ctx: DiffContext,
  segments: readonly (string | number)[],
): boolean {
  ctx.nodesVisited += 1;
  if (ctx.nodesVisited > ctx.config.maxNodes) {
    triggerFatal(
      ctx,
      segments,
      "LIMIT_EXCEEDED",
      "limit_exceeded",
      `Traversal exceeded maxNodes limit of ${ctx.config.maxNodes}.`,
    );
    return false;
  }
  return true;
}

function scanSingleSubtreeSafety(
  root: unknown,
  ancestors: WeakSet<object>,
  segments: readonly (string | number)[],
  startDepth: number,
  ctx: DiffContext,
): boolean {
  type ScanFrame =
    | { readonly kind: "exit"; readonly obj: object }
    | {
        readonly kind: "visit";
        readonly value: unknown;
        readonly depth: number;
        readonly segments: readonly (string | number)[];
        readonly isRoot: boolean;
      };

  const stack: ScanFrame[] = [
    { kind: "visit", value: root, depth: startDepth, segments, isRoot: true },
  ];
  const addedAncestors: object[] = [];

  try {
    while (stack.length > 0) {
      const frame = stack.pop();
      if (frame === undefined) {
        continue;
      }
      if (frame.kind === "exit") {
        ancestors.delete(frame.obj);
        continue;
      }

      if (!frame.isRoot && !visitNodeBudget(ctx, frame.segments)) {
        return false;
      }

      if (frame.depth > ctx.config.maxDepth) {
        triggerFatal(
          ctx,
          frame.segments,
          "LIMIT_EXCEEDED",
          "limit_exceeded",
          `Traversal exceeded maxDepth limit of ${ctx.config.maxDepth}.`,
        );
        return false;
      }

      const valType = classifyValue(frame.value);
      if (valType === "unsupported") {
        triggerFatal(
          ctx,
          frame.segments,
          "INTERNAL_ERROR",
          "type_mismatch",
          "Unsupported non-JSON value encountered during diff.",
        );
        return false;
      }
      if (valType !== "array" && valType !== "object") {
        continue;
      }

      const obj = frame.value as object;
      if (hasPrototypePollutionOwnKey(obj)) {
        triggerFatal(
          ctx,
          frame.segments,
          "PROTOTYPE_POLLUTION",
          "prototype_pollution",
          valType === "array"
            ? "Array contains forbidden prototype-pollution own key."
            : "Object contains forbidden prototype-pollution own key.",
        );
        return false;
      }

      if (ancestors.has(obj)) {
        triggerFatal(
          ctx,
          frame.segments,
          "CYCLE_DETECTED",
          "cycle_detected",
          valType === "array"
            ? "Circular reference detected in array."
            : "Circular reference detected in object.",
        );
        return false;
      }

      if (valType === "array") {
        const arr = obj as unknown[];
        if (arr.length > ctx.config.maxArrayLength) {
          triggerFatal(
            ctx,
            frame.segments,
            "LIMIT_EXCEEDED",
            "limit_exceeded",
            `Array exceeds maxArrayLength limit of ${ctx.config.maxArrayLength}.`,
          );
          return false;
        }
        ancestors.add(obj);
        addedAncestors.push(obj);
        stack.push({ kind: "exit", obj });
        for (let i = arr.length - 1; i >= 0; i -= 1) {
          if (ctx.nodesVisited + stack.length >= ctx.config.maxNodes) {
            triggerFatal(
              ctx,
              frame.segments,
              "LIMIT_EXCEEDED",
              "limit_exceeded",
              `Traversal exceeded maxNodes limit of ${ctx.config.maxNodes}.`,
            );
            return false;
          }
          stack.push({
            kind: "visit",
            value: arr[i],
            depth: frame.depth + 1,
            segments: [...frame.segments, i],
            isRoot: false,
          });
        }
      } else {
        const rec = obj as Record<string, unknown>;
        const names = Object.getOwnPropertyNames(rec);
        const enumKeys: string[] = [];
        for (let i = 0; i < names.length; i += 1) {
          const name = names[i];
          if (
            name !== undefined &&
            Object.prototype.propertyIsEnumerable.call(rec, name)
          ) {
            enumKeys.push(name);
          }
        }
        if (enumKeys.length > ctx.config.maxKeysPerObject) {
          triggerFatal(
            ctx,
            frame.segments,
            "LIMIT_EXCEEDED",
            "limit_exceeded",
            `Object exceeds maxKeysPerObject limit of ${ctx.config.maxKeysPerObject}.`,
          );
          return false;
        }
        ancestors.add(obj);
        addedAncestors.push(obj);
        stack.push({ kind: "exit", obj });
        for (let i = enumKeys.length - 1; i >= 0; i -= 1) {
          const key = enumKeys[i];
          if (key === undefined) {
            continue;
          }
          if (ctx.nodesVisited + stack.length >= ctx.config.maxNodes) {
            triggerFatal(
              ctx,
              frame.segments,
              "LIMIT_EXCEEDED",
              "limit_exceeded",
              `Traversal exceeded maxNodes limit of ${ctx.config.maxNodes}.`,
            );
            return false;
          }
          const childVal = rec[key];
          stack.push({
            kind: "visit",
            value: childVal === undefined ? MISSING_SENTINEL : childVal,
            depth: frame.depth + 1,
            segments: [...frame.segments, key],
            isRoot: false,
          });
        }
      }
    }
    return true;
  } finally {
    // Ensure no leaked ancestor entries on early exit.
    for (let i = 0; i < addedAncestors.length; i += 1) {
      const added = addedAncestors[i];
      if (added !== undefined) {
        ancestors.delete(added);
      }
    }
  }
}

function probeElementsEqual(
  a: unknown,
  b: unknown,
  segments: readonly (string | number)[],
  depth: number,
  inSensitiveSubtree: boolean,
  parentCtx: DiffContext,
): { equal: boolean; stripped: string[]; strippedTruncated: boolean } {
  const probeCtx: DiffContext = {
    config: parentCtx.config,
    baselineAncestors: parentCtx.baselineAncestors,
    candidateAncestors: parentCtx.candidateAncestors,
    strippedSet: new Set<string>(),
    strippedPaths: [],
    strippedCount: 0,
    strippedTruncated: false,
    entries: [],
    totalDiffCount: 0,
    omittedCount: 0,
    truncated: false,
    nodesVisited: parentCtx.nodesVisited,
    fatalErrorCode: undefined,
  };

  diffNode(a, b, segments, depth, inSensitiveSubtree, probeCtx);
  parentCtx.nodesVisited = probeCtx.nodesVisited;

  if (probeCtx.fatalErrorCode !== undefined) {
    parentCtx.fatalErrorCode = probeCtx.fatalErrorCode;
    const first = probeCtx.entries[0];
    if (first !== undefined) {
      recordEntry(
        parentCtx,
        segments,
        first.kind,
        MISSING_SENTINEL,
        MISSING_SENTINEL,
        false,
        first.message,
      );
    }
    return { equal: false, stripped: [], strippedTruncated: false };
  }

  return {
    equal: probeCtx.totalDiffCount === 0,
    stripped: probeCtx.strippedPaths,
    strippedTruncated: probeCtx.strippedTruncated,
  };
}

/**
 * Deterministic multiset array comparison capped at `maxUnorderedArrayLength` (<= 100).
 * Uses a direct-index fast pass followed by Kuhn's augmenting-path maximum bipartite
 * matching so overlapping epsilon intervals still find a valid 1-to-1 bijection if one exists.
 * Complexity: O(n^2 * elementCost) cached element comparisons plus O(n^3) bipartite DFS
 * steps in the worst case, strictly bounded by `maxUnorderedArrayLength` and the shared
 * `maxNodes` traversal budget.
 */
function diffUnorderedArrays(
  a: readonly unknown[],
  b: readonly unknown[],
  segments: readonly (string | number)[],
  depth: number,
  inSensitiveSubtree: boolean,
  ctx: DiffContext,
): void {
  const maxUnordered = ctx.config.maxUnorderedArrayLength;
  if (a.length > maxUnordered || b.length > maxUnordered) {
    triggerFatal(
      ctx,
      segments,
      "LIMIT_EXCEEDED",
      "limit_exceeded",
      `Unordered array exceeds maxUnorderedArrayLength limit of ${maxUnordered}.`,
    );
    return;
  }

  const aLen = a.length;
  const bLen = b.length;

  // Map matched indices: bMatchForA[i] = j, aMatchForB[j] = i (-1 if unmatched)
  const bMatchForA = new Array<number>(aLen).fill(-1);
  const aMatchForB = new Array<number>(bLen).fill(-1);
  const edgeCache = new Map<number, boolean>();
  const strippedCache = new Map<
    number,
    { paths: string[]; truncated: boolean }
  >();

  const testEdge = (i: number, j: number): boolean => {
    const key = i * bLen + j;
    const cached = edgeCache.get(key);
    if (cached !== undefined) {
      return cached;
    }
    const probe = probeElementsEqual(
      a[i],
      b[j],
      [...segments, i],
      depth + 1,
      inSensitiveSubtree,
      ctx,
    );
    if (ctx.fatalErrorCode !== undefined) {
      return false;
    }
    edgeCache.set(key, probe.equal);
    if (probe.equal && (probe.stripped.length > 0 || probe.strippedTruncated)) {
      strippedCache.set(key, {
        paths: probe.stripped,
        truncated: probe.strippedTruncated,
      });
    }
    return probe.equal;
  };

  // Fast pass: greedily lock in direct index matches first so identical arrays run in O(n).
  const minLen = Math.min(aLen, bLen);
  for (let i = 0; i < minLen; i += 1) {
    if (testEdge(i, i)) {
      bMatchForA[i] = i;
      aMatchForB[i] = i;
    }
    if (ctx.fatalErrorCode !== undefined) {
      return;
    }
  }

  // Augmenting-path DFS (Kuhn's algorithm) for remaining unmatched indices.
  const tryAugment = (i: number, visitedB: Uint8Array): boolean => {
    for (let j = 0; j < bLen; j += 1) {
      if (visitedB[j] === 1) {
        continue;
      }
      if (!testEdge(i, j)) {
        if (ctx.fatalErrorCode !== undefined) {
          return false;
        }
        continue;
      }
      visitedB[j] = 1;
      const prevA = aMatchForB[j];
      if (prevA === -1 || (prevA !== undefined && tryAugment(prevA, visitedB))) {
        bMatchForA[i] = j;
        aMatchForB[j] = i;
        return true;
      }
      if (ctx.fatalErrorCode !== undefined) {
        return false;
      }
    }
    return false;
  };

  for (let i = 0; i < aLen; i += 1) {
    if (bMatchForA[i] !== -1) {
      continue;
    }
    const visitedB = new Uint8Array(bLen);
    tryAugment(i, visitedB);
    if (ctx.fatalErrorCode !== undefined) {
      return;
    }
  }

  // Record stripped paths for matched pairs deterministically.
  for (let i = 0; i < aLen; i += 1) {
    const j = bMatchForA[i];
    if (j !== undefined && j !== -1) {
      const stripped = strippedCache.get(i * bLen + j);
      if (stripped !== undefined) {
        for (let k = 0; k < stripped.paths.length; k += 1) {
          const sp = stripped.paths[k];
          if (sp !== undefined) {
            recordFormattedStrippedPath(ctx, sp);
          }
        }
        if (stripped.truncated) {
          ctx.strippedTruncated = true;
        }
      }
    }
  }

  // Fail-closed safety scan for unmatched elements (e.g. empty opposite array skipped probes).
  for (let i = 0; i < aLen; i += 1) {
    if (bMatchForA[i] === -1) {
      if (
        !scanSingleSubtreeSafety(
          a[i],
          ctx.baselineAncestors,
          [...segments, i],
          depth + 1,
          ctx,
        )
      ) {
        return;
      }
    }
  }
  for (let j = 0; j < bLen; j += 1) {
    if (aMatchForB[j] === -1) {
      if (
        !scanSingleSubtreeSafety(
          b[j],
          ctx.candidateAncestors,
          [...segments, j],
          depth + 1,
          ctx,
        )
      ) {
        return;
      }
    }
  }

  if (aLen !== bLen) {
    recordEntry(
      ctx,
      segments,
      "array_length_mismatch",
      a,
      b,
      inSensitiveSubtree,
      `Array lengths differ (${aLen} vs ${bLen}).`,
    );
  }

  // Report deterministic unmatched elements on baseline side.
  for (let i = 0; i < aLen; i += 1) {
    if (bMatchForA[i] === -1) {
      recordEntry(
        ctx,
        [...segments, i],
        "array_element_mismatch",
        a[i],
        MISSING_SENTINEL,
        inSensitiveSubtree,
        "Baseline array element has no matching candidate element.",
      );
    }
  }

  // Report deterministic unmatched elements on candidate side.
  for (let j = 0; j < bLen; j += 1) {
    if (aMatchForB[j] === -1) {
      recordEntry(
        ctx,
        [...segments, j],
        "array_element_mismatch",
        MISSING_SENTINEL,
        b[j],
        inSensitiveSubtree,
        "Candidate array element has no matching baseline element.",
      );
    }
  }
}

function diffNode(
  a: unknown,
  b: unknown,
  segments: readonly (string | number)[],
  depth: number,
  inSensitiveSubtree: boolean,
  ctx: DiffContext,
): void {
  if (ctx.fatalErrorCode !== undefined) {
    return;
  }

  if (!visitNodeBudget(ctx, segments)) {
    return;
  }

  if (segments.length > 0 && isVolatileSegmentPath(ctx.config, segments)) {
    recordStrippedPath(ctx, segments);
    return;
  }

  if (depth > ctx.config.maxDepth) {
    triggerFatal(
      ctx,
      segments,
      "LIMIT_EXCEEDED",
      "limit_exceeded",
      `Traversal exceeded maxDepth limit of ${ctx.config.maxDepth}.`,
    );
    return;
  }

  const aType = classifyValue(a);
  const bType = classifyValue(b);

  if (aType === "unsupported" || bType === "unsupported") {
    triggerFatal(
      ctx,
      segments,
      "INTERNAL_ERROR",
      "type_mismatch",
      "Unsupported non-JSON value encountered during diff.",
    );
    return;
  }

  // Treat missing vs null strictly according to config.
  if (aType === "missing" && bType === "missing") {
    return;
  }
  if (aType === "missing" && bType === "null") {
    if (ctx.config.treatMissingAsNull) {
      return;
    }
    recordEntry(
      ctx,
      segments,
      "missing_key",
      MISSING_SENTINEL,
      null,
      inSensitiveSubtree,
      "Key is missing on baseline and null on candidate.",
    );
    return;
  }
  if (aType === "null" && bType === "missing") {
    if (ctx.config.treatMissingAsNull) {
      return;
    }
    recordEntry(
      ctx,
      segments,
      "extra_key",
      null,
      MISSING_SENTINEL,
      inSensitiveSubtree,
      "Key is null on baseline and missing on candidate.",
    );
    return;
  }
  if (aType === "missing") {
    if (!scanSingleSubtreeSafety(b, ctx.candidateAncestors, segments, depth, ctx)) {
      return;
    }
    recordEntry(
      ctx,
      segments,
      "missing_key",
      MISSING_SENTINEL,
      b,
      inSensitiveSubtree,
      "Key is missing on baseline.",
    );
    return;
  }
  if (bType === "missing") {
    if (!scanSingleSubtreeSafety(a, ctx.baselineAncestors, segments, depth, ctx)) {
      return;
    }
    recordEntry(
      ctx,
      segments,
      "extra_key",
      a,
      MISSING_SENTINEL,
      inSensitiveSubtree,
      "Key is missing on candidate.",
    );
    return;
  }

  if (aType !== bType) {
    if (
      !scanSingleSubtreeSafety(a, ctx.baselineAncestors, segments, depth, ctx) ||
      !scanSingleSubtreeSafety(b, ctx.candidateAncestors, segments, depth, ctx)
    ) {
      return;
    }
    recordEntry(
      ctx,
      segments,
      "type_mismatch",
      a,
      b,
      inSensitiveSubtree,
      `Type mismatch (${aType} vs ${bType}).`,
    );
    return;
  }

  if (aType === "null") {
    return;
  }

  if (aType === "boolean" || aType === "string") {
    if (a !== b) {
      recordEntry(
        ctx,
        segments,
        "value_mismatch",
        a,
        b,
        inSensitiveSubtree,
        `${aType} value differs.`,
      );
    }
    return;
  }

  if (aType === "number") {
    if (
      !numbersEqual(
        a as number,
        b as number,
        ctx.config.epsilon,
        ctx.config.relativeEpsilon,
        ctx.config.nanPolicy,
      )
    ) {
      recordEntry(
        ctx,
        segments,
        "value_mismatch",
        a,
        b,
        inSensitiveSubtree,
        "Numeric value differs beyond configured tolerance.",
      );
    }
    return;
  }

  if (aType === "array") {
    const arrA = a as unknown[];
    const arrB = b as unknown[];

    if (hasPrototypePollutionOwnKey(arrA) || hasPrototypePollutionOwnKey(arrB)) {
      triggerFatal(
        ctx,
        segments,
        "PROTOTYPE_POLLUTION",
        "prototype_pollution",
        "Array contains forbidden prototype-pollution own key.",
      );
      return;
    }

    if (
      ctx.baselineAncestors.has(arrA) ||
      ctx.candidateAncestors.has(arrB)
    ) {
      triggerFatal(
        ctx,
        segments,
        "CYCLE_DETECTED",
        "cycle_detected",
        "Circular reference detected in array.",
      );
      return;
    }

    if (
      arrA.length > ctx.config.maxArrayLength ||
      arrB.length > ctx.config.maxArrayLength
    ) {
      triggerFatal(
        ctx,
        segments,
        "LIMIT_EXCEEDED",
        "limit_exceeded",
        `Array exceeds maxArrayLength limit of ${ctx.config.maxArrayLength}.`,
      );
      return;
    }

    ctx.baselineAncestors.add(arrA);
    ctx.candidateAncestors.add(arrB);
    try {
      if (ctx.config.ignoreArrayOrder) {
        diffUnorderedArrays(arrA, arrB, segments, depth, inSensitiveSubtree, ctx);
        return;
      }

      if (arrA.length !== arrB.length) {
        recordEntry(
          ctx,
          segments,
          "array_length_mismatch",
          arrA,
          arrB,
          inSensitiveSubtree,
          `Array lengths differ (${arrA.length} vs ${arrB.length}).`,
        );
      }

      const maxLen = Math.max(arrA.length, arrB.length);
      for (let i = 0; i < maxLen; i += 1) {
        const hasA = i < arrA.length;
        const hasB = i < arrB.length;
        diffNode(
          hasA ? arrA[i] : MISSING_SENTINEL,
          hasB ? arrB[i] : MISSING_SENTINEL,
          [...segments, i],
          depth + 1,
          inSensitiveSubtree,
          ctx,
        );
        if (ctx.fatalErrorCode !== undefined) {
          return;
        }
      }
    } finally {
      ctx.baselineAncestors.delete(arrA);
      ctx.candidateAncestors.delete(arrB);
    }
    return;
  }

  // Plain object comparison
  const objA = a as Record<string, unknown>;
  const objB = b as Record<string, unknown>;

  if (ctx.baselineAncestors.has(objA) || ctx.candidateAncestors.has(objB)) {
    triggerFatal(
      ctx,
      segments,
      "CYCLE_DETECTED",
      "cycle_detected",
      "Circular reference detected in object.",
    );
    return;
  }

  ctx.baselineAncestors.add(objA);
  ctx.candidateAncestors.add(objB);
  try {
    const keysA = extractSortedEnumerableKeys(objA, ctx, segments);
    if (keysA === null) {
      return;
    }
    const keysB = extractSortedEnumerableKeys(objB, ctx, segments);
    if (keysB === null) {
      return;
    }

    // Two-pointer merge over sorted UTF-16 code-unit key arrays (deterministic order).
    let ia = 0;
    let ib = 0;
    while (ia < keysA.length || ib < keysB.length) {
      const keyA = keysA[ia];
      const keyB = keysB[ib];

      let key: string;
      let hasA: boolean;
      let hasB: boolean;

      if (keyA !== undefined && (keyB === undefined || keyA < keyB)) {
        key = keyA;
        hasA = true;
        hasB = false;
        ia += 1;
      } else if (keyB !== undefined && (keyA === undefined || keyB < keyA)) {
        key = keyB;
        hasA = false;
        hasB = true;
        ib += 1;
      } else if (keyA !== undefined && keyB !== undefined) {
        key = keyA;
        hasA = true;
        hasB = true;
        ia += 1;
        ib += 1;
      } else {
        break;
      }

      const childSegments = [...segments, key];
      if (isVolatileSegmentPath(ctx.config, childSegments)) {
        recordStrippedPath(ctx, childSegments);
        continue;
      }

      const childSensitive = inSensitiveSubtree || isSensitiveJsonKey(key);
      const valA = hasA ? objA[key] : MISSING_SENTINEL;
      const valB = hasB ? objB[key] : MISSING_SENTINEL;

      // Normalize JS `undefined` property values as missing sentinel.
      diffNode(
        valA === undefined ? MISSING_SENTINEL : valA,
        valB === undefined ? MISSING_SENTINEL : valB,
        childSegments,
        depth + 1,
        childSensitive,
        ctx,
      );
      if (ctx.fatalErrorCode !== undefined) {
        return;
      }
    }
  } finally {
    ctx.baselineAncestors.delete(objA);
    ctx.candidateAncestors.delete(objB);
  }
}

function buildMinimalSafeSummary(
  statusMatch: boolean | null,
  dbDriftDetected: boolean,
  totalDiffCount: number,
  strippedCount: number,
  errorCode: DiffErrorCode | undefined,
): BoundedDiffSummary {
  const minimal = Object.create(null) as BoundedDiffSummary;
  minimal.statusMatch = statusMatch;
  minimal.dbDriftDetected = dbDriftDetected;
  minimal.entries = [];
  minimal.totalDiffCount = totalDiffCount;
  minimal.omittedCount = totalDiffCount;
  minimal.strippedPaths = [];
  minimal.strippedCount = strippedCount;
  minimal.strippedTruncated = strippedCount > 0;
  minimal.truncated = totalDiffCount > 0;
  if (errorCode !== undefined) {
    minimal.errorCode = errorCode;
  }
  minimal.redactionApplied = true;
  minimal.redactionVersion = REDACTION_VERSION;
  return minimal;
}

function finalizeSummary(
  ctx: DiffContext,
  statusMatch: boolean | null,
  dbDriftDetected: boolean,
): BoundedDiffSummary {
  const summary = Object.create(null) as BoundedDiffSummary;
  summary.statusMatch = statusMatch;
  summary.dbDriftDetected = dbDriftDetected;
  summary.entries = ctx.entries.slice();
  summary.totalDiffCount = ctx.totalDiffCount;
  summary.omittedCount = ctx.omittedCount;
  summary.strippedPaths = ctx.strippedPaths.slice();
  summary.strippedCount = ctx.strippedCount;
  summary.strippedTruncated = ctx.strippedTruncated;
  summary.truncated = ctx.truncated;
  if (ctx.fatalErrorCode !== undefined) {
    summary.errorCode = ctx.fatalErrorCode;
  }
  summary.redactionApplied = true;
  summary.redactionVersion = REDACTION_VERSION;

  const maxBytes = ctx.config.maxSummaryBytes;

  // Step 1: Trim trailing strippedPaths if over PostgreSQL jsonb byte budget.
  while (
    summary.strippedPaths.length > 0 &&
    estimatePgJsonbByteLength(JSON.stringify(summary)) > maxBytes
  ) {
    summary.strippedPaths.pop();
    summary.strippedTruncated = true;
  }

  // Step 2: Trim trailing diff entries while preserving exact totals.
  while (
    summary.entries.length > 0 &&
    estimatePgJsonbByteLength(JSON.stringify(summary)) > maxBytes
  ) {
    summary.entries.pop();
    summary.omittedCount += 1;
    summary.truncated = true;
  }

  // Step 3: If still over budget (extreme small cap), fall back to minimal metadata.
  if (estimatePgJsonbByteLength(JSON.stringify(summary)) > maxBytes) {
    return buildMinimalSafeSummary(
      statusMatch,
      dbDriftDetected,
      ctx.totalDiffCount,
      ctx.strippedCount,
      ctx.fatalErrorCode,
    );
  }

  // Step 4: Defense-in-depth redaction pass over finalized summary.
  const defenseInDepth = redactJsonValue(summary, {
    maxBytes,
    maxDepth: Math.max(6, ctx.config.maxDepth),
    maxKeys: Math.max(20, ctx.config.maxKeysPerObject),
    maxArrayLength: Math.max(ctx.config.maxEntries, MAX_STRIPPED_PATHS, 64),
  });

  if (
    defenseInDepth.value !== null &&
    typeof defenseInDepth.value === "object" &&
    !Array.isArray(defenseInDepth.value) &&
    typeof defenseInDepth.value["totalDiffCount"] === "number" &&
    typeof defenseInDepth.value["dbDriftDetected"] === "boolean" &&
    Array.isArray(defenseInDepth.value["entries"]) &&
    Array.isArray(defenseInDepth.value["strippedPaths"]) &&
    defenseInDepth.value["redactionApplied"] === true
  ) {
    return defenseInDepth.value as unknown as BoundedDiffSummary;
  }

  return buildMinimalSafeSummary(
    statusMatch,
    dbDriftDetected,
    ctx.totalDiffCount,
    ctx.strippedCount,
    ctx.fatalErrorCode,
  );
}

function inspectDbMutations(
  dbMutations: unknown,
  ctx: DiffContext,
): boolean {
  if (dbMutations === undefined) {
    return false;
  }
  if (!Array.isArray(dbMutations)) {
    triggerFatal(
      ctx,
      ["dbMutations"],
      "INVALID_CONFIG",
      "type_mismatch",
      "dbMutations must be an array.",
    );
    return false;
  }
  if (hasPrototypePollutionOwnKey(dbMutations)) {
    triggerFatal(
      ctx,
      ["dbMutations"],
      "PROTOTYPE_POLLUTION",
      "prototype_pollution",
      "dbMutations contains forbidden prototype-pollution own key.",
    );
    return false;
  }
  if (dbMutations.length > MAX_DB_MUTATIONS_PER_TRACE) {
    triggerFatal(
      ctx,
      ["dbMutations"],
      "LIMIT_EXCEEDED",
      "limit_exceeded",
      `dbMutations exceeds maximum of ${MAX_DB_MUTATIONS_PER_TRACE} entries.`,
    );
    return false;
  }

  let dbDriftDetected = false;
  for (let i = 0; i < dbMutations.length; i += 1) {
    const item = dbMutations[i];
    if (typeof item !== "object" || item === null || Array.isArray(item)) {
      triggerFatal(
        ctx,
        ["dbMutations", i],
        "INVALID_CONFIG",
        "type_mismatch",
        "dbMutations entry must be a plain object.",
      );
      return dbDriftDetected;
    }
    if (hasPrototypePollutionOwnKey(item)) {
      triggerFatal(
        ctx,
        ["dbMutations", i],
        "PROTOTYPE_POLLUTION",
        "prototype_pollution",
        "dbMutations entry contains forbidden prototype-pollution own key.",
      );
      return dbDriftDetected;
    }

    const driftFlag = (item as Record<string, unknown>)["driftAgainstBaseline"];
    if (typeof driftFlag !== "boolean") {
      triggerFatal(
        ctx,
        ["dbMutations", i, "driftAgainstBaseline"],
        "INVALID_CONFIG",
        "type_mismatch",
        "dbMutations driftAgainstBaseline must be a boolean.",
      );
      return dbDriftDetected;
    }

    if (driftFlag) {
      dbDriftDetected = true;
      const side = (item as Record<string, unknown>)["runtimeSide"];
      const table = (item as Record<string, unknown>)["tableName"];
      const op = (item as Record<string, unknown>)["operation"];
      const parts: string[] = ["Database mutation drift detected"];
      if (typeof side === "string") {
        parts.push(`side=${scrubTextInline(side, 32)}`);
      }
      if (typeof table === "string") {
        parts.push(`table=${scrubTextInline(table, 64)}`);
      }
      if (typeof op === "string") {
        parts.push(`op=${scrubTextInline(op, 16)}`);
      }
      recordEntry(
        ctx,
        ["dbMutations", i],
        "db_drift",
        false,
        true,
        false,
        parts.join(" "),
      );
    }
  }

  return dbDriftDetected;
}

/**
 * Diff two JSON-like values directly using the deterministic semantic engine.
 * Throws `DiffConfigError` if `config` is invalid.
 */
export function diffJsonValues(
  baseline: unknown,
  candidate: unknown,
  config?: DiffConfig,
): {
  equal: boolean;
  errorCode?: DiffErrorCode | undefined;
  diffSummary: BoundedDiffSummary;
} {
  const normalized = normalizeDiffConfig(config);
  const ctx = createDiffContext(normalized);

  try {
    diffNode(baseline, candidate, [], 0, false, ctx);
    const summary = finalizeSummary(ctx, null, false);

    if (ctx.fatalErrorCode !== undefined) {
      return {
        equal: false,
        errorCode: ctx.fatalErrorCode,
        diffSummary: summary,
      };
    }
    return {
      equal: ctx.totalDiffCount === 0,
      diffSummary: summary,
    };
  } catch {
    ctx.fatalErrorCode = "INTERNAL_ERROR";
    recordEntry(
      ctx,
      [],
      "internal_error",
      MISSING_SENTINEL,
      MISSING_SENTINEL,
      false,
      "Internal error during value comparison.",
    );
    return {
      equal: false,
      errorCode: "INTERNAL_ERROR",
      diffSummary: finalizeSummary(ctx, null, false),
    };
  }
}

/**
 * Compare baseline and candidate HTTP responses plus optional DB mutation drift events.
 *
 * Semantic rules:
 *   - Throws `DiffConfigError` if `input.config` is invalid or violates anti-suppression.
 *   - Runtime cycles, limit breaches, and prototype pollution fail closed to
 *     `parityStatus: "error"`, `driftDetected: true`.
 *   - Missing side: `baseline_only`, `candidate_only`, or both missing -> `error`.
 *   - Status mismatch ALWAYS yields `parityStatus: "mismatch"`, `driftDetected: true`.
 *   - Any `dbMutations` entry with `driftAgainstBaseline === true` forces
 *     `driftDetected: true` even when HTTP status and body match.
 */
export function compareResponses(
  input: TraceComparisonInput,
): TraceComparisonResult {
  const config = normalizeDiffConfig(input.config);
  const ctx = createDiffContext(config);

  try {
    const dbDriftDetected = inspectDbMutations(input.dbMutations, ctx);
    const hasBaseline = input.baseline !== undefined;
    const hasCandidate = input.candidate !== undefined;

    if (!hasBaseline && !hasCandidate) {
      recordEntry(
        ctx,
        [],
        "missing_both",
        MISSING_SENTINEL,
        MISSING_SENTINEL,
        false,
        "Both baseline and candidate responses are missing.",
      );
      return {
        parityStatus: "error",
        driftDetected: true,
        diffSummary: finalizeSummary(ctx, null, dbDriftDetected),
      };
    }

    if (hasBaseline && !hasCandidate) {
      recordEntry(
        ctx,
        [],
        "missing_candidate",
        MISSING_SENTINEL,
        MISSING_SENTINEL,
        false,
        "Candidate response is missing.",
      );
      return {
        parityStatus: ctx.fatalErrorCode !== undefined ? "error" : "baseline_only",
        driftDetected: true,
        diffSummary: finalizeSummary(ctx, null, dbDriftDetected),
      };
    }

    if (!hasBaseline && hasCandidate) {
      recordEntry(
        ctx,
        [],
        "missing_baseline",
        MISSING_SENTINEL,
        MISSING_SENTINEL,
        false,
        "Baseline response is missing.",
      );
      return {
        parityStatus: ctx.fatalErrorCode !== undefined ? "error" : "candidate_only",
        driftDetected: true,
        diffSummary: finalizeSummary(ctx, null, dbDriftDetected),
      };
    }

    const baseline = input.baseline;
    const candidate = input.candidate;
    if (
      typeof baseline !== "object" ||
      baseline === null ||
      Array.isArray(baseline) ||
      typeof candidate !== "object" ||
      candidate === null ||
      Array.isArray(candidate)
    ) {
      triggerFatal(
        ctx,
        [],
        "INVALID_CONFIG",
        "type_mismatch",
        "Both baseline and candidate responses must be plain objects.",
      );
      return {
        parityStatus: "error",
        driftDetected: true,
        diffSummary: finalizeSummary(ctx, null, dbDriftDetected),
      };
    }

    if (
      hasPrototypePollutionOwnKey(baseline) ||
      hasPrototypePollutionOwnKey(candidate)
    ) {
      triggerFatal(
        ctx,
        [],
        "PROTOTYPE_POLLUTION",
        "prototype_pollution",
        "Response envelope contains forbidden prototype-pollution own key.",
      );
      return {
        parityStatus: "error",
        driftDetected: true,
        diffSummary: finalizeSummary(ctx, null, dbDriftDetected),
      };
    }

    if (
      typeof baseline.status !== "number" ||
      !Number.isInteger(baseline.status) ||
      baseline.status < MIN_HTTP_STATUS ||
      baseline.status > MAX_HTTP_STATUS ||
      typeof candidate.status !== "number" ||
      !Number.isInteger(candidate.status) ||
      candidate.status < MIN_HTTP_STATUS ||
      candidate.status > MAX_HTTP_STATUS
    ) {
      triggerFatal(
        ctx,
        ["status"],
        "INVALID_CONFIG",
        "type_mismatch",
        `HTTP status must be an integer between ${MIN_HTTP_STATUS} and ${MAX_HTTP_STATUS} on both sides.`,
      );
      return {
        parityStatus: "error",
        driftDetected: true,
        diffSummary: finalizeSummary(ctx, null, dbDriftDetected),
      };
    }

    const statusMatch = baseline.status === candidate.status;
    if (!statusMatch) {
      recordEntry(
        ctx,
        ["status"],
        "status_mismatch",
        baseline.status,
        candidate.status,
        false,
        `HTTP status differs (${baseline.status} vs ${candidate.status}).`,
      );
    }

    const hasBaselineBody =
      Object.prototype.hasOwnProperty.call(baseline, "body") &&
      baseline.body !== undefined;
    const hasCandidateBody =
      Object.prototype.hasOwnProperty.call(candidate, "body") &&
      candidate.body !== undefined;

    const preBodyDiffCount = ctx.totalDiffCount;
    diffNode(
      hasBaselineBody ? baseline.body : MISSING_SENTINEL,
      hasCandidateBody ? candidate.body : MISSING_SENTINEL,
      [],
      0,
      false,
      ctx,
    );
    const bodyDiffCount = ctx.totalDiffCount - preBodyDiffCount;

    let parityStatus: ParityStatus;
    let driftDetected: boolean;

    if (ctx.fatalErrorCode !== undefined) {
      parityStatus = "error";
      driftDetected = true;
    } else if (!statusMatch || bodyDiffCount > 0) {
      parityStatus = "mismatch";
      driftDetected = true;
    } else {
      parityStatus = "match";
      driftDetected = dbDriftDetected;
    }

    return {
      parityStatus,
      driftDetected,
      diffSummary: finalizeSummary(ctx, statusMatch, dbDriftDetected),
    };
  } catch {
    ctx.fatalErrorCode = "INTERNAL_ERROR";
    recordEntry(
      ctx,
      [],
      "internal_error",
      MISSING_SENTINEL,
      MISSING_SENTINEL,
      false,
      "Internal error during response comparison.",
    );
    return {
      parityStatus: "error",
      driftDetected: true,
      diffSummary: finalizeSummary(ctx, null, false),
    };
  }
}
