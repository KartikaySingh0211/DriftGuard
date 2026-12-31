/**
 * Hand-written linear-time volatile-path parser and matcher.
 *
 * Security & anti-suppression guarantees:
 *   - Zero RegExp compilation from user input, zero eval/Function, zero recursive descent (`..`).
 *   - Strict syntax allowlist: optional `$.` (or `$[` for array root), property segments
 *     matching `[A-Za-z0-9_-]{1,128}`, `*`, and `[*]`.
 *   - Hard bounds: 64 patterns, 256 chars/pattern, MAX_REDACTION_DEPTH (16) segments, 128 chars/segment.
 *   - Rejects prototype-pollution keys (`__proto__`, `constructor`, `prototype`).
 *   - Anti-suppression guard: rejects root/all-wildcard patterns and patterns with explicit
 *     protected segments, and skips stripping protected keys at runtime even under wildcards.
 */

import {
  CONTROL_CHAR_PATTERN,
  MAX_ELEMENTS_PER_ARRAY,
  MAX_REDACTION_DEPTH,
  PROTOTYPE_POLLUTION_KEYS,
} from "@driftguard/contracts";
import {
  DiffConfigError,
  type ParsedVolatilePath,
  type VolatilePathSegment,
} from "./types.js";

export const MAX_VOLATILE_PATH_PATTERNS = 64 as const;
export const MAX_VOLATILE_PATH_LENGTH = 256 as const;
export const MAX_VOLATILE_SEGMENT_LENGTH = 128 as const;

export const PROTECTED_DIFF_KEYS: readonly string[] = [
  "status",
  "statusCode",
  "httpStatus",
  "error",
  "errors",
  "errorCode",
  "total",
  "amount",
  "balance",
  "currency",
  "driftDetected",
  "parityStatus",
  "rowFingerprint",
  "redactionApplied",
] as const;

const PROTECTED_DIFF_KEY_SET: ReadonlySet<string> = new Set(
  PROTECTED_DIFF_KEYS.map((key) => normalizeProtectedKey(key)),
);

function normalizeProtectedKey(key: string): string {
  let out = "";
  for (let i = 0; i < key.length; i += 1) {
    const code = key.charCodeAt(i);
    if (code === 45 || code === 95) {
      // Strip '-' and '_' for case/delimiter-insensitive protection.
      continue;
    }
    if (code >= 65 && code <= 90) {
      out += String.fromCharCode(code + 32);
    } else {
      out += key[i] ?? "";
    }
  }
  return out;
}

/**
 * Returns true if `key` is a protected financial/status/error/audit field
 * that volatile path rules are forbidden from suppressing.
 */
export function isProtectedDiffKey(key: string): boolean {
  if (key.length === 0) {
    return false;
  }
  return PROTECTED_DIFF_KEY_SET.has(normalizeProtectedKey(key));
}

function isPropertyChar(code: number): boolean {
  return (
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    (code >= 48 && code <= 57) || // 0-9
    code === 95 || // _
    code === 45 // -
  );
}

function formatCanonicalPath(segments: readonly VolatilePathSegment[]): string {
  let out = "$";
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i];
    if (seg === undefined) {
      continue;
    }
    if (seg.kind === "property") {
      out += `.${seg.name}`;
    } else if (seg.kind === "wildcard") {
      out += ".*";
    } else if (seg.kind === "index") {
      out += `[${seg.index}]`;
    } else {
      out += "[*]";
    }
  }
  return out;
}

/**
 * Parse and validate a single volatile-path pattern in strict O(n) time.
 * Throws `DiffConfigError` on invalid syntax, bounds breaches, prototype keys,
 * or anti-suppression violations.
 */
export function parseVolatilePath(rawPath: string): ParsedVolatilePath {
  if (typeof rawPath !== "string") {
    throw new DiffConfigError(
      "INVALID_VOLATILE_PATH",
      "Volatile path pattern must be a string.",
    );
  }
  if (rawPath.length === 0) {
    throw new DiffConfigError(
      "INVALID_VOLATILE_PATH",
      "Volatile path pattern must not be empty.",
    );
  }
  if (rawPath.length > MAX_VOLATILE_PATH_LENGTH) {
    throw new DiffConfigError(
      "INVALID_VOLATILE_PATH",
      `Volatile path pattern exceeds maximum length of ${MAX_VOLATILE_PATH_LENGTH} characters.`,
    );
  }
  if (CONTROL_CHAR_PATTERN.test(rawPath)) {
    throw new DiffConfigError(
      "INVALID_VOLATILE_PATH",
      "Volatile path pattern must not contain control characters.",
    );
  }

  let cursor = 0;
  const len = rawPath.length;

  // Reject leading/trailing whitespace explicitly rather than silently trimming.
  if (rawPath.charCodeAt(0) === 32 || rawPath.charCodeAt(len - 1) === 32) {
    throw new DiffConfigError(
      "INVALID_VOLATILE_PATH",
      "Volatile path pattern must not contain leading or trailing whitespace.",
    );
  }

  // Handle optional '$' root prefix.
  if (rawPath.charCodeAt(0) === 36) {
    if (len === 1) {
      throw new DiffConfigError(
        "SUPPRESSED_PROTECTED_PATH",
        "Root volatile path '$' is forbidden because it suppresses the entire response.",
      );
    }
    const nextCode = rawPath.charCodeAt(1);
    if (nextCode === 46) {
      // '$.' prefix; must be followed by a segment.
      cursor = 2;
      if (cursor >= len) {
        throw new DiffConfigError(
          "INVALID_VOLATILE_PATH",
          "Volatile path pattern cannot end with '$.'.",
        );
      }
      const afterDot = rawPath.charCodeAt(cursor);
      if (afterDot === 46 || afterDot === 91) {
        throw new DiffConfigError(
          "INVALID_VOLATILE_PATH",
          "Volatile path pattern has invalid token after '$.'.",
        );
      }
    } else if (nextCode === 91) {
      // '$[*]' root array prefix.
      cursor = 1;
    } else {
      throw new DiffConfigError(
        "INVALID_VOLATILE_PATH",
        "Volatile path root '$' must be followed by '.' or '['.",
      );
    }
  }

  const segments: VolatilePathSegment[] = [];

  const consumeSeparator = (afterToken: string): void => {
    if (cursor >= len) {
      return;
    }
    const sep = rawPath.charCodeAt(cursor);
    if (sep === 46) {
      cursor += 1;
      if (
        cursor >= len ||
        rawPath.charCodeAt(cursor) === 46 ||
        rawPath.charCodeAt(cursor) === 91
      ) {
        throw new DiffConfigError(
          "INVALID_VOLATILE_PATH",
          `Invalid or trailing '.' after ${afterToken} in volatile path pattern.`,
        );
      }
      return;
    }
    if (sep !== 91) {
      throw new DiffConfigError(
        "INVALID_VOLATILE_PATH",
        `Expected '.' or '[' after ${afterToken} in volatile path pattern.`,
      );
    }
  };

  while (cursor < len) {
    if (segments.length >= MAX_REDACTION_DEPTH) {
      throw new DiffConfigError(
        "INVALID_VOLATILE_PATH",
        `Volatile path pattern exceeds maximum segment depth of ${MAX_REDACTION_DEPTH}.`,
      );
    }

    const code = rawPath.charCodeAt(cursor);

    if (code === 91) {
      // Allow '[*]' wildcard or canonical non-negative integer '[0]'..'[MAX_ELEMENTS_PER_ARRAY - 1]'.
      const closeIdx = rawPath.indexOf("]", cursor + 1);
      if (closeIdx === -1 || closeIdx === cursor + 1) {
        throw new DiffConfigError(
          "INVALID_VOLATILE_PATH",
          "Unclosed or empty bracket segment in volatile path pattern.",
        );
      }
      const inside = rawPath.slice(cursor + 1, closeIdx);
      if (inside === "*") {
        segments.push({ kind: "array_wildcard" });
      } else {
        // Strictly canonical non-negative integer: '0' or [1-9][0-9]*, strictly < MAX_ELEMENTS_PER_ARRAY.
        let isCanonicalDigits = true;
        for (let k = 0; k < inside.length; k += 1) {
          const ch = inside.charCodeAt(k);
          if (ch < 48 || ch > 57) {
            isCanonicalDigits = false;
            break;
          }
        }
        if (
          !isCanonicalDigits ||
          (inside.length > 1 && inside.charCodeAt(0) === 48)
        ) {
          throw new DiffConfigError(
            "INVALID_VOLATILE_PATH",
            "Only '[*]' or canonical non-negative array indices without leading zeros are permitted.",
          );
        }
        const parsedIndex = Number(inside);
        if (
          !Number.isInteger(parsedIndex) ||
          parsedIndex < 0 ||
          parsedIndex >= MAX_ELEMENTS_PER_ARRAY
        ) {
          throw new DiffConfigError(
            "INVALID_VOLATILE_PATH",
            `Volatile path array index must be in range 0..${MAX_ELEMENTS_PER_ARRAY - 1}.`,
          );
        }
        segments.push({ kind: "index", index: parsedIndex });
      }
      cursor = closeIdx + 1;
      consumeSeparator("bracket segment");
      continue;
    }

    if (code === 42) {
      segments.push({ kind: "wildcard" });
      cursor += 1;
      consumeSeparator("'*'");
      continue;
    }

    if (code === 46) {
      throw new DiffConfigError(
        "INVALID_VOLATILE_PATH",
        "Unexpected '.' in volatile path pattern (double dot or leading dot forbidden).",
      );
    }

    // Property segment: strictly [A-Za-z0-9_-]{1,128}
    const start = cursor;
    while (cursor < len && isPropertyChar(rawPath.charCodeAt(cursor))) {
      cursor += 1;
    }
    const segLen = cursor - start;
    if (segLen === 0) {
      throw new DiffConfigError(
        "INVALID_VOLATILE_PATH",
        "Volatile path pattern contains an unsupported character.",
      );
    }
    if (segLen > MAX_VOLATILE_SEGMENT_LENGTH) {
      throw new DiffConfigError(
        "INVALID_VOLATILE_PATH",
        `Volatile path segment exceeds maximum length of ${MAX_VOLATILE_SEGMENT_LENGTH} characters.`,
      );
    }

    const name = rawPath.slice(start, cursor);
    if (PROTOTYPE_POLLUTION_KEYS.has(name)) {
      throw new DiffConfigError(
        "PROTOTYPE_POLLUTION",
        "Volatile path pattern must not reference prototype-pollution keys.",
      );
    }
    if (isProtectedDiffKey(name)) {
      throw new DiffConfigError(
        "SUPPRESSED_PROTECTED_PATH",
        "Volatile path pattern must not target protected status, error, financial, or audit keys.",
      );
    }

    segments.push({ kind: "property", name });
    consumeSeparator("property segment");
  }

  if (segments.length === 0) {
    throw new DiffConfigError(
      "INVALID_VOLATILE_PATH",
      "Volatile path pattern must contain at least one segment.",
    );
  }

  let hasExplicitProperty = false;
  for (let i = 0; i < segments.length; i += 1) {
    if (segments[i]?.kind === "property") {
      hasExplicitProperty = true;
      break;
    }
  }
  if (!hasExplicitProperty) {
    throw new DiffConfigError(
      "SUPPRESSED_PROTECTED_PATH",
      "All-wildcard volatile path patterns are forbidden because they can suppress arbitrary fields.",
    );
  }

  return {
    raw: rawPath,
    canonical: formatCanonicalPath(segments),
    segments,
  };
}

/**
 * Compile and validate an array of volatile-path patterns.
 */
export function compileVolatilePaths(
  patterns: readonly string[],
): readonly ParsedVolatilePath[] {
  if (!Array.isArray(patterns)) {
    throw new DiffConfigError(
      "INVALID_VOLATILE_PATH",
      "volatilePaths must be an array of pattern strings.",
    );
  }
  if (patterns.length > MAX_VOLATILE_PATH_PATTERNS) {
    throw new DiffConfigError(
      "INVALID_VOLATILE_PATH",
      `volatilePaths exceeds maximum count of ${MAX_VOLATILE_PATH_PATTERNS} patterns.`,
    );
  }

  const compiled: ParsedVolatilePath[] = [];
  for (let i = 0; i < patterns.length; i += 1) {
    const raw = patterns[i];
    if (typeof raw !== "string") {
      throw new DiffConfigError(
        "INVALID_VOLATILE_PATH",
        "Every volatile path entry must be a string.",
      );
    }
    compiled.push(parseVolatilePath(raw));
  }
  return compiled;
}

/**
 * Match a compiled volatile-path pattern against a runtime segment path
 * (`string` for object property keys, `number` for array indices).
 *
 * Runtime anti-suppression guard: returns `false` if any property segment
 * along the matched runtime path is a protected key.
 */
export function matchesVolatilePath(
  pattern: ParsedVolatilePath,
  runtimeSegments: readonly (string | number)[],
): boolean {
  const patternSegments = pattern.segments;
  if (patternSegments.length !== runtimeSegments.length) {
    return false;
  }

  for (let i = 0; i < patternSegments.length; i += 1) {
    const pSeg = patternSegments[i];
    const rSeg = runtimeSegments[i];
    if (pSeg === undefined || rSeg === undefined) {
      return false;
    }
    if (pSeg.kind === "property") {
      if (typeof rSeg !== "string" || rSeg !== pSeg.name) {
        return false;
      }
    } else if (pSeg.kind === "index") {
      if (typeof rSeg !== "number" || rSeg !== pSeg.index) {
        return false;
      }
    } else if (pSeg.kind === "array_wildcard") {
      if (typeof rSeg !== "number") {
        return false;
      }
    } else {
      // 'wildcard' matches any single property key or array index segment.
      // Protected keys are blocked right below.
    }

    if (typeof rSeg === "string" && isProtectedDiffKey(rSeg)) {
      return false;
    }
  }

  return true;
}
