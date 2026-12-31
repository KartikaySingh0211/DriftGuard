/**
 * Fail-closed deterministic PII and secret redaction library.
 *
 * Design guarantees:
 *   - Strictly linear-time scanning (no catastrophic-backtracking regexes).
 *   - Zero prototype pollution (`Object.create(null)` clones + blocked keys).
 *   - Bounded recursion depth, key count, array length, and post-redaction byte cap.
 *   - Zero raw fallback, zero hashes/lengths/last-4 of redacted values.
 *   - Never mutates caller input; never throws on malformed/adversarial inputs.
 */

import {
  ALLOWED_HEADER_NAMES,
  CONTROL_CHAR_PATTERN,
  DENIED_HEADER_NAMES,
  DENIED_HEADER_SUBSTRINGS,
  DENIED_JSON_KEY_WORDS,
  DENIED_JSON_KEYS,
  DENIED_QUERY_PARAMS,
  MAX_BODY_PREVIEW_BYTES,
  MAX_ELEMENTS_PER_ARRAY,
  MAX_HEADERS_PREVIEW_BYTES,
  MAX_KEYS_PER_OBJECT,
  MAX_REDACTION_DEPTH,
  MAX_ROUTE_PATTERN_LENGTH,
  PROTOTYPE_POLLUTION_KEYS,
  REDACTION_CATEGORIES,
  REDACTION_MARKERS,
  REDACTION_VERSION,
} from "./constants.js";
import type {
  JsonArray,
  JsonObject,
  JsonValue,
  RedactJsonOptions,
  RedactJsonResult,
  RedactStringResult,
  RedactionCategory,
  RedactionCategoryCounts,
  SanitizeHeadersResult,
} from "./types.js";

// ---------------------------------------------------------------------------
// Strictly linear-time secret & PII patterns (no nested quantifiers)
// ---------------------------------------------------------------------------
const AUTH_SCHEME_PATTERN = /(?<![A-Za-z0-9])(?:Bearer|Basic)[ \t]+[A-Za-z0-9._~+/=-]{4,}/gi;
const JWT_PATTERN = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const AWS_KEY_PATTERN = /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g;
const GITHUB_TOKEN_PATTERN =
  /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g;
const STRIPE_KEY_PATTERN = /\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g;
const SLACK_TOKEN_PATTERN = /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g;
const OPENAI_KEY_PATTERN = /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g;
const GOOGLE_API_KEY_PATTERN = /\bAIza[0-9A-Za-z_-]{35}\b/g;
const EMAIL_PATTERN =
  /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b/g;
const SSN_PATTERN = /\b\d{3}-\d{2}-\d{4}\b/g;

// Candidate payment card sequences (13–19 digits with optional single space/hyphen separators).
// Strict separator uniformity and Luhn checksum are verified in `isValidPaymentCard`.
const CARD_CANDIDATE_PATTERN = /(?<![A-Za-z0-9_-])\d(?:[ -]?\d){12,18}(?![A-Za-z0-9_-])/g;

// Bounded phone patterns with strict boundaries to avoid UUIDs, trace keys, and ISO timestamps.
const PHONE_E164_COMPACT_PATTERN =
  /(?<![A-Za-z0-9._:/-])\+[1-9]\d{7,14}(?![A-Za-z0-9._:/-])/g;
const PHONE_FORMATTED_PATTERN =
  /(?<![A-Za-z0-9._:/-])(?:\+[1-9]\d{0,2}[ .-])?(?:\(\d{3}\)[ .-]?|\d{3}[ .-])\d{3}[ .-]\d{4}(?![A-Za-z0-9._:/-])/g;

export const CONTROL_CHAR_GLOBAL_PATTERN = /[\x00-\x1F\x7F-\x9F]+/g;
const PEM_DASH_DELIMITER = "-----";
const PEM_BEGIN_PREFIX = "-----BEGIN ";
const PEM_PRIVATE_KEY_SUFFIX = "PRIVATE KEY-----";
const PEM_PGP_PRIVATE_KEY_SUFFIX = "PGP PRIVATE KEY BLOCK-----";
const PEM_END_PREFIX = "-----END ";

function createEmptyCategoryCounts(): RedactionCategoryCounts {
  const counts = Object.create(null) as RedactionCategoryCounts;
  for (const category of REDACTION_CATEGORIES) {
    counts[category] = 0;
  }
  return counts;
}

function cloneCategoryCounts(
  source: RedactionCategoryCounts,
): RedactionCategoryCounts {
  const copy = Object.create(null) as RedactionCategoryCounts;
  for (const category of REDACTION_CATEGORIES) {
    copy[category] = source[category];
  }
  return copy;
}

function mergeCategoryCounts(
  target: RedactionCategoryCounts,
  source: RedactionCategoryCounts,
): void {
  for (const category of REDACTION_CATEGORIES) {
    target[category] += source[category];
  }
}

function bumpCategory(
  counts: RedactionCategoryCounts,
  category: RedactionCategory,
  amount = 1,
): void {
  counts[category] += amount;
}

function normalizeKey(rawKey: string): string {
  return rawKey.toLowerCase().replace(/[^a-z0-9]/g, "");
}

function tokenizeKeyWords(rawKey: string): string[] {
  const spaced = rawKey
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .replace(/[^A-Za-z0-9]+/g, " ")
    .trim()
    .toLowerCase();
  if (spaced.length === 0) {
    return [];
  }
  return spaced.split(" ");
}

export function isSensitiveJsonKey(rawKey: string): boolean {
  const normalized = normalizeKey(rawKey);
  if (normalized.length === 0) {
    return false;
  }
  if (DENIED_JSON_KEYS.has(normalized)) {
    return true;
  }
  const words = tokenizeKeyWords(rawKey);
  for (let i = 0; i < words.length; i += 1) {
    const word = words[i];
    if (word === undefined) {
      continue;
    }
    if (DENIED_JSON_KEY_WORDS.has(word)) {
      return true;
    }
    // Check adjacent 2-word and 3-word phrases (e.g. `my_api_key`, `customer_date_of_birth`, `social_security_number`)
    let phrase = word;
    const maxWindow = Math.min(words.length, i + 3);
    for (let j = i + 1; j < maxWindow; j += 1) {
      const next = words[j];
      if (next === undefined) {
        break;
      }
      phrase += next;
      if (DENIED_JSON_KEYS.has(phrase) || DENIED_JSON_KEY_WORDS.has(phrase)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Case-insensitive normalized header denylist check shared between redactor and validator.
 */
export function isDeniedHeaderName(rawHeaderName: string): boolean {
  const normalized = rawHeaderName.trim().toLowerCase();
  if (DENIED_HEADER_NAMES.has(normalized)) {
    return true;
  }
  for (const marker of DENIED_HEADER_SUBSTRINGS) {
    if (normalized.includes(marker)) {
      return true;
    }
  }
  return false;
}

/**
 * Estimate PostgreSQL `jsonb::text` UTF-8 byte length from compact `JSON.stringify` output.
 * PostgreSQL formats structural `:` as `: ` and `,` as `, ` outside JSON string literals.
 */
export function estimatePgJsonbByteLength(compactJson: string): number {
  let bytes = Buffer.byteLength(compactJson, "utf8");
  let inString = false;
  let escaped = false;
  for (let i = 0; i < compactJson.length; i += 1) {
    const code = compactJson.charCodeAt(i);
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (code === 92) {
        escaped = true;
      } else if (code === 34) {
        inString = false;
      }
    } else if (code === 34) {
      inString = true;
    } else if (code === 58 || code === 44) {
      bytes += 1;
    }
  }
  return bytes;
}

function isSensitiveQueryParam(rawKey: string): boolean {
  const normalized = normalizeKey(rawKey);
  return (
    DENIED_QUERY_PARAMS.has(normalized) ||
    DENIED_JSON_KEYS.has(normalized) ||
    isSensitiveJsonKey(rawKey)
  );
}

/**
 * Linear-time PEM private key redactor. Handles complete blocks and truncated
 * blocks ending at EOF without regex backtracking.
 */
function redactPemPrivateKeys(
  input: string,
  counts: RedactionCategoryCounts,
): { value: string; count: number } {
  let cursor = 0;
  let count = 0;
  let output = "";

  while (cursor < input.length) {
    const beginIdx = input.indexOf(PEM_BEGIN_PREFIX, cursor);
    if (beginIdx === -1) {
      output += input.slice(cursor);
      break;
    }
    const headerEndIdx = input.indexOf(
      PEM_DASH_DELIMITER,
      beginIdx + PEM_BEGIN_PREFIX.length,
    );
    if (headerEndIdx === -1) {
      output += input.slice(cursor);
      break;
    }
    const headerCloseEnd = headerEndIdx + PEM_DASH_DELIMITER.length;
    const label = input.slice(
      beginIdx + PEM_BEGIN_PREFIX.length,
      headerCloseEnd,
    );
    if (
      !label.endsWith(PEM_PRIVATE_KEY_SUFFIX) &&
      !label.endsWith(PEM_PGP_PRIVATE_KEY_SUFFIX)
    ) {
      output += input.slice(cursor, headerCloseEnd);
      cursor = headerCloseEnd;
      continue;
    }

    output += input.slice(cursor, beginIdx);
    const endMarker = PEM_END_PREFIX + label;
    const endIdx = input.indexOf(endMarker, headerCloseEnd);
    output += REDACTION_MARKERS.PRIVATE_KEY;
    bumpCategory(counts, "private_key");
    count += 1;
    cursor = endIdx === -1 ? input.length : endIdx + endMarker.length;
  }

  return { value: output, count };
}

/**
 * Linear-time credentialed URL scrubber (`scheme://user:pass@host` -> `scheme://[REDACTED:CREDENTIAL_URL]@host`).
 */
function redactCredentialedUrls(
  input: string,
  counts: RedactionCategoryCounts,
): { value: string; count: number } {
  let cursor = 0;
  let count = 0;
  let output = "";

  while (cursor < input.length) {
    const schemeSepIdx = input.indexOf("://", cursor);
    if (schemeSepIdx === -1) {
      output += input.slice(cursor);
      break;
    }

    const authorityStart = schemeSepIdx + 3;
    let authorityEnd = authorityStart;
    while (authorityEnd < input.length) {
      const ch = input.charCodeAt(authorityEnd);
      // Stop at '/', '?', '#', whitespace, quote, or '>'
      if (
        ch === 47 || // /
        ch === 63 || // ?
        ch === 35 || // #
        ch <= 32 || // control / space
        ch === 34 || // "
        ch === 39 || // '
        ch === 62 // >
      ) {
        break;
      }
      authorityEnd += 1;
    }

    const authority = input.slice(authorityStart, authorityEnd);
    const atIdx = authority.lastIndexOf("@");
    if (atIdx > 0) {
      const userInfo = authority.slice(0, atIdx);
      if (userInfo.length > 0 && userInfo !== ":") {
        output += input.slice(cursor, authorityStart);
        output += REDACTION_MARKERS.CREDENTIAL_URL;
        output += authority.slice(atIdx);
        bumpCategory(counts, "credential_url");
        count += 1;
        cursor = authorityEnd;
        continue;
      }
    }

    output += input.slice(cursor, authorityEnd);
    cursor = authorityEnd;
  }

  return { value: output, count };
}

function luhnCheck(digits: string): boolean {
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    const code = digits.charCodeAt(i);
    if (code < 48 || code > 57) {
      return false;
    }
    let digit = code - 48;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) {
        digit -= 9;
      }
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function isValidPaymentCard(candidate: string): boolean {
  const hasSpace = candidate.includes(" ");
  const hasHyphen = candidate.includes("-");
  // Reject mixed separators to reduce false positives on arbitrary numeric text.
  if (hasSpace && hasHyphen) {
    return false;
  }
  const digits = candidate.replace(/[ -]/g, "");
  if (digits.length < 13 || digits.length > 19) {
    return false;
  }
  // Reject sequences of identical digits (e.g. 0000000000000000).
  let allSame = true;
  for (let i = 1; i < digits.length; i += 1) {
    if (digits[i] !== digits[0]) {
      allSame = false;
      break;
    }
  }
  if (allSame) {
    return false;
  }
  return luhnCheck(digits);
}

function replaceWithCount(
  input: string,
  pattern: RegExp,
  marker: string,
  category: RedactionCategory,
  counts: RedactionCategoryCounts,
): { value: string; count: number } {
  let count = 0;
  const value = input.replace(pattern, () => {
    count += 1;
    bumpCategory(counts, category);
    return marker;
  });
  return { value, count };
}

function redactStringInternal(
  input: string,
  counts: RedactionCategoryCounts,
): { value: string; count: number } {
  let current = input;
  let total = 0;

  // 1. PEM private keys (multi-line / truncated safe)
  const pem = redactPemPrivateKeys(current, counts);
  current = pem.value;
  total += pem.count;

  // 2. Credentialed URLs (before email scrubbing so user:pass@host is cleanly marked)
  const credUrl = redactCredentialedUrls(current, counts);
  current = credUrl.value;
  total += credUrl.count;

  // 3. Authorization schemes (Bearer / Basic)
  const auth = replaceWithCount(
    current,
    AUTH_SCHEME_PATTERN,
    REDACTION_MARKERS.AUTH,
    "auth_header",
    counts,
  );
  current = auth.value;
  total += auth.count;

  // 4. JWTs
  const jwt = replaceWithCount(
    current,
    JWT_PATTERN,
    REDACTION_MARKERS.JWT,
    "jwt",
    counts,
  );
  current = jwt.value;
  total += jwt.count;

  // 5. Cloud / SaaS secret tokens
  for (const pattern of [
    AWS_KEY_PATTERN,
    GITHUB_TOKEN_PATTERN,
    STRIPE_KEY_PATTERN,
    SLACK_TOKEN_PATTERN,
    OPENAI_KEY_PATTERN,
    GOOGLE_API_KEY_PATTERN,
  ]) {
    const res = replaceWithCount(
      current,
      pattern,
      REDACTION_MARKERS.SECRET,
      "secret_token",
      counts,
    );
    current = res.value;
    total += res.count;
  }

  // 6. Emails
  const email = replaceWithCount(
    current,
    EMAIL_PATTERN,
    REDACTION_MARKERS.EMAIL,
    "email",
    counts,
  );
  current = email.value;
  total += email.count;

  // 7. Payment card numbers (Luhn-validated; runs before phone scrubber)
  let cardCount = 0;
  current = current.replace(CARD_CANDIDATE_PATTERN, (match) => {
    if (!isValidPaymentCard(match)) {
      return match;
    }
    cardCount += 1;
    bumpCategory(counts, "payment_card");
    return REDACTION_MARKERS.CARD;
  });
  total += cardCount;

  // 8. SSNs (runs before phone scrubber)
  const ssn = replaceWithCount(
    current,
    SSN_PATTERN,
    REDACTION_MARKERS.SSN,
    "ssn",
    counts,
  );
  current = ssn.value;
  total += ssn.count;

  // 9. Phone numbers
  const phoneE164 = replaceWithCount(
    current,
    PHONE_E164_COMPACT_PATTERN,
    REDACTION_MARKERS.PHONE,
    "phone",
    counts,
  );
  current = phoneE164.value;
  total += phoneE164.count;

  const phoneFormatted = replaceWithCount(
    current,
    PHONE_FORMATTED_PATTERN,
    REDACTION_MARKERS.PHONE,
    "phone",
    counts,
  );
  current = phoneFormatted.value;
  total += phoneFormatted.count;

  return { value: current, count: total };
}

/**
 * Redact secrets and PII from a string using strictly linear-time rules.
 * Fails closed to `REDACTION_MARKERS.ERROR` on unexpected exceptions.
 */
export function redactStringValue(input: unknown): RedactStringResult {
  const counts = createEmptyCategoryCounts();
  try {
    if (typeof input !== "string") {
      bumpCategory(counts, "unparseable");
      return {
        value: REDACTION_MARKERS.UNPARSEABLE,
        redactionApplied: true,
        redactionVersion: REDACTION_VERSION,
        redactedFieldCount: 1,
        categoryCounts: cloneCategoryCounts(counts),
      };
    }
    const result = redactStringInternal(input, counts);
    return {
      value: result.value,
      redactionApplied: true,
      redactionVersion: REDACTION_VERSION,
      redactedFieldCount: result.count,
      categoryCounts: cloneCategoryCounts(counts),
    };
  } catch {
    const errorCounts = createEmptyCategoryCounts();
    bumpCategory(errorCounts, "error");
    return {
      value: REDACTION_MARKERS.ERROR,
      redactionApplied: true,
      redactionVersion: REDACTION_VERSION,
      redactedFieldCount: 1,
      categoryCounts: cloneCategoryCounts(errorCounts),
    };
  }
}

/**
 * Scrub query string parameter values without throwing on malformed percent-encoding.
 */
export function scrubQueryString(query: unknown): RedactStringResult {
  const counts = createEmptyCategoryCounts();
  try {
    if (typeof query !== "string") {
      bumpCategory(counts, "unparseable");
      return {
        value: REDACTION_MARKERS.UNPARSEABLE,
        redactionApplied: true,
        redactionVersion: REDACTION_VERSION,
        redactedFieldCount: 1,
        categoryCounts: cloneCategoryCounts(counts),
      };
    }
    const hasLeadingQuestion = query.startsWith("?");
    const body = hasLeadingQuestion ? query.slice(1) : query;
    if (body.length === 0) {
      return {
        value: "",
        redactionApplied: true,
        redactionVersion: REDACTION_VERSION,
        redactedFieldCount: 0,
        categoryCounts: cloneCategoryCounts(counts),
      };
    }

    let redactedCount = 0;
    const pairs = body.split("&");
    const safePairs: string[] = [];

    for (const pair of pairs) {
      if (pair.length === 0) {
        continue;
      }
      const eqIdx = pair.indexOf("=");
      if (eqIdx === -1) {
        let decodedBare = pair;
        try {
          decodedBare = decodeURIComponent(pair.replace(/\+/g, " "));
        } catch {
          // Keep raw pair if percent-encoding is malformed.
        }
        const keyResult = redactStringInternal(decodedBare, counts);
        redactedCount += keyResult.count;
        safePairs.push(keyResult.count > 0 ? REDACTION_MARKERS.QUERY_PARAM : keyResult.value);
        continue;
      }
      const rawKey = pair.slice(0, eqIdx);
      const rawValue = pair.slice(eqIdx + 1);

      let decodedKey = rawKey;
      let decodedValue = rawValue;
      try {
        decodedKey = decodeURIComponent(rawKey.replace(/\+/g, " "));
      } catch {
        // Keep raw key if percent-encoding is malformed.
      }
      try {
        decodedValue = decodeURIComponent(rawValue.replace(/\+/g, " "));
      } catch {
        // Keep raw value if percent-encoding is malformed.
      }

      const keyScrub = redactStringInternal(decodedKey, counts);
      redactedCount += keyScrub.count;
      const sensitiveKey =
        isSensitiveQueryParam(decodedKey) || isSensitiveQueryParam(rawKey);
      const safeKey =
        keyScrub.count > 0 ? REDACTION_MARKERS.QUERY_PARAM : rawKey;

      if (sensitiveKey) {
        safePairs.push(`${safeKey}=${REDACTION_MARKERS.QUERY_PARAM}`);
        bumpCategory(counts, "query_param");
        redactedCount += 1;
      } else {
        const scrubbed = redactStringInternal(decodedValue, counts);
        redactedCount += scrubbed.count;
        const finalValue = scrubbed.count > 0 ? scrubbed.value : rawValue;
        safePairs.push(`${safeKey}=${finalValue}`);
      }
    }

    const joined = safePairs.join("&");
    return {
      value: hasLeadingQuestion ? `?${joined}` : joined,
      redactionApplied: true,
      redactionVersion: REDACTION_VERSION,
      redactedFieldCount: redactedCount,
      categoryCounts: cloneCategoryCounts(counts),
    };
  } catch {
    const errorCounts = createEmptyCategoryCounts();
    bumpCategory(errorCounts, "error");
    return {
      value: REDACTION_MARKERS.ERROR,
      redactionApplied: true,
      redactionVersion: REDACTION_VERSION,
      redactedFieldCount: 1,
      categoryCounts: cloneCategoryCounts(errorCounts),
    };
  }
}

/**
 * Strip query strings, fragments, and control characters from a route pattern,
 * scrub accidental embedded secrets/PII, and enforce the 1..256 length bound.
 */
export function sanitizeRoutePattern(rawRoute: unknown): string {
  try {
    if (typeof rawRoute !== "string") {
      return REDACTION_MARKERS.UNPARSEABLE;
    }

    let cleaned = rawRoute;
    const queryIdx = cleaned.indexOf("?");
    if (queryIdx !== -1) {
      cleaned = cleaned.slice(0, queryIdx);
    }
    const hashIdx = cleaned.indexOf("#");
    if (hashIdx !== -1) {
      cleaned = cleaned.slice(0, hashIdx);
    }

    cleaned = cleaned.replace(CONTROL_CHAR_GLOBAL_PATTERN, " ").trim();
    if (cleaned.length === 0) {
      return "/";
    }

    const counts = createEmptyCategoryCounts();
    cleaned = redactStringInternal(cleaned, counts).value;
    // Defense-in-depth: guarantee no forbidden characters survive scrubbing.
    cleaned = cleaned.replace(/[?#]/g, "").replace(CONTROL_CHAR_GLOBAL_PATTERN, " ").trim();

    if (cleaned.length === 0) {
      return "/";
    }
    if (cleaned.length > MAX_ROUTE_PATTERN_LENGTH) {
      return cleaned.slice(0, MAX_ROUTE_PATTERN_LENGTH);
    }
    if (CONTROL_CHAR_PATTERN.test(cleaned)) {
      return REDACTION_MARKERS.ERROR;
    }
    return cleaned;
  } catch {
    return REDACTION_MARKERS.ERROR;
  }
}

/**
 * Allowlist-first HTTP header sanitizer with case-insensitive denylist override.
 * Never persists Authorization, Cookie, API key, or signature headers.
 */
export function sanitizeHeaders(headers: unknown): SanitizeHeadersResult {
  const counts = createEmptyCategoryCounts();
  try {
    if (headers === null || headers === undefined) {
      return {
        value: null,
        truncated: false,
        redactionApplied: true,
        redactionVersion: REDACTION_VERSION,
        redactedFieldCount: 0,
        categoryCounts: cloneCategoryCounts(counts),
      };
    }

    if (typeof headers !== "object" || Array.isArray(headers)) {
      bumpCategory(counts, "unparseable");
      return {
        value: null,
        truncated: true,
        redactionApplied: true,
        redactionVersion: REDACTION_VERSION,
        redactedFieldCount: 1,
        categoryCounts: cloneCategoryCounts(counts),
      };
    }

    const inputObj = headers as Record<string, unknown>;
    const sanitized = Object.create(null) as Record<string, string>;
    let redactedCount = 0;
    let keyCount = 0;
    let truncated = false;

    for (const rawKey of Object.keys(inputObj)) {
      if (PROTOTYPE_POLLUTION_KEYS.has(rawKey)) {
        bumpCategory(counts, "prototype_key");
        redactedCount += 1;
        continue;
      }

      const normalized = rawKey.trim().toLowerCase();
      if (isDeniedHeaderName(normalized)) {
        bumpCategory(counts, "auth_header");
        redactedCount += 1;
        continue;
      }

      if (!ALLOWED_HEADER_NAMES.has(normalized)) {
        continue;
      }

      if (keyCount >= MAX_KEYS_PER_OBJECT) {
        bumpCategory(counts, "key_limit");
        redactedCount += 1;
        truncated = true;
        break;
      }

      const rawValue = inputObj[rawKey];
      let stringValue: string;
      if (typeof rawValue === "string") {
        stringValue = rawValue;
      } else if (Array.isArray(rawValue)) {
        stringValue = rawValue.filter((v): v is string => typeof v === "string").join(", ");
      } else if (typeof rawValue === "number" || typeof rawValue === "boolean") {
        stringValue = String(rawValue);
      } else {
        bumpCategory(counts, "unparseable");
        redactedCount += 1;
        continue;
      }

      const scrubbed = redactStringInternal(stringValue, counts);
      redactedCount += scrubbed.count;
      sanitized[normalized] = scrubbed.value;
      keyCount += 1;
    }

    const serialized = JSON.stringify(sanitized);
    if (estimatePgJsonbByteLength(serialized) > MAX_HEADERS_PREVIEW_BYTES) {
      const oversized = Object.create(null) as Record<string, string>;
      oversized["_redacted"] = REDACTION_MARKERS.OVERSIZED;
      bumpCategory(counts, "oversized");
      return {
        value: oversized,
        truncated: true,
        redactionApplied: true,
        redactionVersion: REDACTION_VERSION,
        redactedFieldCount: redactedCount + 1,
        categoryCounts: cloneCategoryCounts(counts),
      };
    }

    return {
      value: keyCount === 0 ? null : sanitized,
      truncated,
      redactionApplied: true,
      redactionVersion: REDACTION_VERSION,
      redactedFieldCount: redactedCount,
      categoryCounts: cloneCategoryCounts(counts),
    };
  } catch {
    const errorCounts = createEmptyCategoryCounts();
    bumpCategory(errorCounts, "error");
    const errorObj = Object.create(null) as Record<string, string>;
    errorObj["_redacted"] = REDACTION_MARKERS.ERROR;
    return {
      value: errorObj,
      truncated: true,
      redactionApplied: true,
      redactionVersion: REDACTION_VERSION,
      redactedFieldCount: 1,
      categoryCounts: cloneCategoryCounts(errorCounts),
    };
  }
}

interface RedactContext {
  maxDepth: number;
  maxKeys: number;
  maxArrayLength: number;
  seen: WeakSet<object>;
  counts: RedactionCategoryCounts;
  redactedFieldCount: number;
  truncated: boolean;
}

function redactNode(value: unknown, depth: number, ctx: RedactContext): JsonValue {
  if (value === null) {
    return null;
  }

  const valueType = typeof value;
  if (valueType === "boolean") {
    return value as boolean;
  }
  if (valueType === "number") {
    return Number.isFinite(value as number) ? (value as number) : null;
  }
  if (valueType === "bigint") {
    const scrubbed = redactStringInternal(String(value), ctx.counts);
    ctx.redactedFieldCount += scrubbed.count;
    return scrubbed.value;
  }
  if (valueType === "string") {
    const scrubbed = redactStringInternal(value as string, ctx.counts);
    ctx.redactedFieldCount += scrubbed.count;
    return scrubbed.value;
  }
  if (valueType !== "object") {
    // undefined, function, symbol
    bumpCategory(ctx.counts, "unparseable");
    ctx.redactedFieldCount += 1;
    return REDACTION_MARKERS.UNPARSEABLE;
  }

  if (value instanceof Date) {
    const iso = Number.isNaN(value.getTime()) ? REDACTION_MARKERS.UNPARSEABLE : value.toISOString();
    if (iso === REDACTION_MARKERS.UNPARSEABLE) {
      bumpCategory(ctx.counts, "unparseable");
      ctx.redactedFieldCount += 1;
    }
    return iso;
  }

  const obj = value as object;
  if (ctx.seen.has(obj)) {
    bumpCategory(ctx.counts, "circular");
    ctx.redactedFieldCount += 1;
    ctx.truncated = true;
    return REDACTION_MARKERS.CIRCULAR;
  }

  if (depth >= ctx.maxDepth) {
    bumpCategory(ctx.counts, "depth_limit");
    ctx.redactedFieldCount += 1;
    ctx.truncated = true;
    return REDACTION_MARKERS.DEPTH_LIMIT;
  }

  ctx.seen.add(obj);
  try {
    if (Array.isArray(obj)) {
      const result: JsonArray = [];
      const limit = Math.min(obj.length, ctx.maxArrayLength);
      for (let i = 0; i < limit; i += 1) {
        result.push(redactNode(obj[i], depth + 1, ctx));
      }
      if (obj.length > ctx.maxArrayLength) {
        result.push(REDACTION_MARKERS.ARRAY_LIMIT);
        bumpCategory(ctx.counts, "array_limit");
        ctx.redactedFieldCount += 1;
        ctx.truncated = true;
      }
      return result;
    }

    const record = obj as Record<string, unknown>;
    const cloned = Object.create(null) as JsonObject;
    const keys = Object.getOwnPropertyNames(record);
    let processed = 0;

    for (let i = 0; i < keys.length; i += 1) {
      const key = keys[i];
      if (key === undefined) {
        continue;
      }
      if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
        bumpCategory(ctx.counts, "prototype_key");
        ctx.redactedFieldCount += 1;
        continue;
      }
      if (!Object.prototype.propertyIsEnumerable.call(record, key)) {
        continue;
      }
      if (processed >= ctx.maxKeys) {
        cloned[REDACTION_MARKERS.KEY_LIMIT] = true;
        bumpCategory(ctx.counts, "key_limit");
        ctx.redactedFieldCount += 1;
        ctx.truncated = true;
        break;
      }

      if (isSensitiveJsonKey(key)) {
        cloned[key] = REDACTION_MARKERS.VALUE;
        bumpCategory(ctx.counts, "denied_key");
        ctx.redactedFieldCount += 1;
      } else {
        const childValue = record[key];
        if (childValue === undefined) {
          continue;
        }
        cloned[key] = redactNode(childValue, depth + 1, ctx);
      }
      processed += 1;
    }

    return cloned;
  } finally {
    ctx.seen.delete(obj);
  }
}

/**
 * Recursively redact a JSON-like value using prototype-safe cloning, cycle detection,
 * depth/shape bounds, and a strict post-redaction UTF-8 byte cap.
 *
 * Always fails closed: oversized values become `"[REDACTED:OVERSIZED]"` and unexpected
 * errors become `"[REDACTED:ERROR]"` with `redactionApplied: true`.
 */
export function redactJsonValue(
  input: unknown,
  options?: RedactJsonOptions,
): RedactJsonResult {
  const counts = createEmptyCategoryCounts();
  try {
    const maxBytes = options?.maxBytes ?? MAX_BODY_PREVIEW_BYTES;
    const maxDepth = options?.maxDepth ?? MAX_REDACTION_DEPTH;
    const maxKeys = options?.maxKeys ?? MAX_KEYS_PER_OBJECT;
    const maxArrayLength = options?.maxArrayLength ?? MAX_ELEMENTS_PER_ARRAY;

    const ctx: RedactContext = {
      maxDepth: Number.isInteger(maxDepth) && maxDepth >= 1 ? maxDepth : MAX_REDACTION_DEPTH,
      maxKeys: Number.isInteger(maxKeys) && maxKeys >= 1 ? maxKeys : MAX_KEYS_PER_OBJECT,
      maxArrayLength:
        Number.isInteger(maxArrayLength) && maxArrayLength >= 1
          ? maxArrayLength
          : MAX_ELEMENTS_PER_ARRAY,
      seen: new WeakSet<object>(),
      counts,
      redactedFieldCount: 0,
      truncated: false,
    };

    const redacted = redactNode(input, 0, ctx);
    const serialized = JSON.stringify(redacted);
    if (serialized === undefined) {
      bumpCategory(ctx.counts, "unparseable");
      return {
        value: REDACTION_MARKERS.UNPARSEABLE,
        truncated: true,
        redactionApplied: true,
        redactionVersion: REDACTION_VERSION,
        redactedFieldCount: ctx.redactedFieldCount + 1,
        categoryCounts: cloneCategoryCounts(ctx.counts),
      };
    }

    const effectiveMaxBytes =
      Number.isInteger(maxBytes) && maxBytes >= 32 ? maxBytes : MAX_BODY_PREVIEW_BYTES;
    if (estimatePgJsonbByteLength(serialized) > effectiveMaxBytes) {
      const merged = createEmptyCategoryCounts();
      mergeCategoryCounts(merged, ctx.counts);
      bumpCategory(merged, "oversized");
      return {
        value: REDACTION_MARKERS.OVERSIZED,
        truncated: true,
        redactionApplied: true,
        redactionVersion: REDACTION_VERSION,
        redactedFieldCount: ctx.redactedFieldCount + 1,
        categoryCounts: merged,
      };
    }

    return {
      value: redacted,
      truncated: ctx.truncated,
      redactionApplied: true,
      redactionVersion: REDACTION_VERSION,
      redactedFieldCount: ctx.redactedFieldCount,
      categoryCounts: cloneCategoryCounts(ctx.counts),
    };
  } catch {
    const errorCounts = createEmptyCategoryCounts();
    bumpCategory(errorCounts, "error");
    return {
      value: REDACTION_MARKERS.ERROR,
      truncated: true,
      redactionApplied: true,
      redactionVersion: REDACTION_VERSION,
      redactedFieldCount: 1,
      categoryCounts: cloneCategoryCounts(errorCounts),
    };
  }
}
