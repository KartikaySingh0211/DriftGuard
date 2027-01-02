/**
 * Shared constants, limits, regexes, enums, allowlists, and denylists for DriftGuard contracts.
 * Kept strictly synchronized 1:1 with `db/migrations/0001_initial_schema.sql`.
 */

export const REDACTION_VERSION = "1.0.0" as const;

// Payload & batch limits
export const MAX_INGEST_PAYLOAD_BYTES = 2_097_152 as const; // 2 MiB
export const MIN_TRACES_PER_BATCH = 1 as const;
export const MAX_TRACES_PER_BATCH = 200 as const;
export const MAX_DB_MUTATIONS_PER_TRACE = 100 as const;
export const MAX_ORPHAN_MUTATIONS_PER_BATCH = 500 as const;

// Preview size caps (UTF-8 bytes) matching SQL CHECK constraints
export const MAX_BODY_PREVIEW_BYTES = 65_536 as const; // 64 KiB
export const MAX_HEADERS_PREVIEW_BYTES = 4_096 as const; // 4 KiB
export const MAX_DIFF_SUMMARY_BYTES = 16_384 as const; // 16 KiB

// Redaction recursion/shape bounds
export const MAX_REDACTION_DEPTH = 16 as const;
export const MAX_KEYS_PER_OBJECT = 100 as const;
export const MAX_ELEMENTS_PER_ARRAY = 200 as const;

// Field length & numeric bounds
export const MIN_ROUTE_PATTERN_LENGTH = 1 as const;
export const MAX_ROUTE_PATTERN_LENGTH = 256 as const;
export const MIN_NAME_LENGTH = 1 as const;
export const MAX_NAME_LENGTH = 128 as const;
export const MIN_SLUG_LENGTH = 1 as const;
export const MAX_SLUG_LENGTH = 64 as const;
export const MIN_HTTP_STATUS = 100 as const;
export const MAX_HTTP_STATUS = 599 as const;
export const MIN_WINDOW_SECONDS = 10 as const;
export const MAX_WINDOW_SECONDS = 86_400 as const;
export const MIN_GATE_REASON_LENGTH = 1 as const;
export const MAX_GATE_REASON_LENGTH = 1_000 as const;
export const MIN_OVERRIDE_REASON_LENGTH = 10 as const;
export const MAX_OVERRIDE_REASON_LENGTH = 1_000 as const;
export const MAX_OVERRIDE_ACTOR_LENGTH = 128 as const;
export const MAX_INT4 = 2_147_483_647 as const;
export const MAX_SAFETY_SCAN_NODES = 100_000 as const;

// HMAC replay window (seconds)
export const HMAC_MAX_SKEW_SECONDS = 300 as const;
export const BEARER_PREFIX = "bearer " as const;

// Canonical lowercase auth header names
export const AUTH_HEADERS = {
  KEY_ID: "x-driftguard-key-id",
  TIMESTAMP: "x-driftguard-timestamp",
  SIGNATURE: "x-driftguard-signature",
  AUTHORIZATION: "authorization",
} as const;

// Domain enums (1:1 with SQL CHECK constraints)
export const MIGRATION_STATUSES = [
  "draft",
  "shadow",
  "canary",
  "paused",
  "rolled_back",
  "completed",
] as const;

export const HTTP_METHODS = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"] as const;

export const TRAFFIC_MODES = ["shadow", "canary"] as const;

export const SIDE_EFFECT_MODES = ["isolated", "dry_run", "mocked", "live_canary"] as const;

export const PARITY_STATUSES = [
  "pending",
  "match",
  "mismatch",
  "error",
  "baseline_only",
  "candidate_only",
] as const;

export const RUNTIME_SIDES = ["baseline", "candidate"] as const;

export const DB_OPERATIONS = ["INSERT", "UPDATE", "DELETE"] as const;

export const CORRELATION_STATUSES = [
  "matched",
  "mismatch",
  "unmatched",
  "overflow_duplicate",
  "reconnect_degraded",
] as const;

export const GATE_DECISIONS = ["PASS", "HOLD", "ROLLBACK"] as const;

// Validation regexes (1:1 with SQL CHECK constraints; all strictly linear-time)
export const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const SLUG_PATTERN = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
export const BATCH_ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;
export const TRACE_KEY_PATTERN = /^[A-Za-z0-9._:-]{16,128}$/;
export const IDEMPOTENCY_KEY_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;
export const TABLE_NAME_PATTERN = /^[A-Za-z_][A-Za-z0-9_.]{0,127}$/;
export const ROW_FINGERPRINT_PATTERN = /^sha256:[0-9a-f]{64}$/;
export const EVENT_KEY_PATTERN = ROW_FINGERPRINT_PATTERN;
export const REDACTION_VERSION_PATTERN = /^[0-9A-Za-z._-]{1,32}$/;
export const KEY_ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;
export const HMAC_SIGNATURE_PATTERN = /^v1=[0-9a-f]{64}$/;
export const UNIX_TIMESTAMP_SECONDS_PATTERN = /^(?:0|[1-9]\d{0,11})$/;
export const ISO_TIMESTAMP_PATTERN =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;
export const CONTROL_CHAR_PATTERN = /[\x00-\x1F\x7F]/;
export const ROUTE_FORBIDDEN_CHAR_PATTERN = /[?#]/;

// Prototype-pollution keys blocked at every nesting level
export const PROTOTYPE_POLLUTION_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

// Header allowlist (allowlist-first capture)
export const ALLOWED_HEADER_NAMES: ReadonlySet<string> = new Set([
  "content-type",
  "content-length",
  "accept",
  "x-request-id",
  "traceparent",
  "tracestate",
  "x-idempotency-key",
]);

// Header denylist (case-insensitive normalized override; always dropped)
export const DENIED_HEADER_NAMES: ReadonlySet<string> = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "apikey",
  "api-key",
  "x-auth-token",
  "x-access-token",
  "x-refresh-token",
  "x-id-token",
  "x-session-token",
  "x-csrf-token",
  "x-xsrf-token",
  "x-driftguard-signature",
  "x-hub-signature",
  "x-hub-signature-256",
  "x-signature",
  "signature",
  "token",
  "secret",
  "password",
  "client-secret",
  "private-key",
  "x-forwarded-authorization",
  "x-amz-security-token",
]);

// Substring markers for header names that must never be captured even if non-standard
export const DENIED_HEADER_SUBSTRINGS = [
  "auth",
  "cookie",
  "secret",
  "token",
  "signature",
  "password",
  "passwd",
  "apikey",
  "api-key",
  "credential",
  "private-key",
  "session",
] as const;

// Normalized JSON key names (lowercased, punctuation stripped) always redacted
export const DENIED_JSON_KEYS: ReadonlySet<string> = new Set([
  "password",
  "passwords",
  "passwd",
  "pwd",
  "passphrase",
  "passphrases",
  "secret",
  "secrets",
  "token",
  "tokens",
  "accesstoken",
  "refreshtoken",
  "idtoken",
  "authtoken",
  "sessiontoken",
  "csrftoken",
  "xsrftoken",
  "apikey",
  "apikeys",
  "clientsecret",
  "signingkey",
  "encryptionkey",
  "privatekey",
  "authorization",
  "proxyauthorization",
  "bearer",
  "jwt",
  "cookie",
  "cookies",
  "setcookie",
  "session",
  "sessionid",
  "sid",
  "credential",
  "credentials",
  "signature",
  "signatures",
  "hmac",
  "ssn",
  "ssns",
  "socialsecurity",
  "socialsecuritynumber",
  "taxid",
  "tin",
  "ein",
  "nationalid",
  "passport",
  "passports",
  "passportnumber",
  "driverslicense",
  "creditcard",
  "cardnumber",
  "pan",
  "ccnumber",
  "cvv",
  "cvc",
  "csc",
  "pin",
  "pins",
  "iban",
  "ibans",
  "swift",
  "routingnumber",
  "accountnumber",
  "bankaccount",
  "email",
  "emails",
  "emailaddress",
  "phone",
  "phones",
  "phonenumber",
  "mobile",
  "mobilenumber",
  "cellphone",
  "telephone",
  "dob",
  "dateofbirth",
  "birthdate",
  "auth",
]);

// Word-level sensitive tokens (matched on tokenized camelCase/snake_case/kebab-case words)
export const DENIED_JSON_KEY_WORDS: ReadonlySet<string> = new Set([
  "password",
  "passwords",
  "passwd",
  "pwd",
  "passphrase",
  "passphrases",
  "secret",
  "secrets",
  "token",
  "apikey",
  "apikeys",
  "authorization",
  "bearer",
  "jwt",
  "cookie",
  "cookies",
  "credential",
  "credentials",
  "signature",
  "signatures",
  "hmac",
  "ssn",
  "ssns",
  "passport",
  "passports",
  "creditcard",
  "cvv",
  "cvc",
  "csc",
  "pin",
  "pins",
  "iban",
  "ibans",
  "email",
  "emails",
  "phone",
  "phones",
  "mobile",
  "telephone",
  "dob",
  "birthdate",
]);

// Sensitive query string parameter names (normalized lowercase, punctuation stripped)
export const DENIED_QUERY_PARAMS: ReadonlySet<string> = new Set([
  "token",
  "accesstoken",
  "refreshtoken",
  "idtoken",
  "auth",
  "authorization",
  "apikey",
  "key",
  "sig",
  "signature",
  "hmac",
  "secret",
  "clientsecret",
  "password",
  "passwd",
  "pwd",
  "code",
  "state",
  "session",
  "sessionid",
  "sid",
  "jwt",
  "bearer",
  "cookie",
  "email",
  "phone",
  "ssn",
  "card",
  "cardnumber",
  "cvv",
  "cvc",
  "redirecturi",
  "xamzsecuritytoken",
  "xamzsignature",
  "xamzcredential",
  "googleaccessid",
]);

export const REDACTION_MARKERS = {
  VALUE: "[REDACTED]",
  HEADER: "[REDACTED:HEADER]",
  OVERSIZED: "[REDACTED:OVERSIZED]",
  ERROR: "[REDACTED:ERROR]",
  UNPARSEABLE: "[REDACTED:UNPARSEABLE]",
  DEPTH_LIMIT: "[REDACTED:DEPTH_LIMIT]",
  KEY_LIMIT: "[REDACTED:KEY_LIMIT]",
  ARRAY_LIMIT: "[REDACTED:ARRAY_LIMIT]",
  CIRCULAR: "[REDACTED:CIRCULAR]",
  AUTH: "[REDACTED:AUTH]",
  JWT: "[REDACTED:JWT]",
  SECRET: "[REDACTED:SECRET]",
  PRIVATE_KEY: "[REDACTED:PRIVATE_KEY]",
  CREDENTIAL_URL: "[REDACTED:CREDENTIAL_URL]",
  EMAIL: "[REDACTED:EMAIL]",
  PHONE: "[REDACTED:PHONE]",
  SSN: "[REDACTED:SSN]",
  CARD: "[REDACTED:CARD]",
  QUERY_PARAM: "[REDACTED:QUERY_PARAM]",
} as const;

export const REDACTION_CATEGORIES = [
  "denied_key",
  "auth_header",
  "jwt",
  "secret_token",
  "private_key",
  "credential_url",
  "email",
  "phone",
  "ssn",
  "payment_card",
  "query_param",
  "oversized",
  "depth_limit",
  "key_limit",
  "array_limit",
  "circular",
  "unparseable",
  "prototype_key",
  "error",
] as const;
