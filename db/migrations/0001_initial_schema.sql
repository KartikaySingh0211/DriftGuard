-- DriftGuard Phase 1.1: Initial PostgreSQL Schema
-- Requires PostgreSQL 13+ (built-in gen_random_uuid()).
--
-- Deployment boundary:
--   Single-tenant self-hosted v1. Every child table is explicitly scoped by
--   `migration_id` with composite foreign keys to guarantee zero cross-migration
--   linkage across traces, DB mutation events, policies, and gate evaluations.
--
-- Privacy & safety invariants enforced at the storage layer:
--   1. NO raw Authorization, Cookie, raw_url, query_string, or raw_body columns.
--   2. `redaction_applied` MUST be TRUE on every persisted trace row.
--   3. Shadow-mode traffic can NEVER record `side_effect_mode = 'live_canary'`.
--   4. Preview JSONB payloads are hard-capped to prevent unbounded row bloat.
--   5. `gate_evaluations` is strictly append-only (UPDATE and DELETE blocked).

BEGIN;

-- ---------------------------------------------------------------------------
-- Migration Version Tracking
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY
        CHECK (char_length(version) BETWEEN 1 AND 64),
    checksum_sha256 TEXT
        CHECK (checksum_sha256 IS NULL OR checksum_sha256 ~ '^[0-9a-f]{64}$'),
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- Helper Trigger Functions
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION prevent_gate_evaluation_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'gate_evaluations is append-only and cannot be modified or deleted'
        USING ERRCODE = 'restrict_violation';
END;
$$;

-- ---------------------------------------------------------------------------
-- 1. migrations
-- Single-tenant self-hosted v1 root scope (`migration_id` scopes all children).
-- ---------------------------------------------------------------------------
CREATE TABLE migrations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL
        CHECK (char_length(btrim(name)) >= 1 AND char_length(name) <= 128 AND name !~ '[[:cntrl:]]'),
    slug TEXT NOT NULL UNIQUE
        CHECK (char_length(slug) BETWEEN 1 AND 64 AND slug ~ '^[a-z0-9]+(?:-[a-z0-9]+)*$'),
    status TEXT NOT NULL DEFAULT 'draft'
        CHECK (status IN ('draft', 'shadow', 'canary', 'paused', 'rolled_back', 'completed')),
    baseline_service TEXT NOT NULL
        CHECK (char_length(btrim(baseline_service)) >= 1 AND char_length(baseline_service) <= 128 AND baseline_service !~ '[[:cntrl:]]'),
    candidate_service TEXT NOT NULL
        CHECK (char_length(btrim(candidate_service)) >= 1 AND char_length(candidate_service) <= 128 AND candidate_service !~ '[[:cntrl:]]'),
    shadow_percent INT NOT NULL DEFAULT 0
        CHECK (shadow_percent BETWEEN 0 AND 100),
    canary_percent INT NOT NULL DEFAULT 0
        CHECK (canary_percent BETWEEN 0 AND 100),
    allow_live_writes BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TRIGGER trg_migrations_updated_at
    BEFORE UPDATE ON migrations
    FOR EACH ROW
    EXECUTE FUNCTION set_updated_at();

-- ---------------------------------------------------------------------------
-- 2. cutover_policies
-- Immutable versioned policy snapshots per migration.
-- ---------------------------------------------------------------------------
CREATE TABLE cutover_policies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    migration_id UUID NOT NULL
        REFERENCES migrations(id) ON DELETE RESTRICT,
    version INT NOT NULL
        CHECK (version >= 1),
    shadow_percent INT NOT NULL DEFAULT 0
        CHECK (shadow_percent BETWEEN 0 AND 100),
    canary_percent INT NOT NULL DEFAULT 0
        CHECK (canary_percent BETWEEN 0 AND 100),
    allow_live_writes BOOLEAN NOT NULL DEFAULT false,
    min_sample_size INT NOT NULL
        CHECK (min_sample_size >= 1),
    window_seconds INT NOT NULL
        CHECK (window_seconds BETWEEN 10 AND 86400),
    min_parity_rate NUMERIC(5,4) NOT NULL
        CHECK (min_parity_rate BETWEEN 0 AND 1),
    hard_parity_floor NUMERIC(5,4) NOT NULL
        CHECK (hard_parity_floor BETWEEN 0 AND min_parity_rate),
    max_error_rate_delta NUMERIC(5,4) NOT NULL
        CHECK (max_error_rate_delta BETWEEN 0 AND 1),
    max_p99_ratio NUMERIC(6,2) NOT NULL
        CHECK (max_p99_ratio >= 1.00),
    max_db_drift_events INT NOT NULL DEFAULT 0
        CHECK (max_db_drift_events >= 0),
    created_by TEXT NOT NULL
        CHECK (char_length(btrim(created_by)) >= 1 AND char_length(created_by) <= 128 AND created_by !~ '[[:cntrl:]]'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_cutover_policies_migration_version UNIQUE (migration_id, version),
    CONSTRAINT uq_cutover_policies_migration_id UNIQUE (migration_id, id)
);

-- ---------------------------------------------------------------------------
-- 3. traffic_traces
-- Correlated, redacted baseline vs. candidate request/response previews.
-- Intentionally omits raw auth headers, cookies, raw URLs, query strings,
-- and unredacted raw bodies.
-- ---------------------------------------------------------------------------
CREATE TABLE traffic_traces (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    migration_id UUID NOT NULL
        REFERENCES migrations(id) ON DELETE RESTRICT,
    batch_id TEXT NOT NULL
        CHECK (batch_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
    trace_key TEXT NOT NULL
        CHECK (trace_key ~ '^[A-Za-z0-9._:-]{16,128}$'),
    route_pattern TEXT NOT NULL
        CHECK (
            char_length(btrim(route_pattern)) >= 1
            AND char_length(route_pattern) BETWEEN 1 AND 256
            AND route_pattern !~ '[?#]'
            AND route_pattern !~ '[[:cntrl:]]'
        ),
    http_method TEXT NOT NULL
        CHECK (http_method IN ('GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE')),
    mode TEXT NOT NULL DEFAULT 'shadow'
        CHECK (mode IN ('shadow', 'canary')),
    idempotency_key TEXT
        CHECK (idempotency_key IS NULL OR idempotency_key ~ '^[A-Za-z0-9._:-]{1,128}$'),
    side_effect_mode TEXT NOT NULL DEFAULT 'isolated'
        CHECK (side_effect_mode IN ('isolated', 'dry_run', 'mocked', 'live_canary')),
    captured_at TIMESTAMPTZ NOT NULL,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    baseline_status INT
        CHECK (baseline_status IS NULL OR baseline_status BETWEEN 100 AND 599),
    baseline_latency_ms INT
        CHECK (baseline_latency_ms IS NULL OR baseline_latency_ms >= 0),
    baseline_body JSONB
        CHECK (baseline_body IS NULL OR octet_length(baseline_body::text) <= 65536),
    baseline_body_truncated BOOLEAN NOT NULL DEFAULT false,
    candidate_status INT
        CHECK (candidate_status IS NULL OR candidate_status BETWEEN 100 AND 599),
    candidate_latency_ms INT
        CHECK (candidate_latency_ms IS NULL OR candidate_latency_ms >= 0),
    candidate_body JSONB
        CHECK (candidate_body IS NULL OR octet_length(candidate_body::text) <= 65536),
    candidate_body_truncated BOOLEAN NOT NULL DEFAULT false,
    captured_headers JSONB
        CHECK (
            captured_headers IS NULL
            OR (
                jsonb_typeof(captured_headers) = 'object'
                AND octet_length(captured_headers::text) <= 4096
            )
        ),
    parity_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (parity_status IN ('pending', 'match', 'mismatch', 'error', 'baseline_only', 'candidate_only')),
    diff_summary JSONB
        CHECK (diff_summary IS NULL OR octet_length(diff_summary::text) <= 16384),
    drift_detected BOOLEAN NOT NULL DEFAULT false,
    redaction_applied BOOLEAN NOT NULL
        CHECK (redaction_applied = true),
    redaction_version TEXT NOT NULL
        CHECK (char_length(redaction_version) BETWEEN 1 AND 32 AND redaction_version ~ '^[0-9A-Za-z._-]+$'),
    redacted_field_count INT NOT NULL DEFAULT 0
        CHECK (redacted_field_count >= 0),
    -- HARD INVARIANT: shadow traffic must never execute live canary side effects.
    CONSTRAINT chk_traffic_traces_no_shadow_live_writes
        CHECK (NOT (mode = 'shadow' AND side_effect_mode = 'live_canary')),
    CONSTRAINT uq_traffic_traces_migration_trace_key UNIQUE (migration_id, trace_key),
    CONSTRAINT uq_traffic_traces_migration_id UNIQUE (migration_id, id),
    CONSTRAINT uq_traffic_traces_migration_id_trace_key UNIQUE (migration_id, id, trace_key)
);

-- ---------------------------------------------------------------------------
-- 4. db_mutation_events
-- Out-of-order-safe mutation fingerprint events scoped to `migration_id`.
-- `trace_id` may be NULL until the matching trace arrives; composite FK
-- prevents cross-migration trace linkage when `trace_id` is populated.
-- ---------------------------------------------------------------------------
CREATE TABLE db_mutation_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    migration_id UUID NOT NULL
        REFERENCES migrations(id) ON DELETE RESTRICT,
    trace_id UUID,
    trace_key TEXT NOT NULL
        CHECK (trace_key ~ '^[A-Za-z0-9._:-]{16,128}$'),
    runtime_side TEXT NOT NULL
        CHECK (runtime_side IN ('baseline', 'candidate')),
    table_name TEXT NOT NULL
        CHECK (table_name ~ '^[A-Za-z_][A-Za-z0-9_.]{0,127}$'),
    operation TEXT NOT NULL
        CHECK (operation IN ('INSERT', 'UPDATE', 'DELETE')),
    row_fingerprint TEXT NOT NULL
        CHECK (row_fingerprint ~ '^sha256:[0-9a-f]{64}$'),
    lag_ms INT NOT NULL DEFAULT 0
        CHECK (lag_ms >= 0),
    drift_against_baseline BOOLEAN NOT NULL DEFAULT false,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT fk_db_mutation_events_trace
        FOREIGN KEY (migration_id, trace_id, trace_key)
        REFERENCES traffic_traces(migration_id, id, trace_key)
        ON DELETE RESTRICT
);

-- ---------------------------------------------------------------------------
-- 5. gate_evaluations
-- Append-only cutover gate decisions and audited manual overrides.
-- ---------------------------------------------------------------------------
CREATE TABLE gate_evaluations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    migration_id UUID NOT NULL
        REFERENCES migrations(id) ON DELETE RESTRICT,
    policy_id UUID NOT NULL,
    window_start TIMESTAMPTZ NOT NULL,
    window_end TIMESTAMPTZ NOT NULL
        CHECK (window_end > window_start),
    sample_count INT NOT NULL
        CHECK (sample_count >= 0),
    parity_rate NUMERIC(5,4) NOT NULL
        CHECK (parity_rate BETWEEN 0 AND 1),
    error_rate_delta NUMERIC(5,4) NOT NULL
        CHECK (error_rate_delta BETWEEN 0 AND 1),
    p99_ratio NUMERIC(8,3)
        CHECK (p99_ratio IS NULL OR p99_ratio >= 0),
    db_drift_count INT NOT NULL DEFAULT 0
        CHECK (db_drift_count >= 0),
    decision TEXT NOT NULL
        CHECK (decision IN ('PASS', 'HOLD', 'ROLLBACK')),
    reason TEXT NOT NULL
        CHECK (char_length(btrim(reason)) >= 1 AND char_length(reason) <= 1000),
    is_override BOOLEAN NOT NULL DEFAULT false,
    override_actor TEXT,
    override_reason TEXT,
    evaluated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT fk_gate_evaluations_policy
        FOREIGN KEY (migration_id, policy_id)
        REFERENCES cutover_policies(migration_id, id)
        ON DELETE RESTRICT,
    CONSTRAINT chk_gate_evaluations_override_fields
        CHECK (
            (
                NOT is_override
                AND override_actor IS NULL
                AND override_reason IS NULL
            )
            OR (
                is_override
                AND override_actor IS NOT NULL
                AND char_length(btrim(override_actor)) >= 1
                AND char_length(override_actor) <= 128
                AND override_actor !~ '[[:cntrl:]]'
                AND override_reason IS NOT NULL
                AND char_length(btrim(override_reason)) >= 10
                AND char_length(override_reason) <= 1000
                AND override_reason !~ '[[:cntrl:]]'
            )
        )
);

CREATE TRIGGER trg_gate_evaluations_append_only
    BEFORE UPDATE OR DELETE ON gate_evaluations
    FOR EACH ROW
    EXECUTE FUNCTION prevent_gate_evaluation_mutation();

CREATE TRIGGER trg_gate_evaluations_no_truncate
    BEFORE TRUNCATE ON gate_evaluations
    FOR EACH STATEMENT
    EXECUTE FUNCTION prevent_gate_evaluation_mutation();

-- ---------------------------------------------------------------------------
-- Targeted B-tree & Partial Indexes (NO broad GIN indexes on preview bodies)
-- ---------------------------------------------------------------------------
CREATE INDEX idx_traffic_traces_migration_captured_at
    ON traffic_traces (migration_id, captured_at DESC);

CREATE INDEX idx_traffic_traces_migration_mismatch
    ON traffic_traces (migration_id, parity_status)
    WHERE parity_status = 'mismatch';

CREATE INDEX idx_traffic_traces_migration_drift_captured
    ON traffic_traces (migration_id, captured_at DESC)
    WHERE drift_detected = true;

CREATE INDEX idx_db_mutation_events_migration_trace_side
    ON db_mutation_events (migration_id, trace_key, runtime_side);

CREATE INDEX idx_db_mutation_events_migration_drift_occurred
    ON db_mutation_events (migration_id, occurred_at DESC)
    WHERE drift_against_baseline = true;

CREATE INDEX idx_db_mutation_events_migration_trace_id
    ON db_mutation_events (migration_id, trace_id)
    WHERE trace_id IS NOT NULL;

CREATE INDEX idx_gate_evaluations_migration_evaluated_at
    ON gate_evaluations (migration_id, evaluated_at DESC);

-- Record applied migration version
INSERT INTO schema_migrations (version)
VALUES ('0001_initial_schema')
ON CONFLICT (version) DO NOTHING;

COMMIT;

-- ---------------------------------------------------------------------------
-- Reference: Least-Privilege Database Role Separation (run as superuser/admin)
-- ---------------------------------------------------------------------------
-- CREATE ROLE driftguard_migrator NOINHERIT LOGIN PASSWORD '<secret>';
-- CREATE ROLE driftguard_writer   NOINHERIT LOGIN PASSWORD '<secret>';
-- CREATE ROLE driftguard_reader   NOINHERIT LOGIN PASSWORD '<secret>';
--
-- GRANT USAGE ON SCHEMA public TO driftguard_writer, driftguard_reader;
--
-- -- Runtime control plane writer: NO DDL, NO DELETE on history, NO UPDATE/DELETE on gate_evaluations.
-- GRANT SELECT, INSERT, UPDATE ON migrations TO driftguard_writer;
-- GRANT SELECT, INSERT         ON cutover_policies TO driftguard_writer;
-- GRANT SELECT, INSERT, UPDATE ON traffic_traces TO driftguard_writer;
-- GRANT SELECT, INSERT, UPDATE ON db_mutation_events TO driftguard_writer;
-- GRANT SELECT, INSERT         ON gate_evaluations TO driftguard_writer;
-- REVOKE UPDATE, DELETE, TRUNCATE ON gate_evaluations FROM driftguard_writer;
--
-- -- Read-only analytics/console role.
-- GRANT SELECT ON migrations, cutover_policies, traffic_traces, db_mutation_events, gate_evaluations
--     TO driftguard_reader;
