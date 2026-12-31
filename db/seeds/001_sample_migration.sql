-- DriftGuard Phase 1.1: Deterministic, Fully Redacted Sample Seed
-- Safe to re-run (idempotent via ON CONFLICT DO NOTHING).
-- Contains NO real secrets, tokens, or PII.

BEGIN;

INSERT INTO migrations (
    id,
    name,
    slug,
    status,
    baseline_service,
    candidate_service,
    shadow_percent,
    canary_percent,
    allow_live_writes,
    created_at,
    updated_at
) VALUES (
    '5b7c8b8e-4c6e-4d5e-9d1a-1234567890ab',
    'Orders Service Python to Rust',
    'orders-py-to-rust',
    'shadow',
    'orders-python',
    'orders-rust',
    25,
    0,
    false,
    '2026-12-31T13:00:00Z',
    '2026-12-31T13:00:00Z'
)
ON CONFLICT (id) DO NOTHING;

INSERT INTO cutover_policies (
    id,
    migration_id,
    version,
    shadow_percent,
    canary_percent,
    allow_live_writes,
    min_sample_size,
    window_seconds,
    min_parity_rate,
    hard_parity_floor,
    max_error_rate_delta,
    max_p99_ratio,
    max_db_drift_events,
    created_by,
    created_at
) VALUES (
    '9a1c2d3e-4f5a-4b6c-8d7e-000000000001',
    '5b7c8b8e-4c6e-4d5e-9d1a-1234567890ab',
    1,
    25,
    0,
    false,
    100,
    300,
    0.9950,
    0.9500,
    0.0100,
    1.50,
    0,
    'seed-operator',
    '2026-12-31T13:05:00Z'
)
ON CONFLICT (id) DO NOTHING;

-- Trace 1: Rounding / DB row fingerprint mismatch detected in shadow mode.
INSERT INTO traffic_traces (
    id,
    migration_id,
    batch_id,
    trace_key,
    route_pattern,
    http_method,
    mode,
    idempotency_key,
    side_effect_mode,
    captured_at,
    ingested_at,
    baseline_status,
    baseline_latency_ms,
    baseline_body,
    baseline_body_truncated,
    candidate_status,
    candidate_latency_ms,
    candidate_body,
    candidate_body_truncated,
    captured_headers,
    parity_status,
    diff_summary,
    drift_detected,
    redaction_applied,
    redaction_version,
    redacted_field_count
) VALUES (
    '11111111-1111-4111-8111-000000000001',
    '5b7c8b8e-4c6e-4d5e-9d1a-1234567890ab',
    'batch-2026-12-31T14:00:00Z-01',
    '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
    'POST /v1/orders',
    'POST',
    'shadow',
    'idem-99812',
    'isolated',
    '2026-12-31T13:59:58.412Z',
    '2026-12-31T14:00:00.120Z',
    201,
    44,
    '{"orderId":"ord_1","total":199.99,"createdAt":"2026-12-31T13:59:58Z"}'::jsonb,
    false,
    201,
    11,
    '{"orderId":"ord_1","total":200.0,"createdAt":"2026-12-31T13:59:59Z"}'::jsonb,
    false,
    '{"content-type":"application/json","x-idempotency-key":"idem-99812","x-request-id":"req-seed-001"}'::jsonb,
    'mismatch',
    '{"changedPaths":["$.total"],"reason":"float_delta_exceeds_epsilon"}'::jsonb,
    true,
    true,
    '1.0.0',
    1
)
ON CONFLICT (id) DO NOTHING;

-- Trace 2: Exact parity match.
INSERT INTO traffic_traces (
    id,
    migration_id,
    batch_id,
    trace_key,
    route_pattern,
    http_method,
    mode,
    idempotency_key,
    side_effect_mode,
    captured_at,
    ingested_at,
    baseline_status,
    baseline_latency_ms,
    baseline_body,
    baseline_body_truncated,
    candidate_status,
    candidate_latency_ms,
    candidate_body,
    candidate_body_truncated,
    captured_headers,
    parity_status,
    diff_summary,
    drift_detected,
    redaction_applied,
    redaction_version,
    redacted_field_count
) VALUES (
    '11111111-1111-4111-8111-000000000002',
    '5b7c8b8e-4c6e-4d5e-9d1a-1234567890ab',
    'batch-2026-12-31T14:00:00Z-01',
    '00-8ac12d3577b34da6a3ce929d0e0e9999-00f067aa0ba902b8-01',
    'GET /v1/orders/:id',
    'GET',
    'shadow',
    NULL,
    'isolated',
    '2026-12-31T13:59:59.010Z',
    '2026-12-31T14:00:00.125Z',
    200,
    18,
    '{"orderId":"ord_2","total":42.5,"status":"confirmed"}'::jsonb,
    false,
    200,
    7,
    '{"orderId":"ord_2","total":42.5,"status":"confirmed"}'::jsonb,
    false,
    '{"accept":"application/json","x-request-id":"req-seed-002"}'::jsonb,
    'match',
    NULL,
    false,
    true,
    '1.0.0',
    0
)
ON CONFLICT (id) DO NOTHING;

-- DB Mutation Events linked to Trace 1 (showing drift detected).
INSERT INTO db_mutation_events (
    id,
    migration_id,
    trace_id,
    trace_key,
    runtime_side,
    table_name,
    operation,
    row_fingerprint,
    lag_ms,
    drift_against_baseline,
    occurred_at,
    ingested_at
) VALUES
(
    '22222222-2222-4222-8222-000000000001',
    '5b7c8b8e-4c6e-4d5e-9d1a-1234567890ab',
    '11111111-1111-4111-8111-000000000001',
    '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
    'baseline',
    'orders',
    'INSERT',
    'sha256:037bf39a0add00dc5a17793c84c064eaac26e0ff4c10ef989722c86f6a02c37a',
    12,
    false,
    '2026-12-31T13:59:58.424Z',
    '2026-12-31T14:00:00.130Z'
),
(
    '22222222-2222-4222-8222-000000000002',
    '5b7c8b8e-4c6e-4d5e-9d1a-1234567890ab',
    '11111111-1111-4111-8111-000000000001',
    '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
    'candidate',
    'orders',
    'INSERT',
    'sha256:617a49bde7977fece218d29180312eb8cf7120917a69d36e3cc1f56880252b3f',
    19,
    true,
    '2026-12-31T13:59:58.431Z',
    '2026-12-31T14:00:00.131Z'
),
-- Out-of-order DB mutation event example (trace_id NULL until trace arrives).
(
    '22222222-2222-4222-8222-000000000003',
    '5b7c8b8e-4c6e-4d5e-9d1a-1234567890ab',
    NULL,
    '00-f1e2d3c4b5a697887766554433221100-00f067aa0ba902ff-01',
    'baseline',
    'orders',
    'INSERT',
    'sha256:b1db8ae8e329499ad0ba4f14715f46cd9a8541a8d20f3665044719f78aaed060',
    8,
    false,
    '2026-12-31T13:59:59.500Z',
    '2026-12-31T14:00:00.140Z'
)
ON CONFLICT (id) DO NOTHING;

-- Sample append-only gate evaluation (ROLLBACK due to DB drift taking priority over latency gain).
INSERT INTO gate_evaluations (
    id,
    migration_id,
    policy_id,
    window_start,
    window_end,
    sample_count,
    parity_rate,
    error_rate_delta,
    p99_ratio,
    db_drift_count,
    decision,
    reason,
    is_override,
    override_actor,
    override_reason,
    evaluated_at
) VALUES (
    '33333333-3333-4333-8333-000000000001',
    '5b7c8b8e-4c6e-4d5e-9d1a-1234567890ab',
    '9a1c2d3e-4f5a-4b6c-8d7e-000000000001',
    '2026-12-31T13:55:00Z',
    '2026-12-31T14:00:00Z',
    2,
    0.5000,
    0.0000,
    0.250,
    1,
    'ROLLBACK',
    'DB drift detected (1 event exceeds max_db_drift_events=0); latency improvement ignored per safety policy.',
    false,
    NULL,
    NULL,
    '2026-12-31T14:00:05Z'
)
ON CONFLICT (id) DO NOTHING;

COMMIT;
