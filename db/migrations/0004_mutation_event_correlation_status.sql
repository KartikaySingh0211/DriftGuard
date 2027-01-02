-- DriftGuard: Explicit Correlation Status for DB Mutation Events
-- Additive migration adding optional `correlation_status` so collector-detected
-- outage/reconnect overlaps (`reconnect_degraded`) persist as explicit HOLD
-- signals rather than being silently dropped or causing false ROLLBACKs.

BEGIN;

ALTER TABLE db_mutation_events
    ADD COLUMN IF NOT EXISTS correlation_status TEXT
        CHECK (
            correlation_status IS NULL
            OR correlation_status IN (
                'matched',
                'mismatch',
                'unmatched',
                'overflow_duplicate',
                'reconnect_degraded'
            )
        );

INSERT INTO schema_migrations (version)
    VALUES ('0004_mutation_event_correlation_status')
    ON CONFLICT (version) DO NOTHING;

COMMIT;
