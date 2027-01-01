-- DriftGuard: Idempotent Event Key for Out-of-Band DB Mutation Ingestion
-- Additive migration extending `db_mutation_events` with an optional SHA-256
-- `event_key` and partial unique index so collector retries and reconnect
-- replays deduplicate cleanly without affecting inline trace mutations.

BEGIN;

ALTER TABLE db_mutation_events
    ADD COLUMN IF NOT EXISTS event_key TEXT
        CHECK (event_key IS NULL OR event_key ~ '^sha256:[0-9a-f]{64}$');

CREATE UNIQUE INDEX IF NOT EXISTS uq_db_mutation_events_migration_event_key
    ON db_mutation_events (migration_id, event_key)
    WHERE event_key IS NOT NULL;

INSERT INTO schema_migrations (version)
VALUES ('0002_mutation_event_idempotency')
ON CONFLICT (version) DO NOTHING;

COMMIT;
