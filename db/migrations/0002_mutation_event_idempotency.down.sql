-- DriftGuard: Rollback for 0002_mutation_event_idempotency.sql
-- Removes the idempotency unique index and `event_key` column from `db_mutation_events`.

BEGIN;

DROP INDEX IF EXISTS uq_db_mutation_events_migration_event_key;

ALTER TABLE db_mutation_events
    DROP COLUMN IF EXISTS event_key;

DELETE FROM schema_migrations WHERE version = '0002_mutation_event_idempotency';

COMMIT;
