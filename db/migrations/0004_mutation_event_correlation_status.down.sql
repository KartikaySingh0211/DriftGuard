BEGIN;

ALTER TABLE db_mutation_events
    DROP COLUMN IF EXISTS correlation_status;

DELETE FROM schema_migrations
    WHERE version = '0004_mutation_event_correlation_status';

COMMIT;
