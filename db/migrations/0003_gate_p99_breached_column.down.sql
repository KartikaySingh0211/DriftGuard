BEGIN;
ALTER TABLE gate_evaluations
    DROP COLUMN IF EXISTS p99_breached;
DELETE FROM schema_migrations
    WHERE version = '0003_gate_p99_breached_column';
COMMIT;
