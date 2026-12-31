-- DriftGuard Phase 1.1: Rollback for 0001_initial_schema.sql
-- WARNING: Destructive teardown for disposable/development environments only.
-- Do NOT execute against a production database containing audit history.

BEGIN;

DROP TRIGGER IF EXISTS trg_gate_evaluations_no_truncate ON gate_evaluations;
DROP TRIGGER IF EXISTS trg_gate_evaluations_append_only ON gate_evaluations;
DROP TRIGGER IF EXISTS trg_migrations_updated_at ON migrations;

DROP TABLE IF EXISTS gate_evaluations;
DROP TABLE IF EXISTS db_mutation_events;
DROP TABLE IF EXISTS traffic_traces;
DROP TABLE IF EXISTS cutover_policies;
DROP TABLE IF EXISTS migrations;

DROP FUNCTION IF EXISTS prevent_gate_evaluation_mutation();
DROP FUNCTION IF EXISTS set_updated_at();

DELETE FROM schema_migrations WHERE version = '0001_initial_schema';
DROP TABLE IF EXISTS schema_migrations;

COMMIT;
