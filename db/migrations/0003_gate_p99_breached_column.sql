BEGIN;
ALTER TABLE gate_evaluations
    ADD COLUMN IF NOT EXISTS p99_breached BOOLEAN NOT NULL DEFAULT false;
INSERT INTO schema_migrations (version)
    VALUES ('0003_gate_p99_breached_column')
    ON CONFLICT (version) DO NOTHING;
COMMIT;
