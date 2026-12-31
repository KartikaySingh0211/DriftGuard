-- DriftGuard Phase 2.2: Opt-In PostgreSQL Row Fingerprint Trigger Hook
-- Requires PostgreSQL 13+ (built-in pg_catalog.sha256() and pg_catalog.trim_scale()).
--
-- IMPORTANT: This file is an OPT-IN integration hook. It is NOT automatically applied
-- as part of `db/migrations/0001_initial_schema.sql`.
-- `CREATE OR REPLACE FUNCTION driftguard_emit_row_fingerprint()` installs into the
-- caller's current `search_path` schema (e.g., run `SET search_path = public;` first
-- if you want it explicitly placed in `public`).
--
-- SECURITY & OPERATIONAL WARNINGS:
--   1. Always set correlation GUCs transaction-scoped via `SET LOCAL` or
--      `SELECT pg_catalog.set_config('driftguard.trace_key', $1, true);`
--      `SELECT pg_catalog.set_config('driftguard.runtime_side', 'baseline', true);`
--      Never leave correlation GUCs set at session scope across pooled connections.
--   2. Bind `runtimeSide` to the authenticated DB connection source (baseline DB vs
--      candidate DB) inside the external LISTEN/NOTIFY collector. Do NOT treat
--      session/transaction GUCs alone as trusted provenance.
--   3. NEVER pass HMAC secrets in session or transaction GUCs (GUCs may be visible
--      in logs, diagnostics, or pg_stat_activity).
--   4. NEVER include PII, secrets, or low-entropy sensitive columns in TG_ARGV.
--      PostgreSQL emits an UNKEYED SHA-256 digest; unkeyed hashes of guessable
--      columns are vulnerable to offline dictionary/rainbow-table reversal.
--   5. Keep allowlisted columns to ASCII SQL identifiers matching
--      `^[A-Za-z_][A-Za-z0-9_]{0,62}$` so `COLLATE "C"` order matches JavaScript
--      UTF-16 code-unit sort order in `@driftguard/emitter` 1:1.
--   6. Known canonicalization edge cases vs JavaScript `computeRowFingerprint`:
--      - Very small/large numbers (e.g. `1e-7`) format as fixed decimal via
--        `trim_scale()` in PG vs exponential notation in JS `String(num)`.
--      - `timestamptz` / `date` values serialize using PostgreSQL `to_jsonb()`
--        ISO formatting (e.g. `+00:00` offset) rather than JS `toISOString()` (`Z`).
--      - For exact cross-language byte parity, prefer integers, decimals within
--        standard scale, booleans, nulls, and plain strings.
--
-- Example Attachment (AFTER INSERT OR UPDATE OR DELETE ... FOR EACH ROW):
--   CREATE TRIGGER trg_orders_driftguard_fingerprint
--       AFTER INSERT OR UPDATE OR DELETE ON public.orders
--       FOR EACH ROW
--       EXECUTE FUNCTION public.driftguard_emit_row_fingerprint(
--           'id',
--           'status',
--           'total_cents',
--           'currency'
--       );
--
-- Optional Notification Channel Override (default: 'driftguard_mutations'):
--   SELECT pg_catalog.set_config('driftguard.notify_channel', 'my_dg_channel', true);

CREATE OR REPLACE FUNCTION driftguard_emit_row_fingerprint()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_trace_key       TEXT;
    v_runtime_side    TEXT;
    v_channel         TEXT;
    v_table_name      TEXT;
    v_arg_idx         INT;
    v_row_jsonb       JSONB;
    v_sorted_cols     TEXT[];
    v_col             TEXT;
    v_col_count       INT := 0;
    v_canonical_json  TEXT := '';
    v_fingerprint     TEXT;
    v_payload         TEXT;

    -- Iterative stack for compact, COLLATE "C"-sorted JSONB canonicalization
    v_stack_kind      TEXT[] := ARRAY[]::TEXT[];
    v_stack_json      JSONB[] := ARRAY[]::JSONB[];
    v_stack_text      TEXT[] := ARRAY[]::TEXT[];
    v_stack_depth     INT[] := ARRAY[]::INT[];
    v_top             INT;
    v_k               TEXT;
    v_j               JSONB;
    v_txt             TEXT;
    v_d               INT;
    v_type            TEXT;
    v_chunk           TEXT;
    v_arr_len         INT;
    v_idx             INT;
    v_obj_key         TEXT;
    v_obj_idx         INT;
    v_steps           INT := 0;
BEGIN
    -- Fast-path silent no-op BEFORE any EXCEPTION subtransaction (zero XID burn
    -- for non-DriftGuard writes).
    v_trace_key := pg_catalog.current_setting('driftguard.trace_key', true);
    v_runtime_side := pg_catalog.current_setting('driftguard.runtime_side', true);

    IF v_trace_key IS NULL
       OR pg_catalog.btrim(v_trace_key) = ''
       OR v_runtime_side IS NULL
       OR pg_catalog.btrim(v_runtime_side) = ''
    THEN
        RETURN COALESCE(NEW, OLD);
    END IF;

    -- Strict validation before entering subtransaction (no trimming smuggling).
    IF TG_OP NOT IN ('INSERT', 'UPDATE', 'DELETE')
       OR TG_WHEN <> 'AFTER'
       OR TG_LEVEL <> 'ROW'
       OR TG_NARGS < 1
    THEN
        RETURN COALESCE(NEW, OLD);
    END IF;

    IF v_trace_key !~ '^[A-Za-z0-9._:-]{16,128}$' THEN
        RETURN COALESCE(NEW, OLD);
    END IF;

    IF v_runtime_side NOT IN ('baseline', 'candidate') THEN
        RETURN COALESCE(NEW, OLD);
    END IF;

    v_table_name := TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME;
    IF v_table_name !~ '^[A-Za-z_][A-Za-z0-9_.]{0,127}$' THEN
        RETURN COALESCE(NEW, OLD);
    END IF;

    v_channel := pg_catalog.current_setting('driftguard.notify_channel', true);
    IF v_channel IS NULL OR v_channel = '' THEN
        v_channel := 'driftguard_mutations';
    ELSIF v_channel !~ '^[a-z_][a-z0-9_]{0,62}$' THEN
        RETURN COALESCE(NEW, OLD);
    END IF;

    -- Validate every TG_ARGV allowlisted column identifier (0-indexed in PL/pgSQL).
    FOR v_arg_idx IN 0..(TG_NARGS - 1) LOOP
        IF TG_ARGV[v_arg_idx] IS NULL
           OR TG_ARGV[v_arg_idx] !~ '^[A-Za-z_][A-Za-z0-9_]{0,62}$'
        THEN
            RETURN COALESCE(NEW, OLD);
        END IF;
    END LOOP;

    -- Protected block: serialization, hashing, and pg_notify can never block or
    -- abort the host application transaction, and SQLERRM is never logged.
    BEGIN
        -- Zero dynamic SQL concatenation: extract row via pg_catalog.to_jsonb().
        IF TG_OP = 'DELETE' THEN
            v_row_jsonb := pg_catalog.to_jsonb(OLD);
        ELSE
            v_row_jsonb := pg_catalog.to_jsonb(NEW);
        END IF;

        -- Deduplicate and sort allowlisted column names in ASCII / COLLATE "C" order.
        SELECT pg_catalog.array_agg(col_name ORDER BY col_name COLLATE "C")
          INTO v_sorted_cols
          FROM (
              SELECT DISTINCT col_name
                FROM pg_catalog.unnest(TG_ARGV) AS t(col_name)
          ) AS dedup;

        IF v_sorted_cols IS NULL THEN
            RETURN COALESCE(NEW, OLD);
        END IF;

        -- Build compact canonical JSON: {"col1":val1,"col2":val2}
        v_canonical_json := '{';
        FOREACH v_col IN ARRAY v_sorted_cols LOOP
            IF NOT (v_row_jsonb ? v_col) THEN
                CONTINUE;
            END IF;

            IF v_col_count > 0 THEN
                v_canonical_json := v_canonical_json || ',';
            END IF;

            v_chunk := pg_catalog.to_json(v_col)::text || ':';
            IF pg_catalog.octet_length(v_canonical_json) + pg_catalog.octet_length(v_chunk) > 65536 THEN
                RETURN COALESCE(NEW, OLD);
            END IF;
            v_canonical_json := v_canonical_json || v_chunk;

            -- Push column value onto iterative canonicalizer stack (LIFO).
            v_stack_kind := ARRAY['val'::text];
            v_stack_json := ARRAY[v_row_jsonb -> v_col];
            v_stack_text := ARRAY[''::text];
            v_stack_depth := ARRAY[0];

            WHILE COALESCE(pg_catalog.array_length(v_stack_kind, 1), 0) > 0 LOOP
                v_steps := v_steps + 1;
                IF v_steps > 10000 OR pg_catalog.octet_length(v_canonical_json) > 65536 THEN
                    RETURN COALESCE(NEW, OLD);
                END IF;

                v_top := pg_catalog.array_length(v_stack_kind, 1);
                v_k := v_stack_kind[v_top];
                v_j := v_stack_json[v_top];
                v_txt := v_stack_text[v_top];
                v_d := v_stack_depth[v_top];

                v_stack_kind := v_stack_kind[1:v_top - 1];
                v_stack_json := v_stack_json[1:v_top - 1];
                v_stack_text := v_stack_text[1:v_top - 1];
                v_stack_depth := v_stack_depth[1:v_top - 1];

                IF v_k = 'lit' THEN
                    IF pg_catalog.octet_length(v_canonical_json) + pg_catalog.octet_length(v_txt) > 65536 THEN
                        RETURN COALESCE(NEW, OLD);
                    END IF;
                    v_canonical_json := v_canonical_json || v_txt;
                ELSE
                    v_type := pg_catalog.jsonb_typeof(v_j);
                    IF v_type IS NULL THEN
                        RETURN COALESCE(NEW, OLD);
                    ELSIF v_type = 'null' OR v_type = 'boolean' OR v_type = 'string' THEN
                        v_chunk := v_j::text;
                        IF pg_catalog.octet_length(v_canonical_json) + pg_catalog.octet_length(v_chunk) > 65536 THEN
                            RETURN COALESCE(NEW, OLD);
                        END IF;
                        v_canonical_json := v_canonical_json || v_chunk;
                    ELSIF v_type = 'number' THEN
                        -- trim_scale() matches JS String(num) for decimals (200.00 -> 200).
                        v_chunk := pg_catalog.trim_scale((v_j #>> '{}')::numeric)::text;
                        IF pg_catalog.octet_length(v_canonical_json) + pg_catalog.octet_length(v_chunk) > 65536 THEN
                            RETURN COALESCE(NEW, OLD);
                        END IF;
                        v_canonical_json := v_canonical_json || v_chunk;
                    ELSIF v_type = 'array' THEN
                        IF v_d >= 16 THEN
                            RETURN COALESCE(NEW, OLD);
                        END IF;
                        v_arr_len := pg_catalog.jsonb_array_length(v_j);
                        IF v_arr_len > 5000 OR v_steps + (v_arr_len * 2) > 10000 THEN
                            RETURN COALESCE(NEW, OLD);
                        END IF;
                        v_canonical_json := v_canonical_json || '[';
                        v_stack_kind := pg_catalog.array_append(v_stack_kind, 'lit'::text);
                        v_stack_json := pg_catalog.array_append(v_stack_json, NULL::jsonb);
                        v_stack_text := pg_catalog.array_append(v_stack_text, ']'::text);
                        v_stack_depth := pg_catalog.array_append(v_stack_depth, v_d);
                        IF v_arr_len > 0 THEN
                            FOR v_idx IN REVERSE (v_arr_len - 1)..0 LOOP
                                v_stack_kind := pg_catalog.array_append(v_stack_kind, 'val'::text);
                                v_stack_json := pg_catalog.array_append(v_stack_json, v_j -> v_idx);
                                v_stack_text := pg_catalog.array_append(v_stack_text, ''::text);
                                v_stack_depth := pg_catalog.array_append(v_stack_depth, v_d + 1);
                                IF v_idx > 0 THEN
                                    v_stack_kind := pg_catalog.array_append(v_stack_kind, 'lit'::text);
                                    v_stack_json := pg_catalog.array_append(v_stack_json, NULL::jsonb);
                                    v_stack_text := pg_catalog.array_append(v_stack_text, ','::text);
                                    v_stack_depth := pg_catalog.array_append(v_stack_depth, v_d);
                                END IF;
                            END LOOP;
                        END IF;
                    ELSIF v_type = 'object' THEN
                        IF v_d >= 16 THEN
                            RETURN COALESCE(NEW, OLD);
                        END IF;
                        v_canonical_json := v_canonical_json || '{';
                        v_stack_kind := pg_catalog.array_append(v_stack_kind, 'lit'::text);
                        v_stack_json := pg_catalog.array_append(v_stack_json, NULL::jsonb);
                        v_stack_text := pg_catalog.array_append(v_stack_text, '}'::text);
                        v_stack_depth := pg_catalog.array_append(v_stack_depth, v_d);
                        v_obj_idx := 0;
                        -- Push keys in descending COLLATE "C" order so LIFO pops ascending.
                        FOR v_obj_key IN
                            SELECT t.k
                              FROM pg_catalog.jsonb_object_keys(v_j) AS t(k)
                             ORDER BY t.k COLLATE "C" DESC
                        LOOP
                            v_obj_idx := v_obj_idx + 1;
                            IF v_steps + (v_obj_idx * 3) > 10000
                               OR COALESCE(pg_catalog.array_length(v_stack_kind, 1), 0) > 10000
                            THEN
                                RETURN COALESCE(NEW, OLD);
                            END IF;
                            v_chunk := pg_catalog.to_json(v_obj_key)::text || ':';
                            IF pg_catalog.octet_length(v_chunk) > 65536 THEN
                                RETURN COALESCE(NEW, OLD);
                            END IF;
                            IF v_obj_idx > 1 THEN
                                v_stack_kind := pg_catalog.array_append(v_stack_kind, 'lit'::text);
                                v_stack_json := pg_catalog.array_append(v_stack_json, NULL::jsonb);
                                v_stack_text := pg_catalog.array_append(v_stack_text, ','::text);
                                v_stack_depth := pg_catalog.array_append(v_stack_depth, v_d);
                            END IF;
                            v_stack_kind := pg_catalog.array_append(v_stack_kind, 'val'::text);
                            v_stack_json := pg_catalog.array_append(v_stack_json, v_j -> v_obj_key);
                            v_stack_text := pg_catalog.array_append(v_stack_text, ''::text);
                            v_stack_depth := pg_catalog.array_append(v_stack_depth, v_d + 1);
                            v_stack_kind := pg_catalog.array_append(v_stack_kind, 'lit'::text);
                            v_stack_json := pg_catalog.array_append(v_stack_json, NULL::jsonb);
                            v_stack_text := pg_catalog.array_append(v_stack_text, v_chunk);
                            v_stack_depth := pg_catalog.array_append(v_stack_depth, v_d);
                        END LOOP;
                    ELSE
                        RETURN COALESCE(NEW, OLD);
                    END IF;
                END IF;
            END LOOP;

            v_col_count := v_col_count + 1;
        END LOOP;

        v_canonical_json := v_canonical_json || '}';

        IF pg_catalog.octet_length(v_canonical_json) > 65536 THEN
            RETURN COALESCE(NEW, OLD);
        END IF;

        v_fingerprint := 'sha256:' || pg_catalog.encode(
            pg_catalog.sha256(pg_catalog.convert_to(v_canonical_json, 'UTF8')),
            'hex'
        );

        -- Emit compact metadata-only JSON payload (zero raw row values or PII).
        v_payload := pg_catalog.jsonb_build_object(
            'tableName', v_table_name,
            'operation', TG_OP,
            'runtimeSide', v_runtime_side,
            'traceKey', v_trace_key,
            'rowFingerprint', v_fingerprint,
            'columnCount', v_col_count,
            'occurredAt', pg_catalog.to_char(
                pg_catalog.clock_timestamp() AT TIME ZONE 'UTC',
                'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'
            )
        )::text;

        IF pg_catalog.octet_length(v_payload) < 8000 THEN
            PERFORM pg_catalog.pg_notify(v_channel, v_payload);
        END IF;
    EXCEPTION
        WHEN OTHERS THEN
            -- Fail open for host application writes; never emit SQLERRM.
            RETURN COALESCE(NEW, OLD);
    END;

    RETURN COALESCE(NEW, OLD);
END;
$$;
