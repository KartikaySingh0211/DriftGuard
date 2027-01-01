import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  BATCH_ID_PATTERN,
  DB_OPERATIONS,
  EVENT_KEY_PATTERN,
  HTTP_METHODS,
  IDEMPOTENCY_KEY_PATTERN,
  ISO_TIMESTAMP_PATTERN,
  MAX_DB_MUTATIONS_PER_TRACE,
  MAX_HTTP_STATUS,
  MAX_ORPHAN_MUTATIONS_PER_BATCH,
  MAX_ROUTE_PATTERN_LENGTH,
  MAX_TRACES_PER_BATCH,
  MIN_HTTP_STATUS,
  MIN_ROUTE_PATTERN_LENGTH,
  PARITY_STATUSES,
  REDACTION_VERSION_PATTERN,
  ROW_FINGERPRINT_PATTERN,
  RUNTIME_SIDES,
  SIDE_EFFECT_MODES,
  TABLE_NAME_PATTERN,
  TRACE_KEY_PATTERN,
  TRAFFIC_MODES,
} from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SCHEMA_PATH = path.resolve(__dirname, "../schemas/ingest-correlation.schema.json");

describe("ingest-correlation.schema.json contract alignment", () => {
  it("parses as valid JSON Draft 2020-12 and agrees with constants.ts", async () => {
    const raw = await readFile(SCHEMA_PATH, "utf8");
    const schema = JSON.parse(raw);

    assert.equal(schema.$schema, "https://json-schema.org/draft/2020-12/schema");
    assert.equal(schema.type, "object");
    assert.equal(schema.additionalProperties, false);
    assert.deepEqual(schema.required, ["migrationId", "batchId"]);
    assert.equal(Array.isArray(schema.anyOf), true);
    assert.equal(schema.anyOf.length, 2);

    // Batch bounds & patterns
    assert.equal(schema.properties.batchId.pattern, BATCH_ID_PATTERN.source);
    assert.equal(schema.properties.traces.minItems, 0);
    assert.equal(schema.properties.traces.maxItems, MAX_TRACES_PER_BATCH);
    assert.equal(schema.properties.orphanMutations.minItems, 0);
    assert.equal(schema.properties.orphanMutations.maxItems, MAX_ORPHAN_MUTATIONS_PER_BATCH);

    // Side payload
    const side = schema.$defs.sidePayload;
    assert.equal(side.additionalProperties, false);
    assert.equal(side.properties.status.minimum, MIN_HTTP_STATUS);
    assert.equal(side.properties.status.maximum, MAX_HTTP_STATUS);

    // DB mutation
    const mut = schema.$defs.dbMutation;
    assert.equal(mut.additionalProperties, false);
    assert.deepEqual(mut.properties.runtimeSide.enum, [...RUNTIME_SIDES]);
    assert.equal(mut.properties.tableName.pattern, TABLE_NAME_PATTERN.source);
    assert.deepEqual(mut.properties.operation.enum, [...DB_OPERATIONS]);
    assert.equal(mut.properties.rowFingerprint.pattern, ROW_FINGERPRINT_PATTERN.source);
    assert.equal(mut.properties.occurredAt.pattern, ISO_TIMESTAMP_PATTERN.source);

    // Orphan mutation
    const orphan = schema.$defs.orphanMutation;
    assert.equal(orphan.additionalProperties, false);
    assert.equal(orphan.properties.eventKey.pattern, EVENT_KEY_PATTERN.source);
    assert.equal(orphan.properties.traceKey.pattern, TRACE_KEY_PATTERN.source);
    assert.deepEqual(orphan.properties.runtimeSide.enum, [...RUNTIME_SIDES]);
    assert.equal(orphan.properties.tableName.pattern, TABLE_NAME_PATTERN.source);
    assert.deepEqual(orphan.properties.operation.enum, [...DB_OPERATIONS]);
    assert.equal(orphan.properties.rowFingerprint.pattern, ROW_FINGERPRINT_PATTERN.source);
    assert.equal(orphan.properties.occurredAt.pattern, ISO_TIMESTAMP_PATTERN.source);

    // Trace
    const trace = schema.$defs.trace;
    assert.equal(trace.additionalProperties, false);
    assert.equal(trace.properties.traceKey.pattern, TRACE_KEY_PATTERN.source);
    assert.equal(trace.properties.routePattern.minLength, MIN_ROUTE_PATTERN_LENGTH);
    assert.equal(trace.properties.routePattern.maxLength, MAX_ROUTE_PATTERN_LENGTH);
    assert.deepEqual(trace.properties.httpMethod.enum, [...HTTP_METHODS]);
    assert.deepEqual(trace.properties.mode.enum, [...TRAFFIC_MODES]);
    assert.equal(trace.properties.idempotencyKey.pattern, IDEMPOTENCY_KEY_PATTERN.source);
    assert.deepEqual(trace.properties.sideEffectMode.enum, [...SIDE_EFFECT_MODES]);
    assert.equal(trace.properties.capturedAt.pattern, ISO_TIMESTAMP_PATTERN.source);
    assert.deepEqual(trace.properties.parityStatus.enum, [...PARITY_STATUSES]);
    assert.equal(trace.properties.redactionApplied.const, true);
    assert.equal(trace.properties.redactionVersion.pattern, REDACTION_VERSION_PATTERN.source);
    assert.equal(trace.properties.dbMutations.maxItems, MAX_DB_MUTATIONS_PER_TRACE);

    // Shadow + live_canary safety rule mirrored in allOf if/then
    assert.equal(Array.isArray(trace.allOf), true);
    assert.deepEqual(trace.allOf[0].if.properties.mode, { const: "shadow" });
    assert.deepEqual(trace.allOf[0].then.properties.sideEffectMode.enum, [
      "isolated",
      "dry_run",
      "mocked",
    ]);
  });
});
