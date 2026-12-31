# DriftGuard API Contracts

## Ingestion Endpoint

### `POST /v1/ingest/correlation`
- **Auth:** HMAC signature header or Bearer token (service-to-service).
- **Idempotency:** Duplicate `(migration_id, trace_key)` entries are safely upserted/ignored.
- **Payload Limits:** Bounded batch size and truncated body previews; secrets/PII must be scrubbed before ingestion.

#### Request Body
```json
{
  "migrationId": "5b7c8b8e-4c6e-4d5e-9d1a-1234567890ab",
  "batchId": "batch-2026-12-31T14:00:00Z-01",
  "traces": [
    {
      "traceKey": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
      "routePattern": "POST /v1/orders",
      "httpMethod": "POST",
      "mode": "shadow",
      "idempotencyKey": "idem-99812",
      "sideEffectMode": "isolated",
      "capturedAt": "2026-12-31T13:59:58.412Z",
      "baseline": {
        "status": 201,
        "latencyMs": 44,
        "body": { "orderId": "ord_1", "total": 199.99, "createdAt": "2026-12-31T13:59:58Z" }
      },
      "candidate": {
        "status": 201,
        "latencyMs": 11,
        "body": { "orderId": "ord_1", "total": 200.0, "createdAt": "2026-12-31T13:59:59Z" }
      },
      "dbMutations": [
        {
          "runtimeSide": "baseline",
          "tableName": "orders",
          "operation": "INSERT",
          "rowFingerprint": "sha256:9f86d081884c7d65...",
          "lagMs": 12
        },
        {
          "runtimeSide": "candidate",
          "tableName": "orders",
          "operation": "INSERT",
          "rowFingerprint": "sha256:e3b0c44298fc1c14...",
          "lagMs": 19,
          "driftAgainstBaseline": true
        }
      ]
    }
  ]
}