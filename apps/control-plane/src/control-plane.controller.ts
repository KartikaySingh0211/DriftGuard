/**
 * NestJS HTTP controller for DriftGuard Phase 3.1 Control Plane (`/v1/*`).
 *
 * Security & invariant ordering on `POST /v1/ingest/correlation`:
 *   1. Raw header map (duplicate-preserving) + sanitized `requestId`
 *   2. Pre-auth IP rate limit (`429 RATE_LIMITED`)
 *   3. Pre-parse header validation (`Content-Type`, `Content-Encoding`, `Content-Length`/`Transfer-Encoding`)
 *   4. Bounded raw body stream read (`<= 2 MiB`, `413 PAYLOAD_TOO_LARGE`)
 *   5. Strict auth (HMAC-over-Bearer precedence, SHA-256 constant-time Bearer, no query/cookie tokens)
 *   6. Post-auth principal rate limit (`429 RATE_LIMITED`)
 *   7. Fatal UTF-8 decode + strict JSON parse + NUL/lone-surrogate rejection
 *   8. `validateIngestionBatch` contract & invariant validation
 *   9. `assertMigrationScope` (`403 FORBIDDEN` strictly BEFORE DB `404 NOT_FOUND`)
 *  10. Parameterized transaction with server-side diff, re-redaction, savepoints, & orphan backfill
 */

import { performance } from "node:perf_hooks";
import {
  CONTROL_CHAR_PATTERN,
  GATE_DECISIONS,
  MAX_INGEST_PAYLOAD_BYTES,
  MAX_ROUTE_PATTERN_LENGTH,
  PARITY_STATUSES,
  PROTOTYPE_POLLUTION_KEYS,
  ROUTE_FORBIDDEN_CHAR_PATTERN,
  validateIngestionBatch,
  type CutoverPolicyRow,
  type DbMutationEventRow,
  type GateDecision,
  type GateEvaluationRow,
  type IngestionBatchResponse,
  type MigrationRow,
  type ParityStatus,
  type TrafficTraceRow,
} from "@driftguard/contracts";
import {
  Controller,
  Get,
  HttpCode,
  Inject,
  Param,
  Post,
  Req,
  Res,
} from "@nestjs/common";
import type { Request, Response } from "express";
import { AuthService, type AuthPrincipal } from "./auth.service.js";
import { CONTROL_PLANE_CONFIG, type ControlPlaneConfig } from "./config.js";
import {
  CorrelationRepository,
  type DriftSummaryResponse,
  type TraceListFilters,
} from "./correlation.repository.js";
import { DatabaseService } from "./database.service.js";
import { ControlPlaneHttpError, setRequestId } from "./errors.js";
import {
  GateService,
  type CreatePolicyInput,
  type EvaluateGateOptions,
  type GateEvaluationResponse,
  type ManualOverrideInput,
  type ManualRollbackInput,
} from "./gate.service.js";
import {
  assertValidTraceKey,
  assertValidUuid,
  buildRawHeaderMap,
  decodeUtf8Strict,
  extractClientIp,
  extractRequestId,
  parseAllowlistedQueryParams,
  parseJsonStrict,
  parsePagination,
  readRawBodyBounded,
  rejectNullBytesAndLoneSurrogates,
  validatePreParseHeaders,
  type RawHeaderMap,
} from "./http-utils.js";
import { StructuredLogger } from "./logger.js";
import {
  BoundedRateLimiter,
  POST_AUTH_RATE_LIMITER,
  PRE_AUTH_RATE_LIMITER,
} from "./rate-limiter.js";

export const MAX_CONTROL_BODY_BYTES = 16_384 as const;

const PARITY_STATUS_SET: ReadonlySet<string> = new Set(PARITY_STATUSES);
const GATE_DECISION_SET: ReadonlySet<string> = new Set(GATE_DECISIONS);
const EMPTY_QUERY_KEYS: ReadonlySet<string> = new Set();
const PAGINATION_QUERY_KEYS: ReadonlySet<string> = new Set(["limit", "offset"]);
const TRACE_LIST_QUERY_KEYS: ReadonlySet<string> = new Set([
  "limit",
  "offset",
  "parityStatus",
  "driftDetected",
  "routePattern",
]);

const CREATE_POLICY_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "shadowPercent",
  "canaryPercent",
  "allowLiveWrites",
  "minSampleSize",
  "windowSeconds",
  "minParityRate",
  "hardParityFloor",
  "maxErrorRateDelta",
  "maxP99Ratio",
  "maxDbDriftEvents",
]);
const CREATE_POLICY_REQUIRED_KEYS: readonly string[] = [
  "shadowPercent",
  "canaryPercent",
  "allowLiveWrites",
  "minSampleSize",
  "windowSeconds",
  "minParityRate",
  "hardParityFloor",
  "maxErrorRateDelta",
  "maxP99Ratio",
  "maxDbDriftEvents",
];

const EVALUATE_GATE_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "windowStart",
  "windowEnd",
]);
const ROLLBACK_ALLOWED_KEYS: ReadonlySet<string> = new Set(["reason", "label"]);
const OVERRIDE_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "decision",
  "reason",
  "label",
]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

function assertNoPrototypePollution(root: unknown): void {
  const seen = new WeakSet<object>();
  const stack: unknown[] = [root];

  while (stack.length > 0) {
    const current = stack.pop();
    if (typeof current !== "object" || current === null) {
      continue;
    }
    if (seen.has(current)) {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        "Payload must not contain circular references.",
      );
    }
    seen.add(current);

    for (const key of Object.getOwnPropertyNames(current)) {
      if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
        throw new ControlPlaneHttpError(
          400,
          "PROTOTYPE_POLLUTION_REJECTED",
          "Forbidden key rejected in request payload.",
        );
      }
    }

    if (Array.isArray(current)) {
      for (let i = 0; i < current.length; i += 1) {
        stack.push(current[i]);
      }
    } else {
      const record = current as Record<string, unknown>;
      for (const key of Object.keys(record)) {
        stack.push(record[key]);
      }
    }
  }
}

function assertStrictPlainObject(
  value: unknown,
  allowedKeys: ReadonlySet<string>,
  requiredKeys: readonly string[] = [],
): Record<string, unknown> {
  assertNoPrototypePollution(value);
  if (!isPlainObject(value)) {
    throw new ControlPlaneHttpError(
      400,
      "INVALID_PAYLOAD",
      "Request body must be a JSON object.",
    );
  }
  for (const key of Object.keys(value)) {
    if (!allowedKeys.has(key)) {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        "Request body contains an unsupported property.",
      );
    }
  }
  for (let i = 0; i < requiredKeys.length; i += 1) {
    const required = requiredKeys[i];
    if (
      required !== undefined &&
      !Object.prototype.hasOwnProperty.call(value, required)
    ) {
      throw new ControlPlaneHttpError(
        400,
        "INVALID_PAYLOAD",
        `Missing required property '${required}'.`,
      );
    }
  }
  return value;
}

function isGateDecision(value: unknown): value is GateDecision {
  return typeof value === "string" && GATE_DECISION_SET.has(value);
}

function requireNumber(body: Record<string, unknown>, key: string): number {
  const value = body[key];
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new ControlPlaneHttpError(
      400,
      "INVALID_PAYLOAD",
      `${key} must be a finite number.`,
    );
  }
  return value;
}

function requireBoolean(body: Record<string, unknown>, key: string): boolean {
  const value = body[key];
  if (typeof value !== "boolean") {
    throw new ControlPlaneHttpError(
      400,
      "INVALID_PAYLOAD",
      `${key} must be a boolean.`,
    );
  }
  return value;
}

function requireString(body: Record<string, unknown>, key: string): string {
  const value = body[key];
  if (typeof value !== "string") {
    throw new ControlPlaneHttpError(
      400,
      "INVALID_PAYLOAD",
      `${key} must be a string.`,
    );
  }
  return value;
}

function optionalString(
  body: Record<string, unknown>,
  key: string,
): string | undefined {
  const value = body[key];
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== "string") {
    throw new ControlPlaneHttpError(
      400,
      "INVALID_PAYLOAD",
      `${key} must be a string.`,
    );
  }
  return value;
}

function requireGateDecision(
  body: Record<string, unknown>,
  key: string,
): GateDecision {
  const value = body[key];
  if (!isGateDecision(value)) {
    throw new ControlPlaneHttpError(
      400,
      "INVALID_PAYLOAD",
      `${key} must be 'PASS', 'HOLD', or 'ROLLBACK'.`,
    );
  }
  return value;
}

@Controller("v1")
export class ControlPlaneController {
  public constructor(
    @Inject(CONTROL_PLANE_CONFIG)
    private readonly config: ControlPlaneConfig,
    @Inject(AuthService)
    private readonly authService: AuthService,
    @Inject(DatabaseService)
    private readonly db: DatabaseService,
    @Inject(CorrelationRepository)
    private readonly repository: CorrelationRepository,
    @Inject(GateService)
    private readonly gateService: GateService,
    @Inject(StructuredLogger)
    private readonly logger: StructuredLogger,
    @Inject(PRE_AUTH_RATE_LIMITER)
    private readonly preAuthLimiter: BoundedRateLimiter,
    @Inject(POST_AUTH_RATE_LIMITER)
    private readonly postAuthLimiter: BoundedRateLimiter,
  ) {}

  private prepareRequest(req: Request): {
    rawHeaderMap: RawHeaderMap;
    requestId: string;
    clientIp: string;
  } {
    const rawHeaderMap = buildRawHeaderMap(req.rawHeaders);
    const requestId = extractRequestId(rawHeaderMap);
    setRequestId(req, requestId);
    const clientIp = extractClientIp(req, rawHeaderMap, this.config.trustProxy);
    return { rawHeaderMap, requestId, clientIp };
  }

  private enforcePreAuthLimit(clientIp: string): void {
    const res = this.preAuthLimiter.consume(`ip:${clientIp}`);
    if (!res.allowed) {
      throw new ControlPlaneHttpError(
        429,
        "RATE_LIMITED",
        "Too many requests. Please retry later.",
        res.retryAfterSeconds,
      );
    }
  }

  private enforcePostAuthLimit(principal: AuthPrincipal): void {
    const res = this.postAuthLimiter.consume(
      `${principal.method}:${principal.principalId}`,
    );
    if (!res.allowed) {
      throw new ControlPlaneHttpError(
        429,
        "RATE_LIMITED",
        "Principal rate limit exceeded. Please retry later.",
        res.retryAfterSeconds,
      );
    }
  }

  private authenticateReadRequest(req: Request): {
    principal: AuthPrincipal;
    requestId: string;
  } {
    const { rawHeaderMap, requestId, clientIp } = this.prepareRequest(req);
    this.enforcePreAuthLimit(clientIp);
    const principal = this.authService.authenticate(
      rawHeaderMap,
      Buffer.alloc(0),
      req.url,
      requestId,
    );
    this.enforcePostAuthLimit(principal);
    return { principal, requestId };
  }

  private async authenticateControlWriteRequest(
    req: Request,
    res: Response,
  ): Promise<{
    principal: AuthPrincipal;
    requestId: string;
    parsed: unknown;
  }> {
    const { rawHeaderMap, requestId, clientIp } = this.prepareRequest(req);
    this.enforcePreAuthLimit(clientIp);
    validatePreParseHeaders(rawHeaderMap, requestId, MAX_CONTROL_BODY_BYTES);
    const rawBody = await readRawBodyBounded(req, MAX_CONTROL_BODY_BYTES, res);
    const principal = this.authService.authenticate(
      rawHeaderMap,
      rawBody,
      req.url,
      requestId,
    );
    this.enforcePostAuthLimit(principal);
    parseAllowlistedQueryParams(req.url, EMPTY_QUERY_KEYS);
    const text = decodeUtf8Strict(rawBody);
    const parsed = parseJsonStrict(text);
    rejectNullBytesAndLoneSurrogates(parsed);
    return { principal, requestId, parsed };
  }

  @Get("healthz")
  public async healthz(
    @Res({ passthrough: true }) res: Response,
  ): Promise<{ status: "ok" | "degraded" }> {
    const healthy = await this.db.checkHealth();
    if (!healthy) {
      res.status(503);
      return { status: "degraded" };
    }
    res.status(200);
    return { status: "ok" };
  }

  @Post("ingest/correlation")
  @HttpCode(202)
  public async ingestCorrelation(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<IngestionBatchResponse> {
    const startedAt = performance.now();
    const { rawHeaderMap, requestId, clientIp } = this.prepareRequest(req);

    this.enforcePreAuthLimit(clientIp);
    validatePreParseHeaders(rawHeaderMap, requestId, MAX_INGEST_PAYLOAD_BYTES);

    const rawBody = await readRawBodyBounded(req, MAX_INGEST_PAYLOAD_BYTES, res);
    const principal = this.authService.authenticate(
      rawHeaderMap,
      rawBody,
      req.url,
      requestId,
    );
    this.enforcePostAuthLimit(principal);

    const text = decodeUtf8Strict(rawBody);
    const parsed = parseJsonStrict(text);
    rejectNullBytesAndLoneSurrogates(parsed);

    const validation = validateIngestionBatch(parsed, requestId);
    if (!validation.ok) {
      throw new ControlPlaneHttpError(
        validation.httpStatus,
        validation.error.errorCode,
        validation.error.message,
      );
    }

    const batch = validation.value;
    // Always enforce scope BEFORE DB existence check (403 before 404).
    this.authService.assertScope(principal, "ingest");
    this.authService.assertMigrationScope(principal, batch.migrationId);

    const result = await this.repository.ingestBatch(
      batch.migrationId,
      batch,
      requestId,
    );

    const durationMs = performance.now() - startedAt;
    this.logger.emit({
      level: result.rejectedTraces > 0 ? "warn" : "info",
      event: "ingest_correlation_completed",
      requestId,
      migrationId: result.migrationId,
      batchId: result.batchId,
      keyId: principal.principalId,
      status: 202,
      durationMs,
      accepted: result.acceptedTraces,
      duplicates: result.deduplicatedTraces,
      rejected: result.rejectedTraces,
      acceptedMutations: result.acceptedMutations,
    });

    return result;
  }

  @Get("migrations")
  public async listMigrations(@Req() req: Request): Promise<{ migrations: MigrationRow[] }> {
    const { principal } = this.authenticateReadRequest(req);
    this.authService.assertScope(principal, "read");
    const query = parseAllowlistedQueryParams(req.url, PAGINATION_QUERY_KEYS);
    const pagination = parsePagination(query);
    const migrations = await this.repository.listMigrations(
      principal.migrationIds,
      pagination,
    );
    return { migrations };
  }

  @Get("migrations/:id")
  public async getMigration(
    @Req() req: Request,
    @Param("id") rawId: string,
  ): Promise<MigrationRow> {
    const { principal } = this.authenticateReadRequest(req);
    const migrationId = assertValidUuid(rawId, "migrationId");
    // 403 before 404.
    this.authService.assertScope(principal, "read");
    this.authService.assertMigrationScope(principal, migrationId);

    const migration = await this.repository.getMigrationById(migrationId);
    if (migration === null) {
      throw new ControlPlaneHttpError(404, "NOT_FOUND", "Migration not found.");
    }
    return migration;
  }

  @Get("migrations/:id/traces")
  public async listTraces(
    @Req() req: Request,
    @Param("id") rawId: string,
  ): Promise<{ traces: TrafficTraceRow[] }> {
    const { principal } = this.authenticateReadRequest(req);
    const migrationId = assertValidUuid(rawId, "migrationId");
    // 403 before 404.
    this.authService.assertScope(principal, "read");
    this.authService.assertMigrationScope(principal, migrationId);

    const query = parseAllowlistedQueryParams(req.url, TRACE_LIST_QUERY_KEYS);
    const pagination = parsePagination(query);

    let parityStatus: ParityStatus | undefined;
    const rawParity = query["parityStatus"];
    if (rawParity !== undefined) {
      if (!PARITY_STATUS_SET.has(rawParity)) {
        throw new ControlPlaneHttpError(
          400,
          "INVALID_PAYLOAD",
          "Invalid parityStatus filter value.",
        );
      }
      parityStatus = rawParity as ParityStatus;
    }

    let driftDetected: boolean | undefined;
    const rawDrift = query["driftDetected"];
    if (rawDrift !== undefined) {
      if (rawDrift === "true") {
        driftDetected = true;
      } else if (rawDrift === "false") {
        driftDetected = false;
      } else {
        throw new ControlPlaneHttpError(
          400,
          "INVALID_PAYLOAD",
          "driftDetected filter must be 'true' or 'false'.",
        );
      }
    }

    let routePattern: string | undefined;
    const rawRoute = query["routePattern"];
    if (rawRoute !== undefined) {
      if (
        rawRoute.trim().length === 0 ||
        rawRoute.length > MAX_ROUTE_PATTERN_LENGTH ||
        ROUTE_FORBIDDEN_CHAR_PATTERN.test(rawRoute) ||
        CONTROL_CHAR_PATTERN.test(rawRoute)
      ) {
        throw new ControlPlaneHttpError(
          400,
          "INVALID_PAYLOAD",
          "Invalid routePattern filter value.",
        );
      }
      routePattern = rawRoute;
    }

    const filters: TraceListFilters = {
      parityStatus,
      driftDetected,
      routePattern,
    };

    const traces = await this.repository.listTraces(
      migrationId,
      filters,
      pagination,
    );
    return { traces };
  }

  @Get("migrations/:id/traces/:traceKey/mutations")
  public async listTraceMutations(
    @Req() req: Request,
    @Param("id") rawId: string,
    @Param("traceKey") rawTraceKey: string,
  ): Promise<{ mutations: DbMutationEventRow[] }> {
    const { principal } = this.authenticateReadRequest(req);
    const migrationId = assertValidUuid(rawId, "migrationId");
    const traceKey = assertValidTraceKey(rawTraceKey);
    // 403 before 404.
    this.authService.assertScope(principal, "read");
    this.authService.assertMigrationScope(principal, migrationId);

    const mutations = await this.repository.listTraceMutations(
      migrationId,
      traceKey,
    );
    return { mutations };
  }

  @Get("migrations/:id/drift-summary")
  public async getDriftSummary(
    @Req() req: Request,
    @Param("id") rawId: string,
  ): Promise<DriftSummaryResponse> {
    const { principal } = this.authenticateReadRequest(req);
    const migrationId = assertValidUuid(rawId, "migrationId");
    // 403 before 404.
    this.authService.assertScope(principal, "read");
    this.authService.assertMigrationScope(principal, migrationId);

    return this.repository.getDriftSummary(migrationId);
  }

  @Get("migrations/:id/policies")
  public async listPolicies(
    @Req() req: Request,
    @Param("id") rawId: string,
  ): Promise<{ policies: CutoverPolicyRow[] }> {
    const { principal } = this.authenticateReadRequest(req);
    const migrationId = assertValidUuid(rawId, "migrationId");
    this.authService.assertScope(principal, "read");
    this.authService.assertMigrationScope(principal, migrationId);

    const query = parseAllowlistedQueryParams(req.url, PAGINATION_QUERY_KEYS);
    const pagination = parsePagination(query);
    const policies = await this.gateService.listPolicies(
      migrationId,
      pagination,
    );
    return { policies };
  }

  @Post("migrations/:id/policies")
  @HttpCode(201)
  public async createPolicy(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
    @Param("id") rawId: string,
  ): Promise<CutoverPolicyRow> {
    const { principal, requestId, parsed } =
      await this.authenticateControlWriteRequest(req, res);
    const migrationId = assertValidUuid(rawId, "migrationId");
    this.authService.assertScope(principal, "policy_write");
    this.authService.assertMigrationScope(principal, migrationId);

    const body = assertStrictPlainObject(
      parsed,
      CREATE_POLICY_ALLOWED_KEYS,
      CREATE_POLICY_REQUIRED_KEYS,
    );

    const input: CreatePolicyInput = {
      shadowPercent: requireNumber(body, "shadowPercent"),
      canaryPercent: requireNumber(body, "canaryPercent"),
      allowLiveWrites: requireBoolean(body, "allowLiveWrites"),
      minSampleSize: requireNumber(body, "minSampleSize"),
      windowSeconds: requireNumber(body, "windowSeconds"),
      minParityRate: requireNumber(body, "minParityRate"),
      hardParityFloor: requireNumber(body, "hardParityFloor"),
      maxErrorRateDelta: requireNumber(body, "maxErrorRateDelta"),
      maxP99Ratio: requireNumber(body, "maxP99Ratio"),
      maxDbDriftEvents: requireNumber(body, "maxDbDriftEvents"),
    };

    return this.gateService.createPolicy(
      migrationId,
      input,
      principal,
      requestId,
    );
  }

  @Get("migrations/:id/gates")
  public async listGates(
    @Req() req: Request,
    @Param("id") rawId: string,
  ): Promise<{ evaluations: GateEvaluationRow[] }> {
    const { principal } = this.authenticateReadRequest(req);
    const migrationId = assertValidUuid(rawId, "migrationId");
    this.authService.assertScope(principal, "read");
    this.authService.assertMigrationScope(principal, migrationId);

    const query = parseAllowlistedQueryParams(req.url, PAGINATION_QUERY_KEYS);
    const pagination = parsePagination(query);
    const evaluations = await this.gateService.listGates(
      migrationId,
      pagination,
    );
    return { evaluations };
  }

  @Post("migrations/:id/gates/evaluate")
  @HttpCode(201)
  public async evaluateGate(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
    @Param("id") rawId: string,
  ): Promise<GateEvaluationResponse> {
    const { principal, requestId, parsed } =
      await this.authenticateControlWriteRequest(req, res);
    const migrationId = assertValidUuid(rawId, "migrationId");
    this.authService.assertScope(principal, "gate_evaluate");
    this.authService.assertMigrationScope(principal, migrationId);

    const body = assertStrictPlainObject(parsed, EVALUATE_GATE_ALLOWED_KEYS);
    const windowStart = optionalString(body, "windowStart");
    const windowEnd = optionalString(body, "windowEnd");
    const options: EvaluateGateOptions = {
      ...(windowStart !== undefined ? { windowStart } : {}),
      ...(windowEnd !== undefined ? { windowEnd } : {}),
    };

    return this.gateService.evaluateMigrationGate(
      migrationId,
      options,
      requestId,
    );
  }

  @Post("migrations/:id/rollback")
  @HttpCode(200)
  public async rollbackMigration(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
    @Param("id") rawId: string,
  ): Promise<GateEvaluationResponse> {
    const { principal, requestId, parsed } =
      await this.authenticateControlWriteRequest(req, res);
    const migrationId = assertValidUuid(rawId, "migrationId");
    this.authService.assertScope(principal, "rollback");
    this.authService.assertMigrationScope(principal, migrationId);

    const body = assertStrictPlainObject(parsed, ROLLBACK_ALLOWED_KEYS, [
      "reason",
    ]);
    const label = optionalString(body, "label");
    const input: ManualRollbackInput = {
      reason: requireString(body, "reason"),
      ...(label !== undefined ? { label } : {}),
    };

    return this.gateService.manualRollback(
      migrationId,
      input,
      principal,
      requestId,
    );
  }

  @Post("migrations/:id/gates/override")
  @HttpCode(201)
  public async overrideGate(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
    @Param("id") rawId: string,
  ): Promise<GateEvaluationResponse> {
    const { principal, requestId, parsed } =
      await this.authenticateControlWriteRequest(req, res);
    const migrationId = assertValidUuid(rawId, "migrationId");
    this.authService.assertScope(principal, "override");
    this.authService.assertMigrationScope(principal, migrationId);

    const body = assertStrictPlainObject(parsed, OVERRIDE_ALLOWED_KEYS, [
      "decision",
      "reason",
    ]);
    const label = optionalString(body, "label");
    const input: ManualOverrideInput = {
      decision: requireGateDecision(body, "decision"),
      reason: requireString(body, "reason"),
      ...(label !== undefined ? { label } : {}),
    };

    return this.gateService.manualOverride(
      migrationId,
      input,
      principal,
      requestId,
    );
  }
}
