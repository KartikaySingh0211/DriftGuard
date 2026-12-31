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
  MAX_INGEST_PAYLOAD_BYTES,
  MAX_ROUTE_PATTERN_LENGTH,
  PARITY_STATUSES,
  ROUTE_FORBIDDEN_CHAR_PATTERN,
  validateIngestionBatch,
  type DbMutationEventRow,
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

const PARITY_STATUS_SET: ReadonlySet<string> = new Set(PARITY_STATUSES);
const PAGINATION_QUERY_KEYS: ReadonlySet<string> = new Set(["limit", "offset"]);
const TRACE_LIST_QUERY_KEYS: ReadonlySet<string> = new Set([
  "limit",
  "offset",
  "parityStatus",
  "driftDetected",
  "routePattern",
]);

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
    this.authService.assertMigrationScope(principal, migrationId);

    return this.repository.getDriftSummary(migrationId);
  }
}
