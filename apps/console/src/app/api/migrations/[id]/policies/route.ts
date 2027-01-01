import { type NextRequest } from "next/server";
import {
  checkMutatingCsrf,
  getRequestId,
  guardAndParseMutatingRequest,
  jsonErrorResponse,
  requireConfig,
  upstreamToNextResponse,
} from "@/lib/server/route-guards";
import { callControlPlane } from "@/lib/server/upstream-client";
import {
  parseAllowlistedSearchParams,
  parsePaginationParams,
  validateCreatePolicyBody,
  validateUuidParam,
} from "@/lib/validation";

export const dynamic = "force-dynamic";

const EMPTY_QUERY: ReadonlySet<string> = new Set();
const PAGINATION_KEYS: ReadonlySet<string> = new Set(["limit", "offset"]);

export async function GET(
  req: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  const requestId = getRequestId(req);
  const { id } = await context.params;
  const migrationId = validateUuidParam(id, "migrationId");
  if (!migrationId.ok) {
    return jsonErrorResponse(
      migrationId.httpStatus,
      migrationId.errorCode,
      migrationId.message,
      requestId,
    );
  }
  const query = parseAllowlistedSearchParams(
    req.nextUrl.searchParams,
    PAGINATION_KEYS,
  );
  if (!query.ok) {
    return jsonErrorResponse(
      query.httpStatus,
      query.errorCode,
      query.message,
      requestId,
    );
  }
  const pagination = parsePaginationParams(query.value);
  if (!pagination.ok) {
    return jsonErrorResponse(
      pagination.httpStatus,
      pagination.errorCode,
      pagination.message,
      requestId,
    );
  }

  const cfg = requireConfig(requestId);
  if (!cfg.ok) {
    return cfg.response;
  }

  const rebuilt = new URLSearchParams({
    limit: String(pagination.value.limit),
    offset: String(pagination.value.offset),
  });
  const result = await callControlPlane(cfg.config, {
    method: "GET",
    encodedPath: `/v1/migrations/${encodeURIComponent(migrationId.value)}/policies`,
    query: rebuilt,
    requestId,
  });
  return upstreamToNextResponse(result, requestId);
}

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  const requestId = getRequestId(req);
  const cfg = requireConfig(requestId);
  if (!cfg.ok) {
    return cfg.response;
  }

  const csrf = checkMutatingCsrf(req, cfg.config);
  if (!csrf.ok) {
    return jsonErrorResponse(
      csrf.httpStatus,
      csrf.errorCode,
      csrf.message,
      requestId,
    );
  }

  const { id } = await context.params;
  const migrationId = validateUuidParam(id, "migrationId");
  if (!migrationId.ok) {
    return jsonErrorResponse(
      migrationId.httpStatus,
      migrationId.errorCode,
      migrationId.message,
      requestId,
    );
  }
  const query = parseAllowlistedSearchParams(
    req.nextUrl.searchParams,
    EMPTY_QUERY,
  );
  if (!query.ok) {
    return jsonErrorResponse(
      query.httpStatus,
      query.errorCode,
      query.message,
      requestId,
    );
  }

  const parsed = await guardAndParseMutatingRequest(req, cfg.config);
  if (!parsed.ok) {
    return jsonErrorResponse(
      parsed.httpStatus,
      parsed.errorCode,
      parsed.message,
      requestId,
    );
  }

  const body = validateCreatePolicyBody(parsed.value);
  if (!body.ok) {
    return jsonErrorResponse(
      body.httpStatus,
      body.errorCode,
      body.message,
      requestId,
    );
  }

  const result = await callControlPlane(cfg.config, {
    method: "POST",
    encodedPath: `/v1/migrations/${encodeURIComponent(migrationId.value)}/policies`,
    body: body.value,
    requestId,
  });
  return upstreamToNextResponse(result, requestId);
}
