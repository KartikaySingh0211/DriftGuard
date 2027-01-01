import { type NextRequest } from "next/server";
import {
  getRequestId,
  jsonErrorResponse,
  requireConfig,
  upstreamToNextResponse,
} from "@/lib/server/route-guards";
import { callControlPlane } from "@/lib/server/upstream-client";
import {
  parseAllowlistedSearchParams,
  parsePaginationParams,
  validateUuidParam,
} from "@/lib/validation";

export const dynamic = "force-dynamic";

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
    encodedPath: `/v1/migrations/${encodeURIComponent(migrationId.value)}/gates`,
    query: rebuilt,
    requestId,
  });
  return upstreamToNextResponse(result, requestId);
}
