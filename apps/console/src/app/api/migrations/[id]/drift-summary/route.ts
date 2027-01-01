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
  validateUuidParam,
} from "@/lib/validation";

export const dynamic = "force-dynamic";

const EMPTY_QUERY: ReadonlySet<string> = new Set();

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

  const cfg = requireConfig(requestId);
  if (!cfg.ok) {
    return cfg.response;
  }

  const result = await callControlPlane(cfg.config, {
    method: "GET",
    encodedPath: `/v1/migrations/${encodeURIComponent(migrationId.value)}/drift-summary`,
    requestId,
  });
  return upstreamToNextResponse(result, requestId);
}
