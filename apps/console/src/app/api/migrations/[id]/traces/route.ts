import { type NextRequest } from "next/server";
import {
  getRequestId,
  jsonErrorResponse,
  requireConfig,
  upstreamToNextResponse,
} from "@/lib/server/route-guards";
import { callControlPlane } from "@/lib/server/upstream-client";
import {
  MAX_TRACES_RESPONSE_BYTES,
  parseTraceListQuery,
  validateUuidParam,
} from "@/lib/validation";

export const dynamic = "force-dynamic";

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
  const rebuilt = parseTraceListQuery(req.nextUrl.searchParams);
  if (!rebuilt.ok) {
    return jsonErrorResponse(
      rebuilt.httpStatus,
      rebuilt.errorCode,
      rebuilt.message,
      requestId,
    );
  }

  const cfg = requireConfig(requestId);
  if (!cfg.ok) {
    return cfg.response;
  }

  const result = await callControlPlane(cfg.config, {
    method: "GET",
    encodedPath: `/v1/migrations/${encodeURIComponent(migrationId.value)}/traces`,
    query: rebuilt.value,
    maxResponseBytes: MAX_TRACES_RESPONSE_BYTES,
    requestId,
  });
  return upstreamToNextResponse(result, requestId);
}
