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
  validateManualOverrideBody,
  validateUuidParam,
} from "@/lib/validation";

export const dynamic = "force-dynamic";

const EMPTY_QUERY: ReadonlySet<string> = new Set();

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

  const body = validateManualOverrideBody(parsed.value);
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
    encodedPath: `/v1/migrations/${encodeURIComponent(migrationId.value)}/gates/override`,
    body: body.value,
    requestId,
  });
  return upstreamToNextResponse(result, requestId);
}
