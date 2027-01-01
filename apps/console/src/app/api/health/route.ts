import { type NextRequest } from "next/server";
import {
  getRequestId,
  jsonErrorResponse,
  requireConfig,
  upstreamToNextResponse,
} from "@/lib/server/route-guards";
import { callControlPlane } from "@/lib/server/upstream-client";
import { parseAllowlistedSearchParams } from "@/lib/validation";

export const dynamic = "force-dynamic";

const EMPTY_QUERY: ReadonlySet<string> = new Set();

export async function GET(req: NextRequest) {
  const requestId = getRequestId(req);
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
    encodedPath: "/v1/healthz",
    requestId,
    requireAuth: false,
  });
  return upstreamToNextResponse(result, requestId);
}
