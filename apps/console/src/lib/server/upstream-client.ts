import "server-only";

import {
  performUpstreamRequest,
  type UpstreamResult,
} from "../upstream-transport";
import type { ConsoleServerConfig } from "./config";

export interface ControlPlaneCallOptions {
  readonly method: "GET" | "POST";
  readonly encodedPath: string;
  readonly query?: URLSearchParams | undefined;
  readonly body?: unknown;
  readonly maxResponseBytes?: number | undefined;
  readonly requestId?: string | null | undefined;
  readonly requireAuth?: boolean | undefined;
}

export async function callControlPlane(
  config: ConsoleServerConfig,
  options: ControlPlaneCallOptions,
): Promise<UpstreamResult> {
  return performUpstreamRequest({
    method: options.method,
    origin: config.controlPlaneOrigin,
    token: config.controlPlaneToken,
    encodedPath: options.encodedPath,
    query: options.query,
    body: options.body,
    timeoutMs: config.timeoutMs,
    maxResponseBytes: options.maxResponseBytes,
    requestId: options.requestId,
    requireAuth: options.requireAuth,
  });
}
