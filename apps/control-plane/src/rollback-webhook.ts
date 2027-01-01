/**
 * Outbound rollback webhook client targeting the DriftGuard proxy Admin API
 * (`PUT <validatedOrigin>/policy`).
 *
 * Security & reliability invariants:
 *   - Uses direct `node:http` / `node:https` with `agent: false` so proxy
 *     environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`) are
 *     never inherited implicitly.
 *   - Never follows redirects: any `3xx` status is treated as `"failed"`.
 *   - Enforces a hard bounded timeout (`AbortController` + timer + `destroy()`).
 *   - Caps and discards response bodies (`<= 4 KiB`) without buffering or logging.
 *   - Zero retries; never throws; never leaks `proxyAdminToken`, URL credentials,
 *     or upstream body/error details.
 */

import http from "node:http";
import https from "node:https";
import { Inject, Injectable } from "@nestjs/common";
import { CONTROL_PLANE_CONFIG, type ControlPlaneConfig } from "./config.js";

export const MAX_WEBHOOK_RESPONSE_BYTES = 4_096 as const;
const ROLLBACK_POLICY_BODY = Buffer.from(
  '{"shadowPercent":0,"canaryPercent":0}',
  "utf8",
);

export type RollbackWebhookStatus = "succeeded" | "failed" | "skipped";

export interface RollbackWebhookResult {
  readonly status: RollbackWebhookStatus;
  readonly httpStatus?: number | undefined;
}

@Injectable()
export class RollbackWebhookClient {
  private readonly validatedOrigin: string | undefined;
  private readonly token: string | undefined;
  private readonly timeoutMs: number;

  public constructor(
    @Inject(CONTROL_PLANE_CONFIG)
    config: ControlPlaneConfig,
  ) {
    this.validatedOrigin = config.proxyAdminUrl;
    this.token = config.proxyAdminToken;
    this.timeoutMs = config.proxyWebhookTimeoutMs;
  }

  public async triggerRollback(
    migrationId: string,
    evaluationId: string,
  ): Promise<RollbackWebhookResult> {
    if (this.validatedOrigin === undefined) {
      return { status: "skipped" };
    }

    let targetUrl: URL;
    try {
      targetUrl = new URL("/policy", this.validatedOrigin);
    } catch {
      return { status: "failed" };
    }

    const transport = targetUrl.protocol === "https:" ? https : http;
    const controller = new AbortController();

    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      "Content-Length": String(ROLLBACK_POLICY_BODY.byteLength),
      "X-DriftGuard-Actor": "gate-engine",
      "X-DriftGuard-Migration-Id": migrationId,
      "X-DriftGuard-Evaluation-Id": evaluationId,
      Connection: "close",
    };
    if (this.token !== undefined) {
      headers["Authorization"] = `Bearer ${this.token}`;
    }

    return new Promise<RollbackWebhookResult>((resolve) => {
      let settled = false;
      let timer: ReturnType<typeof setTimeout> | undefined;
      let req: http.ClientRequest | undefined;

      const clearTimer = (): void => {
        if (timer !== undefined) {
          clearTimeout(timer);
          timer = undefined;
        }
      };

      const finish = (result: RollbackWebhookResult): void => {
        if (settled) {
          return;
        }
        settled = true;
        clearTimer();
        resolve(result);
      };

      timer = setTimeout(() => {
        controller.abort();
        if (req !== undefined && !req.destroyed) {
          req.destroy();
        }
        finish({ status: "failed" });
      }, this.timeoutMs);
      timer.unref();

      try {
        req = transport.request(
          targetUrl,
          {
            method: "PUT",
            headers,
            signal: controller.signal,
            agent: false,
          },
          (res) => {
            const statusCode = res.statusCode;
            let bytesRead = 0;
            let truncated = false;

            res.on("data", (chunk: Buffer | string) => {
              bytesRead +=
                typeof chunk === "string"
                  ? Buffer.byteLength(chunk, "utf8")
                  : chunk.byteLength;
              if (bytesRead > MAX_WEBHOOK_RESPONSE_BYTES && !res.destroyed) {
                truncated = true;
                res.destroy();
              }
            });

            const completeResponse = (): void => {
              if (
                res.complete === true &&
                !truncated &&
                typeof statusCode === "number" &&
                statusCode >= 200 &&
                statusCode < 300
              ) {
                finish({ status: "succeeded", httpStatus: statusCode });
              } else {
                // 3xx redirects, truncated bodies, and incomplete responses count strictly as failed.
                finish(
                  typeof statusCode === "number"
                    ? { status: "failed", httpStatus: statusCode }
                    : { status: "failed" },
                );
              }
            };

            res.once("end", completeResponse);
            res.once("error", () => {
              finish({ status: "failed" });
            });
            res.once("close", completeResponse);
          },
        );

        req.once("error", () => {
          finish({ status: "failed" });
        });

        req.end(ROLLBACK_POLICY_BODY);
      } catch {
        if (req !== undefined && !req.destroyed) {
          req.destroy();
        }
        finish({ status: "failed" });
      }
    });
  }
}
