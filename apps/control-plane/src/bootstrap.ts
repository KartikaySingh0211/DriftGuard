/**
 * Reusable NestJS bootstrap factory (`createControlPlaneApp`) supporting both
 * production startup and ephemeral `127.0.0.1:0` integration testing.
 */

import "reflect-metadata";
import type { Server } from "node:http";
import { NestFactory } from "@nestjs/core";
import type { NestExpressApplication } from "@nestjs/platform-express";
import type { NextFunction, Request, Response } from "express";
import { ControlPlaneAppModule } from "./app.module.js";
import {
  loadControlPlaneConfig,
  type ControlPlaneConfig,
  type ControlPlaneConfigInput,
} from "./config.js";
import { applySecurityHeaders } from "./errors.js";
import { StructuredLogger, extractPgCode } from "./logger.js";

export interface ControlPlaneAppHandle {
  readonly app: NestExpressApplication;
  readonly config: ControlPlaneConfig;
  readonly logger: StructuredLogger;
  listen(): Promise<{ host: string; port: number; url: string }>;
  close(): Promise<void>;
}

function copyConfigInput(
  input: ControlPlaneConfigInput | ControlPlaneConfig,
): ControlPlaneConfigInput {
  return {
    databaseUrl: input.databaseUrl,
    hmacKeys: input.hmacKeys,
    bearerTokens: input.bearerTokens,
    host: input.host,
    port: input.port,
    dbPoolMax: input.dbPoolMax,
    dbIdleTimeoutMs: input.dbIdleTimeoutMs,
    dbConnectionTimeoutMs: input.dbConnectionTimeoutMs,
    dbStatementTimeoutMs: input.dbStatementTimeoutMs,
    dbIdleInTransactionTimeoutMs: input.dbIdleInTransactionTimeoutMs,
    dbLockTimeoutMs: input.dbLockTimeoutMs,
    rateLimitPreAuthPerMinute: input.rateLimitPreAuthPerMinute,
    rateLimitAuthPerMinute: input.rateLimitAuthPerMinute,
    rateLimitMaxKeys: input.rateLimitMaxKeys,
    healthCacheTtlMs: input.healthCacheTtlMs,
    trustProxy: input.trustProxy,
    headersTimeoutMs: input.headersTimeoutMs,
    requestTimeoutMs: input.requestTimeoutMs,
    keepAliveTimeoutMs: input.keepAliveTimeoutMs,
    shutdownTimeoutMs: input.shutdownTimeoutMs,
    maxHeadersCount: input.maxHeadersCount,
    maxSkewSeconds: input.maxSkewSeconds,
    proxyAdminUrl: input.proxyAdminUrl,
    proxyAdminToken: input.proxyAdminToken,
    proxyWebhookTimeoutMs: input.proxyWebhookTimeoutMs,
    gateEvalIntervalMs: input.gateEvalIntervalMs,
    allowLinkLocalWebhookForTests: input.allowLinkLocalWebhookForTests,
  } satisfies Required<Record<keyof ControlPlaneConfigInput, unknown>>;
}

/**
 * Create and harden the NestJS control-plane application with:
 *   - Default Express body parser disabled (`bodyParser: false`) so raw bytes are
 *     never mutated or parsed before bounded reading + HMAC verification.
 *   - `x-powered-by` and `etag` disabled.
 *   - Security response headers on every response.
 *   - Explicit HTTP server timeouts (`keepAliveTimeout < headersTimeout`).
 */
export async function createControlPlaneApp(
  input: ControlPlaneConfigInput | ControlPlaneConfig,
): Promise<ControlPlaneAppHandle> {
  const config = loadControlPlaneConfig(copyConfigInput(input));

  const app = await NestFactory.create<NestExpressApplication>(
    ControlPlaneAppModule.forRoot(config),
    {
      bodyParser: false,
      logger: false,
    },
  );

  app.disable("x-powered-by");
  app.disable("etag");

  app.use((_req: Request, res: Response, next: NextFunction): void => {
    applySecurityHeaders(res);
    next();
  });

  await app.init();

  const httpServer = app.getHttpServer() as Server;
  httpServer.headersTimeout = config.headersTimeoutMs;
  httpServer.requestTimeout = config.requestTimeoutMs;
  httpServer.keepAliveTimeout = config.keepAliveTimeoutMs;
  httpServer.maxHeadersCount = config.maxHeadersCount;

  const logger = app.get(StructuredLogger);

  let closed = false;

  return {
    app,
    config,
    logger,
    async listen(): Promise<{ host: string; port: number; url: string }> {
      await app.listen(config.port, config.host);
      const addr = httpServer.address();
      if (addr === null || typeof addr === "string") {
        return {
          host: config.host,
          port: config.port,
          url: `http://${config.host}:${config.port}`,
        };
      }
      const formattedHost = addr.family === "IPv6" ? `[${addr.address}]` : addr.address;
      return {
        host: addr.address,
        port: addr.port,
        url: `http://${formattedHost}:${addr.port}`,
      };
    },
    async close(): Promise<void> {
      if (closed) {
        return;
      }
      closed = true;

      // Immediately close idle keep-alive sockets so shutdown does not stall.
      httpServer.closeIdleConnections?.();

      const closePromise = app.close().catch((err: unknown) => {
        logger.emit({
          level: "error",
          event: "shutdown_close_error",
          pgCode: extractPgCode(err),
        });
      });

      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        await Promise.race([
          closePromise,
          new Promise<void>((resolve) => {
            timer = setTimeout(() => {
              httpServer.closeAllConnections?.();
              resolve();
            }, config.shutdownTimeoutMs);
            timer.unref();
          }),
        ]);
      } finally {
        if (timer !== undefined) {
          clearTimeout(timer);
        }
      }
    },
  };
}
