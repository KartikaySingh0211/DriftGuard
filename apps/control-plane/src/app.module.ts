/**
 * Dynamic NestJS application module for `@driftguard/control-plane`.
 */

import { Module, type DynamicModule } from "@nestjs/common";
import { APP_FILTER } from "@nestjs/core";
import { AuthService } from "./auth.service.js";
import { CONTROL_PLANE_CONFIG, type ControlPlaneConfig } from "./config.js";
import { ControlPlaneController } from "./control-plane.controller.js";
import { CorrelationRepository } from "./correlation.repository.js";
import { DatabaseService } from "./database.service.js";
import { SafeExceptionFilter } from "./errors.js";
import { GateWorkerService } from "./gate-worker.service.js";
import { GateService } from "./gate.service.js";
import { StructuredLogger } from "./logger.js";
import {
  BoundedRateLimiter,
  POST_AUTH_RATE_LIMITER,
  PRE_AUTH_RATE_LIMITER,
} from "./rate-limiter.js";
import { RollbackWebhookClient } from "./rollback-webhook.js";

const ONE_MINUTE_MS = 60_000;

@Module({})
export class ControlPlaneAppModule {
  public static forRoot(config: ControlPlaneConfig): DynamicModule {
    return {
      module: ControlPlaneAppModule,
      controllers: [ControlPlaneController],
      providers: [
        {
          provide: CONTROL_PLANE_CONFIG,
          useValue: config,
        },
        StructuredLogger,
        DatabaseService,
        AuthService,
        CorrelationRepository,
        RollbackWebhookClient,
        GateService,
        GateWorkerService,
        {
          provide: PRE_AUTH_RATE_LIMITER,
          useFactory: (cfg: ControlPlaneConfig): BoundedRateLimiter =>
            new BoundedRateLimiter({
              maxPerWindow: cfg.rateLimitPreAuthPerMinute,
              windowMs: ONE_MINUTE_MS,
              maxKeys: cfg.rateLimitMaxKeys,
            }),
          inject: [CONTROL_PLANE_CONFIG],
        },
        {
          provide: POST_AUTH_RATE_LIMITER,
          useFactory: (cfg: ControlPlaneConfig): BoundedRateLimiter =>
            new BoundedRateLimiter({
              maxPerWindow: cfg.rateLimitAuthPerMinute,
              windowMs: ONE_MINUTE_MS,
              maxKeys: cfg.rateLimitMaxKeys,
            }),
          inject: [CONTROL_PLANE_CONFIG],
        },
        {
          provide: APP_FILTER,
          useClass: SafeExceptionFilter,
        },
      ],
    };
  }
}
