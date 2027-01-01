/**
 * Optional periodic gate evaluation worker for `@driftguard/control-plane`.
 *
 * Disabled by default (`gateEvalIntervalMs === 0`). When enabled:
 *   - Uses an `.unref()`'d interval timer so it never keeps Node alive.
 *   - Single-flight non-overlapping tick guard prevents concurrent sweeps.
 *   - Evaluates active migrations (`status IN ('shadow', 'canary') ORDER BY id ASC`)
 *     sequentially, each inside its own independent transaction & advisory lock.
 *   - Per-migration error containment ensures one failing migration never stalls others.
 *   - Clean `OnModuleDestroy` clears the timer and waits (bounded) for any active tick.
 */

import {
  Inject,
  Injectable,
  type OnModuleDestroy,
  type OnModuleInit,
} from "@nestjs/common";
import { CONTROL_PLANE_CONFIG, type ControlPlaneConfig } from "./config.js";
import { DatabaseService } from "./database.service.js";
import { ControlPlaneHttpError } from "./errors.js";
import { GateService } from "./gate.service.js";
import { StructuredLogger, extractPgCode } from "./logger.js";

const MAX_WORKER_SHUTDOWN_WAIT_MS = 5_000 as const;

interface ActiveMigrationIdRow {
  id: string;
}

@Injectable()
export class GateWorkerService implements OnModuleInit, OnModuleDestroy {
  private readonly intervalMs: number;
  private readonly shutdownWaitMs: number;
  private timer: ReturnType<typeof setInterval> | undefined;
  private inFlightTick: Promise<void> | undefined;
  private stopped = false;

  public constructor(
    @Inject(CONTROL_PLANE_CONFIG)
    config: ControlPlaneConfig,
    @Inject(DatabaseService)
    private readonly db: DatabaseService,
    @Inject(GateService)
    private readonly gateService: GateService,
    @Inject(StructuredLogger)
    private readonly logger: StructuredLogger,
  ) {
    this.intervalMs = config.gateEvalIntervalMs;
    this.shutdownWaitMs = Math.min(
      config.shutdownTimeoutMs,
      MAX_WORKER_SHUTDOWN_WAIT_MS,
    );
  }

  public onModuleInit(): void {
    if (this.intervalMs === 0 || this.stopped || this.timer !== undefined) {
      return;
    }

    this.timer = setInterval(() => {
      void this.runTick();
    }, this.intervalMs);
    this.timer.unref();

    this.logger.emit({
      level: "info",
      event: "gate_worker_started",
      intervalMs: this.intervalMs,
    });
  }

  public async runTick(): Promise<void> {
    if (this.stopped || this.inFlightTick !== undefined) {
      return;
    }

    const tickPromise = this.executeSweep().finally(() => {
      this.inFlightTick = undefined;
    });
    this.inFlightTick = tickPromise;
    await tickPromise;
  }

  private async executeSweep(): Promise<void> {
    let migrationIds: string[];
    try {
      const res = await this.db.query<ActiveMigrationIdRow>(
        `SELECT id
         FROM migrations
         WHERE status IN ('shadow', 'canary')
         ORDER BY id ASC`,
      );
      migrationIds = res.rows.map((r) => r.id);
    } catch (err) {
      this.logger.emit({
        level: "error",
        event: "gate_worker_sweep_query_failed",
        pgCode: extractPgCode(err),
      });
      return;
    }

    for (let i = 0; i < migrationIds.length; i += 1) {
      if (this.stopped) {
        break;
      }
      const migrationId = migrationIds[i];
      if (migrationId === undefined) {
        continue;
      }
      try {
        await this.gateService.evaluateMigrationGate(migrationId);
      } catch (err) {
        this.logger.emit({
          level: "error",
          event: "gate_worker_migration_failed",
          migrationId,
          errorCode:
            err instanceof ControlPlaneHttpError ? err.errorCode : undefined,
          pgCode: extractPgCode(err),
        });
      }
    }
  }

  public async onModuleDestroy(): Promise<void> {
    if (this.stopped) {
      return;
    }
    this.stopped = true;

    if (this.timer !== undefined) {
      clearInterval(this.timer);
      this.timer = undefined;
    }

    if (this.inFlightTick !== undefined) {
      let waitTimer: ReturnType<typeof setTimeout> | undefined;
      let timedOut = false;
      try {
        await Promise.race([
          this.inFlightTick,
          new Promise<void>((resolve) => {
            waitTimer = setTimeout(() => {
              timedOut = true;
              resolve();
            }, this.shutdownWaitMs);
            waitTimer.unref();
          }),
        ]);
      } finally {
        if (waitTimer !== undefined) {
          clearTimeout(waitTimer);
        }
      }
      if (timedOut) {
        this.logger.emit({
          level: "warn",
          event: "gate_worker_shutdown_timeout",
          intervalMs: this.intervalMs,
          durationMs: this.shutdownWaitMs,
        });
      }
    }
  }
}
