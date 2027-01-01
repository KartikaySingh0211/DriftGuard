/**
 * Managed PostgreSQL pool service with bounded timeouts, safe error logging,
 * throttled/deduplicated health checks, and clean NestJS shutdown draining.
 */

import { performance } from "node:perf_hooks";
import { Inject, Injectable, type OnModuleDestroy } from "@nestjs/common";
import pg from "pg";
import { CONTROL_PLANE_CONFIG, type ControlPlaneConfig } from "./config.js";
import { StructuredLogger, extractPgCode } from "./logger.js";

const { Pool } = pg;

export const MAX_HEALTH_PROBE_TIMEOUT_MS = 2_000 as const;

export interface HealthCacheEntry {
  readonly healthy: boolean;
  readonly expiresAt: number;
}

@Injectable()
export class DatabaseService implements OnModuleDestroy {
  private readonly pool: pg.Pool;
  private readonly healthCacheTtlMs: number;
  private readonly healthTimeoutMs: number;
  private healthCache: HealthCacheEntry | undefined;
  private inflightHealth: Promise<boolean> | undefined;
  private closed = false;

  public constructor(
    @Inject(CONTROL_PLANE_CONFIG)
    config: ControlPlaneConfig,
    @Inject(StructuredLogger)
    private readonly logger: StructuredLogger,
  ) {
    this.healthCacheTtlMs = config.healthCacheTtlMs;
    this.healthTimeoutMs = Math.min(
      config.dbConnectionTimeoutMs,
      MAX_HEALTH_PROBE_TIMEOUT_MS,
    );

    const options =
      `-c statement_timeout=${config.dbStatementTimeoutMs} ` +
      `-c idle_in_transaction_session_timeout=${config.dbIdleInTransactionTimeoutMs} ` +
      `-c lock_timeout=${config.dbLockTimeoutMs}`;

    this.pool = new Pool({
      connectionString: config.databaseUrl,
      max: config.dbPoolMax,
      idleTimeoutMillis: config.dbIdleTimeoutMs,
      connectionTimeoutMillis: config.dbConnectionTimeoutMs,
      options,
    });

    this.pool.on("error", (err) => {
      this.logger.emit({
        level: "error",
        event: "db_pool_error",
        pgCode: extractPgCode(err),
      });
    });
  }

  public async query<T extends pg.QueryResultRow = pg.QueryResultRow>(
    text: string,
    values?: readonly unknown[],
  ): Promise<pg.QueryResult<T>> {
    return this.pool.query<T>(text, values ? [...values] : undefined);
  }

  public async withClient<T>(
    fn: (client: pg.PoolClient) => Promise<T>,
  ): Promise<T> {
    const client = await this.pool.connect();
    try {
      return await fn(client);
    } finally {
      client.release();
    }
  }

  /**
   * Run a callback inside a PostgreSQL transaction (`BEGIN` / `COMMIT` / `ROLLBACK`).
   * If `ROLLBACK` fails, logs the SQLSTATE safely and destroys the broken client via
   * `client.release(true)` while preserving and rethrowing the original error.
   */
  public async withTransaction<T>(
    fn: (client: pg.PoolClient) => Promise<T>,
  ): Promise<T> {
    const client = await this.pool.connect();
    let destroyClient = false;
    try {
      await client.query("BEGIN");
      const result = await fn(client);
      await client.query("COMMIT");
      return result;
    } catch (err) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackErr) {
        destroyClient = true;
        this.logger.emit({
          level: "error",
          event: "db_rollback_failed",
          pgCode: extractPgCode(rollbackErr),
        });
      }
      throw err;
    } finally {
      client.release(destroyClient);
    }
  }

  /**
   * Cached and single-flight `SELECT 1` probe so unauthenticated `/v1/healthz`
   * traffic cannot saturate or exhaust the PostgreSQL connection pool.
   */
  public async checkHealth(): Promise<boolean> {
    if (this.closed) {
      return false;
    }

    const now = performance.now();
    if (
      this.healthCacheTtlMs > 0 &&
      this.healthCache !== undefined &&
      this.healthCache.expiresAt > now
    ) {
      return this.healthCache.healthy;
    }

    if (this.inflightHealth !== undefined) {
      return this.inflightHealth;
    }

    this.inflightHealth = this.runHealthProbe()
      .then((healthy) => {
        if (this.healthCacheTtlMs > 0) {
          this.healthCache = {
            healthy,
            expiresAt: performance.now() + this.healthCacheTtlMs,
          };
        }
        return healthy;
      })
      .finally(() => {
        this.inflightHealth = undefined;
      });

    return this.inflightHealth;
  }

  private async runHealthProbe(): Promise<boolean> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    let timedOut = false;

    const probePromise = this.pool
      .query("SELECT 1")
      .then(() => true)
      .catch((err: unknown) => {
        if (!timedOut) {
          this.logger.emit({
            level: "warn",
            event: "db_health_probe_failed",
            pgCode: extractPgCode(err),
          });
        }
        return false;
      });

    const timeoutPromise = new Promise<boolean>((resolve) => {
      timer = setTimeout(() => {
        timedOut = true;
        this.logger.emit({
          level: "warn",
          event: "db_health_probe_timeout",
        });
        resolve(false);
      }, this.healthTimeoutMs);
      timer.unref();
    });

    try {
      return await Promise.race([probePromise, timeoutPromise]);
    } finally {
      if (timer !== undefined) {
        clearTimeout(timer);
      }
    }
  }

  public async onModuleDestroy(): Promise<void> {
    if (this.closed) {
      return;
    }
    this.closed = true;
    await this.pool.end();
  }
}
