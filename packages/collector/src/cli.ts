#!/usr/bin/env node
/**
 * `driftguard-collector` CLI entrypoint.
 * Loads validated config from environment variables, starts the LISTEN/NOTIFY
 * collector daemon, and performs deterministic graceful shutdown on SIGINT/SIGTERM.
 */

import { createCollector } from "./collector.js";
import { CollectorConfigError, loadCollectorConfigFromEnv } from "./config.js";
import { CollectorLogger } from "./logger.js";

async function main(): Promise<void> {
  const logger = new CollectorLogger();
  const config = loadCollectorConfigFromEnv(process.env);
  const collector = createCollector(config, { logger });

  let shuttingDown = false;
  const shutdown = (signal: "SIGINT" | "SIGTERM"): void => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    logger.emit({
      level: "info",
      event: "collector_shutdown_signal",
      migrationId: config.migrationId,
      reasonCode: signal,
    });
    collector
      .stop()
      .then(() => {
        process.exitCode = 0;
      })
      .catch(() => {
        logger.emit({
          level: "error",
          event: "collector_shutdown_failed",
          migrationId: config.migrationId,
          reasonCode: "SHUTDOWN_FAILED",
        });
        process.exitCode = 1;
      });
  };

  process.once("SIGINT", () => shutdown("SIGINT"));
  process.once("SIGTERM", () => shutdown("SIGTERM"));

  await collector.start();
}

main().catch((err: unknown) => {
  const message =
    err instanceof CollectorConfigError
      ? err.message
      : "driftguard-collector failed to start due to a configuration or runtime error.";
  process.stderr.write(
    `${JSON.stringify({ level: "error", event: "collector_fatal", message })}\n`,
  );
  process.exitCode = 1;
});
