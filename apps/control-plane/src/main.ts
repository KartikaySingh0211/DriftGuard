/**
 * Production CLI entrypoint for `@driftguard/control-plane`.
 * Installs graceful `SIGTERM` / `SIGINT` shutdown draining HTTP connections and DB pool.
 */

import { createControlPlaneApp } from "./bootstrap.js";
import { loadControlPlaneConfigFromEnv } from "./config.js";

async function main(): Promise<void> {
  const config = loadControlPlaneConfigFromEnv(process.env);
  const handle = await createControlPlaneApp(config);
  const bound = await handle.listen();

  handle.logger.emit({
    level: "info",
    event: "control_plane_started",
    host: bound.host,
    port: bound.port,
  });

  let shuttingDown = false;
  const shutdown = (signal: string): void => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    handle.logger.emit({
      level: "info",
      event: `shutdown_${signal.toLowerCase()}`,
    });
    void handle
      .close()
      .then(() => {
        process.exitCode = 0;
      })
      .catch(() => {
        process.exitCode = 1;
      });
  };

  process.once("SIGTERM", () => shutdown("SIGTERM"));
  process.once("SIGINT", () => shutdown("SIGINT"));
}

main().catch((err: unknown) => {
  const safeMessage =
    err instanceof Error && err.name === "ControlPlaneConfigError"
      ? err.message
      : "Control plane failed to start.";
  process.stderr.write(
    `${JSON.stringify({
      timestamp: new Date().toISOString(),
      level: "error",
      event: "control_plane_startup_failed",
      error: safeMessage,
    })}\n`,
  );
  process.exitCode = 1;
});
