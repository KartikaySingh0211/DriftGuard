#!/usr/bin/env node
/**
 * DriftGuard non-blocking shadow/canary proxy CLI (`driftguard-proxy`).
 *
 * Strict flags:
 *   --config <path>                Optional JSON configuration file
 *   --baseline <url>               Baseline upstream origin URL
 *   --candidate <url>              Candidate upstream origin URL
 *   --host <host>                  Public proxy bind host (default: 127.0.0.1)
 *   --port <port>                  Public proxy bind port (default: 8080)
 *   --admin-host <host>            Admin server bind host (default: 127.0.0.1)
 *   --admin-port <port>            Admin server bind port (default: 9090)
 *   --shadow-percent <0..100>      Shadow traffic percentage (default: 0)
 *   --candidate-timeout-ms <ms>    Candidate hard timeout ms (default: 250)
 *   --max-queue-size <n>           Max shadow queue items (default: 1000)
 *   --drop-policy <policy>         drop_newest | drop_oldest (default: drop_newest)
 *   --help                         Print usage and exit 0
 *
 * Environment variables (overridden by explicit CLI flags):
 *   DRIFTGUARD_BASELINE_URL, DRIFTGUARD_CANDIDATE_URL,
 *   DRIFTGUARD_LISTEN_HOST, DRIFTGUARD_LISTEN_PORT,
 *   DRIFTGUARD_ADMIN_HOST, DRIFTGUARD_ADMIN_PORT, DRIFTGUARD_ADMIN_TOKEN,
 *   DRIFTGUARD_SHADOW_PERCENT, DRIFTGUARD_CANDIDATE_TIMEOUT_MS,
 *   DRIFTGUARD_MAX_QUEUE_SIZE, DRIFTGUARD_DROP_POLICY,
 *   DRIFTGUARD_MIGRATION_ID, DRIFTGUARD_INGEST_URL,
 *   DRIFTGUARD_INGEST_KEY_ID, DRIFTGUARD_INGEST_HMAC_SECRET
 */

import { readFileSync } from "node:fs";
import {
  CONTROL_CHAR_GLOBAL_PATTERN,
  redactStringValue,
} from "@driftguard/contracts";
import { hasPrototypePollutionKey } from "./http-utils.js";
import { createProxy } from "./proxy.js";
import { ProxyConfigError, type ProxyConfig } from "./types.js";

const USAGE_TEXT = [
  "Usage: driftguard-proxy --baseline <url> --candidate <url> [options]",
  "       driftguard-proxy --config <path> [options]",
  "       driftguard-proxy --help",
  "",
  "Options:",
  "  --config <path>                Load base configuration from JSON file",
  "  --baseline <url>               Baseline upstream origin URL",
  "  --candidate <url>              Candidate upstream origin URL",
  "  --host <host>                  Public proxy bind host (default: 127.0.0.1)",
  "  --port <port>                  Public proxy bind port (default: 8080)",
  "  --admin-host <host>            Admin bind host (default: 127.0.0.1)",
  "  --admin-port <port>            Admin bind port (default: 9090)",
  "  --shadow-percent <0..100>      Shadow percentage (default: 0)",
  "  --candidate-timeout-ms <ms>    Candidate hard timeout (default: 250)",
  "  --max-queue-size <n>           Max shadow queue items (default: 1000)",
  "  --drop-policy <policy>         drop_newest | drop_oldest (default: drop_newest)",
  "  --help                         Show this help and exit 0",
  "",
  "Note: Pass admin/HMAC secrets via DRIFTGUARD_ADMIN_TOKEN and",
  "      DRIFTGUARD_INGEST_HMAC_SECRET environment variables (never CLI flags).",
  "",
].join("\n");

function parseIntegerArg(raw: string, flagName: string): number {
  if (!/^[0-9]+$/.test(raw)) {
    throw new ProxyConfigError(`${flagName} must be a non-negative integer`);
  }
  const value = Number(raw);
  if (!Number.isSafeInteger(value)) {
    throw new ProxyConfigError(`${flagName} is out of range`);
  }
  return value;
}

function loadConfigFile(filePath: string): Partial<ProxyConfig> {
  let rawText: string;
  try {
    rawText = readFileSync(filePath, "utf8");
  } catch {
    throw new ProxyConfigError("Failed to read configuration file");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new ProxyConfigError("Configuration file is not valid JSON");
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new ProxyConfigError("Configuration file must contain a JSON object");
  }
  if (hasPrototypePollutionKey(parsed)) {
    throw new ProxyConfigError("Configuration file contains forbidden property names");
  }
  return parsed as Partial<ProxyConfig>;
}

function parseArgs(argv: string[]): { help: boolean; config: Partial<ProxyConfig> } {
  let configPath: string | undefined;
  const flagOverrides: Partial<ProxyConfig> = {};

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === undefined) continue;

    if (arg === "--help" || arg === "-h") {
      return { help: true, config: {} };
    }

    const requireValue = (flag: string): string => {
      const next = argv[i + 1];
      if (next === undefined || next.startsWith("-")) {
        throw new ProxyConfigError(`Missing value for ${flag}`);
      }
      i += 1;
      return next;
    };

    switch (arg) {
      case "--config":
        configPath = requireValue(arg);
        break;
      case "--baseline":
        flagOverrides.baselineUrl = requireValue(arg);
        break;
      case "--candidate":
        flagOverrides.candidateUrl = requireValue(arg);
        break;
      case "--host":
        flagOverrides.listenHost = requireValue(arg);
        break;
      case "--port":
        flagOverrides.listenPort = parseIntegerArg(requireValue(arg), arg);
        break;
      case "--admin-host":
        flagOverrides.adminHost = requireValue(arg);
        break;
      case "--admin-port":
        flagOverrides.adminPort = parseIntegerArg(requireValue(arg), arg);
        break;
      case "--shadow-percent":
        flagOverrides.shadowPercent = parseIntegerArg(requireValue(arg), arg);
        break;
      case "--candidate-timeout-ms":
        flagOverrides.candidateTimeoutMs = parseIntegerArg(requireValue(arg), arg);
        break;
      case "--max-queue-size":
        flagOverrides.maxShadowQueueSize = parseIntegerArg(requireValue(arg), arg);
        break;
      case "--drop-policy": {
        const policy = requireValue(arg);
        if (policy !== "drop_newest" && policy !== "drop_oldest") {
          throw new ProxyConfigError('--drop-policy must be "drop_newest" or "drop_oldest"');
        }
        flagOverrides.dropPolicy = policy;
        break;
      }
      default: {
        const eqIdx = arg.indexOf("=");
        const safeFlag = eqIdx === -1 ? arg : arg.slice(0, eqIdx);
        throw new ProxyConfigError(
          `Unknown argument: ${redactStringValue(safeFlag).value}`,
        );
      }
    }
  }

  const fileConfig = configPath !== undefined ? loadConfigFile(configPath) : {};
  const envConfig: Partial<ProxyConfig> = {};
  const env = process.env;

  if (env["DRIFTGUARD_BASELINE_URL"] !== undefined) {
    envConfig.baselineUrl = env["DRIFTGUARD_BASELINE_URL"];
  }
  if (env["DRIFTGUARD_CANDIDATE_URL"] !== undefined) {
    envConfig.candidateUrl = env["DRIFTGUARD_CANDIDATE_URL"];
  }
  if (env["DRIFTGUARD_LISTEN_HOST"] !== undefined) {
    envConfig.listenHost = env["DRIFTGUARD_LISTEN_HOST"];
  }
  if (env["DRIFTGUARD_LISTEN_PORT"] !== undefined) {
    envConfig.listenPort = parseIntegerArg(
      env["DRIFTGUARD_LISTEN_PORT"],
      "DRIFTGUARD_LISTEN_PORT",
    );
  }
  if (env["DRIFTGUARD_ADMIN_HOST"] !== undefined) {
    envConfig.adminHost = env["DRIFTGUARD_ADMIN_HOST"];
  }
  if (env["DRIFTGUARD_ADMIN_PORT"] !== undefined) {
    envConfig.adminPort = parseIntegerArg(
      env["DRIFTGUARD_ADMIN_PORT"],
      "DRIFTGUARD_ADMIN_PORT",
    );
  }
  if (env["DRIFTGUARD_ADMIN_TOKEN"] !== undefined) {
    envConfig.adminToken = env["DRIFTGUARD_ADMIN_TOKEN"];
  }
  if (env["DRIFTGUARD_SHADOW_PERCENT"] !== undefined) {
    envConfig.shadowPercent = parseIntegerArg(
      env["DRIFTGUARD_SHADOW_PERCENT"],
      "DRIFTGUARD_SHADOW_PERCENT",
    );
  }
  if (env["DRIFTGUARD_CANDIDATE_TIMEOUT_MS"] !== undefined) {
    envConfig.candidateTimeoutMs = parseIntegerArg(
      env["DRIFTGUARD_CANDIDATE_TIMEOUT_MS"],
      "DRIFTGUARD_CANDIDATE_TIMEOUT_MS",
    );
  }
  if (env["DRIFTGUARD_MAX_QUEUE_SIZE"] !== undefined) {
    envConfig.maxShadowQueueSize = parseIntegerArg(
      env["DRIFTGUARD_MAX_QUEUE_SIZE"],
      "DRIFTGUARD_MAX_QUEUE_SIZE",
    );
  }
  if (env["DRIFTGUARD_DROP_POLICY"] !== undefined) {
    const policy = env["DRIFTGUARD_DROP_POLICY"];
    if (policy !== "drop_newest" && policy !== "drop_oldest") {
      throw new ProxyConfigError(
        'DRIFTGUARD_DROP_POLICY must be "drop_newest" or "drop_oldest"',
      );
    }
    envConfig.dropPolicy = policy;
  }
  if (env["DRIFTGUARD_MIGRATION_ID"] !== undefined) {
    envConfig.migrationId = env["DRIFTGUARD_MIGRATION_ID"];
  }
  if (env["DRIFTGUARD_INGEST_URL"] !== undefined) {
    envConfig.ingestUrl = env["DRIFTGUARD_INGEST_URL"];
  }
  if (env["DRIFTGUARD_INGEST_KEY_ID"] !== undefined) {
    envConfig.ingestKeyId = env["DRIFTGUARD_INGEST_KEY_ID"];
  }
  if (env["DRIFTGUARD_INGEST_HMAC_SECRET"] !== undefined) {
    envConfig.ingestHmacSecret = env["DRIFTGUARD_INGEST_HMAC_SECRET"];
  }

  return {
    help: false,
    config: {
      ...fileConfig,
      ...envConfig,
      ...flagOverrides,
    },
  };
}

function writeSafeError(message: string): void {
  const scrubbed = redactStringValue(message)
    .value.replace(CONTROL_CHAR_GLOBAL_PATTERN, " ")
    .trim();
  process.stderr.write(`driftguard-proxy error: ${scrubbed}\n`);
}

async function main(): Promise<void> {
  const parsed = parseArgs(process.argv.slice(2));
  if (parsed.help) {
    process.stdout.write(USAGE_TEXT);
    return;
  }

  if (!parsed.config.baselineUrl || !parsed.config.candidateUrl) {
    throw new ProxyConfigError("--baseline and --candidate URLs are required");
  }

  const proxy = createProxy(parsed.config as ProxyConfig);
  let shuttingDown = false;

  const shutdown = (): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    proxy
      .close()
      .then(() => {
        process.exitCode = 0;
      })
      .catch(() => {
        writeSafeError("Graceful shutdown encountered an error");
        process.exitCode = 1;
      });
  };

  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);

  const started = await proxy.start();
  process.stdout.write(
    `${JSON.stringify({
      timestamp: new Date().toISOString(),
      level: "info",
      event: "proxy_listening",
      proxyAddress: `${started.proxyHost}:${started.proxyPort}`,
      adminAddress: `${started.adminHost}:${started.adminPort}`,
    })}\n`,
  );
}

main().catch((err: unknown) => {
  if (err instanceof ProxyConfigError) {
    writeSafeError(err.message);
  } else {
    writeSafeError("Failed to start proxy");
  }
  process.exitCode = 2;
});
