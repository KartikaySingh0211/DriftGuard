#!/usr/bin/env node
/**
 * DriftGuard Phase 4.2 End-to-End Migration Benchmark Runner.
 *
 * Orchestrates ephemeral, hardened local services against synthetic order
 * fixtures ONLY (zero production data, zero PII, zero hardcoded secrets):
 *   - PostgreSQL 16 (postgres:16-alpine) with least-privilege driftguard_writer
 *   - Python baseline service (examples/orders-python/server.py)
 *   - Rust candidate service (examples/orders-rust, Dockerized per scenario)
 *   - @driftguard/proxy (non-blocking shadow proxy + admin API)
 *   - @driftguard/collector (LISTEN/NOTIFY mutation collector for scenario 4)
 *   - @driftguard/control-plane (NestJS ingestion + gate FSM)
 *   - @driftguard/console (Next.js production BFF + UI)
 *
 * Writes strictly sanitized benchmark results to:
 *   docs/benchmarks/phase-4.2-e2e-results.json
 */

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";

import { createCollector, loadCollectorConfig } from "@driftguard/collector";
import { createProxy } from "@driftguard/proxy";
import { createControlPlaneApp } from "@driftguard/control-plane";
import pg from "pg";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const SCHEMA_SQL_PATH = path.join(REPO_ROOT, "db", "migrations", "0001_initial_schema.sql");
const SCHEMA_0002_SQL_PATH = path.join(
  REPO_ROOT,
  "db",
  "migrations",
  "0002_mutation_event_idempotency.sql",
);
const SCHEMA_0003_SQL_PATH = path.join(
  REPO_ROOT,
  "db",
  "migrations",
  "0003_gate_p99_breached_column.sql",
);
const SCHEMA_0004_SQL_PATH = path.join(
  REPO_ROOT,
  "db",
  "migrations",
  "0004_mutation_event_correlation_status.sql",
);
const TRIGGER_HOOK_SQL_PATH = path.join(REPO_ROOT, "db", "hooks", "row_fingerprint_emitter.sql");
const PYTHON_SERVER_PATH = path.join(REPO_ROOT, "examples", "orders-python", "server.py");
const RUST_DOCKER_DIR = path.join(REPO_ROOT, "examples", "orders-rust");
const CONSOLE_DIR = path.join(REPO_ROOT, "apps", "console");
const NEXT_BIN_PATH = path.join(REPO_ROOT, "node_modules", "next", "dist", "bin", "next");
const REPORT_OUTPUT_PATH = path.join(REPO_ROOT, "docs", "benchmarks", "phase-4.2-e2e-results.json");

const PG_IMAGE = "postgres:16-alpine";
const PG_DB_NAME = "driftguard_demo";
const PG_SUPER_USER = "postgres";
const WRITER_ROLE = "driftguard_writer";
const RUST_IMAGE_TAG = "driftguard-demo-orders-rust:local";

const HEX64_PATTERN = /^[0-9a-f]{64}$/;

const SCENARIO_MIGRATIONS = Object.freeze({
  healthy_parity: {
    id: "10000000-0000-4000-8000-000000000001",
    slug: "demo-healthy-parity",
    name: "Orders Migration Demo (Healthy Parity)",
  },
  rounding_drift: {
    id: "10000000-0000-4000-8000-000000000002",
    slug: "demo-rounding-drift",
    name: "Orders Migration Demo (Rounding Drift)",
  },
  http_500_spike: {
    id: "10000000-0000-4000-8000-000000000003",
    slug: "demo-http-500-spike",
    name: "Orders Migration Demo (HTTP 500 Spike)",
  },
  db_row_mismatch: {
    id: "10000000-0000-4000-8000-000000000004",
    slug: "demo-db-row-mismatch",
    name: "Orders Migration Demo (DB Row Mismatch)",
  },
  candidate_hang: {
    id: "10000000-0000-4000-8000-000000000005",
    slug: "demo-candidate-hang",
    name: "Orders Migration Demo (Candidate Hang)",
  },
});

const ALL_SCENARIO_IDS = Object.freeze(Object.values(SCENARIO_MIGRATIONS).map((entry) => entry.id));

const DEFAULT_POLICY = Object.freeze({
  shadowPercent: 100,
  canaryPercent: 0,
  allowLiveWrites: false,
  minSampleSize: 20,
  windowSeconds: 300,
  minParityRate: 0.99,
  hardParityFloor: 0.95,
  maxErrorRateDelta: 0.01,
  maxP99Ratio: 2.0,
  maxDbDriftEvents: 0,
});

const createdContainers = new Set();
const createdNetworks = new Set();
const spawnedChildren = new Set();
const secretValues = [];
let shuttingDown = false;

function registerSecret(value) {
  if (typeof value === "string" && value.length >= 8) {
    secretValues.push(value);
  }
  return value;
}

function scrubSecrets(text) {
  let out = String(text ?? "");
  for (const secret of secretValues) {
    if (secret.length > 0 && out.includes(secret)) {
      out = out.split(secret).join("[REDACTED]");
    }
  }
  return out;
}

function logInfo(message) {
  process.stdout.write(`[demo-e2e] ${scrubSecrets(message)}\n`);
}

function generateSecretHex() {
  return registerSecret(randomBytes(32).toString("hex"));
}

function shortHex() {
  return randomBytes(6).toString("hex");
}

function sha256Hex(value) {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function runExecFile(bin, args, options = {}) {
  try {
    return execFileSync(bin, args, {
      encoding: "utf8",
      stdio: ["pipe", "pipe", "pipe"],
      ...options,
      shell: false,
    });
  } catch (err) {
    const stderr =
      err && typeof err === "object" && "stderr" in err ? String(err.stderr ?? "") : "";
    const status =
      err && typeof err === "object" && "status" in err ? String(err.status ?? "") : "unknown";
    // Intentionally omit `cause` so raw child stderr/secret values cannot leak via error inspection.
    // eslint-disable-next-line preserve-caught-error
    throw new Error(
      scrubSecrets(`Command ${bin} failed (exit=${status}): ${stderr.trim() || err.message}`),
    );
  }
}

function detectPythonBinary() {
  for (const candidate of ["python3", "python"]) {
    try {
      const out = runExecFile(candidate, ["--version"]);
      if (out.includes("Python 3.")) {
        return candidate;
      }
    } catch {
      // Try next candidate.
    }
  }
  throw new Error("Python 3 is required to run examples/orders-python/server.py");
}

function checkPrerequisites() {
  const requiredPaths = [
    SCHEMA_SQL_PATH,
    SCHEMA_0002_SQL_PATH,
    SCHEMA_0003_SQL_PATH,
    SCHEMA_0004_SQL_PATH,
    TRIGGER_HOOK_SQL_PATH,
    PYTHON_SERVER_PATH,
    path.join(RUST_DOCKER_DIR, "Dockerfile"),
    path.join(REPO_ROOT, "packages", "contracts", "dist", "index.js"),
    path.join(REPO_ROOT, "packages", "emitter", "dist", "index.js"),
    path.join(REPO_ROOT, "packages", "diff", "dist", "index.js"),
    path.join(REPO_ROOT, "packages", "proxy", "dist", "index.js"),
    path.join(REPO_ROOT, "packages", "collector", "dist", "index.js"),
    path.join(REPO_ROOT, "apps", "control-plane", "dist", "index.js"),
    path.join(CONSOLE_DIR, ".next"),
    NEXT_BIN_PATH,
  ];
  for (const filePath of requiredPaths) {
    if (!existsSync(filePath)) {
      throw new Error(
        `Missing required artifact (${path.basename(filePath)}). Run "npm run build" first.`,
      );
    }
  }
  runExecFile("docker", ["version", "--format", "{{.Server.Version}}"]);
  return detectPythonBinary();
}

function getFreeLoopbackPort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        server.close(() => reject(new Error("Failed to allocate loopback port")));
        return;
      }
      const { port } = addr;
      server.close((err) => {
        if (err) reject(err);
        else resolve(port);
      });
    });
  });
}

function httpRequest(options, bodyBuffer = null) {
  return new Promise((resolve, reject) => {
    const timeoutMs = options.timeoutMs ?? 10_000;
    const req = http.request(
      {
        hostname: options.hostname ?? "127.0.0.1",
        port: options.port,
        path: options.path,
        method: options.method ?? "GET",
        headers: options.headers ?? {},
        agent: false,
      },
      (res) => {
        const chunks = [];
        res.once("error", reject);
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = null;
          const ct = String(res.headers["content-type"] ?? "").toLowerCase();
          if (ct.includes("application/json") && text.length > 0) {
            try {
              json = JSON.parse(text);
            } catch (err) {
              const detail = err instanceof Error ? err.message : String(err);
              reject(
                new Error(
                  `Malformed application/json response (status=${res.statusCode ?? 0}, path=${options.path}): ${detail}`,
                ),
              );
              return;
            }
          }
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            text,
            json,
          });
        });
      },
    );
    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error(`HTTP request timed out after ${timeoutMs}ms`));
    });
    req.once("error", reject);
    if (bodyBuffer !== null) {
      req.write(bodyBuffer);
    }
    req.end();
  });
}

async function waitForHttpHealth(port, pathName = "/healthz", timeoutMs = 20_000) {
  const deadline = Date.now() + timeoutMs;
  let lastStatus = "none";
  while (Date.now() < deadline) {
    try {
      const res = await httpRequest({ port, path: pathName, timeoutMs: 2_000 });
      if (res.status === 200) {
        return;
      }
      lastStatus = String(res.status);
    } catch (err) {
      lastStatus = err instanceof Error ? err.message : String(err);
    }
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  throw new Error(`Timed out waiting for 127.0.0.1:${port}${pathName} (last=${lastStatus})`);
}

async function waitForPostgresReady(connectionString, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  let lastError = "none";
  while (Date.now() < deadline) {
    const client = new pg.Client({
      connectionString,
      connectionTimeoutMillis: 2_000,
    });
    try {
      await client.connect();
      await client.query("SELECT 1");
      await client.end();
      return;
    } catch (err) {
      lastError = scrubSecrets(err instanceof Error ? err.message : String(err));
      try {
        await client.end();
      } catch {
        // Ignore close error.
      }
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
  }
  throw new Error(`Timed out waiting for PostgreSQL readiness: ${lastError}`);
}

function stopChild(child, timeoutMs = 4_000) {
  return new Promise((resolve) => {
    if (child.exitCode !== null || child.signalCode !== null) {
      spawnedChildren.delete(child);
      resolve();
      return;
    }
    let settled = false;
    const done = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      spawnedChildren.delete(child);
      resolve();
    };
    const timer = setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch {
        // Already exited.
      }
      done();
    }, timeoutMs);
    timer.unref();

    child.once("exit", done);
    try {
      child.kill("SIGTERM");
    } catch {
      done();
    }
  });
}

function removeContainer(name) {
  if (!name) return;
  try {
    execFileSync("docker", ["rm", "-f", name], {
      shell: false,
      stdio: ["ignore", "ignore", "ignore"],
    });
  } catch {
    // Container may already be stopped/removed via --rm.
  } finally {
    createdContainers.delete(name);
  }
}

function removeNetwork(name) {
  if (!name) return;
  try {
    execFileSync("docker", ["network", "rm", name], {
      shell: false,
      stdio: ["ignore", "ignore", "ignore"],
    });
  } catch {
    // Network may already be removed.
  } finally {
    createdNetworks.delete(name);
  }
}

function createDockerNetwork(label) {
  const name = `driftguard-demo-net-${label}-${shortHex()}`;
  runExecFile("docker", ["network", "create", name]);
  createdNetworks.add(name);
  return {
    name,
    remove: () => removeNetwork(name),
  };
}

async function cleanupAll() {
  const children = Array.from(spawnedChildren);
  await Promise.all(children.map((child) => stopChild(child)));
  for (const name of Array.from(createdContainers)) {
    removeContainer(name);
  }
  for (const name of Array.from(createdNetworks)) {
    removeNetwork(name);
  }
}

function computePercentile(sortedValues, percentile) {
  if (sortedValues.length === 0) return 0;
  const idx = Math.min(
    sortedValues.length - 1,
    Math.max(0, Math.ceil((percentile / 100) * sortedValues.length) - 1),
  );
  return Math.round((sortedValues[idx] ?? 0) * 100) / 100;
}

function buildMinimalChildEnv(overrides) {
  const env = {};
  for (const key of [
    "PATH",
    "Path",
    "SYSTEMROOT",
    "SystemRoot",
    "WINDIR",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
  ]) {
    if (process.env[key] !== undefined) {
      env[key] = process.env[key];
    }
  }
  return { ...env, ...overrides };
}

function startPythonBaseline(pythonBin, port, dbEnv = null) {
  const envOverrides = {
    ORDERS_HOST: "127.0.0.1",
    ORDERS_PORT: String(port),
    ...(dbEnv ?? {}),
  };
  const child = spawn(pythonBin, [PYTHON_SERVER_PATH], {
    shell: false,
    stdio: ["ignore", "pipe", "pipe"],
    env: buildMinimalChildEnv(envOverrides),
  });
  spawnedChildren.add(child);
  const stderrChunks = [];
  child.stderr.on("data", (chunk) => {
    if (stderrChunks.length < 32) {
      stderrChunks.push(chunk);
    }
  });
  child.once("exit", (code) => {
    spawnedChildren.delete(child);
    if (!shuttingDown && code !== 0 && code !== null) {
      logInfo(
        `orders-python exited unexpectedly (code=${code}): ${Buffer.concat(stderrChunks).toString("utf8").trim()}`,
      );
    }
  });
  return child;
}

async function startRustCandidate(faultMode, hangMs = 2_000, dbOptions = null) {
  const port = await getFreeLoopbackPort();
  const containerName = `driftguard-demo-rust-${shortHex()}`;
  const args = [
    "run",
    "-d",
    "--rm",
    "--name",
    containerName,
    ...(dbOptions?.networkName ? ["--network", dbOptions.networkName] : []),
    "-p",
    `127.0.0.1:${port}:8082`,
    "--security-opt=no-new-privileges:true",
    "--cap-drop=ALL",
    "--read-only",
    "--tmpfs",
    "/tmp:rw,noexec,nosuid,size=16m",
    "--memory=256m",
    "--cpus=1",
    "--pids-limit=128",
    "-e",
    "ORDERS_FAULT_MODE",
    "-e",
    "ORDERS_HANG_MS",
    ...(dbOptions
      ? [
          "-e",
          "ORDERS_DB_HOST",
          "-e",
          "ORDERS_DB_PORT",
          "-e",
          "ORDERS_DB_NAME",
          "-e",
          "ORDERS_DB_USER",
          "-e",
          "ORDERS_DB_PASSWORD",
          "-e",
          "ORDERS_DB_RUNTIME_SIDE",
        ]
      : []),
    RUST_IMAGE_TAG,
  ];
  createdContainers.add(containerName);
  try {
    runExecFile("docker", args, {
      env: {
        ...process.env,
        ORDERS_FAULT_MODE: faultMode,
        ORDERS_HANG_MS: String(hangMs),
        ...(dbOptions
          ? {
              ORDERS_DB_HOST: dbOptions.host,
              ORDERS_DB_PORT: String(dbOptions.port),
              ORDERS_DB_NAME: dbOptions.database,
              ORDERS_DB_USER: dbOptions.user,
              ORDERS_DB_PASSWORD: dbOptions.password,
              ORDERS_DB_RUNTIME_SIDE: dbOptions.runtimeSide,
            }
          : {}),
      },
    });
    await waitForHttpHealth(port, "/healthz", 15_000);
    return {
      containerName,
      port,
      url: `http://127.0.0.1:${port}`,
      stop: () => removeContainer(containerName),
    };
  } catch (err) {
    removeContainer(containerName);
    throw err;
  }
}

async function startPostgresContainer(pgSuperPass) {
  const port = await getFreeLoopbackPort();
  const containerName = `driftguard-demo-pg-${shortHex()}`;
  const args = [
    "run",
    "-d",
    "--rm",
    "--name",
    containerName,
    "-p",
    `127.0.0.1:${port}:5432`,
    "--security-opt=no-new-privileges:true",
    "--memory=512m",
    "--cpus=1",
    "--pids-limit=256",
    "-e",
    "POSTGRES_PASSWORD",
    "-e",
    "POSTGRES_DB",
    PG_IMAGE,
  ];
  createdContainers.add(containerName);
  try {
    runExecFile("docker", args, {
      env: {
        ...process.env,
        POSTGRES_PASSWORD: pgSuperPass,
        POSTGRES_DB: PG_DB_NAME,
      },
    });
    const superUrl = registerSecret(
      `postgresql://${PG_SUPER_USER}:${pgSuperPass}@127.0.0.1:${port}/${PG_DB_NAME}`,
    );
    await waitForPostgresReady(superUrl, 30_000);
    return {
      containerName,
      port,
      superUrl,
      stop: () => removeContainer(containerName),
    };
  } catch (err) {
    removeContainer(containerName);
    throw err;
  }
}

async function startAppPostgresContainer(label, pgPass, dbName, networkName = null) {
  const port = await getFreeLoopbackPort();
  const containerName = `driftguard-demo-app-${label}-${shortHex()}`;
  const args = [
    "run",
    "-d",
    "--rm",
    "--name",
    containerName,
    ...(networkName ? ["--network", networkName] : []),
    "-p",
    `127.0.0.1:${port}:5432`,
    "--security-opt=no-new-privileges:true",
    "--memory=256m",
    "--cpus=1",
    "--pids-limit=128",
    "-e",
    "POSTGRES_PASSWORD",
    "-e",
    "POSTGRES_DB",
    PG_IMAGE,
  ];
  createdContainers.add(containerName);
  try {
    runExecFile("docker", args, {
      env: {
        ...process.env,
        POSTGRES_PASSWORD: pgPass,
        POSTGRES_DB: dbName,
      },
    });
    const url = registerSecret(
      `postgresql://${PG_SUPER_USER}:${pgPass}@127.0.0.1:${port}/${dbName}`,
    );
    await waitForPostgresReady(url, 30_000);
    return {
      containerName,
      port,
      url,
      stop: () => removeContainer(containerName),
    };
  } catch (err) {
    removeContainer(containerName);
    throw err;
  }
}

async function setupAppOrdersDatabase(containerName, pgPass, dbName) {
  const triggerHookSql = await readFile(TRIGGER_HOOK_SQL_PATH, "utf8");
  const ordersTableSql = [
    "CREATE TABLE public.orders (",
    "  order_id TEXT PRIMARY KEY,",
    "  sku TEXT NOT NULL,",
    "  quantity INT NOT NULL,",
    "  total_cents INT NOT NULL,",
    "  status TEXT NOT NULL",
    ");",
    "CREATE TRIGGER trg_orders_driftguard_fingerprint",
    "  AFTER INSERT OR UPDATE OR DELETE ON public.orders",
    "  FOR EACH ROW",
    "  EXECUTE FUNCTION driftguard_emit_row_fingerprint('order_id','sku','quantity','total_cents','status');",
  ].join("\n");

  runExecFile(
    "docker",
    [
      "exec",
      "-i",
      "-e",
      "PGPASSWORD",
      containerName,
      "psql",
      "-U",
      PG_SUPER_USER,
      "-d",
      dbName,
      "-v",
      "ON_ERROR_STOP=1",
    ],
    {
      input: `${triggerHookSql}\n${ordersTableSql}\n`,
      env: {
        ...process.env,
        PGPASSWORD: pgPass,
      },
    },
  );
}

async function fetchOrdersRows(connectionString) {
  const client = new pg.Client({ connectionString });
  await client.connect();
  try {
    const res = await client.query(
      "SELECT order_id, sku, quantity, total_cents, status FROM public.orders ORDER BY order_id ASC",
    );
    return res.rows;
  } finally {
    await client.end();
  }
}

async function waitForPersistedMutations(
  connectionString,
  migrationId,
  traceKey,
  minCount,
  timeoutMs = 15_000,
) {
  const deadline = Date.now() + timeoutMs;
  const client = new pg.Client({ connectionString });
  await client.connect();
  try {
    while (Date.now() < deadline) {
      const res = await client.query(
        `SELECT id, trace_id, trace_key, runtime_side, table_name, operation,
                row_fingerprint, event_key, drift_against_baseline
         FROM db_mutation_events
         WHERE migration_id = $1 AND trace_key = $2
         ORDER BY runtime_side ASC`,
        [migrationId, traceKey],
      );
      if (res.rows.length >= minCount) {
        return res.rows;
      }
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  } finally {
    await client.end();
  }
  throw new Error(
    `Timed out waiting for >= ${minCount} persisted db_mutation_events for migration ${migrationId}`,
  );
}

async function bootstrapDatabase(pgContainerName, pgSuperPass, writerPass) {
  assert.match(
    writerPass,
    HEX64_PATTERN,
    "driftguard_writer password must be 64 lowercase hex characters",
  );

  const schemaSql = await readFile(SCHEMA_SQL_PATH, "utf8");
  const schema0002Sql = await readFile(SCHEMA_0002_SQL_PATH, "utf8");
  const schema0003Sql = await readFile(SCHEMA_0003_SQL_PATH, "utf8");
  const schema0004Sql = await readFile(SCHEMA_0004_SQL_PATH, "utf8");
  for (const sql of [schemaSql, schema0002Sql, schema0003Sql, schema0004Sql]) {
    runExecFile(
      "docker",
      [
        "exec",
        "-i",
        "-e",
        "PGPASSWORD",
        pgContainerName,
        "psql",
        "-U",
        PG_SUPER_USER,
        "-d",
        PG_DB_NAME,
        "-v",
        "ON_ERROR_STOP=1",
      ],
      {
        input: sql,
        env: {
          ...process.env,
          PGPASSWORD: pgSuperPass,
        },
      },
    );
  }

  const roleSql = [
    `CREATE ROLE ${WRITER_ROLE} NOINHERIT LOGIN PASSWORD '${writerPass}';`,
    `GRANT USAGE ON SCHEMA public TO ${WRITER_ROLE};`,
    `GRANT SELECT, INSERT, UPDATE ON migrations TO ${WRITER_ROLE};`,
    `GRANT SELECT, INSERT ON cutover_policies TO ${WRITER_ROLE};`,
    `GRANT SELECT, INSERT, UPDATE ON traffic_traces TO ${WRITER_ROLE};`,
    `GRANT SELECT, INSERT, UPDATE ON db_mutation_events TO ${WRITER_ROLE};`,
    `GRANT SELECT, INSERT ON gate_evaluations TO ${WRITER_ROLE};`,
    `REVOKE UPDATE, DELETE, TRUNCATE ON gate_evaluations FROM ${WRITER_ROLE};`,
  ].join("\n");

  runExecFile(
    "docker",
    [
      "exec",
      "-i",
      "-e",
      "PGPASSWORD",
      pgContainerName,
      "psql",
      "-U",
      PG_SUPER_USER,
      "-d",
      PG_DB_NAME,
      "-v",
      "ON_ERROR_STOP=1",
    ],
    {
      input: `${roleSql}\n`,
      env: {
        ...process.env,
        PGPASSWORD: pgSuperPass,
      },
    },
  );
}

async function seedMigrationsAndPolicies(superUrl) {
  const client = new pg.Client({ connectionString: superUrl });
  await client.connect();
  try {
    await client.query("BEGIN");
    for (const meta of Object.values(SCENARIO_MIGRATIONS)) {
      await client.query(
        `INSERT INTO migrations (
           id, name, slug, status, baseline_service, candidate_service,
           shadow_percent, canary_percent, allow_live_writes
         ) VALUES ($1, $2, $3, 'shadow', 'orders-python', 'orders-rust', 100, 0, false)`,
        [meta.id, meta.name, meta.slug],
      );
      await client.query(
        `INSERT INTO cutover_policies (
           migration_id, version, shadow_percent, canary_percent, allow_live_writes,
           min_sample_size, window_seconds, min_parity_rate, hard_parity_floor,
           max_error_rate_delta, max_p99_ratio, max_db_drift_events, created_by
         ) VALUES ($1, 1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'demo-e2e-bootstrap')`,
        [
          meta.id,
          DEFAULT_POLICY.shadowPercent,
          DEFAULT_POLICY.canaryPercent,
          DEFAULT_POLICY.allowLiveWrites,
          DEFAULT_POLICY.minSampleSize,
          DEFAULT_POLICY.windowSeconds,
          DEFAULT_POLICY.minParityRate.toFixed(4),
          DEFAULT_POLICY.hardParityFloor.toFixed(4),
          DEFAULT_POLICY.maxErrorRateDelta.toFixed(4),
          DEFAULT_POLICY.maxP99Ratio.toFixed(2),
          DEFAULT_POLICY.maxDbDriftEvents,
        ],
      );
    }
    await client.query("COMMIT");
  } catch (err) {
    await client.query("ROLLBACK");
    throw err;
  } finally {
    await client.end();
  }
}

async function waitForProxySinkFlush(proxy, expectedCount, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const metrics = proxy.getMetrics();
    const settled = metrics.sink.flushed + metrics.sink.exportErrors + metrics.sink.dropped;
    if (
      metrics.shadow.inFlight === 0 &&
      metrics.shadow.currentDepth === 0 &&
      metrics.sink.currentDepth === 0 &&
      settled >= expectedCount
    ) {
      return metrics;
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  const lastMetrics = proxy.getMetrics();
  const lastSettled =
    lastMetrics.sink.flushed + lastMetrics.sink.exportErrors + lastMetrics.sink.dropped;
  throw new Error(
    `Timed out waiting for proxy sink flush after ${timeoutMs}ms (inFlight=${lastMetrics.shadow.inFlight}, shadowCurrentDepth=${lastMetrics.shadow.currentDepth}, sinkCurrentDepth=${lastMetrics.sink.currentDepth}, settled=${lastSettled}, expectedCount=${expectedCount})`,
  );
}

async function waitForPersistedTraces(
  cpPort,
  migrationId,
  bearerToken,
  minCount,
  timeoutMs = 10_000,
) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const res = await httpRequest({
      port: cpPort,
      path: `/v1/migrations/${migrationId}/traces?limit=100`,
      headers: {
        authorization: `Bearer ${bearerToken}`,
      },
    });
    if (
      res.status === 200 &&
      Array.isArray(res.json?.traces) &&
      res.json.traces.length >= minCount
    ) {
      return res.json.traces;
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(
    `Timed out waiting for >= ${minCount} persisted traces for migration ${migrationId}`,
  );
}

async function evaluateGate(cpPort, migrationId, bearerToken) {
  const body = Buffer.from("{}", "utf8");
  const res = await httpRequest(
    {
      port: cpPort,
      path: `/v1/migrations/${migrationId}/gates/evaluate`,
      method: "POST",
      headers: {
        authorization: `Bearer ${bearerToken}`,
        "content-type": "application/json",
        "content-length": String(body.byteLength),
      },
    },
    body,
  );
  assert.equal(res.status, 201, `Gate evaluation failed with status ${res.status}`);
  return res.json;
}

async function getProxyPolicy(adminPort, adminToken) {
  const res = await httpRequest({
    port: adminPort,
    path: "/policy",
    headers: {
      authorization: `Bearer ${adminToken}`,
    },
  });
  assert.equal(res.status, 200, `Proxy GET /policy failed with status ${res.status}`);
  return res.json;
}

function buildHmacKeyEntries(hmacSecretsByScenario) {
  return Object.entries(SCENARIO_MIGRATIONS).map(([scenarioKey, meta]) => ({
    keyId: `demo-hmac-${scenarioKey}`,
    secret: hmacSecretsByScenario[scenarioKey],
    migrationIds: [meta.id],
    scopes: ["ingest", "read"],
  }));
}

async function startControlPlane({
  writerUrl,
  hmacKeys,
  bearerTokenHash,
  proxyAdminUrl,
  proxyAdminToken,
}) {
  const app = await createControlPlaneApp({
    databaseUrl: writerUrl,
    hmacKeys,
    bearerTokens: [
      {
        tokenId: "demo-operator-token",
        sha256Hex: bearerTokenHash,
        migrationIds: [...ALL_SCENARIO_IDS],
        scopes: ["read", "gate_evaluate", "policy_write", "rollback", "override"],
      },
    ],
    host: "127.0.0.1",
    port: 0,
    rateLimitPreAuthPerMinute: 1000,
    rateLimitAuthPerMinute: 2000,
    ...(proxyAdminUrl !== undefined
      ? {
          proxyAdminUrl,
          proxyAdminToken,
          proxyWebhookTimeoutMs: 2_500,
        }
      : {}),
  });
  const listened = await app.listen();
  return { app, ...listened };
}

async function sendMixedTraffic(proxyPort, prefix, getCount, postCount) {
  let baselineErrors = 0;
  const latenciesMs = [];

  for (let i = 1; i <= getCount; i += 1) {
    const orderId = `ord-${prefix}-${String(i).padStart(2, "0")}`;
    const start = performance.now();
    const res = await httpRequest({ port: proxyPort, path: `/v1/orders/${orderId}` });
    latenciesMs.push(performance.now() - start);
    if (res.status !== 200) {
      baselineErrors += 1;
    }
  }

  for (let i = 1; i <= postCount; i += 1) {
    const payload = Buffer.from(
      JSON.stringify({
        orderId: `ord-${prefix}-p${String(i).padStart(2, "0")}`,
        sku: `SKU-${200 + i}`,
        quantity: (i % 4) + 1,
        unitPriceCents: 1999 + i * 137,
      }),
      "utf8",
    );
    const start = performance.now();
    const res = await httpRequest(
      {
        port: proxyPort,
        path: "/v1/orders",
        method: "POST",
        headers: {
          "content-type": "application/json",
          "content-length": String(payload.byteLength),
          "idempotency-key": `idem-${prefix}-${String(i).padStart(3, "0")}`,
        },
      },
      payload,
    );
    latenciesMs.push(performance.now() - start);
    if (res.status !== 201) {
      baselineErrors += 1;
    }
  }

  const sorted = [...latenciesMs].sort((a, b) => a - b);
  return {
    totalRequests: getCount + postCount,
    baselineErrors,
    minMs: Math.round((sorted[0] ?? 0) * 100) / 100,
    p50Ms: computePercentile(sorted, 50),
    p95Ms: computePercentile(sorted, 95),
    p99Ms: computePercentile(sorted, 99),
    maxMs: Math.round((sorted[sorted.length - 1] ?? 0) * 100) / 100,
  };
}

async function runScenarioWithStack({
  scenarioKey,
  faultMode,
  hangMs = 2_000,
  candidateTimeoutMs = 500,
  pythonPort,
  rustDbOptions = null,
  writerUrl,
  hmacKeys,
  hmacSecret,
  bearerToken,
  bearerTokenHash,
  proxyAdminToken,
  execute,
}) {
  const migration = SCENARIO_MIGRATIONS[scenarioKey];
  const rust = await startRustCandidate(faultMode, hangMs, rustDbOptions);
  let proxy = null;
  let cp = null;

  let primaryError = null;
  let cleanupError = null;
  let result;
  try {
    const proxyAdminPort = await getFreeLoopbackPort();
    cp = await startControlPlane({
      writerUrl,
      hmacKeys,
      bearerTokenHash,
      proxyAdminUrl: `http://127.0.0.1:${proxyAdminPort}`,
      proxyAdminToken,
    });

    proxy = createProxy({
      baselineUrl: `http://127.0.0.1:${pythonPort}`,
      candidateUrl: rust.url,
      listenHost: "127.0.0.1",
      listenPort: 0,
      adminHost: "127.0.0.1",
      adminPort: proxyAdminPort,
      adminToken: proxyAdminToken,
      shadowPercent: 100,
      canaryPercent: 0,
      allowNonIdempotentShadow: true,
      allowLiveWrites: false,
      sideEffectMode: "isolated",
      candidateTimeoutMs,
      maxInFlightShadow: 32,
      sinkBatchSize: 5,
      sinkFlushTimeoutMs: 5_000,
      migrationId: migration.id,
      ingestUrl: cp.url,
      ingestKeyId: `demo-hmac-${scenarioKey}`,
      ingestHmacSecret: hmacSecret,
    });
    const proxyInfo = await proxy.start();

    result = await execute({
      migration,
      proxy,
      proxyInfo,
      cp,
      bearerToken,
      proxyAdminToken,
    });
  } catch (err) {
    primaryError = err;
    throw err;
  } finally {
    const cleanupErrors = [];
    if (proxy !== null) {
      try {
        await proxy.close();
      } catch (err) {
        cleanupErrors.push(`proxy.close: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
    if (cp !== null) {
      try {
        await cp.app.close();
      } catch (err) {
        cleanupErrors.push(`cp.app.close: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
    try {
      rust.stop();
    } catch (err) {
      cleanupErrors.push(`rust.stop: ${err instanceof Error ? err.message : String(err)}`);
    }
    if (cleanupErrors.length > 0) {
      const summary = cleanupErrors.join("; ");
      logInfo(`Cleanup errors in scenario ${scenarioKey}: ${summary}`);
      if (primaryError === null) {
        cleanupError = new Error(`Cleanup failed in scenario ${scenarioKey}: ${summary}`);
      }
    }
  }
  if (cleanupError !== null) {
    throw cleanupError;
  }
  return result;
}

async function runConsoleVerification({ cpUrl, bearerToken }) {
  const consolePort = await getFreeLoopbackPort();
  const consoleOrigin = `http://127.0.0.1:${consolePort}`;
  const child = spawn(
    process.execPath,
    [NEXT_BIN_PATH, "start", "-H", "127.0.0.1", "-p", String(consolePort)],
    {
      cwd: CONSOLE_DIR,
      shell: false,
      stdio: ["ignore", "pipe", "pipe"],
      env: buildMinimalChildEnv({
        NODE_ENV: "production",
        DRIFTGUARD_CONTROL_PLANE_URL: cpUrl,
        DRIFTGUARD_CONTROL_PLANE_TOKEN: bearerToken,
        DRIFTGUARD_CONSOLE_ORIGIN: consoleOrigin,
      }),
    },
  );
  spawnedChildren.add(child);
  const stderrChunks = [];
  child.stderr.on("data", (chunk) => {
    if (stderrChunks.length < 32) {
      stderrChunks.push(chunk);
    }
  });

  try {
    await waitForHttpHealth(consolePort, "/api/health", 25_000);

    const pageRes1 = await httpRequest({ port: consolePort, path: "/" });
    const pageRes2 = await httpRequest({ port: consolePort, path: "/" });
    assert.equal(pageRes1.status, 200, "Console GET / must return 200");
    assert.equal(pageRes2.status, 200, "Console second GET / must return 200");

    const csp1 = String(pageRes1.headers["content-security-policy"] ?? "");
    const csp2 = String(pageRes2.headers["content-security-policy"] ?? "");
    const nonceMatch1 = /'nonce-([^']+)'/.exec(csp1);
    const nonceMatch2 = /'nonce-([^']+)'/.exec(csp2);
    assert.ok(nonceMatch1 && nonceMatch2, "Console CSP must include per-request nonce");
    assert.notEqual(nonceMatch1[1], nonceMatch2[1], "Console CSP nonce must be unique per request");

    const healthRes = await httpRequest({ port: consolePort, path: "/api/health" });
    assert.equal(healthRes.status, 200, "Console /api/health must return 200");
    assert.equal(healthRes.json?.status, "ok", "Console /api/health status must be ok");

    const migrationsRes = await httpRequest({ port: consolePort, path: "/api/migrations" });
    assert.equal(migrationsRes.status, 200, "Console /api/migrations must return 200");
    const listedIds = new Set((migrationsRes.json?.migrations ?? []).map((m) => m.id));
    for (const id of ALL_SCENARIO_IDS) {
      assert.ok(listedIds.has(id), `Console /api/migrations missing scenario migration ${id}`);
    }

    const roundingId = SCENARIO_MIGRATIONS.rounding_drift.id;
    const tracesRes = await httpRequest({
      port: consolePort,
      path: `/api/migrations/${roundingId}/traces?driftDetected=true`,
    });
    assert.equal(tracesRes.status, 200, "Console drift traces endpoint must return 200");
    const driftTraces = tracesRes.json?.traces ?? [];
    assert.ok(driftTraces.length >= 1, "Console must return at least one rounding drift trace");
    assert.ok(
      driftTraces.every((trace) => trace.redaction_applied === true),
      "All returned traces must have redaction_applied = true",
    );

    const dbDriftId = SCENARIO_MIGRATIONS.db_row_mismatch.id;
    const gatesRes = await httpRequest({
      port: consolePort,
      path: `/api/migrations/${dbDriftId}/gates`,
    });
    assert.equal(gatesRes.status, 200, "Console gates endpoint must return 200");
    const evals = gatesRes.json?.evaluations ?? [];
    assert.ok(
      evals.some((ev) => ev.decision === "ROLLBACK"),
      "Console gates endpoint must show ROLLBACK evaluation for db_row_mismatch",
    );

    const healthyId = SCENARIO_MIGRATIONS.healthy_parity.id;
    const csrfBody = Buffer.from(JSON.stringify({ reason: "csrf probe without origin" }), "utf8");
    const csrfRes = await httpRequest(
      {
        port: consolePort,
        path: `/api/migrations/${healthyId}/rollback`,
        method: "POST",
        headers: {
          "content-type": "application/json",
          "content-length": String(csrfBody.byteLength),
        },
      },
      csrfBody,
    );
    assert.equal(csrfRes.status, 403, "Console rollback without CSRF Origin must return 403");

    return {
      homeStatus: pageRes1.status,
      uniqueNonceCsp: true,
      healthStatus: healthRes.status,
      migrationsCount: listedIds.size,
      roundingDriftTraceCount: driftTraces.length,
      dbDriftRollbackVisible: true,
      missingCsrfRollbackStatus: csrfRes.status,
    };
  } catch (err) {
    const stderrText = scrubSecrets(Buffer.concat(stderrChunks).toString("utf8").trim());
    if (stderrText) {
      logInfo(`console stderr tail: ${stderrText}`);
    }
    throw err;
  } finally {
    await stopChild(child);
  }
}

async function main() {
  const startedAtIso = new Date().toISOString();
  const pythonBin = checkPrerequisites();

  const pgSuperPass = generateSecretHex();
  const writerPass = generateSecretHex();
  const bearerToken = generateSecretHex();
  const bearerTokenHash = sha256Hex(bearerToken);
  const proxyAdminToken = generateSecretHex();

  const hmacSecretsByScenario = {};
  for (const key of Object.keys(SCENARIO_MIGRATIONS)) {
    hmacSecretsByScenario[key] = generateSecretHex();
  }
  const hmacKeys = buildHmacKeyEntries(hmacSecretsByScenario);

  logInfo("Building Rust candidate Docker image...");
  runExecFile("docker", ["build", "-t", RUST_IMAGE_TAG, RUST_DOCKER_DIR]);

  logInfo("Starting PostgreSQL 16 container...");
  const pgContainer = await startPostgresContainer(pgSuperPass);
  const writerUrl = registerSecret(
    `postgresql://${WRITER_ROLE}:${writerPass}@127.0.0.1:${pgContainer.port}/${PG_DB_NAME}`,
  );

  logInfo("Applying schema and creating least-privilege driftguard_writer role...");
  await bootstrapDatabase(pgContainer.containerName, pgSuperPass, writerPass);
  await seedMigrationsAndPolicies(pgContainer.superUrl);

  logInfo("Starting Python baseline orders service...");
  const pythonPort = await getFreeLoopbackPort();
  startPythonBaseline(pythonBin, pythonPort);
  await waitForHttpHealth(pythonPort, "/healthz", 15_000);

  const scenarios = {};

  // Scenario 1: healthy_parity (25 requests: 15 GET + 10 isolated POST)
  logInfo("Running scenario 1/5: healthy_parity...");
  scenarios.healthy_parity = await runScenarioWithStack({
    scenarioKey: "healthy_parity",
    faultMode: "healthy",
    pythonPort,
    writerUrl,
    hmacKeys,
    hmacSecret: hmacSecretsByScenario.healthy_parity,
    bearerToken,
    bearerTokenHash,
    proxyAdminToken,
    execute: async ({ migration, proxy, proxyInfo, cp }) => {
      const traffic = await sendMixedTraffic(proxyInfo.proxyPort, "healthy", 15, 10);
      assert.equal(traffic.baselineErrors, 0, "healthy_parity must have 0 baseline errors");

      const metrics = await waitForProxySinkFlush(proxy, traffic.totalRequests);
      assert.ok(
        metrics.shadowIsolatedWrites >= 10,
        "healthy_parity must record isolated shadow writes",
      );

      await waitForPersistedTraces(cp.port, migration.id, bearerToken, traffic.totalRequests);
      const gate = await evaluateGate(cp.port, migration.id, bearerToken);

      assert.equal(gate.evaluation.decision, "PASS", "healthy_parity must PASS gate");
      assert.equal(
        Number(gate.evaluation.parity_rate),
        1,
        "healthy_parity parity_rate must equal 1",
      );
      assert.equal(gate.evaluation.db_drift_count, 0, "healthy_parity db_drift_count must equal 0");
      assert.equal(
        Number(gate.evaluation.error_rate_delta),
        0,
        "healthy_parity error_rate_delta must equal 0",
      );

      return {
        faultMode: "healthy",
        requestsSent: traffic.totalRequests,
        baselineErrors: traffic.baselineErrors,
        shadowIsolatedWrites: metrics.shadowIsolatedWrites,
        sinkFlushed: metrics.sink.flushed,
        sinkDropped: metrics.sink.dropped,
        gateDecision: gate.evaluation.decision,
        parityRate: Number(gate.evaluation.parity_rate),
        errorRateDelta: Number(gate.evaluation.error_rate_delta),
        dbDriftCount: gate.evaluation.db_drift_count,
        migrationStatus: gate.migrationStatus,
        baselineLatencyMs: {
          min: traffic.minMs,
          p50: traffic.p50Ms,
          p95: traffic.p95Ms,
          p99: traffic.p99Ms,
          max: traffic.maxMs,
        },
      };
    },
  });

  // Scenario 2: rounding_drift (20 requests: 12 GET + 8 isolated POST)
  logInfo("Running scenario 2/5: rounding_drift...");
  scenarios.rounding_drift = await runScenarioWithStack({
    scenarioKey: "rounding_drift",
    faultMode: "rounding_drift",
    pythonPort,
    writerUrl,
    hmacKeys,
    hmacSecret: hmacSecretsByScenario.rounding_drift,
    bearerToken,
    bearerTokenHash,
    proxyAdminToken,
    execute: async ({ migration, proxy, proxyInfo, cp }) => {
      const traffic = await sendMixedTraffic(proxyInfo.proxyPort, "rounding", 12, 8);
      assert.equal(traffic.baselineErrors, 0, "rounding_drift must have 0 baseline errors");

      const metrics = await waitForProxySinkFlush(proxy, traffic.totalRequests);
      await waitForPersistedTraces(cp.port, migration.id, bearerToken, traffic.totalRequests);
      const gate = await evaluateGate(cp.port, migration.id, bearerToken);
      const policyAfter = await getProxyPolicy(proxyInfo.adminPort, proxyAdminToken);

      assert.equal(gate.evaluation.decision, "ROLLBACK", "rounding_drift must trigger ROLLBACK");
      assert.equal(
        gate.migrationStatus,
        "rolled_back",
        "rounding_drift migrationStatus must be rolled_back",
      );
      assert.equal(
        gate.webhookStatus,
        "succeeded",
        "rounding_drift webhookStatus must be succeeded",
      );
      assert.equal(policyAfter.shadowPercent, 0, "rounding_drift must set proxy shadowPercent=0");
      assert.equal(policyAfter.canaryPercent, 0, "rounding_drift must set proxy canaryPercent=0");

      return {
        faultMode: "rounding_drift",
        requestsSent: traffic.totalRequests,
        baselineErrors: traffic.baselineErrors,
        sinkFlushed: metrics.sink.flushed,
        sinkDropped: metrics.sink.dropped,
        gateDecision: gate.evaluation.decision,
        parityRate: Number(gate.evaluation.parity_rate),
        errorRateDelta: Number(gate.evaluation.error_rate_delta),
        dbDriftCount: gate.evaluation.db_drift_count,
        migrationStatus: gate.migrationStatus,
        webhookStatus: gate.webhookStatus,
        proxyPolicyAfterRollback: {
          shadowPercent: policyAfter.shadowPercent,
          canaryPercent: policyAfter.canaryPercent,
        },
      };
    },
  });

  // Scenario 3: http_500_spike (20 GET requests)
  logInfo("Running scenario 3/5: http_500_spike...");
  scenarios.http_500_spike = await runScenarioWithStack({
    scenarioKey: "http_500_spike",
    faultMode: "http_500_spike",
    pythonPort,
    writerUrl,
    hmacKeys,
    hmacSecret: hmacSecretsByScenario.http_500_spike,
    bearerToken,
    bearerTokenHash,
    proxyAdminToken,
    execute: async ({ migration, proxy, proxyInfo, cp }) => {
      const traffic = await sendMixedTraffic(proxyInfo.proxyPort, "spike", 20, 0);
      assert.equal(traffic.baselineErrors, 0, "http_500_spike must produce 0 baseline errors");

      const metrics = await waitForProxySinkFlush(proxy, traffic.totalRequests);
      await waitForPersistedTraces(cp.port, migration.id, bearerToken, traffic.totalRequests);
      const gate = await evaluateGate(cp.port, migration.id, bearerToken);
      const policyAfter = await getProxyPolicy(proxyInfo.adminPort, proxyAdminToken);

      assert.equal(gate.evaluation.decision, "ROLLBACK", "http_500_spike must trigger ROLLBACK");
      assert.equal(
        gate.migrationStatus,
        "rolled_back",
        "http_500_spike migrationStatus must be rolled_back",
      );
      assert.equal(
        gate.webhookStatus,
        "succeeded",
        "http_500_spike webhookStatus must be succeeded",
      );
      assert.equal(policyAfter.shadowPercent, 0, "http_500_spike must set proxy shadowPercent=0");
      assert.equal(policyAfter.canaryPercent, 0, "http_500_spike must set proxy canaryPercent=0");

      return {
        faultMode: "http_500_spike",
        requestsSent: traffic.totalRequests,
        baselineErrors: traffic.baselineErrors,
        sinkFlushed: metrics.sink.flushed,
        sinkDropped: metrics.sink.dropped,
        gateDecision: gate.evaluation.decision,
        parityRate: Number(gate.evaluation.parity_rate),
        errorRateDelta: Number(gate.evaluation.error_rate_delta),
        dbDriftCount: gate.evaluation.db_drift_count,
        migrationStatus: gate.migrationStatus,
        webhookStatus: gate.webhookStatus,
        proxyPolicyAfterRollback: {
          shadowPercent: policyAfter.shadowPercent,
          canaryPercent: policyAfter.canaryPercent,
        },
      };
    },
  });

  // Scenario 4: db_row_mismatch (4 GET + 1 POST < min_sample_size=20; Python & Rust write directly to isolated PG DBs)
  logInfo("Running scenario 4/5: db_row_mismatch...");
  const baselineAppPass = registerSecret(generateSecretHex());
  const candidateAppPass = registerSecret(generateSecretHex());
  const baselineAppDbName = "orders_baseline";
  const candidateAppDbName = "orders_candidate";
  let candidateNetwork = null;
  let baselineAppDb = null;
  let candidateAppDb = null;
  let pythonDbChild = null;
  try {
    candidateNetwork = createDockerNetwork("dbdrift");
    baselineAppDb = await startAppPostgresContainer("baseline", baselineAppPass, baselineAppDbName);
    candidateAppDb = await startAppPostgresContainer(
      "candidate",
      candidateAppPass,
      candidateAppDbName,
      candidateNetwork.name,
    );
    await setupAppOrdersDatabase(baselineAppDb.containerName, baselineAppPass, baselineAppDbName);
    await setupAppOrdersDatabase(
      candidateAppDb.containerName,
      candidateAppPass,
      candidateAppDbName,
    );

    const pythonDbPort = await getFreeLoopbackPort();
    pythonDbChild = startPythonBaseline(pythonBin, pythonDbPort, {
      ORDERS_DB_HOST: "127.0.0.1",
      ORDERS_DB_PORT: String(baselineAppDb.port),
      ORDERS_DB_NAME: baselineAppDbName,
      ORDERS_DB_USER: PG_SUPER_USER,
      ORDERS_DB_PASSWORD: baselineAppPass,
      ORDERS_DB_RUNTIME_SIDE: "baseline",
    });
    await waitForHttpHealth(pythonDbPort, "/healthz", 15_000);

    scenarios.db_row_mismatch = await runScenarioWithStack({
      scenarioKey: "db_row_mismatch",
      faultMode: "db_row_mismatch",
      pythonPort: pythonDbPort,
      rustDbOptions: {
        networkName: candidateNetwork.name,
        host: candidateAppDb.containerName,
        port: 5432,
        database: candidateAppDbName,
        user: PG_SUPER_USER,
        password: candidateAppPass,
        runtimeSide: "candidate",
      },
      writerUrl,
      hmacKeys,
      hmacSecret: hmacSecretsByScenario.db_row_mismatch,
      bearerToken,
      bearerTokenHash,
      proxyAdminToken,
      execute: async ({ migration, proxy, proxyInfo, cp }) => {
        const collectorConfig = loadCollectorConfig({
          baselineDatabaseUrl: baselineAppDb.url,
          candidateDatabaseUrl: candidateAppDb.url,
          ingestUrl: `${cp.url}/v1/ingest/correlation`,
          migrationId: migration.id,
          hmacKeyId: "demo-hmac-db_row_mismatch",
          hmacSecret: hmacSecretsByScenario.db_row_mismatch,
          correlatorTtlMs: 500,
          flushIntervalMs: 50,
        });
        const collector = createCollector(collectorConfig);
        try {
          await collector.start();
          const startMetrics = collector.getMetrics();
          assert.equal(
            startMetrics.baselineConnected,
            true,
            "collector must connect to baseline app DB",
          );
          assert.equal(
            startMetrics.candidateConnected,
            true,
            "collector must connect to candidate app DB",
          );

          // 4 GETs + 1 isolated POST = 5 total requests (< min_sample_size=20).
          // Both Python baseline and Rust candidate insert into their own Postgres DBs
          // while handling POST /v1/orders; Rust intentionally writes total_cents + 1.
          const traffic = await sendMixedTraffic(proxyInfo.proxyPort, "dbdrift", 4, 1);
          assert.equal(traffic.baselineErrors, 0, "db_row_mismatch must have 0 baseline errors");

          const metrics = await waitForProxySinkFlush(proxy, traffic.totalRequests);
          const httpTraces = await waitForPersistedTraces(
            cp.port,
            migration.id,
            bearerToken,
            traffic.totalRequests,
          );
          assert.ok(
            httpTraces.every((trace) => trace.parity_status === "match"),
            "db_row_mismatch HTTP traces must show 100% HTTP parity",
          );

          const postTrace = httpTraces.find((trace) => trace.http_method === "POST");
          assert.ok(postTrace, "Expected persisted POST /v1/orders trace in db_row_mismatch");
          const corrTraceKey = postTrace.trace_key;

          const baselineOrderRows = await fetchOrdersRows(baselineAppDb.url);
          const candidateOrderRows = await fetchOrdersRows(candidateAppDb.url);
          assert.equal(
            baselineOrderRows.length,
            1,
            "Expected Python baseline service to insert 1 row into orders_baseline.public.orders",
          );
          assert.equal(
            candidateOrderRows.length,
            1,
            "Expected Rust candidate service to insert 1 row into orders_candidate.public.orders",
          );
          assert.equal(
            candidateOrderRows[0].total_cents,
            baselineOrderRows[0].total_cents + 1,
            "Rust candidate db_row_mismatch must persist total_cents + 1",
          );

          const mutationRows = await waitForPersistedMutations(
            pgContainer.superUrl,
            migration.id,
            corrTraceKey,
            2,
          );
          assert.equal(mutationRows.length, 2, "Expected baseline and candidate mutation rows");

          const baselineRow = mutationRows.find((row) => row.runtime_side === "baseline");
          const candidateRow = mutationRows.find((row) => row.runtime_side === "candidate");
          assert.ok(baselineRow, "Expected persisted baseline mutation row");
          assert.ok(candidateRow, "Expected persisted candidate mutation row");
          assert.equal(baselineRow.table_name, "public.orders");
          assert.equal(candidateRow.table_name, "public.orders");
          assert.equal(baselineRow.operation, "INSERT");
          assert.equal(candidateRow.operation, "INSERT");
          assert.equal(baselineRow.trace_id, postTrace.id);
          assert.equal(candidateRow.trace_id, postTrace.id);
          assert.match(baselineRow.event_key, /^sha256:[0-9a-f]{64}$/);
          assert.match(candidateRow.event_key, /^sha256:[0-9a-f]{64}$/);
          assert.notEqual(
            baselineRow.row_fingerprint,
            candidateRow.row_fingerprint,
            "Divergent candidate row must produce a distinct trigger fingerprint",
          );
          assert.equal(
            baselineRow.drift_against_baseline,
            false,
            "Baseline mutation row must not be flagged as drift",
          );
          assert.equal(
            candidateRow.drift_against_baseline,
            true,
            "Divergent candidate mutation row must be flagged as drift by collector",
          );

          const gate = await evaluateGate(cp.port, migration.id, bearerToken);
          const policyAfter = await getProxyPolicy(proxyInfo.adminPort, proxyAdminToken);

          assert.equal(
            gate.evaluation.decision,
            "ROLLBACK",
            "db_row_mismatch must trigger immediate ROLLBACK",
          );
          assert.equal(
            gate.evaluation.sample_count,
            traffic.totalRequests,
            "db_row_mismatch sample_count must match HTTP requests sent",
          );
          assert.ok(
            gate.evaluation.sample_count < DEFAULT_POLICY.minSampleSize,
            "db_row_mismatch sample_count must remain < min_sample_size",
          );
          assert.equal(
            gate.evaluation.db_drift_count,
            1,
            "db_row_mismatch db_drift_count must equal 1",
          );
          assert.equal(
            Number(gate.evaluation.parity_rate),
            1,
            "db_row_mismatch HTTP parity_rate must equal 1",
          );
          assert.equal(
            gate.migrationStatus,
            "rolled_back",
            "db_row_mismatch migrationStatus must be rolled_back",
          );
          assert.equal(
            gate.webhookStatus,
            "succeeded",
            "db_row_mismatch webhookStatus must be succeeded",
          );
          assert.equal(
            policyAfter.shadowPercent,
            0,
            "db_row_mismatch must set proxy shadowPercent=0",
          );
          assert.equal(
            policyAfter.canaryPercent,
            0,
            "db_row_mismatch must set proxy canaryPercent=0",
          );

          const collectorMetrics = collector.getMetrics();
          assert.equal(
            collectorMetrics.sink.exportErrors,
            0,
            "collector must report zero export errors",
          );

          return {
            faultMode: "db_row_mismatch",
            detectionPath: "service_db_write_pg_trigger_listen_notify_collector",
            requestsSent: traffic.totalRequests,
            httpRequestsSent: traffic.totalRequests,
            correlatedDbMutationEvents: mutationRows.length,
            sinkFlushed: metrics.sink.flushed,
            sinkDropped: metrics.sink.dropped,
            minSampleSizePolicy: DEFAULT_POLICY.minSampleSize,
            evaluatedSampleCount: gate.evaluation.sample_count,
            httpParityRate: Number(gate.evaluation.parity_rate),
            baselineErrors: traffic.baselineErrors,
            fingerprintAlgorithm: "pg-sha256-canonical-json",
            baselineCandidateFingerprintsMatch:
              baselineRow.row_fingerprint === candidateRow.row_fingerprint,
            collectorMetrics: {
              received: collectorMetrics.received,
              droppedQueueFull: collectorMetrics.droppedQueueFull,
              droppedInvalidPayload: collectorMetrics.droppedInvalidPayload,
              runtimeSideSpoofRejected: collectorMetrics.runtimeSideSpoofRejected,
              exportedEvents: collectorMetrics.sink.exportedEvents,
              exportErrors: collectorMetrics.sink.exportErrors,
            },
            dbDriftCount: gate.evaluation.db_drift_count,
            gateDecision: gate.evaluation.decision,
            migrationStatus: gate.migrationStatus,
            webhookStatus: gate.webhookStatus,
            proxyPolicyAfterRollback: {
              shadowPercent: policyAfter.shadowPercent,
              canaryPercent: policyAfter.canaryPercent,
            },
          };
        } finally {
          await collector.stop();
        }
      },
    });
  } finally {
    if (pythonDbChild !== null) {
      await stopChild(pythonDbChild);
    }
    if (candidateAppDb !== null) {
      candidateAppDb.stop();
    }
    if (baselineAppDb !== null) {
      baselineAppDb.stop();
    }
    if (candidateNetwork !== null) {
      candidateNetwork.remove();
    }
  }

  // Scenario 5: candidate_hang (ORDERS_HANG_MS=2000, candidateTimeoutMs=200, 30 requests)
  logInfo("Running scenario 5/5: candidate_hang...");
  scenarios.candidate_hang = await runScenarioWithStack({
    scenarioKey: "candidate_hang",
    faultMode: "candidate_hang",
    hangMs: 2_000,
    candidateTimeoutMs: 200,
    pythonPort,
    writerUrl,
    hmacKeys,
    hmacSecret: hmacSecretsByScenario.candidate_hang,
    bearerToken,
    bearerTokenHash,
    proxyAdminToken,
    execute: async ({ proxy, proxyInfo }) => {
      const totalRequests = 30;
      const concurrency = 5;
      const latenciesMs = [];
      let baselineErrors = 0;
      let nextIndex = 1;

      const worker = async () => {
        while (true) {
          const current = nextIndex;
          nextIndex += 1;
          if (current > totalRequests) {
            return;
          }
          const start = performance.now();
          const res = await httpRequest({
            port: proxyInfo.proxyPort,
            path: `/v1/orders/ord-hang-${String(current).padStart(2, "0")}`,
          });
          latenciesMs.push(performance.now() - start);
          if (res.status !== 200) {
            baselineErrors += 1;
          }
        }
      };

      await Promise.all(Array.from({ length: concurrency }, () => worker()));
      assert.equal(baselineErrors, 0, "candidate_hang must produce 0 baseline errors");

      const sorted = [...latenciesMs].sort((a, b) => a - b);
      const p99Ms = computePercentile(sorted, 99);
      const metrics = await waitForProxySinkFlush(proxy, totalRequests, 10_000);

      assert.ok(
        p99Ms < 200,
        `candidate_hang baseline p99 (${p99Ms}ms) must remain below candidateTimeoutMs (200ms)`,
      );
      assert.ok(
        metrics.shadow.timedOut > 0,
        "candidate_hang must record candidate timeouts in proxy metrics",
      );

      return {
        faultMode: "candidate_hang",
        candidateHangMs: 2_000,
        candidateTimeoutMs: 200,
        requestsSent: totalRequests,
        concurrency,
        baselineErrors,
        baselineLatencyMs: {
          min: Math.round((sorted[0] ?? 0) * 100) / 100,
          p50: computePercentile(sorted, 50),
          p95: computePercentile(sorted, 95),
          p99: p99Ms,
          max: Math.round((sorted[sorted.length - 1] ?? 0) * 100) / 100,
        },
        candidateTimedOut: metrics.shadow.timedOut,
        candidateFailed: metrics.shadow.failed,
        shadowDroppedNewest: metrics.shadow.droppedNewest,
        shadowDroppedConcurrency: metrics.shadow.droppedConcurrency,
        sinkFlushed: metrics.sink.flushed,
        sinkDropped: metrics.sink.dropped,
      };
    },
  });

  // Combined Console + Control Plane + PostgreSQL check
  logInfo("Verifying live @driftguard/console against control plane and PostgreSQL...");
  let consoleCp = null;
  let consoleCheck;
  try {
    consoleCp = await startControlPlane({
      writerUrl,
      hmacKeys,
      bearerTokenHash,
    });
    consoleCheck = await runConsoleVerification({
      cpUrl: consoleCp.url,
      bearerToken,
    });
  } finally {
    if (consoleCp !== null) {
      await consoleCp.app.close();
    }
  }

  // Strictly allowlisted, sanitized benchmark report (zero secrets, URLs, host paths, or IDs).
  const report = {
    schemaVersion: "1.0.0",
    benchmark: "phase-4.2-e2e-migration",
    executedAt: startedAtIso,
    completedAt: new Date().toISOString(),
    environment: {
      nodeVersion: process.version,
      platform: process.platform,
      arch: process.arch,
      postgresImage: PG_IMAGE,
      candidateRuntime: "orders-rust (Docker alpine:3.21, non-root)",
      baselineRuntime: "orders-python (stdlib HTTP server)",
    },
    scenarios,
    consoleVerification: consoleCheck,
    result: "PASS",
  };

  const serialized = JSON.stringify(report, null, 2) + "\n";
  for (const secret of secretValues) {
    if (secret.length > 0 && serialized.includes(secret)) {
      throw new Error("Refusing to write benchmark report: detected ephemeral secret value");
    }
  }

  await mkdir(path.dirname(REPORT_OUTPUT_PATH), { recursive: true });
  await writeFile(REPORT_OUTPUT_PATH, serialized, "utf8");
  logInfo("All 5 scenarios and console verification passed. Report written.");
}

const handleSignal = async (signalName) => {
  if (shuttingDown) return;
  shuttingDown = true;
  logInfo(`Received ${signalName}, cleaning up...`);
  await cleanupAll();
  process.exit(130);
};

process.once("SIGINT", () => {
  void handleSignal("SIGINT");
});
process.once("SIGTERM", () => {
  void handleSignal("SIGTERM");
});

try {
  await main();
} catch (err) {
  process.stderr.write(
    `[demo-e2e] FAILED: ${scrubSecrets(err instanceof Error ? (err.stack ?? err.message) : String(err))}\n`,
  );
  process.exitCode = 1;
} finally {
  shuttingDown = true;
  await cleanupAll();
}
