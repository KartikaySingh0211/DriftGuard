#!/usr/bin/env node
import { existsSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const entry = resolve(dirname(fileURLToPath(import.meta.url)), "../dist/cli.js");
if (!existsSync(entry)) {
  console.error("Error: @driftguard/collector is not built yet. Run `npm run build` first.");
  process.exit(2);
}

await import(pathToFileURL(entry).href);
