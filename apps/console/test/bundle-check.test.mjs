import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const staticDir = path.resolve(here, "../.next/static");

function walkFiles(dir) {
  const out = [];
  for (const entry of readdirSync(dir)) {
    const full = path.join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      out.push(...walkFiles(full));
    } else if (entry.endsWith(".js") || entry.endsWith(".mjs")) {
      out.push(full);
    }
  }
  return out;
}

const FORBIDDEN_MARKERS = [
  "DRIFTGUARD_CONTROL_PLANE_",
  "DRIFTGUARD_CONTROL_PLANE_TOKEN",
  "DRIFTGUARD_CONTROL_PLANE_URL",
  "DRIFTGUARD_CONSOLE_ORIGIN",
  "DRIFTGUARD_CONTROL_PLANE_TIMEOUT_MS",
  "node:http",
  "node:https",
  "node:crypto",
  "performUpstreamRequest",
  "loadConsoleServerConfig",
];

describe("Client bundle secret isolation", () => {
  it("contains zero server-only env var names or upstream transport code in client chunks", (t) => {
    if (!existsSync(staticDir)) {
      t.skip(".next/static does not exist yet; run next build first");
      return;
    }
    const files = walkFiles(staticDir);
    assert.ok(files.length > 0, "Expected at least one built client JS chunk");

    for (const file of files) {
      const content = readFileSync(file, "utf8");
      for (const marker of FORBIDDEN_MARKERS) {
        assert.equal(
          content.includes(marker),
          false,
          `Forbidden server marker "${marker}" found in client chunk: ${file}`,
        );
      }
    }
  });
});
