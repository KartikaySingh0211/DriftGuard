#!/usr/bin/env node
/**
 * DriftGuard deterministic replay CLI (`driftguard-replay`).
 *
 * Strict flags:
 *   --fixtures <path>      Required path to replay fixture JSON file
 *   --format <text|json>   Output format (default: text)
 *   --out <path>           Optional atomic output file path
 *   --help                 Show usage and exit 0
 *
 * Exit codes:
 *   0  All replay fixture cases passed (or --help)
 *   1  One or more replay fixture cases failed
 *   2  Usage, config, policy, schema, I/O, prototype-pollution, or internal error
 */

import {
  CONTROL_CHAR_GLOBAL_PATTERN,
  redactStringValue,
} from "@driftguard/contracts";
import {
  formatReplayReport,
  loadReplayFixtureFile,
  runReplayFixtureSet,
  writeReportSafely,
} from "./replay.js";
import { DiffConfigError, type ReplayReportFormat } from "./types.js";

const USAGE_TEXT = [
  "Usage: driftguard-replay --fixtures <path> [--format <text|json>] [--out <path>]",
  "       driftguard-replay --help",
  "",
  "Options:",
  "  --fixtures <path>      Path to replay fixture JSON file (required)",
  "  --format <text|json>   Report format (default: text)",
  "  --out <path>           Optional output file path (written atomically)",
  "  --help                 Print this help text and exit 0",
  "",
  "Exit codes:",
  "  0  All fixture cases passed",
  "  1  One or more fixture cases failed",
  "  2  Usage, config, policy, schema, I/O, or internal error",
  "",
].join("\n");

interface ParsedCliArgs {
  help: boolean;
  fixturesPath?: string | undefined;
  format: ReplayReportFormat;
  outPath?: string | undefined;
}

function scrubErrorText(message: string): string {
  return redactStringValue(message)
    .value.replace(CONTROL_CHAR_GLOBAL_PATTERN, " ")
    .trim();
}

function writeSafeError(code: string, message: string): void {
  const safeCode = scrubErrorText(code) || "INTERNAL_ERROR";
  const safeMessage = scrubErrorText(message) || "Unexpected error.";
  process.stderr.write(`Error [${safeCode}]: ${safeMessage}\n`);
}

function parseCliArgs(argv: readonly string[]): ParsedCliArgs {
  if (argv.length === 1 && argv[0] === "--help") {
    return { help: true, format: "text" };
  }

  let fixturesPath: string | undefined;
  let format: ReplayReportFormat | undefined;
  let outPath: string | undefined;
  let sawHelp = false;

  const requireFlagValue = (flag: string, index: number): string => {
    const next = argv[index + 1];
    if (next === undefined || next.length === 0 || next.startsWith("-")) {
      throw new DiffConfigError(
        "INVALID_CONFIG",
        `Flag '${flag}' requires a value.`,
      );
    }
    return next;
  };

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === undefined) {
      continue;
    }

    switch (token) {
      case "--help": {
        sawHelp = true;
        break;
      }
      case "--fixtures": {
        if (fixturesPath !== undefined) {
          throw new DiffConfigError(
            "INVALID_CONFIG",
            "Duplicate '--fixtures' flag is not allowed.",
          );
        }
        fixturesPath = requireFlagValue("--fixtures", i);
        i += 1;
        break;
      }
      case "--format": {
        if (format !== undefined) {
          throw new DiffConfigError(
            "INVALID_CONFIG",
            "Duplicate '--format' flag is not allowed.",
          );
        }
        const rawFormat = requireFlagValue("--format", i);
        if (rawFormat !== "text" && rawFormat !== "json") {
          throw new DiffConfigError(
            "INVALID_CONFIG",
            "Flag '--format' must be 'text' or 'json'.",
          );
        }
        format = rawFormat;
        i += 1;
        break;
      }
      case "--out": {
        if (outPath !== undefined) {
          throw new DiffConfigError(
            "INVALID_CONFIG",
            "Duplicate '--out' flag is not allowed.",
          );
        }
        outPath = requireFlagValue("--out", i);
        i += 1;
        break;
      }
      default: {
        if (token.startsWith("-")) {
          throw new DiffConfigError(
            "INVALID_CONFIG",
            "Unknown or unsupported CLI flag.",
          );
        }
        throw new DiffConfigError(
          "INVALID_CONFIG",
          "Unexpected positional argument.",
        );
      }
    }
  }

  if (sawHelp) {
    throw new DiffConfigError(
      "INVALID_CONFIG",
      "Flag '--help' cannot be combined with other flags.",
    );
  }

  if (fixturesPath === undefined) {
    throw new DiffConfigError(
      "INVALID_CONFIG",
      "Missing required '--fixtures <path>' flag.",
    );
  }

  return {
    help: false,
    fixturesPath,
    format: format ?? "text",
    outPath,
  };
}

function main(): number {
  try {
    const args = parseCliArgs(process.argv.slice(2));
    if (args.help) {
      process.stdout.write(USAGE_TEXT);
      return 0;
    }

    const fixturePath = args.fixturesPath;
    if (fixturePath === undefined) {
      writeSafeError("INVALID_CONFIG", "Missing required '--fixtures <path>' flag.");
      return 2;
    }

    const fixtureSet = loadReplayFixtureFile(fixturePath);
    const report = runReplayFixtureSet(fixtureSet);
    const formatted = formatReplayReport(report, args.format);

    if (args.outPath !== undefined) {
      writeReportSafely(args.outPath, formatted, fixturePath);
    } else {
      process.stdout.write(formatted);
    }

    return report.failed > 0 ? 1 : 0;
  } catch (err) {
    if (err instanceof DiffConfigError) {
      writeSafeError(err.code, err.message);
      return 2;
    }
    writeSafeError("INTERNAL_ERROR", "Replay execution failed unexpectedly.");
    return 2;
  }
}

process.exitCode = main();
