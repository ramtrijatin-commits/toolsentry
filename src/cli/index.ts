#!/usr/bin/env node
/**
 * toolsentry CLI
 *
 *   toolsentry scan [path]   scan MCP / agent configs (`-r` for subdirectories, `-` for stdin)
 *   toolsentry history       list recent scans
 *   toolsentry start         boot the HTTP API server
 *   toolsentry doctor        verify config, SQLite write access, and the engine
 *
 * Exit codes: 0 ok · 1 findings at/above --fail-on · 2 usage or runtime error
 * (including unknown commands/options, unreadable configs and doctor failures)
 */
import { existsSync, readFileSync, statSync } from "node:fs";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { serve } from "@hono/node-server";
import { Command } from "commander";
import { config as loadDotenv } from "dotenv";
import { z } from "zod";
import { createApp } from "../api/server.js";
import { ConfigError, DEFAULT_HOST, DEFAULT_PORT, getConfig, loadConfig } from "../config.js";
import { blockingErrors, DEFAULT_MAX_DEPTH, discoverFromText, excludePatternSchema, MAX_EXCLUDE_PATTERNS } from "../core/discovery.js";
import { Engine, type ScanResult } from "../core/engine.js";
import {
  CONFIG_FILENAME,
  loadPolicyConfig,
  policyWarnings,
  quoteInput,
  resolvePolicy,
  severityInputSchema,
  suppressionWarnings,
  type LoadedPolicyConfig,
} from "../core/policy-config.js";
import { exceedsThreshold, toSarif } from "../core/scorer.js";
import { createDatabase, type Database } from "../db/index.js";
import { VERSION } from "../version.js";
import { examplesHelp } from "./examples.js";
import { MAX_MARKDOWN_CHARS, renderMarkdown } from "./markdown.js";
import { renderHistory, renderScan } from "./report.js";
import { listenErrorMessage, listensLocallyOnly, resolveListenAddress, serverUrl, START_SETTINGS_HELP } from "./start.js";

const EXIT_ERROR = 2;

/** CLI flag names, as the user types them, for the option keys Commander produces. */
const FLAG_NAMES: Readonly<Record<string, string>> = {
  failOn: "--fail-on",
  format: "--format",
  maxDepth: "--max-depth",
  exclude: "--exclude",
  config: "--config",
  limit: "--limit",
};

const quoteValue = quoteInput;

/** `--fail-on`: one of the severities, case-insensitively (`HIGH` → `high`), with a suggested fix. */
const failOnFlagSchema = severityInputSchema("--fail-on high");

/** `--format`: Markdown only; JSON and SARIF have flags of their own. */
const formatFlagSchema = z
  .string()
  .refine((raw) => raw.trim().toLowerCase() === "markdown", {
    error: (issue) => `must be markdown (got ${quoteValue(issue.input)}). For other formats use --json or --sarif`,
  });

/**
 * A whole-number flag in [min, max]. Digits only: no `NaN`, no `1.5`, and no
 * surprises from `Number()` such as "" → 0, "0x10" → 16 or "1e1" → 10.
 */
function wholeNumberFlag(min: number, max: number) {
  return z
    .string()
    .refine((raw) => /^\d{1,6}$/.test(raw.trim()) && Number(raw) >= min, {
      error: (issue) => `expected a whole number ≥ ${min} (got ${quoteValue(issue.input)})`,
    })
    .transform((raw) => Number(raw))
    .refine((n) => n <= max, { error: (issue) => `expected a whole number ≤ ${max} (got ${quoteValue(issue.input)})` });
}

const scanOptionsSchema = z
  .object({
    json: z.boolean().optional(),
    sarif: z.boolean().optional(),
    format: formatFlagSchema.optional(),
    failOn: failOnFlagSchema.optional(),
    save: z.boolean().default(true),
    recursive: z.boolean().optional(),
    maxDepth: wholeNumberFlag(0, 64).optional(),
    exclude: z.array(excludePatternSchema).max(MAX_EXCLUDE_PATTERNS, `at most ${MAX_EXCLUDE_PATTERNS} patterns`).optional(),
    config: z.string().min(1, "must not be empty").optional(),
  })
  .refine((o) => !(o.json && o.sarif), { message: "--json and --sarif can't be used together; pass only one of them" })
  .refine((o) => !(o.format && (o.json || o.sarif)), { message: "--format can't be used together with --json or --sarif; pass only one of them" });

const historyOptionsSchema = z.object({
  limit: wholeNumberFlag(1, 500).default(20),
  json: z.boolean().optional(),
});

function isDirectory(path: string): boolean {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}

/** Quotes a path for copy-paste into a POSIX shell when it needs it. */
function shellQuote(path: string): string {
  return /^[\w@%+=:,./~-]+$/.test(path) ? path : `'${path.replace(/'/g, `'\\''`)}'`;
}

/** stderr text for configs that could not be read: what, where, and what to do next. */
function unreadableMessage(errors: ReturnType<typeof blockingErrors>, path: string): string {
  const lines = [`toolsentry: error: could not read ${errors.length === 1 ? "1 config file" : `${errors.length} config files`}, so the scan is incomplete:`];
  for (const e of errors) {
    const where = e.source === "stdin" ? "stdin" : relativeToCwd(e.source);
    lines.push(`  ${where}${e.line !== undefined ? `:${e.line}:${e.column ?? 1}` : ""}: ${e.message}`);
  }
  if (path !== "-" && isDirectory(path)) {
    const root = resolve(path);
    const patterns = errors
      .map((e) => relative(root, e.source))
      .filter((rel) => rel !== "" && !rel.startsWith("..") && !isAbsolute(rel))
      .map((rel) => `--exclude ${shellQuote(rel.split(sep).join("/"))}`);
    lines.push(
      patterns.length > 0
        ? `Fix the file${errors.length === 1 ? "" : "s"}, or skip ${errors.length === 1 ? "it" : "them"} with ${patterns.join(" ")}`
        : "Fix the files and run the scan again.",
    );
  } else {
    lines.push(path === "-" ? "Fix the input and run the scan again." : "Fix the file and run the scan again.");
  }
  return lines.join("\n");
}

function relativeToCwd(file: string): string {
  const rel = relative(process.cwd(), file);
  return rel === "" || rel.startsWith("..") || isAbsolute(rel) ? file : rel;
}

function fail(message: string): never {
  console.error(`toolsentry: ${message}`);
  process.exit(EXIT_ERROR);
}

/**
 * One option error in the user's terms: the flag as typed (`--fail-on`, not
 * `failOn`), and for a repeatable flag the offending value instead of an index.
 */
function describeOptionIssue(issue: z.core.$ZodIssue, raw: unknown): string {
  const [key, index] = issue.path;
  if (typeof key !== "string") return issue.message;
  const flag = FLAG_NAMES[key] ?? `--${key.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`;
  if (key === "failOn" || key === "format") return `${flag} ${issue.message}`;
  if (typeof index === "number") {
    const values = (raw as Record<string, unknown> | null)?.[key];
    const value = Array.isArray(values) ? values[index] : undefined;
    return `${flag} ${quoteValue(value)}: ${issue.message}`;
  }
  return `${flag}: ${issue.message}`;
}

function parseOptions<T>(schema: z.ZodType<T>, raw: unknown): T {
  const parsed = schema.safeParse(raw);
  if (!parsed.success) {
    fail(`error: ${parsed.error.issues.map((issue) => describeOptionIssue(issue, raw)).join("; ")}`);
  }
  return parsed.data;
}

/** Opens the history DB; a failure (e.g. read-only FS in CI) only disables history. */
function tryOpenDatabase(quiet: boolean): Database | undefined {
  try {
    return createDatabase();
  } catch (err) {
    if (!quiet) console.error(`toolsentry: scan history disabled (${(err as Error).message})`);
    return undefined;
  }
}

const EXIT_CODES_HELP = `
Exit codes:
  0  no findings at or above --fail-on (or no --fail-on given)
  1  findings at or above --fail-on
  2  usage error, unreadable config or policy file, or a failed \`doctor\` check`;

const program = new Command();

program
  .name("toolsentry")
  .description("Open-source security scanner for MCP servers and AI agent configs")
  .version(VERSION)
  // Commander exits 1 on usage errors, which in CI is indistinguishable from
  // "findings found". Keep its messages (including "Did you mean …?") but map
  // every non-zero exit to 2; --help and --version stay 0. Set before the
  // subcommands are added, so they inherit it.
  .exitOverride((err) => process.exit(err.exitCode === 0 ? 0 : EXIT_ERROR))
  .showSuggestionAfterError(true)
  .addHelpText("after", examplesHelp())
  .addHelpText("after", EXIT_CODES_HELP)
  .hook("preAction", (_program, command) => {
    // `.env` is for running the server, so only `start` reads it (from the
    // working directory). `scan`, `history` and `doctor` never do: a scanned
    // project must not configure the scanner, e.g. point DATA_DIR back into
    // itself. Variables already set in the environment win over `.env`.
    if (command.name() === "start") loadDotenv({ quiet: true });
    // Validate the environment before the command runs, so an invalid value
    // is a one-line usage error (exit 2), never a stack trace or a misleading
    // exit 1. `doctor` reports it as a failed check instead.
    if (command.name() === "doctor") return;
    try {
      getConfig();
    } catch (err) {
      if (err instanceof ConfigError) fail(`error: ${err.message}`);
      throw err;
    }
  });

program
  .command("scan")
  .description("scan MCP configs in a directory or file (use `-` to read config / tools/list JSON from stdin)")
  .argument("[path]", "directory, config file, tool-definition JSON, or `-` for stdin", ".")
  .option("--json", "print the full result as JSON")
  .option("--sarif", "print a SARIF 2.1.0 log (for GitHub Code Scanning)")
  .option("--format <format>", `markdown: print a summary to post as a pull request comment (at most ${MAX_MARKDOWN_CHARS} characters)`)
  .option("--fail-on <severity>", "exit 1 if any finding is at or above: critical | high | medium | low (any case)")
  .option("-r, --recursive", "also search subdirectories (skips node_modules, .git, dist, …)")
  .option("--max-depth <n>", `maximum subdirectory depth with --recursive (default ${DEFAULT_MAX_DEPTH})`)
  .option(
    "--exclude <glob>",
    "skip paths matching a glob relative to the scanned directory, e.g. 'tests/fixtures/**' (repeatable)",
    (value: string, previous: string[] = []) => [...previous, value],
  )
  .option("--config <path>", `policy file to use instead of ${CONFIG_FILENAME} in the scanned directory`)
  .option("--no-save", "don't record this scan in local history")
  .addHelpText("after", examplesHelp())
  .addHelpText("after", EXIT_CODES_HELP)
  .action(async (path: string, rawOptions: unknown) => {
    const options = parseOptions(scanOptionsSchema, rawOptions);
    const machineOutput = Boolean(options.json || options.sarif);

    // CLI flags > toolsentry.config.json > defaults. A broken policy file is
    // a usage error (exit 2), never silently ignored.
    let loaded: LoadedPolicyConfig | undefined;
    try {
      loaded = loadPolicyConfig(path === "-" ? undefined : path, options.config);
    } catch (err) {
      fail(`error: ${(err as Error).message}`);
    }
    const policy = resolvePolicy(loaded?.config, { exclude: options.exclude, failOn: options.failOn });
    if (!machineOutput) {
      const warnings = [...policyWarnings(policy.rules), ...suppressionWarnings(policy.suppressions)];
      for (const warning of warnings) console.error(`toolsentry: warning: ${warning}`);
    }

    if (path !== "-" && !existsSync(path)) {
      fail(`error: Path not found: ${path}. Run toolsentry inside your project, or pass the path to a config file.`);
    }

    const scanPolicy = {
      rules: policy.rules,
      suppressions: policy.suppressions,
      ...(loaded ? { policySource: loaded.path } : {}),
    };
    const database = options.save ? tryOpenDatabase(machineOutput) : undefined;
    const engine = new Engine(database);

    let result: ScanResult;
    try {
      result =
        path === "-"
          ? await engine.evaluate(discoverFromText(readFileSync(0, "utf8"), "stdin"), scanPolicy)
          : await engine.scan(
              {
                path,
                ...(options.recursive ? { recursive: true } : {}),
                ...(options.maxDepth !== undefined ? { maxDepth: options.maxDepth } : {}),
                ...(policy.exclude !== undefined ? { exclude: [...policy.exclude] } : {}),
              },
              scanPolicy,
            );
    } catch (err) {
      fail((err as Error).message);
    } finally {
      database?.close();
    }

    if (options.sarif) {
      console.log(JSON.stringify(toSarif(result.findings, { version: VERSION, errors: result.inventory.errors }), null, 2));
    } else if (options.json) {
      console.log(JSON.stringify(result, null, 2));
    } else if (options.format) {
      console.log(renderMarkdown(result));
    } else {
      if (loaded) console.log(`\nPolicy: ${loaded.path}`);
      console.log(renderScan(result));
      if (result.id !== undefined && database?.created) {
        console.log(`Scan history is kept in ${database.path} (set DATA_DIR to move it, or pass --no-save).\n`);
      }
      if (result.inventory.sources.length === 0 && !options.recursive && path !== "-" && isDirectory(path)) {
        console.log(`Tip: subdirectories aren't searched by default. Try: toolsentry scan ${shellQuote(path)} --recursive\n`);
      }
    }

    if (policy.failOn && exceedsThreshold(result.findings, policy.failOn)) {
      if (!machineOutput) console.error(`toolsentry: failing — findings at or above "${policy.failOn}"`);
      process.exitCode = 1;
    }

    // Fail closed: a config we were pointed at but could not read means the
    // scan is incomplete, so it must never pass CI. Takes precedence over exit 1.
    const unreadable = blockingErrors(result.inventory.errors);
    if (unreadable.length > 0) {
      console.error(unreadableMessage(unreadable, path));
      process.exitCode = EXIT_ERROR;
    }
  });

program
  .command("history")
  .description("list recent scans recorded in local SQLite history")
  .option("-n, --limit <n>", "number of scans to show", "20")
  .option("--json", "print as JSON")
  .action(async (rawOptions: unknown) => {
    const options = parseOptions(historyOptionsSchema, rawOptions);
    const database = createDatabase();
    try {
      const scans = await new Engine(database).listScans(options.limit);
      console.log(options.json ? JSON.stringify(scans, null, 2) : renderHistory(scans));
    } finally {
      database.close();
    }
  });

program
  .command("start")
  .description("start the HTTP API server")
  .option("--port <n>", `port to listen on (default: PORT, else ${DEFAULT_PORT})`)
  .option("--host <address>", `address to listen on (default: HOST, else ${DEFAULT_HOST})`)
  .addHelpText("after", START_SETTINGS_HELP)
  .action((rawOptions: { port?: string; host?: string }) => {
    const address = resolveListenAddress(rawOptions, getConfig());
    if ("error" in address) fail(`error: ${address.error}`);
    const { host, port } = address;

    const database = createDatabase();
    const engine = new Engine(database);
    const app = createApp({ engine, database });

    const server = serve({ fetch: app.fetch, port, hostname: host }, (info) => {
      console.log(`toolsentry API listening on ${serverUrl(host, info.port)} (db: ${database.path})`);
      if (!listensLocallyOnly(host)) {
        console.error(`toolsentry: warning: listening on ${host}, so other machines can reach the API, which has no authentication.`);
      }
    });
    server.on("error", (err: NodeJS.ErrnoException) => {
      database.close();
      fail(`error: ${listenErrorMessage(err, host, port)}`);
    });

    const shutdown = () => {
      console.log("shutting down...");
      server.close(() => {
        database.close();
        process.exit(0);
      });
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
  });

program
  .command("doctor")
  .description("verify config, SQLite write access, and the core engine")
  .action(async () => {
    const checks: Array<{ name: string; ok: boolean; detail?: string }> = [];

    try {
      loadConfig();
      checks.push({ name: "config", ok: true });
    } catch (err) {
      checks.push({ name: "config", ok: false, detail: (err as Error).message });
    }

    let database: Database | undefined;
    try {
      database = createDatabase();
      database.db.run("SELECT 1");
      checks.push({ name: "sqlite", ok: true, detail: `scan history: ${database.path}` });
    } catch (err) {
      checks.push({ name: "sqlite", ok: false, detail: (err as Error).message });
    }

    try {
      const engine = new Engine(database);
      const health = engine.healthCheck();
      // Exercise the full rule pipeline on a tiny in-memory config.
      await engine.scan({ config: { mcpServers: { probe: { command: "node", args: ["server.js"] } } } }, { persist: false });
      checks.push({ name: "engine", ok: health.healthy });
    } catch (err) {
      checks.push({ name: "engine", ok: false, detail: (err as Error).message });
    } finally {
      database?.close();
    }

    for (const check of checks) {
      const icon = check.ok ? "✔" : "✘";
      const detail = check.detail ? ` (${check.detail})` : "";
      console.log(`${icon} ${check.name}${detail}`);
    }
    if (!checks.every((check) => check.ok)) process.exitCode = EXIT_ERROR;
  });

// Commander's own usage errors (unknown command or option, missing or extra
// arguments) get the same next step as ours: where to see the right usage.
for (const command of [program, ...program.commands]) {
  const help = command === program ? "toolsentry --help" : `toolsentry ${command.name()} --help`;
  command.configureOutput({
    outputError: (message, write) =>
      write(`toolsentry: ${message.trim().replace(/\s*\n\s*/g, " ").replace(/\.$/, "")}. See "${help}".\n`),
  });
}

program.parseAsync(process.argv).catch((err: unknown) => {
  if (err instanceof ConfigError) console.error(`toolsentry: error: ${err.message}`);
  else console.error(err);
  process.exitCode = EXIT_ERROR;
});
