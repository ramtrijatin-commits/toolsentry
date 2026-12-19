/**
 * TS-45: CLI error messages name the flag as the user typed it, carry no Zod
 * or JS jargon, give one next step, and exit 2.
 */
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { nearestKey, parsePolicyConfig } from "../src/core/policy-config.js";

const cliPath = fileURLToPath(new URL("../src/cli/index.ts", import.meta.url));
const tsxLoader = pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href;
const HARDENED = fileURLToPath(new URL("./fixtures/hardened", import.meta.url));

/** Internals that must never reach a user: Zod/JS jargon, option keys, array indices. */
const JARGON = /NaN|Invalid input|\.\d+:|failOn|maxDepth/;

let dir: string;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "toolsentry-msg-"));
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

function run(args: string[]) {
  return spawnSync(process.execPath, ["--import", tsxLoader, cliPath, ...args], {
    cwd: dir,
    env: { ...process.env, DATA_DIR: join(dir, "data"), NO_COLOR: "1", NODE_NO_WARNINGS: "1" },
    encoding: "utf8",
    input: "",
  });
}

/** The single `toolsentry: …` line a usage error prints. */
function errorLine(stderr: string): string {
  return stderr.split("\n").filter((line) => line.startsWith("toolsentry: ")).join("\n");
}

type Case = [name: string, args: string[], message: string];

const FLAG_CASES: Case[] = [
  [
    "--fail-on typo",
    ["scan", HARDENED, "--fail-on", "hgih"],
    'toolsentry: error: --fail-on must be one of: critical, high, medium, low (got "hgih"). Did you mean "high"?',
  ],
  [
    "--fail-on unknown word",
    ["scan", HARDENED, "--fail-on", "banana"],
    'toolsentry: error: --fail-on must be one of: critical, high, medium, low (got "banana"). For example: --fail-on high',
  ],
  [
    "--fail-on typo in capitals is quoted as typed",
    ["scan", HARDENED, "--fail-on", "HGIH"],
    'toolsentry: error: --fail-on must be one of: critical, high, medium, low (got "HGIH"). Did you mean "high"?',
  ],
  [
    "--fail-on empty",
    ["scan", HARDENED, "--fail-on", ""],
    'toolsentry: error: --fail-on must be one of: critical, high, medium, low (got ""). For example: --fail-on high',
  ],
  ["--max-depth not a number", ["scan", HARDENED, "--max-depth", "abc"], 'toolsentry: error: --max-depth: expected a whole number ≥ 0 (got "abc")'],
  ["--max-depth fraction", ["scan", HARDENED, "--max-depth", "1.5"], 'toolsentry: error: --max-depth: expected a whole number ≥ 0 (got "1.5")'],
  ["--max-depth hex", ["scan", HARDENED, "--max-depth", "0x10"], 'toolsentry: error: --max-depth: expected a whole number ≥ 0 (got "0x10")'],
  ["--max-depth empty", ["scan", HARDENED, "--max-depth", ""], 'toolsentry: error: --max-depth: expected a whole number ≥ 0 (got "")'],
  ["--max-depth negative", ["scan", HARDENED, "--max-depth", "-1"], 'toolsentry: error: --max-depth: expected a whole number ≥ 0 (got "-1")'],
  ["--max-depth too large", ["scan", HARDENED, "--max-depth", "65"], 'toolsentry: error: --max-depth: expected a whole number ≤ 64 (got "65")'],
  ["history --limit word", ["history", "--limit", "zero"], 'toolsentry: error: --limit: expected a whole number ≥ 1 (got "zero")'],
  ["history --limit 0", ["history", "--limit", "0"], 'toolsentry: error: --limit: expected a whole number ≥ 1 (got "0")'],
  ["history -n too large", ["history", "-n", "501"], 'toolsentry: error: --limit: expected a whole number ≤ 500 (got "501")'],
  [
    "--exclude absolute",
    ["scan", HARDENED, "--exclude", "/etc"],
    'toolsentry: error: --exclude "/etc": exclude patterns must be relative to the scan root (no absolute paths or ~)',
  ],
  [
    "second --exclude invalid",
    ["scan", HARDENED, "--exclude", "ok/**", "--exclude", "../x"],
    'toolsentry: error: --exclude "../x": exclude patterns must not contain ".." segments',
  ],
  ["empty --config", ["scan", HARDENED, "--config", ""], "toolsentry: error: --config: must not be empty"],
  [
    "--json with --sarif",
    ["scan", HARDENED, "--json", "--sarif"],
    "toolsentry: error: --json and --sarif can't be used together; pass only one of them",
  ],
  [
    "missing scan path",
    ["scan", "does-not-exist"],
    "toolsentry: error: Path not found: does-not-exist. Run toolsentry inside your project, or pass the path to a config file.",
  ],
];

describe("CLI flag errors", () => {
  it.each(FLAG_CASES.map(([name, args, message]) => ({ name, args, message })))("$name", ({ args, message }) => {
    const res = run(args);
    expect(res.status, res.stderr).toBe(2);
    expect(errorLine(res.stderr)).toBe(message);
    expect(res.stderr).not.toMatch(JARGON);
    expect(res.stdout).not.toMatch(JARGON);
  });

  it("a long bad value is shortened in the message", () => {
    const res = run(["scan", HARDENED, "--max-depth", "x".repeat(10_000)]);
    expect(res.status).toBe(2);
    expect(errorLine(res.stderr).length).toBeLessThan(200);
  });

  it.each(["HIGH", "High", " high "])("--fail-on %j is accepted case-insensitively", (severity) => {
    const res = run(["scan", HARDENED, "--fail-on", severity, "--no-save"]);
    expect(res.status, res.stderr).toBe(0);
  });

  it("--fail-on CRITICAL still fails a scan with critical findings", () => {
    const vulnerable = fileURLToPath(new URL("./fixtures/vulnerable", import.meta.url));
    expect(run(["scan", vulnerable, "--fail-on", "CRITICAL", "--no-save"]).status).toBe(1);
  });

  it("valid whole numbers still work", () => {
    expect(run(["scan", HARDENED, "-r", "--max-depth", "0", "--no-save"]).status).toBe(0);
    expect(run(["history", "--limit", "500"]).status).toBe(0);
  });
});

/** Commander's usage errors: one line, plain words, and where to see the right usage. */
const USAGE_CASES: Case[] = [
  ["unknown option", ["scan", HARDENED, "--bogus"], `toolsentry: error: unknown option '--bogus'. See "toolsentry scan --help".`],
  [
    "mistyped option keeps the suggestion",
    ["scan", HARDENED, "--recursiv"],
    `toolsentry: error: unknown option '--recursiv' (Did you mean --recursive?). See "toolsentry scan --help".`,
  ],
  [
    "missing option value",
    ["scan", HARDENED, "--fail-on"],
    `toolsentry: error: option '--fail-on <severity>' argument missing. See "toolsentry scan --help".`,
  ],
  [
    "too many arguments",
    ["scan", "a", "b"],
    `toolsentry: error: too many arguments for 'scan'. Expected 1 argument but got 2: a, b. See "toolsentry scan --help".`,
  ],
  ["unknown option on start", ["start", "--bogus"], `toolsentry: error: unknown option '--bogus'. See "toolsentry start --help".`],
  ["unknown option on doctor", ["doctor", "--bogus"], `toolsentry: error: unknown option '--bogus'. See "toolsentry doctor --help".`],
  [
    "argument to start",
    ["start", "extra"],
    `toolsentry: error: too many arguments for 'start'. Expected 0 arguments but got 1: extra. See "toolsentry start --help".`,
  ],
  ["unknown command", ["frobnicate"], `toolsentry: error: unknown command 'frobnicate'. See "toolsentry --help".`],
];

describe("usage errors", () => {
  it.each(USAGE_CASES.map(([name, args, message]) => ({ name, args, message })))("$name", ({ args, message }) => {
    const res = run(args);
    expect(res.status, res.stderr).toBe(2);
    expect(res.stderr.trimEnd()).toBe(message);
    expect(res.stderr.trimEnd()).not.toContain("\n");
    expect(res.stdout).toBe("");
  });

  it("valid commands print no usage error", () => {
    for (const args of [["scan", HARDENED, "--no-save"], ["doctor"], ["--version"]]) {
      const res = run(args);
      expect(res.status, `${args.join(" ")}: ${res.stderr}`).toBe(0);
      expect(res.stderr).not.toContain("See \"toolsentry");
    }
  });
});

describe("policy file errors", () => {
  const policy = (name: string, text: string) => {
    const path = join(dir, name);
    writeFileSync(path, text);
    return path;
  };

  it("an unknown key suggests the nearest known key", () => {
    const path = policy("typo.json", '{"failon": "high"}');
    const res = run(["scan", HARDENED, "--config", path, "--no-save"]);
    expect(res.status).toBe(2);
    expect(errorLine(res.stderr)).toBe(`toolsentry: error: ${path}: unknown key "failon" (did you mean "failOn"?)`);
  });

  it("an unknown key in a rule override suggests enabled/severity", () => {
    expect(() => parsePolicyConfig({ rules: { "MCP-07": { enable: false } } }, "p.json")).toThrow(
      'p.json: rules.MCP-07: unknown key "enable" (did you mean "enabled"?)',
    );
  });

  it("a key with nothing close lists the allowed keys", () => {
    expect(() => parsePolicyConfig({ banana: 1 }, "p.json")).toThrow(
      'p.json: unknown key "banana" (allowed: $schema, exclude, failOn, rules, suppressions)',
    );
  });

  it("many unknown keys give a bounded message, quickly", () => {
    const junk = Object.fromEntries(Array.from({ length: 20_000 }, (_, i) => [`k${i}`, i]));
    const start = performance.now();
    let message = "";
    try {
      parsePolicyConfig(junk, "p.json");
    } catch (err) {
      message = (err as Error).message;
    }
    expect(performance.now() - start).toBeLessThan(1000);
    expect(message).toMatch(/and 19995 more unknown keys$/);
    expect(message.length).toBeLessThan(600);
  });

  it("control characters in an unknown key are escaped, not printed raw", () => {
    expect(() => parsePolicyConfig({ "\u001b[31mx": 1 }, "p.json")).toThrow(/unknown key "\\u001b\[31mx"/);
  });

  it("invalid JSON reports line and column without echoing content", () => {
    const path = policy("broken.json", '{\n  "failOn": "high",\n  "exclude": [SECRET-sk-live-123]\n}');
    const res = run(["scan", HARDENED, "--config", path, "--no-save"]);
    expect(res.status).toBe(2);
    expect(errorLine(res.stderr)).toMatch(new RegExp(`^toolsentry: error: ${path.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}:3:15: config file is not valid JSON: `));
    expect(res.stderr).not.toContain("SECRET");
  });

  /** Zod's own wording, which must not reach a policy-file author either. */
  const ZOD_WORDING = /Invalid (input|option)|expected .* received|NaN/;

  it.each([
    [
      "failOn not a severity",
      '{"failOn": "banana"}',
      'failOn: must be one of: critical, high, medium, low (got "banana"). For example: "failOn": "high"',
    ],
    ["failOn typo", '{"failOn": "hihg"}', 'failOn: must be one of: critical, high, medium, low (got "hihg"). Did you mean "high"?'],
    ["failOn not a string", '{"failOn": 3}', 'failOn: must be one of: critical, high, medium, low (got "3"). For example: "failOn": "high"'],
    [
      "rule severity not a severity",
      '{"rules": {"MCP-07": {"severity": "bad"}}}',
      'rules.MCP-07.severity: must be one of: critical, high, medium, low (got "bad"). For example: "severity": "low"',
    ],
    ["rule enabled not a boolean", '{"rules": {"MCP-07": {"enabled": "no"}}}', "rules.MCP-07.enabled: must be true or false"],
    ["exclude not a list", '{"exclude": "tests/**"}', 'exclude: must be a list of glob patterns, for example ["tests/fixtures/**"]'],
    ["rules not an object", '{"rules": ["MCP-07"]}', 'rules: must be an object of rule IDs, for example {"MCP-07": {"enabled": false}}'],
    ["file is not an object", '["high"]', 'must contain a JSON object, for example {"failOn": "high"}'],
  ])("%s: plain message, exit 2", (_name, text, message) => {
    const path = policy(`value-${_name.replace(/\W+/g, "-")}.json`, text);
    const res = run(["scan", HARDENED, "--config", path, "--no-save"]);
    expect(res.status, res.stderr).toBe(2);
    expect(errorLine(res.stderr)).toBe(`toolsentry: error: ${path}: ${message}`);
    expect(res.stderr).not.toMatch(ZOD_WORDING);
  });

  it("severities in the policy file are case-insensitive", () => {
    const vulnerable = fileURLToPath(new URL("./fixtures/vulnerable", import.meta.url));
    const failOn = policy("upper.json", '{"failOn": " HIGH ", "rules": {"MCP-07": {"severity": "Low"}}}');
    expect(run(["scan", HARDENED, "--config", failOn, "--no-save"]).status).toBe(0);
    expect(run(["scan", vulnerable, "--config", failOn, "--no-save"]).status).toBe(1);
    expect(parsePolicyConfig({ failOn: "CRITICAL", rules: { "MCP-07": { severity: "LOW" } } }, "p.json")).toEqual({
      failOn: "critical",
      rules: { "MCP-07": { severity: "low" } },
    });
  });

  it("a missing --config file says what to check", () => {
    const res = run(["scan", HARDENED, "--config", join(dir, "nope.json"), "--no-save"]);
    expect(res.status).toBe(2);
    expect(errorLine(res.stderr)).toBe(
      `toolsentry: error: ${join(dir, "nope.json")}: config file not found or unreadable; check the path (and --config, if you passed it)`,
    );
  });

  it("an empty policy file reports a position too", () => {
    const path = policy("empty.json", "");
    const res = run(["scan", HARDENED, "--config", path, "--no-save"]);
    expect(res.status).toBe(2);
    expect(errorLine(res.stderr)).toContain(`${path}:1:1: config file is not valid JSON: unexpected end of input`);
  });
});

describe("nearestKey", () => {
  const keys = ["$schema", "exclude", "failOn", "rules"];
  it.each([
    ["failon", "failOn"],
    ["fail_on", "failOn"],
    ["fail-on", "failOn"],
    ["FAILON", "failOn"],
    ["exclud", "exclude"],
    ["excludes", "exclude"],
    ["rule", "rules"],
    ["schema", "$schema"],
  ])("%s → %s", (typo, expected) => {
    expect(nearestKey(typo, keys)).toBe(expected);
  });

  it("returns nothing for unrelated or oversized keys, quickly", () => {
    expect(nearestKey("banana", keys)).toBeUndefined();
    const start = performance.now();
    expect(nearestKey("f".repeat(100_000), keys)).toBeUndefined();
    expect(performance.now() - start).toBeLessThan(50);
  });
});
