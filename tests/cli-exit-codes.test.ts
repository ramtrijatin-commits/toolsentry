/**
 * TS-43: exit codes match the documented contract.
 *   0  clean (nothing at or above --fail-on)
 *   1  findings at or above --fail-on — and nothing else
 *   2  usage errors, unreadable input, failed doctor checks
 */
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const cliPath = fileURLToPath(new URL("../src/cli/index.ts", import.meta.url));
const tsxLoader = pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href;
const fixture = (...parts: string[]) => fileURLToPath(new URL(`./fixtures/${parts.join("/")}`, import.meta.url));
const VULNERABLE = fixture("vulnerable"); // critical findings
const HARDENED = fixture("hardened"); // no findings
// Only an unpinned package (MCP-07, medium), to test both sides of a threshold.
const MEDIUM_ONLY = JSON.stringify({ mcpServers: { s: { command: "npx", args: ["-y", "some-mcp-server"] } } });

let dir: string;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "toolsentry-exit-"));
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

const statuses = new Map<string, number | null>();

function run(args: string[], options: { env?: Record<string, string>; input?: string } = {}) {
  return spawnSync(process.execPath, ["--import", tsxLoader, cliPath, ...args], {
    cwd: dir,
    env: { ...process.env, DATA_DIR: join(dir, "data"), NO_COLOR: "1", ...options.env },
    encoding: "utf8",
    input: options.input ?? "",
  });
}

type Case = [name: string, args: string[], expected: 0 | 1 | 2, extra?: { env?: Record<string, string>; input?: string; stderr?: RegExp; stdout?: RegExp }];

const CASES: Case[] = [
  // usage errors → 2
  ["mistyped command", ["scna"], 2, { stderr: /unknown command 'scna'[\s\S]*Did you mean scan\?/ }],
  ["mistyped option", ["scan", HARDENED, "--recursiv"], 2, { stderr: /unknown option '--recursiv'[\s\S]*Did you mean --recursive\?/ }],
  ["missing option argument", ["scan", HARDENED, "--fail-on"], 2, { stderr: /argument missing/ }],
  ["invalid severity", ["scan", HARDENED, "--fail-on", "severe"], 2],
  ["too many arguments", ["scan", HARDENED, HARDENED], 2, { stderr: /too many arguments/ }],
  ["mutually exclusive flags", ["scan", HARDENED, "--json", "--sarif"], 2],
  ["invalid history limit", ["history", "--limit", "zero"], 2],
  ["no command", [], 2, { stderr: /Usage: toolsentry/ }],
  ["path not found", ["scan", "does-not-exist"], 2, { stderr: /Path not found/ }],
  // help and version → 0
  ["--help", ["--help"], 0, { stdout: /Exit codes:[\s\S]*2 {2}usage error/ }],
  ["scan --help", ["scan", "--help"], 0, { stdout: /Exit codes:/ }],
  ["help scan", ["help", "scan"], 0, { stdout: /--fail-on/ }],
  ["--version", ["--version"], 0, { stdout: /^\d+\.\d+\.\d+/ }],
  // doctor
  ["doctor ok", ["doctor"], 0, { stdout: /✔ sqlite/ }],
  ["doctor failure", ["doctor"], 2, { env: { DATA_DIR: "/dev/null/not-a-dir" }, stdout: /✘ sqlite/ }],
  // scan outcomes
  ["clean scan, no --fail-on", ["scan", HARDENED, "--no-save"], 0],
  ["clean scan, --fail-on low", ["scan", HARDENED, "--fail-on", "low", "--no-save"], 0],
  ["findings without --fail-on", ["scan", VULNERABLE, "--no-save"], 0],
  ["findings below threshold", ["scan", "-", "--fail-on", "high", "--no-save"], 0, { input: MEDIUM_ONLY }],
  ["findings at threshold", ["scan", "-", "--fail-on", "medium", "--no-save"], 1, { input: MEDIUM_ONLY }],
  ["findings above threshold", ["scan", VULNERABLE, "--fail-on", "high", "--no-save"], 1],
  ["findings, --sarif, at threshold", ["scan", VULNERABLE, "--sarif", "--fail-on", "critical", "--no-save"], 1],
];

describe("exit codes", () => {
  const rows = CASES.map(([name, args, expected, extra = {}]) => ({ name, args, expected, extra }));
  it.each(rows)("$name → exit $expected", ({ name, args, expected, extra }) => {
    const res = run(args, extra);
    statuses.set(name, res.status);
    expect(res.status, `stdout:\n${res.stdout}\nstderr:\n${res.stderr}`).toBe(expected);
    if (extra.stderr) expect(res.stderr).toMatch(extra.stderr);
    if (extra.stdout) expect(res.stdout).toMatch(extra.stdout);
  });

  it("exit 1 is reserved for findings: no usage error case exits 1", () => {
    const usage = CASES.filter(([, , expected]) => expected === 2);
    expect(usage.length).toBeGreaterThanOrEqual(9);
    for (const [name, args, , extra = {}] of usage) {
      const status = statuses.has(name) ? statuses.get(name) : run(args, extra).status;
      expect(status, name).not.toBe(1);
    }
  });
});
