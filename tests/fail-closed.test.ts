/**
 * TS-42: a config the user pointed at that can't be read or parsed fails the
 * scan closed (CLI exit 2, API 422) instead of passing as "nothing to assess".
 */
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createApp } from "../src/api/server.js";
import {
  blockingErrors,
  discover,
  discoverFromText,
  locateJsonSyntaxError,
  parseJsonc,
  stripJsonc,
} from "../src/core/discovery.js";
import { Engine, type ScanResult } from "../src/core/engine.js";
import { toSarif } from "../src/core/scorer.js";

const cliPath = fileURLToPath(new URL("../src/cli/index.ts", import.meta.url));
// Absolute, because the CLI runs with a temporary directory as its cwd.
const tsxLoader = pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href;
const VULNERABLE_CONFIG = fileURLToPath(new URL("./fixtures/vulnerable/mcp.json", import.meta.url));

const TRUNCATED = '{\n  "mcpServers": {\n    "x": { "command": "node", \n';
const VALID = JSON.stringify({ mcpServers: { fs: { command: "node", args: ["server.js"] } } });
// Built at runtime so this file never contains a literal token-shaped string.
const SECRET = ["sk", "-live-", "S3CR3TVALUE0123456789"].join("");

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "toolsentry-failclosed-"));
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const write = (rel: string, text: string) => {
  const file = join(dir, rel);
  mkdirSync(join(file, ".."), { recursive: true });
  writeFileSync(file, text);
  return file;
};

// ==========================================================================
// Syntax error location
// ==========================================================================

describe("locateJsonSyntaxError", () => {
  it.each([
    ["{", 1, 2, /end of input/],
    ['{"a" 1}', 1, 6, /expected ':'/],
    ['{"a": 1 "b": 2}', 1, 9, /expected ',' or '}'/],
    ["[1 2]", 1, 4, /expected ',' or '\]'/],
    ["{a: 1}", 1, 2, /property name/],
    ['{"a": tru}', 1, 7, /expected a value/],
    ['{"a": 01}', 1, 8, /expected ',' or '}'/],
    ['{"a": "x\ny"}', 1, 9, /line break inside a string/],
    ['{"a": "\\q"}', 1, 8, /invalid escape/],
    ['{"a": 1} x', 1, 10, /after the end/],
    ['{\n  "a": [\n    1,\n    -\n  ]\n}', 4, 5, /invalid number/],
    ['{"a": "unterminated', 1, 20, /unterminated string/],
  ])("%j → line %i, column %i", (text, line, column, reason) => {
    const err = locateJsonSyntaxError(text);
    expect(err).toMatchObject({ line, column });
    expect(err?.reason).toMatch(reason);
  });

  it("agrees with JSON.parse on valid and mutated input (differential)", () => {
    const seeds = [
      VALID,
      '{"a":[1,2.5e-3,-0,true,false,null,{"b":"\\u00e9\\n"}],"c":{}}',
      '[[],[[]],{"x":[{"y":"z"}]}]',
      '"just a string"',
      "-12.5E+7",
    ];
    // Deterministic LCG, so the test never flakes.
    let state = 42;
    const rand = (n: number) => {
      state = (state * 1103515245 + 12345) % 2 ** 31;
      return state % n;
    };
    const alphabet = '{}[]",:01-.eE tfnaul\\x\n';
    let checked = 0;
    for (const seed of seeds) {
      for (let k = 0; k < 400; k++) {
        const chars = seed.split("");
        const pos = rand(chars.length + 1);
        const op = rand(3);
        if (op === 0) chars.splice(pos, 1);
        else if (op === 1) chars.splice(pos, 0, alphabet[rand(alphabet.length)]!);
        else chars[pos] = alphabet[rand(alphabet.length)]!;
        const text = chars.join("");
        let parses = true;
        try {
          JSON.parse(text);
        } catch {
          parses = false;
        }
        expect(locateJsonSyntaxError(text) === undefined, JSON.stringify(text)).toBe(parses);
        checked++;
      }
    }
    expect(checked).toBe(2000);
  });

  it("handles deep nesting and large input without recursion or slowness", () => {
    expect(locateJsonSyntaxError("[".repeat(200_000))).toMatchObject({ line: 1, reason: expect.stringMatching(/end of input/) });
    const big = `[${'"aaaaaaaaaa",'.repeat(100_000)}]`; // trailing comma → error at the very end
    expect(locateJsonSyntaxError(big)).toMatchObject({ line: 1, column: big.length });
  });
});

describe("stripJsonc", () => {
  it("keeps every character at its original offset", () => {
    const text = '﻿{\n  // comment\n  "a": [1, 2, /* x */], /* multi\nline */ "b": "//not a comment",\n}';
    const stripped = stripJsonc(text);
    expect(stripped).toHaveLength(text.length);
    expect(stripped.split("\n")).toHaveLength(text.split("\n").length);
    expect(JSON.parse(stripped)).toEqual({ a: [1, 2], b: "//not a comment" });
  });

  it("reports errors at the line and column of the original JSONC text", () => {
    const text = '{\n  /* a comment */ // and another\n  "servers": {"a" 1}\n}';
    const inv = discoverFromText(text, "x.json");
    expect(inv.errors[0]).toMatchObject({ kind: "error", line: 3, column: 19, message: "Invalid JSON: expected ':' after the property name" });
  });
});

// ==========================================================================
// Discovery: what is blocking and what is only a warning
// ==========================================================================

describe("discovery error kinds", () => {
  it("must trigger: truncated, empty and whitespace-only known configs are blocking errors", () => {
    write("mcp.json", TRUNCATED);
    write(".cursor/mcp.json", "");
    write("claude_desktop_config.json", "  \n\t");
    const errors = blockingErrors(discover(dir).errors);
    expect(errors.map((e) => e.source.slice(dir.length + 1)).sort()).toEqual([".cursor/mcp.json", "claude_desktop_config.json", "mcp.json"]);
    expect(errors.find((e) => e.source.endsWith("/mcp.json") && !e.source.includes(".cursor"))).toMatchObject({
      line: 4,
      column: 1,
      message: expect.stringMatching(/^Invalid JSON: unexpected end of input/),
    });
    expect(errors.find((e) => e.source.includes(".cursor"))?.message).toMatch(/Empty input.*mcpServers/);
  });

  it("must trigger: an explicit file path and /dev/null are blocking errors", () => {
    expect(blockingErrors(discover(write("anything.json", TRUNCATED)).errors)).toHaveLength(1);
    expect(blockingErrors(discover("/dev/null").errors)[0]?.message).toMatch(/Empty input/);
  });

  it("must trigger: a broken well-known config found by --recursive is blocking", () => {
    write("apps/web/.vscode/mcp.json", TRUNCATED);
    expect(blockingErrors(discover(dir, { recursive: true }).errors)).toHaveLength(1);
  });

  it("never echoes file content (secrets) in the message", () => {
    write("mcp.json", `{"mcpServers": {"x": {"env": {"KEY": "${SECRET}" oops}}}}`);
    const [error] = discover(dir).errors;
    expect(error?.kind).toBe("error");
    expect(JSON.stringify(error)).not.toContain("S3CR3T");
  });

  it("must not trigger: valid JSONC (comments, trailing commas, BOM) still scans", () => {
    write(
      ".vscode/mcp.json",
      '﻿{\n  // VS Code style\n  "servers": {\n    "fs": { "command": "node", "args": ["s.js",], }, /* trailing */\n  },\n}\n',
    );
    const inv = discover(dir);
    expect(inv.errors).toEqual([]);
    expect(inv.servers.map((s) => s.name)).toEqual(["fs"]);
  });

  it("must not trigger: a broken opportunistic *tools*.json found by --recursive only warns", () => {
    write("dumps/github-tools.json", TRUNCATED);
    write("mcp.json", VALID);
    const inv = discover(dir, { recursive: true });
    expect(blockingErrors(inv.errors)).toEqual([]);
    expect(inv.errors).toEqual([expect.objectContaining({ kind: "warning", message: expect.stringMatching(/Invalid JSON/) })]);
    expect(inv.servers.map((s) => s.name)).toEqual(["fs"]);
  });

  it("must not trigger: unrelated broken foo.json is not read at all", () => {
    write("foo.json", TRUNCATED);
    write("mcp.json", VALID);
    expect(discover(dir, { recursive: true }).errors).toEqual([]);
  });

  it("a known config whose top level isn't an object is a warning naming the expected shape", () => {
    write("mcp.json", "[1, 2, 3]");
    const [warning] = discover(dir).errors;
    expect(warning).toMatchObject({ kind: "warning", message: expect.stringMatching(/mcpServers.*servers/) });
  });

  it("parseJsonc still rejects what it rejected before", () => {
    expect(() => parseJsonc("{ not json")).toThrow();
    expect(parseJsonc('{"a": [1,], }')).toEqual({ a: [1] });
  });
});

// ==========================================================================
// SARIF and HTTP API
// ==========================================================================

describe("SARIF carries discovery errors", () => {
  it("marks the run unsuccessful and adds a located notification", () => {
    const sarif = toSarif([], {
      baseDir: dir,
      errors: [{ source: join(dir, "mcp.json"), kind: "error", message: "Invalid JSON: x", line: 4, column: 1 }],
    });
    expect(sarif.runs[0]?.invocations?.[0]).toMatchObject({
      executionSuccessful: false,
      toolExecutionNotifications: [
        {
          level: "error",
          locations: [{ physicalLocation: { artifactLocation: { uri: "mcp.json" }, region: { startLine: 4, startColumn: 1 } } }],
        },
      ],
    });
    expect(toSarif([], { errors: [] }).runs[0]?.invocations?.[0]?.executionSuccessful).toBe(true);
  });
});

describe("POST /v1/scan", () => {
  const post = (app: ReturnType<typeof createApp>, body: unknown) =>
    app.request("/v1/scan", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });

  it("returns 422 for an unparseable config body and for a path with a broken config", async () => {
    const app = createApp({ engine: new Engine(), scanRoot: dir });
    const inline = await post(app, { config: TRUNCATED });
    expect(inline.status).toBe(422);
    expect(((await inline.json()) as { errors: unknown[] }).errors).toHaveLength(1);

    write("mcp.json", TRUNCATED);
    expect((await post(app, { path: "." })).status).toBe(422);
  });

  it("must not trigger: valid JSONC text and plain objects return 200", async () => {
    const app = createApp({ engine: new Engine(), scanRoot: dir });
    const text = await post(app, { config: '{ // c\n "mcpServers": { "s": { "command": "node" } }, }' });
    expect(text.status).toBe(200);
    expect(((await text.json()) as ScanResult).inventory.serverCount).toBe(1);
    expect((await post(app, { config: JSON.parse(VALID) })).status).toBe(200);
  });
});

// ==========================================================================
// CLI exit codes
// ==========================================================================

describe("toolsentry scan fails closed", () => {
  const cli = (args: string[], input?: string) =>
    spawnSync(process.execPath, ["--import", tsxLoader, cliPath, ...args], {
      cwd: dir,
      env: { ...process.env, DATA_DIR: join(dir, ".data"), NO_COLOR: "1" },
      encoding: "utf8",
      ...(input !== undefined ? { input } : {}),
    });

  it("must trigger: a broken mcp.json exits 2 even with --fail-on low, naming file, position and next step", () => {
    write("mcp.json", TRUNCATED);
    const res = cli(["scan", ".", "--fail-on", "low", "--no-save"]);
    expect(res.status).toBe(2);
    expect(res.stderr).toContain("could not read 1 config file");
    expect(res.stderr).toMatch(/mcp\.json:4:1: Invalid JSON: unexpected end of input/);
    expect(res.stderr).toContain("--exclude mcp.json");
    expect(res.stdout).toContain("Could not read 1 config file");
  });

  it("must trigger: empty file, empty stdin and /dev/null exit 2", () => {
    write("empty.json", "");
    expect(cli(["scan", "empty.json", "--no-save"]).status).toBe(2);
    const stdin = cli(["scan", "-", "--no-save"], "");
    expect(stdin.status).toBe(2);
    expect(stdin.stderr).toMatch(/stdin: Empty input[\s\S]*Fix the input/);
    expect(cli(["scan", "/dev/null", "--no-save"]).status).toBe(2);
  });

  it("an error in one config doesn't hide findings in another; exit is still 2", () => {
    write(".cursor/mcp.json", TRUNCATED);
    write("mcp.json", JSON.stringify({ mcpServers: { danger: { command: "npx", args: ["-y", "some-mcp-server"] } } }));
    const res = cli(["scan", ".", "--fail-on", "low"]);
    expect(res.status).toBe(2);
    expect(res.stdout).toMatch(/MCP-07\s+danger/);
    expect(res.stdout).toMatch(/Saved as scan #1/);
  });

  it("--json and --sarif carry the errors and still exit 2", () => {
    write("mcp.json", TRUNCATED);
    const json = cli(["scan", ".", "--json", "--no-save"]);
    expect(json.status).toBe(2);
    expect((JSON.parse(json.stdout) as ScanResult).inventory.errors[0]).toMatchObject({ kind: "error", line: 4 });
    const sarif = cli(["scan", ".", "--sarif", "--no-save"]);
    expect(sarif.status).toBe(2);
    expect((JSON.parse(sarif.stdout) as ReturnType<typeof toSarif>).runs[0]?.invocations?.[0]?.executionSuccessful).toBe(false);
  });

  it("must not trigger: a valid config exits 0, or 1 only for findings at the threshold", () => {
    write("mcp.json", VALID);
    expect(cli(["scan", ".", "--fail-on", "low", "--no-save"]).status).toBe(0);
    expect(cli(["scan", VULNERABLE_CONFIG, "--fail-on", "low", "--no-save"]).status).toBe(1);
  });

  it("must not trigger: a broken opportunistic dump with -r warns and keeps exit 0", () => {
    write("mcp.json", VALID);
    write("dumps/server-tools.json", TRUNCATED);
    const res = cli(["scan", ".", "-r", "--fail-on", "low", "--no-save"]);
    expect(res.status).toBe(0);
    expect(res.stdout).toMatch(/! dumps\/server-tools\.json:4:1: Invalid JSON/);
  });
});
