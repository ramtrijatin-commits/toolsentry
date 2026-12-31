/**
 * TS-47: the vulnerable, hardened and poisoned samples ship in the npm
 * package (`examples/`), stay identical to the test fixtures, and `--help`
 * points at them so npm users can see the rules fire without cloning.
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, relative, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { EXAMPLES_DIR, examplesHelp, shellQuote } from "../src/cli/examples.js";
import { Engine } from "../src/core/engine.js";

const root = fileURLToPath(new URL("..", import.meta.url));
const fixture = (...parts: string[]) => join(root, "tests", "fixtures", ...parts);
const example = (...parts: string[]) => join(root, "examples", ...parts);
const cliPath = join(root, "src", "cli", "index.ts");
const tsxLoader = pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href;

/** Each shipped example and the fixture it must equal byte for byte. */
const PAIRS = [
  ["vulnerable/mcp.json", fixture("vulnerable", "mcp.json")],
  ["hardened/mcp.json", fixture("hardened", "mcp.json")],
  ["poisoned-tools-list.json", fixture("tools", "poisoned-tools-list.json")],
] as const;

/** Every file under a directory, as forward-slash paths relative to it. */
function listFiles(dir: string): string[] {
  return readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => relative(dir, join(entry.parentPath, entry.name)).split(sep).join("/"))
    .sort();
}

let dataDir: string;
beforeAll(() => {
  dataDir = mkdtempSync(join(tmpdir(), "toolsentry-examples-"));
});
afterAll(() => rmSync(dataDir, { recursive: true, force: true }));

function cli(args: string[]) {
  return spawnSync(process.execPath, ["--import", tsxLoader, cliPath, ...args], {
    cwd: dataDir,
    env: { ...process.env, DATA_DIR: join(dataDir, "data"), NO_COLOR: "1", NODE_NO_WARNINGS: "1" },
    encoding: "utf8",
    input: "",
  });
}

describe("shipped examples", () => {
  it.each(PAIRS)("examples/%s equals its test fixture byte for byte", (name, source) => {
    expect(readFileSync(example(name)).equals(readFileSync(source))).toBe(true);
  });

  it("contains exactly the three samples, nothing else to publish by accident", () => {
    expect(listFiles(example())).toEqual(PAIRS.map(([name]) => name).sort());
  });

  it("resolves EXAMPLES_DIR to the package's examples/ directory", () => {
    expect(EXAMPLES_DIR).toBe(example());
  });

  it("the vulnerable example fires every rule except MCP-09, MCP-10 and MCP-15", async () => {
    const result = await new Engine().scan(example("vulnerable"), { persist: false });
    expect([...new Set(result.findings.map((f) => f.ruleId))].sort()).toEqual(
      ["MCP-01", "MCP-02", "MCP-03", "MCP-04", "MCP-05", "MCP-06", "MCP-07", "MCP-08", "MCP-13", "MCP-14"],
    );
    expect(result).toMatchObject({ score: 0, grade: "F" });
  });

  it("the hardened example scores 100", async () => {
    const result = await new Engine().scan(example("hardened"), { persist: false });
    expect(result.findings).toEqual([]);
    expect(result).toMatchObject({ score: 100, grade: "A" });
  });

  it("the poisoned tools/list example is caught as tool poisoning", async () => {
    const result = await new Engine().scan(example("poisoned-tools-list.json"), { persist: false });
    expect(result.findings.map((f) => [f.ruleId, f.toolName])).toEqual([["MCP-01", "send_email"]]);
  });

  it("is in the npm package", () => {
    const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as { files: string[] };
    expect(pkg.files).toContain("examples");

    // `npm_execpath` is npm's own CLI when the suite runs under `npm test`.
    const npmCli = process.env.npm_execpath;
    const pack = npmCli && npmCli.endsWith(".js")
      ? spawnSync(process.execPath, [npmCli, "pack", "--dry-run", "--json", "--ignore-scripts"], { cwd: root, encoding: "utf8" })
      : spawnSync("npm", ["pack", "--dry-run", "--json", "--ignore-scripts"], { cwd: root, encoding: "utf8" });
    expect(pack.status, pack.stderr).toBe(0);
    const [manifest] = JSON.parse(pack.stdout) as [{ files: { path: string }[] }];
    const shipped = manifest.files.map((f) => f.path).filter((p) => p.startsWith("examples/")).sort();
    expect(shipped).toEqual(PAIRS.map(([name]) => `examples/${name}`).sort());
  }, 60_000);
});

describe("--help examples", () => {
  it.each([[[] as string[]], [["scan"]]])("toolsentry %j --help lists the shipped samples by absolute path", (command) => {
    const res = cli([...command, "--help"]);
    expect(res.status).toBe(0);
    expect(res.stdout).toContain("Examples:");
    for (const name of ["vulnerable", "hardened", "poisoned-tools-list.json"]) {
      expect(res.stdout).toContain(`toolsentry scan ${shellQuote(example(name))}`);
    }
    // Examples come before the exit-code table.
    expect(res.stdout.indexOf("Examples:")).toBeLessThan(res.stdout.indexOf("Exit codes:"));
  });

  it("every path in the help exists and the commands it shows work", () => {
    const help = examplesHelp();
    for (const name of ["vulnerable", "hardened", "poisoned-tools-list.json"]) {
      const path = join(EXAMPLES_DIR, name);
      expect(help).toContain(shellQuote(path));
      expect(existsSync(path), path).toBe(true);
    }

    expect(cli(["scan", example("vulnerable"), "--fail-on", "critical", "--no-save"]).status).toBe(1);
    expect(cli(["scan", example("hardened"), "--fail-on", "low", "--no-save"]).status).toBe(0);
  });

  it("quotes install paths that contain spaces or shell characters", () => {
    expect(shellQuote("/usr/lib/node_modules/toolsentry/examples/vulnerable")).toBe(
      "/usr/lib/node_modules/toolsentry/examples/vulnerable",
    );
    expect(shellQuote("/Users/a b/examples")).toBe('"/Users/a b/examples"');
    expect(shellQuote('/x/$HOME/"q"`c`')).toBe('"/x/\\$HOME/\\"q\\"\\`c\\`"');
    expect(examplesHelp("/opt/my tools/examples")).toContain('toolsentry scan "/opt/my tools/examples/hardened"');
  });

  it("quotes a 100 KB adversarial path in linear time", () => {
    const evil = `/${"a/".repeat(50_000)} $`;
    const start = performance.now();
    const quoted = shellQuote(evil);
    expect(performance.now() - start).toBeLessThan(50);
    expect(quoted.startsWith('"') && quoted.endsWith('\\$"')).toBe(true);
  });
});
