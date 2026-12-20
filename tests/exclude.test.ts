import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createApp } from "../src/api/server.js";
import { createExcluder, discover, excludePatternSchema } from "../src/core/discovery.js";
import { Engine } from "../src/core/engine.js";

// Wrap readdirSync so tests can prove excluded directories are never read.
vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return { ...actual, readdirSync: vi.fn(actual.readdirSync) };
});

const cliPath = fileURLToPath(new URL("../src/cli/index.ts", import.meta.url));
const server = (name: string) => JSON.stringify({ mcpServers: { [name]: { command: "node", args: ["s.js"] } } });

describe("scan --exclude", () => {
  let root: string;
  const write = (rel: string, body = server(rel.replace(/\W+/g, "_"))) => {
    mkdirSync(join(root, rel, ".."), { recursive: true });
    writeFileSync(join(root, rel), body);
  };
  /** Sources found, relative to the root, with forward slashes. */
  const sources = (exclude: string[], recursive = true) =>
    discover(root, { recursive, exclude })
      .sources.map((s) => relative(root, s).split(sep).join("/"))
      .sort();

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "toolsentry-exclude-"));
    write("mcp.json");
    write(".cursor/mcp.json");
    write("tests/fixtures/vulnerable/mcp.json");
    write("tests/fixtures/.cursor/mcp.json"); // dot-dir inside an excluded tree
    write("packages/app/mcp.json");
    write("packages/app/tools.json", JSON.stringify({ tools: [{ name: "t", description: "d", inputSchema: {} }] }));
  });
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  it("drops every source under an excluded tree, including dot-dirs", () => {
    expect(sources([])).toContain("tests/fixtures/.cursor/mcp.json");
    const found = sources(["tests/fixtures/**"]);
    expect(found.filter((s) => s.startsWith("tests/fixtures/"))).toEqual([]);
    expect(found).toEqual([".cursor/mcp.json", "mcp.json", "packages/app/mcp.json", "packages/app/tools.json"]);
  });

  it("supports file globs, directory names and combines repeated patterns", () => {
    expect(sources(["**/tools.json"])).not.toContain("packages/app/tools.json");
    expect(sources(["**/tools.json"])).toContain("packages/app/mcp.json");
    expect(sources(["tests"])).not.toContain("tests/fixtures/vulnerable/mcp.json"); // bare dir name prunes its subtree
    expect(sources(["packages/**", "tests/**"])).toEqual([".cursor/mcp.json", "mcp.json"]);
  });

  it("applies to well-known paths in a non-recursive scan, with dot-inclusive globs", () => {
    expect(sources([], false)).toEqual([".cursor/mcp.json", "mcp.json"]);
    expect(sources(["**/mcp.json"], false)).toEqual([]);
    expect(sources([".cursor/**"], false)).toEqual(["mcp.json"]);
  });

  it("never reads an excluded directory", () => {
    for (let i = 0; i < 50; i++) mkdirSync(join(root, "tests/fixtures/deep", ...Array(5).fill(`d${i}`)), { recursive: true });
    const readdir = vi.mocked(fs.readdirSync);
    readdir.mockClear();
    discover(root, { recursive: true, exclude: ["tests/fixtures/**"] });
    const readDirs = readdir.mock.calls.map(([dir]) => relative(root, String(dir)).split(sep).join("/"));
    expect(readDirs).toContain("tests");
    expect(readDirs.filter((d) => d === "tests/fixtures" || d.startsWith("tests/fixtures/"))).toEqual([]);
  });

  it("ignores excludes when the target is a single file", () => {
    expect(discover(join(root, "mcp.json"), { exclude: ["**"] }).servers).toHaveLength(1);
  });
});

describe("exclude pattern validation", () => {
  it.each([
    ["../outside/**", '".." segments'],
    ["a/../../b", '".." segments'],
    ["/etc/**", "relative to the scan root"],
    ["~/x", "relative to the scan root"],
    ["C:/x", "relative to the scan root"],
    ["a\\b", "forward slashes"],
    ["", "must not be empty"],
    ["./", "inside the scan root"],
    ["x".repeat(257), "too long"],
    [Array(17).fill("a").join("/"), "too many path segments"],
  ])("rejects %j", (pattern, message) => {
    const parsed = excludePatternSchema.safeParse(pattern);
    expect(parsed.success).toBe(false);
    expect(parsed.error?.issues.map((i) => i.message).join(" ")).toContain(message);
  });

  it("normalizes ./ prefixes and trailing slashes", () => {
    expect(excludePatternSchema.parse("./tests/fixtures/")).toBe("tests/fixtures");
    expect(excludePatternSchema.parse(" a//b/./c ")).toBe("a/b/c");
  });

  it("never matches paths outside the root", () => {
    const excluded = createExcluder("/repo", ["**"]);
    expect(excluded("/repo/a/mcp.json")).toBe(true);
    expect(excluded("/repo")).toBe(false);
    expect(excluded("/other/mcp.json")).toBe(false);
  });

  it("matches *, ? and ** with segment semantics and treats other characters literally", () => {
    const ex = (pattern: string, path: string) => createExcluder("/r", [excludePatternSchema.parse(pattern)])(`/r/${path}`);
    expect(ex("*.json", "mcp.json")).toBe(true);
    expect(ex("*.json", "a/mcp.json")).toBe(false); // * does not cross "/"
    expect(ex("**/*.json", "a/b/mcp.json")).toBe(true);
    expect(ex("a/**/c.json", "a/c.json")).toBe(true); // ** matches zero directories
    expect(ex("mcp.js?n", "mcp.json")).toBe(true);
    expect(ex("*.json", ".hidden.json")).toBe(true); // dot-files are not special
    expect(ex("[ab].json", "a.json")).toBe(false); // no character classes: literal
    expect(ex("[ab].json", "[ab].json")).toBe(true);
    expect(ex("a/b", "a/bc")).toBe(false);
  });

  // ReDoS guard. Counts the matcher's inner-loop steps instead of timing it:
  // wall-clock limits flake under CPU load (the suite spawns many CLI processes
  // in parallel), while the step count is identical on every machine and run.
  describe("stays bounded on adversarial patterns (ReDoS guard)", () => {
    const stars = excludePatternSchema.parse(`${"*a".repeat(60)}b`); // 60 wildcards in one segment
    const globstars = excludePatternSchema.parse(`${"**/".repeat(60)}x/**/y`); // 62 globstar segments
    /** Steps to match a path of `depth` segments of `length` × "a": every segment almost matches. */
    const BUDGET = 400_000;
    const steps = (depth: number, length: number) => {
      // The budget makes a backtracking regression throw within BUDGET steps
      // (milliseconds) instead of hanging the suite.
      const stats = { steps: 0, budget: 4 * BUDGET };
      const excluded = createExcluder("/r", [stars, `**/${stars}/**`, globstars], stats);
      expect(excluded(`/r/${Array(depth).fill("a".repeat(length)).join("/")}`)).toBe(false);
      return stats.steps;
    };

    it("does a fixed, small amount of work on an 8 KB worst-case path", () => {
      // 336,062 steps today (≈5 ms on a laptop). The budget is far below what
      // the previous 50 ms wall-clock limit allowed (≈3.4 M steps at that rate),
      // and any backtracking blow-up (2^60 for these patterns) would exceed it.
      const n = steps(40, 200);
      expect(n).toBeGreaterThan(0); // the counter is wired to the real matcher
      expect(n).toBeLessThanOrEqual(BUDGET);
    });

    it("scales linearly with segment length and quadratically with depth, never exponentially", () => {
      expect(steps(40, 400) / steps(40, 200)).toBeLessThan(2.1);
      expect(steps(80, 200) / steps(40, 200)).toBeLessThan(4.1);
    });
  });

  it("collapses repeated ** segments", () => {
    expect(excludePatternSchema.parse("a/**/**/**/b")).toBe("a/**/b");
  });

  it("stays fast with the maximum number of worst-case patterns", () => {
    // 32 patterns × 16 segments of alternating wildcards, against 5k deep paths.
    // Counts matcher steps instead of timing it (same reason as the ReDoS guard
    // above): the count is identical on every machine and under any CPU load.
    // 102,354,816 steps today (≈1.1 s on a laptop, ≈93k steps/ms). The budget
    // allows <8% growth, far below the ≈370 M steps the previous 4 s wall-clock
    // limit allowed at that rate. Losing the directory cache or the DP in
    // matchSegments multiplies the count and throws within the budget.
    const BUDGET = 110_000_000;
    const worst = Array.from({ length: 32 }, (_, i) => excludePatternSchema.parse(`${"*a*/**/".repeat(7)}*a*/z${i}`));
    expect(worst[0]!.split("/")).toHaveLength(16);
    const stats = { steps: 0, budget: BUDGET };
    const excluded = createExcluder("/r", worst, stats);
    for (let i = 0; i < 5_000; i++) expect(excluded(`/r/${"aaaa/".repeat(8)}f${i}.json`)).toBe(false);
    expect(stats.steps).toBeGreaterThan(0); // the counter is wired to the real matcher
    expect(stats.steps).toBeLessThanOrEqual(BUDGET);
  });

  it("Engine and HTTP API reject unsafe patterns", async () => {
    await expect(new Engine().scan({ path: ".", exclude: ["../x"] })).rejects.toThrow(/must not contain .*\.\..* segments/);
    const res = await createApp({ scanRoot: process.cwd() }).request("/v1/scan", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ path: ".", exclude: ["/etc/**"] }),
    });
    expect(res.status).toBe(400);
  });
});

describe("CLI --exclude", () => {
  let root: string;
  let dataDir: string;
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "toolsentry-exclude-cli-"));
    dataDir = mkdtempSync(join(tmpdir(), "toolsentry-exclude-data-"));
    mkdirSync(join(root, "a"));
    mkdirSync(join(root, "b"));
    writeFileSync(join(root, "a/mcp.json"), server("a"));
    writeFileSync(join(root, "b/mcp.json"), server("b"));
  });
  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
    rmSync(dataDir, { recursive: true, force: true });
  });
  const cli = (args: string[]) =>
    spawnSync(process.execPath, ["--import", "tsx", cliPath, ...args], {
      env: { ...process.env, DATA_DIR: dataDir, NO_COLOR: "1" },
      encoding: "utf8",
    });

  it("combines repeated --exclude flags", () => {
    const one = JSON.parse(cli(["scan", root, "-r", "--json", "--no-save", "--exclude", "a/**"]).stdout);
    expect(one.inventory.sources).toHaveLength(1);
    const both = cli(["scan", root, "-r", "--json", "--no-save", "--exclude", "a/**", "--exclude", "b"]);
    expect(JSON.parse(both.stdout).inventory.sources).toEqual([]);
  });

  it("exits 2 with a clear message for unsafe patterns", () => {
    const res = cli(["scan", root, "-r", "--exclude", "../secrets/**"]);
    expect(res.status).toBe(2);
    expect(res.stderr).toContain('must not contain ".." segments');
  });
});
