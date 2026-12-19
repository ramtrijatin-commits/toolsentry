/**
 * The Node engines floor in package.json is real: CI runs the full suite on
 * every floor version, and the Node running this suite satisfies `engines`.
 * Below the floor, `node:sqlite` prints "ExperimentalWarning: SQLite is an
 * experimental feature" whenever scan history is used (every Node 22 release,
 * and 24 before 24.15.0), or lacks StatementSync.setReturnArrays, which drizzle
 * needs (before 22.16.0 / 24.0.0).
 */
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";

const read = (name: string) => readFileSync(new URL(`../${name}`, import.meta.url), "utf8");
const pkg = JSON.parse(read("package.json")) as { engines: { node: string } };
const lock = JSON.parse(read("package-lock.json")) as { packages: Record<string, { engines?: { node?: string } }> };
const ci = read(".github/workflows/ci.yml");

type Version = [number, number, number];
const parse = (v: string): Version => {
  const m = /^v?(\d+)\.(\d+)\.(\d+)$/.exec(v.trim());
  if (!m) throw new Error(`not a version: ${v}`);
  return [Number(m[1]), Number(m[2]), Number(m[3])];
};
const compare = (a: Version, b: Version) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2];

/** Ranges of the form `^X.Y.Z` (same major, at least X.Y.Z) or `>=X.Y.Z`, joined by `||`. */
function satisfies(version: string, range: string): boolean {
  const v = parse(version);
  return range.split("||").some((part) => {
    const p = part.trim();
    if (p.startsWith("^")) {
      const floor = parse(p.slice(1));
      return v[0] === floor[0] && compare(v, floor) >= 0;
    }
    if (p.startsWith(">=")) return compare(v, parse(p.slice(2))) >= 0;
    throw new Error(`unsupported range part: ${p}`);
  });
}

const floors = pkg.engines.node.split("||").map((p) => p.trim().replace(/^(\^|>=)/, ""));

describe("Node engines", () => {
  it("package.json and package-lock.json declare the same range", () => {
    expect(lock.packages[""]?.engines?.node).toBe(pkg.engines.node);
  });

  it("the Node running these tests satisfies engines", () => {
    expect(satisfies(process.versions.node, pkg.engines.node)).toBe(true);
  });

  it("CI tests every pinned floor below 26", () => {
    const matrix = /node-version:\s*\[([^\]]+)\]/.exec(ci)?.[1]?.split(",").map((s) => s.trim()) ?? [];
    const pinned = floors.filter((f) => !f.startsWith("26."));
    expect(pinned.length).toBeGreaterThan(0);
    for (const floor of pinned) expect(matrix).toContain(floor);
  });

  it("the range parser behaves (floors, majors, below-floor)", () => {
    const range = "^24.15.0 || >=26.0.0";
    expect(satisfies("22.24.0", range)).toBe(false);
    expect(satisfies("24.14.0", range)).toBe(false);
    expect(satisfies("24.15.0", range)).toBe(true);
    expect(satisfies("24.24.0", range)).toBe(true);
    expect(satisfies("25.9.0", range)).toBe(false);
    expect(satisfies("26.0.0", range)).toBe(true);
    expect(satisfies("27.1.0", range)).toBe(true);
  });
});

describe("stderr on a normal run", () => {
  const cliPath = fileURLToPath(new URL("../src/cli/index.ts", import.meta.url));
  const tsxLoader = pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href;
  const hardened = fileURLToPath(new URL("./fixtures/hardened", import.meta.url));

  // Catches Node releases whose node:sqlite prints "ExperimentalWarning: SQLite
  // is an experimental feature" whenever scan history is used.
  it("a scan that saves history, and history itself, print nothing on stderr", () => {
    const dataDir = mkdtempSync(join(tmpdir(), "toolsentry-engines-"));
    try {
      const run = (args: string[]) =>
        spawnSync(process.execPath, ["--import", tsxLoader, cliPath, ...args], {
          env: { ...process.env, DATA_DIR: dataDir, NO_COLOR: "1" },
          encoding: "utf8",
        });
      const scan = run(["scan", hardened]);
      expect(scan.status).toBe(0);
      expect(scan.stdout).toContain("Saved as scan #1");
      expect(scan.stderr).toBe("");
      const history = run(["history", "--json"]);
      expect(history.status).toBe(0);
      expect(history.stderr).toBe("");
    } finally {
      rmSync(dataDir, { recursive: true, force: true });
    }
  });
});
