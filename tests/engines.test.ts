/**
 * The Node engines floor in package.json is real: CI runs the full suite on
 * every floor version, and the Node running this suite satisfies `engines`.
 * Below the floors, `node:sqlite` lacks StatementSync.setReturnArrays (used by
 * drizzle) or prints an ExperimentalWarning on stderr.
 */
import { readFileSync } from "node:fs";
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

  it("CI tests every pinned floor of the 22 and 24 lines", () => {
    const matrix = /node-version:\s*\[([^\]]+)\]/.exec(ci)?.[1]?.split(",").map((s) => s.trim()) ?? [];
    const pinned = floors.filter((f) => !f.startsWith("26."));
    expect(pinned.length).toBeGreaterThan(0);
    for (const floor of pinned) expect(matrix).toContain(floor);
  });

  it("the range parser behaves (floors, majors, below-floor)", () => {
    const range = "^22.23.0 || ^24.11.1 || >=26.0.0";
    expect(satisfies("22.23.0", range)).toBe(true);
    expect(satisfies("22.22.0", range)).toBe(false);
    expect(satisfies("23.11.0", range)).toBe(false);
    expect(satisfies("24.11.0", range)).toBe(false);
    expect(satisfies("24.11.1", range)).toBe(true);
    expect(satisfies("25.9.0", range)).toBe(false);
    expect(satisfies("26.0.0", range)).toBe(true);
  });
});
