/**
 * Facts the docs repeat and a release can leave behind: the version and the
 * number of rules. (`action.yml`'s version is checked in action.test.ts.)
 */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { RULES } from "../src/core/rules.js";

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
const { version } = JSON.parse(read("package.json")) as { version: string };
const readme = read("README.md");

describe("release facts", () => {
  it("package-lock.json has the package version", () => {
    const lock = JSON.parse(read("package-lock.json")) as { version: string; packages: Record<string, { version: string }> };
    expect([lock.version, lock.packages[""]!.version]).toEqual([version, version]);
  });

  it("the README names the package version", () => {
    expect(readme.match(/toolsentry@\d[\w.-]*/g)).toEqual([`toolsentry@${version}`]);
    expect(readme).toContain(`{"status":"ok","version":"${version}"}`);
  });

  it("the changelog has a dated heading and a link for the package version", () => {
    const changelog = read("CHANGELOG.md").split("\n");
    expect(changelog.filter((line) => line.startsWith(`## [${version}] - `))).toEqual([
      expect.stringMatching(/ - \d{4}-\d{2}-\d{2}$/),
    ]);
    expect(changelog.some((line) => line.startsWith(`[${version}]: https://`))).toBe(true);
  });

  it("the README states the number of detection rules", () => {
    const words = ["fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen", "twenty"];
    const counts = [...readme.matchAll(/\b(\w+) deterministic (?:detection )?rules/gi)].map((m) => m[1]!.toLowerCase());
    expect(counts).toEqual([words[RULES.length - 14], words[RULES.length - 14]]);
  });
});
