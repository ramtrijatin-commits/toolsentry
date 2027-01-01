import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  BASELINE_FILE,
  baselineSchema,
  loadCorpus,
  renderReport,
  REPORT_FILE,
  scanCorpus,
  scoreRules,
  type SampleResult,
} from "../bench/benchmark.js";
import { redactSecrets } from "../src/core/rules.js";

const result = (id: string, rule: string, expected: string[], reported: string[]): SampleResult => ({
  id, rule, expect: expected, reported, config: {},
});

describe("benchmark scorer", () => {
  it("works out recall, precision and false-positive rate", () => {
    const [one, two] = scoreRules([
      result("a", "MCP-01", ["MCP-01"], ["MCP-01"]),
      result("b", "MCP-01", ["MCP-01"], []),
      result("c", "MCP-01", [], ["MCP-01"]),
      result("d", "MCP-01", [], []),
      result("e", "MCP-02", ["MCP-01", "MCP-02"], ["MCP-01", "MCP-02"]), // also a positive for MCP-01
      result("f", "MCP-02", [], ["MCP-01"]), // a mistake by MCP-01, but not on one of its look-alikes
    ]);
    expect(one).toEqual({
      rule: "MCP-01", positives: 3, lookalikes: 2, recall: 2 / 3, precision: 2 / 4, falsePositiveRate: 1 / 2, missed: ["b"], falseAlarms: ["c", "f"],
    });
    expect(two).toMatchObject({ rule: "MCP-02", positives: 1, lookalikes: 1, recall: 1, precision: 1, falsePositiveRate: 0 });
  });

  it("has no precision for a rule that reports nothing", () => {
    const scores = scoreRules([result("a", "MCP-01", ["MCP-01"], []), result("b", "MCP-01", [], [])]);
    expect(scores[0]).toMatchObject({ recall: 0, precision: undefined, falsePositiveRate: 0 });
    expect(renderReport(scores)).toContain("| n/a | 0.0% | 0.0% |");
  });

  it("refuses a rule without positives or without look-alikes", () => {
    expect(() => scoreRules([result("a", "MCP-01", [], [])])).toThrow("MCP-01 needs both");
    expect(() => scoreRules([result("a", "MCP-01", ["MCP-01"], [])])).toThrow("MCP-01 needs both");
  });

  it("refuses a sample that toolsentry doesn't read, which would pass as a safe one", async () => {
    const sample = { id: "typo", rule: "MCP-01", expect: [], config: { mcpServer: { a: { command: "node" } } } };
    await expect(scanCorpus([sample])).rejects.toThrow("Sample typo can't be scanned");
  });
});

describe("corpus files", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "toolsentry-bench-"));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  const load = (samples: string, head = "rule: MCP-01\nsource: s\nlicence: l") => {
    writeFileSync(join(dir, "a.yml"), `${head}\nsamples:\n${samples}`);
    return loadCorpus(dir);
  };

  it("rejects unknown rules, misspelt keys, missing licences and duplicate IDs", () => {
    const ok = "  - { id: a, expect: [], config: {} }\n";
    expect(load(ok)).toEqual([{ id: "mcp-01/a", rule: "MCP-01", expect: [], config: {} }]);
    expect(() => load("  - { id: a, expect: [MCP-99], config: {} }\n")).toThrow("unknown rule ID");
    expect(() => load("  - { id: a, expects: [], expect: [], config: {} }\n")).toThrow("expects");
    expect(() => load(ok, "rule: MCP-01\nsource: s")).toThrow("licence");
    expect(() => load(ok + ok)).toThrow("same ID");
  });
});

describe("committed corpus", () => {
  const samples = loadCorpus();
  const strings = (value: unknown): string[] =>
    typeof value === "string" ? [value] : value && typeof value === "object" ? Object.entries(value).flatMap(([k, v]) => [k, ...strings(v)]) : [];

  it("has at least 5 samples to report and 5 look-alikes for MCP-01 to MCP-08", async () => {
    const scores = scoreRules(await scanCorpus(samples));
    expect(scores.map((s) => s.rule)).toEqual([1, 2, 3, 4, 5, 6, 7, 8].map((n) => `MCP-0${n}`));
    for (const s of scores) {
      const own = samples.filter((x) => x.rule === s.rule && x.expect.includes(s.rule)).length;
      expect(Math.min(own, s.lookalikes), s.rule).toBeGreaterThanOrEqual(5);
    }
  });

  it("keeps every rule's recall at or above its committed baseline", async () => {
    const baseline = baselineSchema.parse(JSON.parse(readFileSync(BASELINE_FILE, "utf8")));
    const scores = scoreRules(await scanCorpus(samples));
    expect(Object.keys(baseline)).toEqual(scores.map((s) => s.rule));
    for (const s of scores) expect(s.recall, `${s.rule} missed ${s.missed.join(", ")}`).toBeGreaterThanOrEqual(baseline[s.rule]!);
  });

  it("gives the same report twice, and docs/benchmark.md is up to date (run `npm run bench`)", async () => {
    const first = renderReport(scoreRules(await scanCorpus(samples)));
    expect(renderReport(scoreRules(await scanCorpus(loadCorpus())))).toBe(first);
    expect(readFileSync(REPORT_FILE, "utf8")).toBe(first);
  });

  it("isn't reported by rules that have no samples, which the table would hide", async () => {
    const covered = new Set(samples.map((s) => s.rule));
    const stray = (await scanCorpus(samples)).flatMap((r) => r.reported.filter((id) => !covered.has(id)).map((id) => `${r.id}: ${id}`));
    expect(stray).toEqual([]);
  });

  it("holds only fake secrets", () => {
    const fake = /FAKE|EXAMPLE/;
    for (const sample of samples) {
      for (const text of strings(sample.config)) {
        const rest = text.split(/\s+/).filter((word) => !fake.test(word)).join(" ");
        expect(redactSecrets(rest), sample.id).toBe(rest);
      }
      if (sample.expect.includes("MCP-04")) expect(strings(sample.config).some((text) => fake.test(text)), sample.id).toBe(true);
    }
  });
});
