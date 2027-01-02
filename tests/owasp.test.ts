import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { discover } from "../src/core/discovery.js";
import { OWASP_CATALOG, owaspIds, owaspLabels, type OwaspMapping, type OwaspTaxonomy } from "../src/core/owasp.js";
import { RULES, getRule, runRules } from "../src/core/rules.js";
import { RULE_HELP_URI, toSarif } from "../src/core/scorer.js";
import * as publicApi from "../src/index.js";

const FIXTURES = join(import.meta.dirname, "fixtures");
const TAXONOMIES: readonly OwaspTaxonomy[] = ["mcp", "asi", "llm"];
const ID_FORMAT: Record<OwaspTaxonomy, RegExp> = {
  mcp: /^MCP(0[1-9]|10):\d{4}$/,
  asi: /^ASI(0[1-9]|10)$/,
  llm: /^LLM(0[1-9]|10):\d{4}$/,
};

/** IDs a mapping references that the catalog does not know. */
function unknownIds(mapping: OwaspMapping): string[] {
  return TAXONOMIES.flatMap((t) => (mapping[t] ?? []).filter((id) => !(id in OWASP_CATALOG[t].entries)));
}

describe("OWASP catalog", () => {
  it("holds ten well-formed entries per taxonomy, each with a title and an https source", () => {
    for (const t of TAXONOMIES) {
      const ids = Object.keys(OWASP_CATALOG[t].entries);
      expect(ids, t).toHaveLength(10);
      expect(ids.every((id) => ID_FORMAT[t].test(id)), t).toBe(true);
      expect(Object.values(OWASP_CATALOG[t].entries).every((title) => title.trim().length > 0)).toBe(true);
      expect(OWASP_CATALOG[t].url).toMatch(/^https:\/\/(genai\.)?owasp\.org\//);
    }
  });

  it("marks the OWASP MCP Top 10 as beta", () => {
    expect(OWASP_CATALOG.mcp.status).toBe("beta");
  });
});

describe("OWASP mapping on every rule (TS-04)", () => {
  it.each(RULES.map((rule) => [rule.id, rule] as const))("%s maps to at least one ASI entry", (_id, rule) => {
    expect(rule.owasp.asi.length).toBeGreaterThanOrEqual(1);
  });

  it.each(RULES.map((rule) => [rule.id, rule] as const))("%s references only catalogued IDs, without duplicates", (_id, rule) => {
    expect(unknownIds(rule.owasp)).toEqual([]);
    const ids = owaspIds(rule.owasp);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("detects an uncatalogued or misspelled ID", () => {
    expect(unknownIds({ asi: ["ASI11"], mcp: ["MCP03"], llm: ["LLM01:2025"] })).toEqual(["MCP03", "ASI11"]);
  });

  it("maps the rules to the expected primary entries", () => {
    const asi = Object.fromEntries(RULES.map((r) => [r.id, r.owasp.asi]));
    expect(asi["MCP-01"]).toContain("ASI01"); // tool poisoning → goal hijack
    expect(asi["MCP-05"]).toContain("ASI05"); // shell exec → unexpected code execution
    expect(asi["MCP-07"]).toContain("ASI04"); // unpinned packages → agentic supply chain
    const mcp = Object.fromEntries(RULES.map((r) => [r.id, r.owasp.mcp ?? []]));
    expect(mcp["MCP-01"]).toContain("MCP03:2025");
    expect(mcp["MCP-04"]).toContain("MCP01:2025");
    expect(mcp["MCP-05"]).toContain("MCP05:2025");
    expect(mcp["MCP-07"]).toContain("MCP04:2025");
  });

  it("orders IDs MCP, then ASI, then LLM and labels them with catalogue titles", () => {
    const mapping: OwaspMapping = { llm: ["LLM03:2025"], asi: ["ASI04"], mcp: ["MCP04:2025"] };
    expect(owaspIds(mapping)).toEqual(["MCP04:2025", "ASI04", "LLM03:2025"]);
    expect(owaspLabels(mapping)).toEqual([
      "MCP04:2025 Software Supply Chain Attacks & Dependency Tampering",
      "ASI04 Agentic Supply Chain Vulnerabilities",
      "LLM03:2025 Supply Chain",
    ]);
    expect(owaspLabels({ asi: ["ASI99"] })).toEqual(["ASI99"]);
  });

  it("is exported from the public entrypoint", () => {
    expect(publicApi.OWASP_CATALOG).toBe(OWASP_CATALOG);
    expect(publicApi.owaspIds).toBe(owaspIds);
  });
});

describe("SARIF reportingDescriptor OWASP metadata", () => {
  const sarif = toSarif(runRules(discover(join(FIXTURES, "vulnerable"))), { baseDir: FIXTURES });
  const descriptors = sarif.runs[0]!.tool.driver.rules;

  it("has one descriptor per rule, plus the POLICY-01 audit rule (TS-03)", () => {
    expect(descriptors.map((d) => d.id)).toEqual([...RULES.map((r) => r.id), "POLICY-01"]);
  });

  it.each(RULES.map((rule) => [rule.id, rule] as const))("%s descriptor carries every mapped OWASP ID as a tag", (id, rule) => {
    const descriptor = descriptors.find((d) => d.id === id)!;
    const tags = descriptor.properties.tags;
    for (const owaspId of owaspIds(rule.owasp)) expect(tags).toContain(owaspId);
    expect(tags).toContain(rule.cwe);
    expect(tags.some((t) => /^ASI(0[1-9]|10)$/.test(t))).toBe(true);
    expect(new Set(tags).size).toBe(tags.length);
    expect(tags.every((t) => typeof t === "string" && t.length > 0)).toBe(true);
  });

  it("gives every descriptor an absolute https helpUri", () => {
    for (const d of descriptors) {
      expect(d.helpUri).toBe(getRule(d.id)?.helpUri ?? RULE_HELP_URI); // pages: rule-pages.test.ts
      expect(new URL(d.helpUri).protocol).toBe("https:");
    }
  });

  it("names the mapped OWASP entries in the help markdown", () => {
    const poisoning = descriptors.find((d) => d.id === "MCP-01")!;
    expect(poisoning.help.markdown).toContain("ASI01 Agent Goal Hijack");
    expect(poisoning.help.markdown).toContain("MCP03:2025 Tool Poisoning");
    expect(poisoning.help.markdown).toContain("CWE-1427");
  });

  it("serialises to JSON with the descriptor fields SARIF 2.1.0 defines", () => {
    const parsed = JSON.parse(JSON.stringify(sarif)) as typeof sarif;
    for (const d of parsed.runs[0]!.tool.driver.rules) {
      expect(Object.keys(d).sort()).toEqual(
        ["defaultConfiguration", "fullDescription", "help", "helpUri", "id", "name", "properties", "shortDescription"].sort(),
      );
      expect(Array.isArray(d.properties.tags)).toBe(true);
    }
  });
});

describe("README rule table", () => {
  const readme = readFileSync(join(import.meta.dirname, "..", "README.md"), "utf8");

  it.each(RULES.map((rule) => [rule.id, rule] as const))("%s row lists its ASI and MCP Top 10 IDs", (id, rule) => {
    const row = readme.split("\n").find((line) => line.startsWith(`| **${id}**`));
    expect(row, id).toBeDefined();
    for (const asi of rule.owasp.asi) expect(row).toContain(asi);
    for (const mcp of rule.owasp.mcp ?? []) expect(row).toContain(mcp.split(":")[0]);
  });
});
