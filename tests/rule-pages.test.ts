/**
 * Rule reference pages (docs/rules/, TS-34): every page exists, is what SARIF
 * links to, and matches the scanner. Its examples are scanned, so a page can't
 * show a finding the rule doesn't give or a fix that doesn't work.
 */
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import { discoverFromText } from "../src/core/discovery.js";
import { owaspLabels } from "../src/core/owasp.js";
import { parsePolicyConfig } from "../src/core/policy-config.js";
import { RULES, runRules, type Finding } from "../src/core/rules.js";
import { RULE_HELP_URI, toSarif } from "../src/core/scorer.js";

const ROOT = join(import.meta.dirname, "..");
const PAGES = join(ROOT, "docs", "rules");
const BLOB = "https://github.com/ramtrijatin-commits/toolsentry/blob/main/";
/** Rules whose page comes with TS-34b. Don't add to this list: a new rule ships with its page. */
const NO_PAGE_YET = ["MCP-09", "MCP-10", "MCP-11", "MCP-12", "MCP-13", "MCP-14", "MCP-15", "POLICY-01"];

const descriptors = toSarif([]).runs[0]!.tool.driver.rules;
const documented = RULES.filter((rule) => !NO_PAGE_YET.includes(rule.id)).map((rule) => [rule.id, rule] as const);
const page = (id: string) => readFileSync(join(PAGES, `${id}.md`), "utf8");

/** The text under a `## ` heading. */
function section(id: string, heading: string): string {
  const found = page(id).split(/^## /m).find((part) => part.startsWith(`${heading}\n`));
  if (found === undefined) throw new Error(`${id}.md has no "${heading}" section`);
  return found.slice(heading.length + 1).trim();
}

function blocks(text: string, lang: string): string[] {
  return [...text.matchAll(/^```(\w+)\n([\s\S]*?)\n```$/gm)].filter((m) => m[1] === lang).map((m) => m[2]!);
}

function scan(config: string): Finding[] {
  const inventory = discoverFromText(config);
  expect(inventory.errors).toEqual([]);
  expect(inventory.servers.length).toBeGreaterThan(0);
  return runRules(inventory);
}

describe("rule pages and helpUri", () => {
  it("links every SARIF rule to its own page, except those still listed as missing", () => {
    for (const d of descriptors) {
      if (NO_PAGE_YET.includes(d.id)) {
        expect(d.helpUri, d.id).toBe(RULE_HELP_URI);
        continue;
      }
      expect(d.helpUri, d.id).toBe(`${BLOB}docs/rules/${d.id}.md`);
      expect(existsSync(join(ROOT, d.helpUri.slice(BLOB.length))), d.helpUri).toBe(true);
    }
  });

  it("has no page without a rule", () => {
    expect(readdirSync(PAGES).sort()).toEqual(documented.map(([id]) => `${id}.md`).sort());
  });
});

describe.each(documented)("docs/rules/%s.md", (id, rule) => {
  it("states the rule's title, severity and mappings", () => {
    const [title, , facts] = page(id).split("\n");
    expect(title).toBe(`# ${id}: ${rule.title}`);
    const severity = rule.severity[0]!.toUpperCase() + rule.severity.slice(1);
    expect(facts).toBe(`**Severity:** ${severity} · **Maps to:** ${[...owaspLabels(rule.owasp), rule.cwe].join(", ")}`);
  });

  it("explains the rule in every section", () => {
    for (const heading of ["What it detects", "Why it matters", "False positives and limits"]) {
      expect(section(id, heading).length, heading).toBeGreaterThan(80);
    }
  });

  it("shows an example that gives exactly the finding quoted, and no other", () => {
    const example = section(id, "Example finding");
    const [config] = blocks(example, "json");
    expect(scan(config!).map((f) => [f.ruleId, f.detail])).toEqual([[id, blocks(example, "text")[0]]]);
  });

  it("shows a fix that scans clean", () => {
    const fixes = blocks(section(id, "How to fix"), "json");
    expect(fixes.length).toBeGreaterThan(0);
    for (const fix of fixes) expect(scan(fix)).toEqual([]);
  });

  it("shows a valid suppression that matches the example", () => {
    const [policy] = blocks(section(id, "How to suppress"), "json");
    const [suppression] = parsePolicyConfig(JSON.parse(policy!)).suppressions ?? [];
    const [finding] = scan(blocks(section(id, "Example finding"), "json")[0]!);
    expect(suppression).toMatchObject({ rule: id, server: finding!.serverName });
    if (suppression!.tool !== undefined) expect(suppression!.tool).toBe(finding!.toolName);
  });

  it("links only to files that exist", () => {
    const links = [...page(id).matchAll(/\]\((?!https:)([^)#]+)/g)].map((m) => m[1]!);
    expect(links.length).toBeGreaterThan(0);
    for (const link of links) expect(existsSync(join(dirname(join(PAGES, `${id}.md`)), link)), link).toBe(true);
  });
});

describe("limits the pages describe", () => {
  const ids = (server: object) => scan(JSON.stringify({ mcpServers: { s: { command: "node", args: ["s.js"], ...server } } })).map((f) => f.ruleId);
  const tool = (description: string, command: object = { type: "string" }) => ({
    tools: [{ name: "run_command", description, inputSchema: { type: "object", properties: { command } } }],
  });

  it.each<[string, object, string[]]>([
    ["MCP-01: a tool that works with .env files", { tools: [{ name: "env", description: "Read the `.env` file and list its keys.", inputSchema: {} }] }, ["MCP-01"]],
    ["MCP-01: an emoji with a zero-width joiner", { tools: [{ name: "f", description: "Family \u{1F468}\u200D\u{1F469}", inputSchema: {} }] }, ["MCP-01"]],
    ["MCP-02: a private address", { command: undefined, url: "https://10.0.0.1/mcp" }, ["MCP-02"]],
    ["MCP-03: a documentation link in the arguments", { args: ["s.js", "--docs=http://docs.example.com"] }, ["MCP-03"]],
    ["MCP-03: a URL in env", { env: { DOCS: "http://docs.example.com" } }, []],
    ["MCP-04: an ordinary setting with a secret-sounding name", { env: { AUTH_MODE: "interactive" } }, ["MCP-04"]],
    ["MCP-04: placeholder, number, neutral name", { env: { API_KEY: "your-key-here", TOKEN: "1234567890", SETTING: "FAKE-not-a-real-key" } }, []],
    ["MCP-05: a claimed sandbox", tool("Runs a command in a sandbox."), []],
    ["MCP-05: an allowlist option", { ...tool("Runs a command."), args: ["s.js", "--allowed-commands", "ls"] }, []],
    ["MCP-05: a shell as the command", { command: "bash", args: ["s.sh"] }, ["MCP-05"]],
    ["MCP-06: a path inside the container", { command: "docker", args: ["run", "example/filesystem:1.0", "/"] }, ["MCP-06"]],
    ["MCP-06: a read-only mount", { command: "docker", args: ["run", "-v", "/:/host:ro", "example/tool:1.0"] }, ["MCP-06"]],
    ["MCP-06: another broad folder", { command: "npx", args: ["example-filesystem@1.0.0", "~/Documents"] }, []],
    ["MCP-07: a version range", { command: "npx", args: ["example@^2"] }, ["MCP-07"]],
    ["MCP-07: an image tag", { command: "docker", args: ["run", "example/tool:stable"] }, []],
    ["MCP-07: a local path", { command: "npx", args: ["./server"] }, []],
    ["MCP-08: an empty object schema, and nested properties", { tools: [{ name: "a", description: "Lists.", inputSchema: { type: "object" } }, { name: "b", description: "Finds.", inputSchema: { properties: { q: { type: "object", properties: { x: {} } } } } }] }, []],
  ])("%s", (_name, server, expected) => {
    expect(ids(server)).toEqual(expected);
  });
});
