import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { Engine } from "../src/core/engine.js";
import { parsePolicyConfig, suppressionWarnings } from "../src/core/policy-config.js";
import { exceedsThreshold, score, toSarif } from "../src/core/scorer.js";
import { applySuppressions, POLICY_RULE, type Suppression } from "../src/core/suppressions.js";
import { OWASP_CATALOG } from "../src/core/owasp.js";
import { createDatabase } from "../src/db/index.js";

const cliPath = fileURLToPath(new URL("../src/cli/index.ts", import.meta.url));
const fixture = (name: string) => fileURLToPath(new URL(`./fixtures/suppressions/${name}`, import.meta.url));

/** MCP-03 (critical) + MCP-02 (high) on `remote`, MCP-07 (medium) on `local`. */
const MCP_CONFIG = {
  mcpServers: {
    remote: { url: "http://mcp.example.com/sse" },
    local: { command: "npx", args: ["-y", "some-mcp-server"] },
  },
};
const REASON = "accepted: internal mirror pins it";
const NOW = new Date("2026-06-15T12:00:00Z");

let root: string;
let dataDir: string;
const write = (rel: string, body: unknown) => {
  mkdirSync(join(root, rel, ".."), { recursive: true });
  writeFileSync(join(root, rel), typeof body === "string" ? body : JSON.stringify(body));
};
const cli = (args: string[]) =>
  spawnSync(process.execPath, ["--import", "tsx", cliPath, ...args], {
    env: { ...process.env, DATA_DIR: dataDir, NO_COLOR: "1" },
    encoding: "utf8",
  });
const scan = (suppressions: Suppression[], now = NOW, path = root) =>
  new Engine().scan({ path, recursive: true }, { persist: false, suppressions, now, policySource: "policy.json" });

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "toolsentry-supp-"));
  dataDir = mkdtempSync(join(tmpdir(), "toolsentry-supp-data-"));
  write("mcp.json", MCP_CONFIG);
});
afterEach(() => {
  rmSync(root, { recursive: true, force: true });
  rmSync(dataDir, { recursive: true, force: true });
});

describe("suppression schema", () => {
  it("accepts a full entry and trims the reason", () => {
    const config = parsePolicyConfig({
      suppressions: [{ rule: "MCP-07", path: "./sub/mcp.json", server: "local", tool: "t", reason: `  ${REASON}  `, until: "2027-02-28" }],
    });
    expect(config.suppressions?.[0]).toEqual({ rule: "MCP-07", path: "sub/mcp.json", server: "local", tool: "t", reason: REASON, until: "2027-02-28" });
  });

  it.each([
    [{ rule: "MCP-07" }, /suppressions\.0\.reason: is required/],
    [{ rule: "MCP-07", reason: "too short" }, /suppressions\.0\.reason: must say why .*at least 10/],
    [{ rule: "MCP-07", reason: "          " }, /at least 10/],
    [{ rule: "MCP-99", reason: REASON }, /suppressions\.0\.rule: unknown rule "MCP-99"/],
    [{ rule: "POLICY-01", reason: REASON }, /unknown rule "POLICY-01"/],
    [{ rule: "MCP-07", reason: REASON, until: "2027-02-30" }, /until: must be a date written as "YYYY-MM-DD"/],
    [{ rule: "MCP-07", reason: REASON, until: "2027-02-01T00:00:00Z" }, /until: must be a date/],
    [{ rule: "MCP-07", reason: REASON, path: "../outside/**" }, /path: .*"\.\."/],
    [{ rule: "MCP-07", reason: REASON, path: "/etc/**" }, /path: .*relative/],
    [{ rule: "MCP-07", reason: `ok\u001b[2Jcleared screen` }, /control characters/],
    [{ rule: "MCP-07", reason: `ok \u202Edesrever text here` }, /control characters/],
    [{ rule: "MCP-07", reason: REASON, server: "" }, /server: must not be empty/],
    [{ rule: "MCP-07", reason: REASON, untill: "2027-01-01" }, /unknown key "untill" \(did you mean "until"\?\)/],
  ])("rejects %j", (entry, message) => {
    expect(() => parsePolicyConfig({ suppressions: [entry] })).toThrow(message);
  });

  it("validates oversized adversarial values quickly (ReDoS guard)", () => {
    const huge = "9".repeat(100_000);
    const start = performance.now();
    expect(() => parsePolicyConfig({ suppressions: [{ rule: "MCP-07", reason: `${"a ".repeat(50_000)}\u0001`, until: huge, server: huge }] })).toThrow();
    expect(performance.now() - start).toBeLessThan(50);
  });

  it("caps the number of suppressions", () => {
    const many = Array.from({ length: 201 }, () => ({ rule: "MCP-07", reason: REASON }));
    expect(() => parsePolicyConfig({ suppressions: many })).toThrow(/at most 200/);
  });

  it("warns when a Critical rule is suppressed", () => {
    expect(suppressionWarnings([{ rule: "MCP-03", reason: REASON }, { rule: "MCP-07", reason: REASON }])).toEqual([
      "policy suppresses Critical rule MCP-03 (Cleartext HTTP transport) in suppressions[0]",
    ]);
  });
});

describe("applying suppressions", () => {
  it("keeps a suppressed finding but leaves it out of score, counts and --fail-on", async () => {
    const baseline = await scan([]);
    const result = await scan([{ rule: "MCP-03", server: "remote", reason: REASON }]);
    const mcp03 = result.findings.filter((f) => f.ruleId === "MCP-03");
    expect(mcp03).toHaveLength(1);
    expect(mcp03[0]).toMatchObject({ suppressed: true, suppression: { reason: REASON } });
    expect(result.counts.critical).toBe(0);
    expect(result.score).toBe(baseline.score + 25);
    expect(result.score).toBe(score(result.findings.filter((f) => !f.suppressed)).score);
    expect(exceedsThreshold(result.findings, "critical")).toBe(false);
    expect(exceedsThreshold(result.findings, "high")).toBe(true);
  });

  it("matches only on every given field: rule, server, tool and path", async () => {
    write("sub/mcp.json", { mcpServers: { other: { command: "npx", args: ["-y", "other-mcp"] } } });
    const suppressedIn = async (s: Suppression) =>
      (await scan([s])).findings.filter((f) => f.ruleId === "MCP-07" && f.suppressed).map((f) => f.serverName);

    expect(await suppressedIn({ rule: "MCP-07", reason: REASON })).toEqual(["local", "other"]);
    expect(await suppressedIn({ rule: "MCP-07", server: "local", reason: REASON })).toEqual(["local"]);
    expect(await suppressedIn({ rule: "MCP-07", path: "sub/**", reason: REASON })).toEqual(["other"]);
    expect(await suppressedIn({ rule: "MCP-07", path: "sub", reason: REASON })).toEqual(["other"]);
    expect(await suppressedIn({ rule: "MCP-07", path: "mcp.json", reason: REASON })).toEqual(["local"]);
    expect(await suppressedIn({ rule: "MCP-07", server: "LOCAL", reason: REASON })).toEqual([]);
    expect(await suppressedIn({ rule: "MCP-07", tool: "anything", reason: REASON })).toEqual([]);
    expect(await suppressedIn({ rule: "MCP-02", server: "local", reason: REASON })).toEqual([]);
  });

  it("stops applying after `until` (inclusive, UTC) and reports the expired entry as Low", async () => {
    const entry: Suppression = { rule: "MCP-07", server: "local", reason: REASON, until: "2026-06-15" };
    const lastDay = await scan([entry], new Date("2026-06-15T23:59:59Z"));
    expect(lastDay.findings.find((f) => f.ruleId === "MCP-07")?.suppressed).toBe(true);
    expect(lastDay.findings.some((f) => f.ruleId === "POLICY-01")).toBe(false);

    const dayAfter = await scan([entry], new Date("2026-06-16T00:00:00Z"));
    expect(dayAfter.findings.find((f) => f.ruleId === "MCP-07")?.suppressed).toBeUndefined();
    const expired = dayAfter.findings.filter((f) => f.ruleId === "POLICY-01");
    expect(expired).toEqual([
      expect.objectContaining({ severity: "low", title: "Expired suppression", serverName: "policy", source: "policy.json" }),
    ]);
    expect(expired[0]!.detail).toContain('suppressions[0] (MCP-07, server "local") expired after 2026-06-15');
    expect(dayAfter.counts.low).toBe(1);
  });

  it("reports a suppression that matches nothing as unused (Low)", async () => {
    const result = await scan([
      { rule: "MCP-07", server: "local", reason: REASON },
      { rule: "MCP-04", server: "local", reason: REASON },
    ]);
    const unused = result.findings.filter((f) => f.ruleId === "POLICY-01");
    expect(unused).toHaveLength(1);
    expect(unused[0]).toMatchObject({ severity: "low", title: "Unused suppression" });
    expect(unused[0]!.detail).toBe('suppressions[1] (MCP-04, server "local") matches no finding in this scan');
  });

  it("can't suppress its own audit findings, and leaves the input untouched", () => {
    const findings = [{ ruleId: "MCP-07", severity: "medium" as const, serverName: "x", title: "t", detail: "d", remediation: "r", source: "inline" }];
    const out = applySuppressions(findings, [{ rule: "MCP-04", reason: REASON }], { root, now: NOW, source: "p" });
    expect(findings[0]).not.toHaveProperty("suppressed");
    expect(out.map((f) => f.ruleId)).toEqual(["MCP-07", "POLICY-01"]);
    expect(out.find((f) => f.ruleId === "POLICY-01")?.suppressed).toBeUndefined();
  });

  it("adds nothing when no server was found", async () => {
    const empty = mkdtempSync(join(tmpdir(), "toolsentry-supp-empty-"));
    try {
      expect((await scan([{ rule: "MCP-07", reason: REASON }], NOW, empty)).findings).toEqual([]);
    } finally {
      rmSync(empty, { recursive: true, force: true });
    }
  });

  it("does not store suppressed findings in scan history", async () => {
    const database = createDatabase(dataDir);
    try {
      const engine = new Engine(database);
      const result = await engine.scan(root, { suppressions: [{ rule: "MCP-07", reason: REASON }], now: NOW });
      const stored = await engine.getFindings(result.id!);
      expect(stored.map((f) => f.ruleId).sort()).toEqual(["MCP-02", "MCP-03"]);
      expect((await engine.listScans())[0]!.counts.medium).toBe(0);
    } finally {
      database.close();
    }
  });
});

describe("SARIF", () => {
  it("emits suppressed results with an external justification and describes POLICY-01", async () => {
    const result = await scan([{ rule: "MCP-07", reason: REASON }, { rule: "MCP-04", reason: REASON }]);
    const run = toSarif(result.findings).runs[0]!;
    const suppressed = run.results.find((r) => r.ruleId === "MCP-07");
    expect(suppressed?.suppressions).toEqual([{ kind: "external", justification: REASON }]);
    expect(run.results.find((r) => r.ruleId === "MCP-03")).not.toHaveProperty("suppressions");

    const policy = run.results.find((r) => r.ruleId === "POLICY-01")!;
    expect(run.tool.driver.rules[policy.ruleIndex]?.id).toBe(POLICY_RULE.id);
    expect(policy.level).toBe("note");
  });

  it("maps POLICY-01 to catalogued OWASP IDs and tags its SARIF descriptor with them (TS-04)", () => {
    for (const id of POLICY_RULE.owasp.mcp ?? []) expect(OWASP_CATALOG.mcp.entries).toHaveProperty([id]);
    expect(POLICY_RULE.owasp.mcp).toEqual(["MCP08:2025"]);
    const descriptor = toSarif([]).runs[0]!.tool.driver.rules.find((r) => r.id === "POLICY-01")!;
    expect(descriptor.properties.tags).toEqual(expect.arrayContaining(["CWE-710", "MCP08:2025"]));
  });
});

describe("CLI and fixtures", () => {
  it("must trigger: an expired suppression in the fixture fails --fail-on low", () => {
    const run = cli(["scan", fixture("expired"), "--json", "--fail-on", "low", "--no-save"]);
    const result = JSON.parse(run.stdout);
    expect(run.status).toBe(1);
    expect(result.findings.map((f: { ruleId: string }) => f.ruleId)).toEqual(["MCP-07", "POLICY-01"]);
    expect(result.findings.some((f: { suppressed?: boolean }) => f.suppressed)).toBe(false);
  });

  it("must not trigger: an active, used suppression passes --fail-on low and stays in JSON", () => {
    const run = cli(["scan", fixture("active"), "--json", "--fail-on", "low", "--no-save"]);
    const result = JSON.parse(run.stdout);
    expect(run.status).toBe(0);
    expect(result.score).toBe(100);
    expect(result.findings).toEqual([
      expect.objectContaining({
        ruleId: "MCP-07",
        suppressed: true,
        suppression: { reason: "internal mirror pins the version at install time" },
      }),
    ]);
  });

  it("lists suppressed findings apart from the scored ones in human output", () => {
    const run = cli(["scan", fixture("active"), "--no-save"]);
    expect(run.status).toBe(0);
    expect(run.stdout).toContain("✔ No findings.");
    expect(run.stdout).toMatch(/Suppressed \(1, not scored\)\n {2}MCP-07 local: .* — internal mirror pins the version at install time/);
    expect(run.stdout).toContain("Score  100/100");
  });

  it("warns in human output when a Critical rule is suppressed", () => {
    write("toolsentry.config.json", { suppressions: [{ rule: "MCP-03", reason: REASON }] });
    const run = cli(["scan", root, "--no-save"]);
    expect(run.stderr).toContain("warning: policy suppresses Critical rule MCP-03");
  });
});
