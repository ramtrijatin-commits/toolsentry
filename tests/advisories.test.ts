import { readFileSync } from "node:fs";
import net from "node:net";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ADVISORIES, ADVISORIES_AS_OF, checkAdvisories, inRange, parseRange, parseVersion } from "../src/core/advisories.js";
import { discoverFromJson } from "../src/core/discovery.js";
import { Engine } from "../src/core/engine.js";
import { getRule, runRules } from "../src/core/rules.js";
import { toSarif } from "../src/core/scorer.js";

const fixture = (name: string) => fileURLToPath(new URL(`./fixtures/advisories/${name}`, import.meta.url));
const scan = (command: string, args: string[]) =>
  runRules(discoverFromJson({ mcpServers: { s: { command, args } } })).filter((f) => ["MCP-13", "MCP-14"].includes(f.ruleId));
const ids = (command: string, args: string[]) => scan(command, args).map((f) => f.ruleId);

afterEach(() => vi.restoreAllMocks());

describe("advisory table", () => {
  it.each(ADVISORIES.map((a) => [a.ghsa, a] as const))("%s has a primary source, a date and a usable range", (_id, a) => {
    expect(a.ghsa).toMatch(/^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$/);
    if (a.cve !== undefined) expect(a.cve).toMatch(/^CVE-\d{4}-\d{4,}$/);
    expect(a.url).toMatch(new RegExp(`^https://github\\.com/[\\w-]+/[\\w-]+/security/advisories/${a.ghsa}$`));
    expect(a.checked).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(new Date(a.checked).toISOString().slice(0, 10)).toBe(a.checked);
    expect(["critical", "high", "medium", "low"]).toContain(a.severity);
    // `parseRange` throws on a malformed comparator; the fixed version must be outside the range.
    expect(inRange(parseVersion(a.fixed, "npm")!, parseRange(a.affected))).toBe(false);
  });

  it("has no duplicate advisory, and is dated by its least recently checked package", () => {
    expect(new Set(ADVISORIES.map((a) => a.ghsa)).size).toBe(ADVISORIES.length);
    expect(ADVISORIES_AS_OF).toBe(ADVISORIES.map((a) => a.checked).sort()[0]);
  });

  it("rejects a malformed range instead of treating it as no match", () => {
    expect(() => parseRange("~1.0")).toThrow(/invalid comparator/);
    expect(() => parseRange(">=1.0.0,<2.0.0")).toThrow(/invalid comparator/);
  });
});

describe("MCP-13 known-vulnerable version", () => {
  it("must trigger: every affected pin, citing CVE/GHSA, source and fixed version", async () => {
    const { findings } = await new Engine().scan(fixture("affected.json"));
    const hits = findings.filter((f) => f.ruleId === "MCP-13");
    expect(hits.map((f) => f.serverName).sort()).toEqual(["atlassian", "atlassian-image", "filesystem", "git"]);
    const atlassian = hits.find((f) => f.serverName === "atlassian")!;
    expect(atlassian.severity).toBe("critical");
    expect(atlassian.detail).toContain("CVE-2026-152979 / GHSA-5j8j-256g-vvp5 (critical, fixed in 0.23.1, https://github.com/sooperset/mcp-atlassian/security/advisories/GHSA-5j8j-256g-vvp5)");
    expect(atlassian.detail).toContain("Upgrade to 0.24.9 or later.");
  });

  it("must not trigger: fixed or later versions, packages outside the table, local paths", async () => {
    expect((await new Engine().scan(fixture("fixed.json"))).findings).toEqual([]);
  });

  it("respects both ends of a range", () => {
    const has = (v: string, ghsa: string) => {
      const r = checkAdvisories({ ecosystem: "pypi", spec: `mcp-atlassian==${v}` });
      return r?.status === "affected" && r.advisories.some((a) => a.ghsa === ghsa);
    };
    expect(["0.21.1", "0.22.0", "0.23.0", "0.23.1"].map((v) => has(v, "GHSA-5j8j-256g-vvp5"))).toEqual([false, true, true, false]);
  });

  it("uses the advisory's severity, not the rule's", () => {
    expect(scan("uvx", ["mcp-server-fetch==2026.12.5"])[0]).toMatchObject({ ruleId: "MCP-13", severity: "low" });
    expect(scan("uvx", ["mcp-server-fetch==2026.12.5"])[0]?.detail).toContain("has 1 known advisory:");
    // One low and one high advisory: the most severe one decides.
    expect(scan("uvx", ["mcp-server-git==2026.12.11"])[0]).toMatchObject({ ruleId: "MCP-13", severity: "high" });
    expect(scan("uvx", ["mcp-server-git==2026.12.11"])[0]?.detail).toContain("has 2 known advisories:");
  });

  it("flags mcp-server-git up to 2026.12.18 for GHSA-wmqp-mjqx-wrvr, and not the fixed 2026.12.25", () => {
    const [finding, ...rest] = scan("uvx", ["mcp-server-git==2026.12.18"]);
    expect(rest).toEqual([]);
    expect(finding).toMatchObject({ ruleId: "MCP-13", severity: "high" });
    expect(finding?.detail).toContain("GHSA-wmqp-mjqx-wrvr (high, fixed in 2026.12.25, https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-wmqp-mjqx-wrvr)");
    expect(finding?.detail).toContain("Upgrade to 2026.12.25 or later.");
    expect(ids("uvx", ["mcp-server-git==2026.12.25"])).toEqual([]);
  });

  it("never recommends a version the table lists as affected, even across the npm renumbering", () => {
    for (const a of ADVISORIES) {
      const sep = a.ecosystem === "npm" ? "@" : "==";
      const spec = /(\d[\d.]*)$/.exec(a.affected.split(" || ")[0]!)![1]!;
      const r = checkAdvisories({ ecosystem: a.ecosystem, spec: `${a.package}${sep}${spec}` });
      if (r?.status !== "affected") continue;
      expect(checkAdvisories({ ecosystem: a.ecosystem, spec: `${a.package}${sep}${r.upgradeTo}` })?.status, spec).toBe("no-known-advisory");
    }
    expect(scan("npx", ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21"])[0]?.detail).toContain(
      "Upgrade to 2.5.0 or later (newer than 2025.8.21: the project moved from date versions to semantic versions).",
    );
  });

  it.each<[string, string[]]>([
    ["uvx", ["mcp-atlassian@0.23.0"]],
    ["uvx", ["MCP_Atlassian == 0.23.0"]],
    ["uvx", ["mcp.atlassian[extra]==0.23.0"]],
    ["uvx", ["mcp-atlassian==v0.23"]],
    ["uvx", ["mcp-atlassian==0.24.9rc1"]], // pre-release of the fix
    ["uvx", ["mcp-atlassian==0.24.8.post1"]],
    ["uv", ["tool", "run", "--from", "mcp-atlassian==0.23.0", "mcp-atlassian"]],
    ["pipx", ["run", "mcp-atlassian==0.23.0"]],
    ["npx", ["-y", "@modelcontextprotocol/server-filesystem@2.5.0-beta.1"]],
    ["npx", ["-p", "@modelcontextprotocol/server-memory@2.2.2", "mcp-server-memory"]],
    ["pnpm", ["dlx", "@modelcontextprotocol/server-everything@v2.4.0"]],
    ["cmd", ["/c", "npx", "-y", "@modelcontextprotocol/server-filesystem@2.4.3"]],
    ["podman", ["run", "GHCR.io/sooperset/mcp-atlassian:v0.23.0"]],
    ["docker", ["run", `ghcr.io/sooperset/mcp-atlassian:0.23.0@sha256:${"a".repeat(64)}`]],
  ])("matches %s %j", (command, args) => {
    expect(ids(command, args)).toEqual(["MCP-13"]);
  });
});

describe("MCP-14 cannot verify version", () => {
  it.each<[string, string[]]>([
    ["uvx", ["mcp-atlassian"]],
    ["uvx", ["mcp-atlassian@latest"]],
    ["uvx", ["mcp-atlassian>=0.24.9"]],
    ["uvx", ["mcp-atlassian==0.24.*"]],
    ["uvx", ["mcp-atlassian==1!0.24.9"]],
    ["uvx", ["mcp-atlassian==0.24.9."]],
    ["uvx", ["mcp-atlassian==0.24.9rc1.dev2"]],
    ["npx", ["-y", "@modelcontextprotocol/server-filesystem"]],
    ["npx", ["-y", "@modelcontextprotocol/server-filesystem@^2.5.0"]],
    ["npx", ["-y", "@modelcontextprotocol/server-filesystem@2"]],
    ["npx", ["-y", "@modelcontextprotocol/server-filesystem@2.5.0 || 2.4.0"]],
    ["docker", ["run", "ghcr.io/sooperset/mcp-atlassian:latest"]],
    ["docker", ["run", "ghcr.io/sooperset/mcp-atlassian:0.24"]], // moving tag
    ["docker", ["run", `ghcr.io/sooperset/mcp-atlassian@sha256:${"a".repeat(64)}`]],
    ["docker", ["run", "-i", "docker.io/mcp/git"]],
    ["docker", ["run", "mcp/fetch:1.0.0"]],
  ])("%s %j is a Low finding, never a pass", (command, args) => {
    const findings = scan(command, args);
    expect(findings.map((f) => [f.ruleId, f.severity])).toEqual([["MCP-14", "low"]]);
    expect(findings[0]?.detail).toContain("Cannot verify version");
    expect(findings[0]?.detail).toContain(ADVISORIES_AS_OF);
  });

  it("stays quiet for servers the table does not know", () => {
    expect(ids("npx", ["-y", "some-other-server"])).toEqual([]);
    expect(ids("docker", ["run", "evil.example.com/mcp/git"])).toEqual([]);
    expect(ids("node", ["server.js"])).toEqual([]);
  });
});

describe("safety properties", () => {
  it("words the absence of a finding as 'no known advisory', dated", () => {
    expect(getRule("MCP-13")?.description).toContain(`no known advisory in toolsentry's table as of ${ADVISORIES_AS_OF}, not that the version is safe`);
  });

  it("states the table's date in the README", () => {
    const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");
    expect(readme).toContain(`last checked on ${ADVISORIES_AS_OF}`);
  });

  it("parses the table once, not once per server", () => {
    const split = vi.spyOn(String.prototype, "split");
    for (let i = 0; i < 100; i++) checkAdvisories({ ecosystem: "pypi", spec: "mcp-atlassian==0.23.0" });
    const calls = split.mock.calls.length;
    vi.restoreAllMocks();
    expect(calls).toBeLessThanOrEqual(100); // one per spec (its version), none per table row
  });

  it("makes no network access during a scan", async () => {
    const boom = () => {
      throw new Error("network access during scan");
    };
    const connect = vi.spyOn(net.Socket.prototype, "connect").mockImplementation(boom as never);
    const fetched = vi.spyOn(globalThis, "fetch").mockImplementation(boom as never);
    const result = await new Engine().scan(fixture("affected.json"));
    expect(result.findings.length).toBeGreaterThan(0);
    expect(connect).not.toHaveBeenCalled();
    expect(fetched).not.toHaveBeenCalled();
  });

  it("exports both rules and per-finding levels to SARIF", async () => {
    const { findings } = await new Engine().scan(fixture("affected.json"));
    const run = toSarif(findings).runs[0]!;
    expect(run.tool.driver.rules.map((r) => r.id)).toEqual(expect.arrayContaining(["MCP-13", "MCP-14"]));
    expect(run.tool.driver.rules.find((r) => r.id === "MCP-13")?.properties.tags).toEqual(expect.arrayContaining(["CWE-1395", "ASI04", "MCP04:2025"]));
    expect(run.results.find((r) => r.ruleId === "MCP-13")).toMatchObject({ level: "error" });
  });

  it.each([
    ["digits", "mcp-atlassian==" + "1".repeat(200_000)],
    ["dotted digits", "mcp-atlassian==" + "1.".repeat(100_000)],
    ["separators", "mcp-atlassian==1.0" + "-_.".repeat(70_000) + "!"],
    ["whitespace", "mcp-atlassian" + " \n".repeat(100_000) + "="],
    ["name characters", "-_.".repeat(70_000) + "!"],
    ["open bracket", "mcp-atlassian" + "[".repeat(200_000)],
  ])("handles 200 KB of %s in under 50 ms", (_label, spec) => {
    for (const ecosystem of ["pypi", "npm", "docker"] as const) {
      const start = performance.now();
      checkAdvisories({ ecosystem, spec });
      expect(performance.now() - start).toBeLessThan(50);
    }
  });
});
