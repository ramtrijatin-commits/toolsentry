import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createApp } from "../src/api/server.js";
import { Engine } from "../src/core/engine.js";
import { exceedsThreshold, toSarif } from "../src/core/scorer.js";
import {
  CONFIG_FILENAME,
  MAX_CONFIG_BYTES,
  loadPolicyConfig,
  parsePolicyConfig,
  PolicyConfigError,
  policyWarnings,
  resolvePolicy,
} from "../src/core/policy-config.js";

const cliPath = fileURLToPath(new URL("../src/cli/index.ts", import.meta.url));

/** Triggers MCP-03 (critical) + MCP-02 (high) on `remote`, MCP-07 (medium) on `local`. */
const MCP_CONFIG = {
  mcpServers: {
    remote: { url: "http://mcp.example.com/sse" },
    local: { command: "npx", args: ["-y", "some-mcp-server"] },
  },
};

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

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "toolsentry-policy-"));
  dataDir = mkdtempSync(join(tmpdir(), "toolsentry-policy-data-"));
  write("mcp.json", MCP_CONFIG);
});
afterEach(() => {
  rmSync(root, { recursive: true, force: true });
  rmSync(dataDir, { recursive: true, force: true });
});

describe("policy config schema", () => {
  it("accepts a full valid config", () => {
    const config = parsePolicyConfig({
      $schema: "https://example.com/schema.json",
      exclude: ["tests/fixtures/**"],
      failOn: "high",
      rules: { "MCP-08": { enabled: false }, "MCP-07": { severity: "low" } },
    });
    expect(config.failOn).toBe("high");
    expect(config.rules?.["MCP-07"]?.severity).toBe("low");
  });

  it("rejects unknown keys, unknown rules and bad values with path-qualified errors", () => {
    expect(() => parsePolicyConfig({ failon: "high" }, "cfg.json")).toThrow(/cfg\.json: .*failon/);
    expect(() => parsePolicyConfig({ rules: { "MCP-99": { enabled: false } } })).toThrow(/rules\.MCP-99: unknown rule/);
    expect(() => parsePolicyConfig({ rules: { "MCP-01": { severity: "info" } } })).toThrow(/rules\.MCP-01\.severity/);
    expect(() => parsePolicyConfig({ rules: { "MCP-01": { enable: false } } })).toThrow(/rules\.MCP-01/);
    expect(() => parsePolicyConfig({ failOn: "urgent" })).toThrow(/failOn/);
    expect(() => parsePolicyConfig([])).toThrow(PolicyConfigError);
    expect(() => parsePolicyConfig({ rules: [] })).toThrow(/rules/);
  });

  it("rejects prototype-pollution keys in rules", () => {
    expect(() => parsePolicyConfig(JSON.parse('{"rules":{"__proto__":{"enabled":false}}}'))).toThrow(/__proto__/);
    expect(() => parsePolicyConfig(JSON.parse('{"rules":{"constructor":{}}}'))).toThrow(/rules/);
  });

  it("applies the --exclude safety rules to file excludes", () => {
    expect(() => parsePolicyConfig({ exclude: ["../outside/**"] })).toThrow(/exclude\.0: .*"\.\."/);
    expect(() => parsePolicyConfig({ exclude: ["/etc/**"] })).toThrow(/exclude\.0/);
  });
});

describe("resolvePolicy precedence (CLI > file > defaults)", () => {
  const file = parsePolicyConfig({ exclude: ["a/**"], failOn: "medium", rules: { "MCP-07": { severity: "low" } } });

  it("defaults when neither is set", () => {
    expect(resolvePolicy(undefined, {})).toEqual({ rules: {}, suppressions: [] });
  });
  it("file values apply when no CLI flag is given", () => {
    expect(resolvePolicy(file, {})).toEqual({ exclude: ["a/**"], failOn: "medium", rules: file.rules, suppressions: [] });
  });
  it("CLI flags override the file; --exclude replaces the file list", () => {
    expect(resolvePolicy(file, { exclude: ["b"], failOn: "critical" })).toEqual({
      exclude: ["b"],
      failOn: "critical",
      rules: file.rules,
      suppressions: [],
    });
  });
});

describe("loadPolicyConfig", () => {
  it("auto-loads from the scan root, or the directory of a target file", () => {
    expect(loadPolicyConfig(root)).toBeUndefined();
    write(CONFIG_FILENAME, { failOn: "low" });
    expect(loadPolicyConfig(root)?.config.failOn).toBe("low");
    expect(loadPolicyConfig(join(root, "mcp.json"))?.config.failOn).toBe("low");
  });

  it("errors on invalid JSON without echoing file content", () => {
    write(CONFIG_FILENAME, "SECRET-CONTENT-sk-live-123 {");
    let message = "";
    try {
      loadPolicyConfig(root);
    } catch (err) {
      message = (err as Error).message;
    }
    expect(message).toMatch(/not valid JSON/);
    expect(message).not.toContain("SECRET");
  });

  it("errors on a missing --config file and an oversized file", () => {
    expect(() => loadPolicyConfig(root, join(root, "nope.json"))).toThrow(/not found/);
    write("big.json", `{"exclude": [], "$schema": "${"x".repeat(MAX_CONFIG_BYTES)}"}`);
    expect(() => loadPolicyConfig(root, join(root, "big.json"))).toThrow(/too large/);
  });

  it("refuses an auto-discovered config symlinked outside the scan root", () => {
    const outside = mkdtempSync(join(tmpdir(), "toolsentry-policy-outside-"));
    try {
      writeFileSync(join(outside, "x.json"), JSON.stringify({ failOn: "low" }));
      symlinkSync(join(outside, "x.json"), join(root, CONFIG_FILENAME));
      expect(() => loadPolicyConfig(root)).toThrow(/outside the scan root/);
      // An explicit --config outside the root is fine for local CLI use.
      expect(loadPolicyConfig(root, join(outside, "x.json"))?.config.failOn).toBe("low");
    } finally {
      rmSync(outside, { recursive: true, force: true });
    }
  });
});

describe("engine rule overrides", () => {
  it("disables rules and re-labels severities", async () => {
    const engine = new Engine();
    const base = await engine.scan(root, { persist: false });
    expect(base.findings.map((f) => f.ruleId)).toEqual(expect.arrayContaining(["MCP-02", "MCP-03", "MCP-07"]));

    const tuned = await engine.scan(root, {
      persist: false,
      rules: { "MCP-03": { enabled: false }, "MCP-07": { severity: "low" } },
    });
    expect(tuned.findings.some((f) => f.ruleId === "MCP-03")).toBe(false);
    expect(tuned.findings.filter((f) => f.ruleId === "MCP-07").every((f) => f.severity === "low")).toBe(true);
    expect(tuned.counts.critical).toBe(0);
    expect(tuned.score).toBeGreaterThan(base.score);
    // still sorted most-severe first
    expect(tuned.findings.at(-1)?.severity).toBe("low");
    // overridden severities reach SARIF result levels
    const sarif = toSarif(tuned.findings);
    expect(sarif.runs[0]!.results.filter((r) => r.ruleId === "MCP-07").map((r) => r.level)).toEqual(["note"]);
  });

  it("warns when a Critical rule is downgraded or disabled", () => {
    expect(policyWarnings({ "MCP-01": { severity: "low" } })).toEqual([expect.stringMatching(/downgrades Critical rule MCP-01/)]);
    expect(policyWarnings({ "MCP-03": { enabled: false } })).toEqual([expect.stringMatching(/disables Critical rule MCP-03/)]);
    expect(policyWarnings({ "MCP-07": { severity: "low" }, "MCP-01": { severity: "critical" } })).toEqual([]);
  });
});

describe("file + CLI precedence end to end (in-process, same wiring as the CLI)", () => {
  /** Mirrors `toolsentry scan` wiring: load → resolve → scan → gate. */
  const run = async (cliFlags: { exclude?: string[]; failOn?: "critical" | "high" | "medium" | "low" }) => {
    const policy = resolvePolicy(loadPolicyConfig(root)?.config, cliFlags);
    const result = await new Engine().scan(
      { path: root, recursive: true, ...(policy.exclude ? { exclude: [...policy.exclude] } : {}) },
      { persist: false, rules: policy.rules },
    );
    return { result, exit: policy.failOn && exceedsThreshold(result.findings, policy.failOn) ? 1 : 0 };
  };

  it("file failOn/rules/exclude apply; CLI --fail-on and --exclude override them", async () => {
    write("packages/app/mcp.json", MCP_CONFIG);
    expect((await run({})).exit).toBe(0); // no failOn anywhere → defaults never fail
    write(CONFIG_FILENAME, { failOn: "medium" });
    expect((await run({})).exit).toBe(1);

    write(CONFIG_FILENAME, {
      failOn: "medium",
      exclude: ["packages/**"],
      rules: { "MCP-02": { enabled: false }, "MCP-03": { enabled: false }, "MCP-07": { severity: "low" } },
    });
    const fromFile = await run({});
    expect(fromFile.exit).toBe(0); // only a downgraded low finding left, below failOn=medium
    expect(fromFile.result.findings.map((f) => `${f.ruleId}:${f.severity}`)).toEqual(["MCP-07:low"]);
    expect(fromFile.result.inventory.sources).toHaveLength(1);

    const overridden = await run({ failOn: "low", exclude: ["other/**"] });
    expect(overridden.exit).toBe(1);
    expect(overridden.result.inventory.sources).toHaveLength(2); // packages/ no longer excluded
  });
});

// CLI tests spawn the real binary; kept to two so parallel timing tests stay stable.
describe("CLI with toolsentry.config.json", () => {
  it("--config selects a file outside the scan root; file failOn sets the exit code; downgrade warns", () => {
    const outside = mkdtempSync(join(tmpdir(), "toolsentry-policy-cfg-"));
    try {
      const policyPath = join(outside, "policy.json");
      writeFileSync(policyPath, JSON.stringify({ failOn: "high", rules: { "MCP-03": { severity: "medium" } } }));
      const run = cli(["scan", root, "--no-save", "--config", policyPath]);
      expect(run.status).toBe(1); // MCP-02 is high
      expect(run.stdout).toContain(`Policy: ${policyPath}`);
      expect(run.stderr).toMatch(/warning: policy downgrades Critical rule MCP-03 .* to medium/);
    } finally {
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it("an invalid file exits 2 with a path-qualified error", () => {
    write(CONFIG_FILENAME, { rules: { "MCP-01": { severity: "severe" } } });
    const run = cli(["scan", root, "--no-save", "--json"]);
    expect(run.status).toBe(2);
    expect(run.stdout).toBe("");
    expect(run.stderr).toContain(CONFIG_FILENAME);
    expect(run.stderr).toMatch(/rules\.MCP-01\.severity/);
  });
});

describe("HTTP API ignores policy config", () => {
  it("does not load toolsentry.config.json and rejects config-path input", async () => {
    write(CONFIG_FILENAME, { rules: { "MCP-03": { enabled: false }, "MCP-02": { enabled: false }, "MCP-07": { enabled: false } } });
    const app = createApp({ scanRoot: root, engine: new Engine() });
    const ok = await app.request("/v1/scan", { method: "POST", body: JSON.stringify({ path: "." }) });
    expect(ok.status).toBe(200);
    const body = (await ok.json()) as { findings: Array<{ ruleId: string }> };
    expect(body.findings.map((f) => f.ruleId)).toContain("MCP-03");

    for (const extra of [{ configPath: CONFIG_FILENAME }, { config: CONFIG_FILENAME }, { rules: {} }]) {
      const res = await app.request("/v1/scan", { method: "POST", body: JSON.stringify({ path: ".", ...extra }) });
      expect(res.status).toBe(400);
    }
  });
});
