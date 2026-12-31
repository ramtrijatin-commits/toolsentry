import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { discover, discoverFromJson } from "../src/core/discovery.js";
import { tokenizeScript } from "../src/core/launch.js";
import { extractPackage, runRules } from "../src/core/rules.js";

const fixture = (name: string) => fileURLToPath(new URL(`./fixtures/wrapped/${name}`, import.meta.url));
const VULNERABLE = "mcp-atlassian==0.23.0";
const spec = (command: string, ...args: string[]) => extractPackage(command, args)?.spec;
const rules = (server: Record<string, unknown>) => runRules(discoverFromJson({ mcpServers: { s: server } })).map((f) => f.ruleId);

describe("package rules behind wrappers: fixtures", () => {
  const findings = runRules(discover(fixture("affected.json")));
  const on = (server: string) => findings.filter((f) => f.serverName === server);

  it.each(["sh-vulnerable", "zsh-vulnerable"])("%s fires MCP-13 with its citation", (server) => {
    const [f, ...rest] = on(server);
    expect(rest).toEqual([]);
    expect(f?.ruleId).toBe("MCP-13");
    expect(f?.detail).toContain("CVE-2026-152979");
  });

  it("an unversioned known server behind `bash -lc` fires MCP-14 and MCP-07", () => {
    expect(on("bash-unversioned").map((f) => f.ruleId)).toEqual(expect.arrayContaining(["MCP-14", "MCP-07"]));
  });

  it.each([
    ["dash-unpinned", ["MCP-07"]],
    ["env-unpinned", ["MCP-07"]],
    ["sudo-unpinned", ["MCP-07"]],
    ["exec-unpinned", ["MCP-05", "MCP-07"]], // MCP-05 already reports `exec` as the launch command
  ])("%s fires MCP-07", (server, expected) => {
    expect(on(server).map((f) => f.ruleId)).toEqual(expected);
    expect(on(server).at(-1)?.detail).toContain("`npx` runs `some-mcp-server` without a pinned version with auto-install");
  });

  it("fixed, pinned and non-package commands stay clean", () => {
    expect(runRules(discover(fixture("clean.json")))).toEqual([]);
  });
});

describe("extractPackage behind wrappers", () => {
  it.each<[string, string[]]>([
    ["sh", ["-c", `uvx ${VULNERABLE}`]],
    ["/bin/bash", ["-lc", `uvx ${VULNERABLE}`]],
    ["bash", ["-l", "-c", `uvx ${VULNERABLE}`]],
    ["bash", ["-c", "-l", `uvx ${VULNERABLE}`]],
    ["bash", ["--login", "-euo", "pipefail", "-c", `uvx ${VULNERABLE}`]],
    ["sh", ["-c", "--", `uvx ${VULNERABLE}`]],
    ["sh", ["-c", `/usr/local/bin/uvx "${VULNERABLE}" --token "$TOKEN"`]],
    ["sh", ["-c", `A=1 B='x y' exec uvx ${VULNERABLE}`]],
    ["sh", ["-c", `cd "$HOME/app" && uvx \\\n  ${VULNERABLE}; # start`]],
    ["sh", ["-c", `uvx mcp-atlas"sian"==0.23.0`]],
    ["sh", ["-c", `npx -y first@1.0.0 && uvx ${VULNERABLE}`]],
    ["sh", ["-c", `uvx ${VULNERABLE} && npx "$OTHER"`]],
    ["env", ["-i", "-u", "X", "A=1", "uvx", VULNERABLE]],
    ["/usr/bin/env", ["uvx", VULNERABLE]],
    ["sudo", ["-nE", "-uroot", "--group=mcp", "--", "A=1", "uvx", VULNERABLE]],
    ["sudo", ["env", "A=1", "sh", "-c", `exec uvx ${VULNERABLE}`]],
    ["exec", ["-a", "name", "uvx", VULNERABLE]],
    ["cmd", ["/c", "uvx", VULNERABLE]],
    ["cmd", ["/c", "sh", "-c", `uvx ${VULNERABLE}`]],
  ])("%s %j", (command, args) => {
    expect(extractPackage(command, args)).toMatchObject({ ecosystem: "pypi", runner: "uvx", spec: VULNERABLE });
  });

  it.each<[string, string, ...string[]]>([
    ["substitution", "sh", "-c", `uvx ${VULNERABLE} --token $(cat token)`],
    ["substitution in quotes", "sh", "-c", `uvx ${VULNERABLE} "$(cat token)"`],
    ["backticks", "sh", "-c", `uvx ${VULNERABLE} \`date\``],
    ["pipe", "sh", "-c", `uvx ${VULNERABLE} | tee log`],
    ["redirection", "sh", "-c", `uvx ${VULNERABLE} 2>log`],
    ["background job", "sh", "-c", `uvx ${VULNERABLE} & wait`],
    ["subshell", "sh", "-c", `(uvx ${VULNERABLE})`],
    ["brace expansion", "sh", "-c", "uvx {a,b}"],
    ["open quote", "sh", "-c", `uvx "${VULNERABLE}`],
    ["trailing backslash", "sh", "-c", `uvx ${VULNERABLE} \\`],
    ["ANSI-C quoting", "sh", "-c", "uvx $'mcp-atlassian'"],
    ["unknown package", "sh", "-c", 'npx -y "$@"', "--", "pkg"],
    ["unknown runner", "sh", "-c", `$RUNNER ${VULNERABLE}`],
    ["no script", "sh", "-c"],
    ["empty script", "sh", "-c", ""],
    ["script file", "sh", "start.sh"],
    ["unknown shell option", "bash", "--rcfile", "x", "-c", `uvx ${VULNERABLE}`],
    ["unknown env option", "env", "-S", `uvx ${VULNERABLE}`],
    ["env without a command", "env", "A=1"],
    ["unknown sudo option", "sudo", "--nope", "uvx", VULNERABLE],
    ["ordinary command", "sh", "-c", "node server.js"],
  ])("extracts nothing: %s", (_label, command, ...args) => {
    expect(extractPackage(command, args)).toBeUndefined();
  });

  it("stops at deep nesting", () => {
    const nested = Array.from({ length: 5_000 }, () => "env");
    expect(spec("env", ...nested, "uvx", VULNERABLE)).toBeUndefined();
  });
});

describe("tokenizeScript", () => {
  it("handles quoting the way a POSIX shell does", () => {
    expect(tokenizeScript(`a 'b c' "d \\"e\\" \\n" f\\ g '' "$H/x" \${Y}`)).toEqual([["a", "b c", 'd "e" \\n', "f g", "", "$H/x", "${Y}"]]);
    expect(tokenizeScript("a && b || c; d\ne # f && g\nh#i")).toEqual([["a"], ["b"], ["c"], ["d"], ["e"], ["h#i"]]);
  });

  it("gives up on oversized scripts and stays fast on adversarial ones", () => {
    expect(tokenizeScript("a ".repeat(40_000))).toBeUndefined();
    for (const unit of ["$", "${", "${A", "$A", "\\", "'", '"', "a ", "a;", "#", "&&", '"$A']) {
      const script = unit.repeat(Math.floor(65_536 / unit.length));
      // Best of five: the cost of the algorithm, not of whatever else the machine is doing.
      const runs = Array.from({ length: 5 }, () => {
        const start = performance.now();
        tokenizeScript(script);
        return performance.now() - start;
      });
      expect(Math.min(...runs), unit).toBeLessThan(50);
    }
  });
});

describe("rules that use the package's arguments", () => {
  it("MCP-06 sees paths and mounts behind a wrapper", () => {
    expect(rules({ command: "sh", args: ["-c", "npx -y @modelcontextprotocol/server-filesystem@2026.7.10 /"] })).toContain("MCP-06");
    expect(rules({ command: "sudo", args: ["docker", "run", "-v", "/:/data", "ghcr.io/o/img:1.4.2"] })).toContain("MCP-06");
    expect(rules({ command: "cmd", args: ["/c", "npx", "-y", "@modelcontextprotocol/server-filesystem@2026.7.10", "/"] })).toContain("MCP-06");
  });

  it("MCP-05 sees a shell package behind a wrapper, and still reports a bare `bash`", () => {
    expect(rules({ command: "env", args: ["npx", "-y", "@wonderwhy-er/desktop-commander@0.2.3"] })).toEqual(["MCP-05"]);
    expect(rules({ command: "bash", args: ["-c", "npx -y some-mcp-server@1.2.3"] })).toEqual(["MCP-05"]);
  });
});
