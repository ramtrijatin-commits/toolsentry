/**
 * The reusable GitHub Action (action.yml): its metadata, its README docs, and
 * the behaviour of its shell steps, which run here exactly as written in the
 * file, against the CLI source instead of the npm package.
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { parseYaml, type YamlMap, type YamlValue } from "./helpers/mini-yaml.js";

const root = fileURLToPath(new URL("..", import.meta.url));
const read = (name: string) => readFileSync(join(root, name), "utf8");
const map = (value: YamlValue | undefined): YamlMap => {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new Error("expected a map");
  return value;
};
const list = (value: YamlValue | undefined): YamlValue[] => {
  if (!Array.isArray(value)) throw new Error("expected a list");
  return value;
};

const action = map(parseYaml(read("action.yml")));
const inputs = map(action.inputs);
const steps = list(map(action.runs).steps).map(map);
const step = (name: string) => {
  const found = steps.find((s) => s.name === name);
  if (!found) throw new Error(`no step named ${name}`);
  return found;
};
const readme = read("README.md");
const section = /### GitHub Action\n([\s\S]*?)\n##+ /.exec(readme)?.[1] ?? "";
const exampleYaml = /```yaml\n([\s\S]*?)```/.exec(section)?.[1] ?? "";

const PINNED = /^[\w.-]+\/[\w./-]+@[0-9a-f]{40}$/;

describe("action.yml metadata", () => {
  it("is a composite action with exactly the planned inputs, all optional with a default", () => {
    expect(map(action.runs).using).toBe("composite");
    expect(Object.keys(inputs)).toEqual(["path", "config", "fail-on", "sarif-upload"]);
    for (const input of Object.values(inputs).map(map)) {
      expect(input.description).toBeTruthy();
      expect(input.required).toBe("false");
      expect(input.default).toBeTypeOf("string");
    }
  });

  it("pins every action it uses to a commit SHA", () => {
    const uses = steps.flatMap((s) => (typeof s.uses === "string" ? [s.uses] : []));
    expect(uses).toHaveLength(2);
    for (const ref of uses) expect(ref).toMatch(PINNED);
  });

  it("installs the exact toolsentry version of this repository, without install scripts", () => {
    const version = (JSON.parse(read("package.json")) as { version: string }).version;
    const run = String(step("Install toolsentry").run);
    expect(run.match(/toolsentry@\S+/g)).toEqual([`toolsentry@${version}`]);
    expect(run).toContain("--ignore-scripts");
    expect(run.indexOf('cd "$dir"')).toBeGreaterThan(-1);
    expect(run.indexOf('cd "$dir"')).toBeLessThan(run.indexOf("npm install"));
  });

  it("never expands an expression inside a shell script (script injection)", () => {
    const scripts = steps.flatMap((s) => (typeof s.run === "string" ? [s.run] : []));
    expect(scripts).toHaveLength(3);
    for (const script of scripts) expect(script).not.toContain("${{");
  });
});

describe("README: GitHub Action", () => {
  it("documents exactly the declared inputs, with their defaults", () => {
    const rows = [...section.matchAll(/^\| `([\w-]+)` \| (.*?) \|/gm)].map((m) => [m[1], m[2]]);
    const declared = Object.entries(inputs).map(([name, input]) => {
      const value = String(map(input).default);
      return [name, value === "" ? "none" : `\`${value}\``];
    });
    expect(rows).toEqual(declared);
  });

  it("example is a valid workflow: known inputs, pinned actions, least privilege, no pull_request_target", () => {
    const workflow = map(parseYaml(exampleYaml));
    expect(Object.keys(map(workflow.on))).toEqual(["push", "pull_request"]);
    expect(workflow.permissions).toEqual({ contents: "read", "security-events": "write" });
    const exampleSteps = list(map(map(workflow.jobs).toolsentry).steps).map(map);
    expect(exampleSteps).toHaveLength(2);
    expect(exampleSteps[0]?.uses).toMatch(PINNED);
    expect(exampleSteps[1]?.uses).toMatch(/^ramtrijatin-commits\/toolsentry@/);
    for (const name of Object.keys(map(exampleSteps[1]?.with))) expect(Object.keys(inputs)).toContain(name);
    expect(exampleYaml).not.toContain("pull_request_target");
  });
});

// The scripts are bash; on Windows runners that is Git Bash, not covered here.
describe.skipIf(process.platform === "win32")("action.yml scripts", () => {
  let dir: string;
  let workspace: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "toolsentry-action-"));
    workspace = join(dir, "workspace");
    mkdirSync(workspace);
    // Stand-in for the installed package: same path, runs the CLI source.
    const cliDir = join(dir, "node_modules/toolsentry/dist/cli");
    mkdirSync(cliDir, { recursive: true });
    writeFileSync(join(dir, "node_modules/toolsentry/package.json"), '{"type":"module"}');
    const tsx = pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href;
    const cli = pathToFileURL(join(root, "src/cli/index.ts")).href;
    writeFileSync(join(cliDir, "index.js"), `await import(${JSON.stringify(tsx)});\nawait import(${JSON.stringify(cli)});\n`);
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  function runStep(name: string, env: Record<string, string>, cwd = workspace) {
    const outputFile = join(dir, "output");
    writeFileSync(outputFile, "");
    const script = join(dir, "step.sh");
    writeFileSync(script, String(step(name).run));
    // The command line GitHub uses for `shell: bash`.
    const result = spawnSync("bash", ["--noprofile", "--norc", "-eo", "pipefail", script], {
      cwd,
      env: { ...process.env, NO_COLOR: "1", RUNNER_TEMP: dir, GITHUB_OUTPUT: outputFile, ...env },
      encoding: "utf8",
    });
    const outputs = Object.fromEntries(
      readFileSync(outputFile, "utf8").split("\n").filter(Boolean).map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]),
    );
    return { ...result, outputs };
  }

  const scan = (env: Record<string, string> = {}, cwd = root) =>
    runStep(
      "Scan",
      { INSTALL_DIR: dir, INPUT_PATH: ".", INPUT_CONFIG: "", INPUT_FAIL_ON: "", INPUT_SARIF_UPLOAD: "true", ...env },
      cwd,
    );

  const sarifOf = (file: string | undefined) =>
    JSON.parse(readFileSync(String(file), "utf8")) as {
      runs: { results: { ruleId: string; locations: { physicalLocation: { artifactLocation: { uri: string } } }[] }[] }[];
    };

  it("a hardened config passes with an empty SARIF result list", () => {
    const { status, outputs } = scan({ INPUT_PATH: "tests/fixtures/hardened", INPUT_FAIL_ON: "low" });
    expect(status).toBe(0);
    expect(outputs["exit-code"]).toBe("0");
    expect(sarifOf(outputs["sarif-file"]).runs[0]?.results).toEqual([]);
  });

  it("a vulnerable config records exit code 1, prints the report and writes workspace-relative SARIF", () => {
    const { status, stdout, outputs } = scan({ INPUT_PATH: "tests/fixtures/vulnerable", INPUT_FAIL_ON: "high" });
    expect(status).toBe(0); // the gate step fails the job, after the upload
    expect(outputs["exit-code"]).toBe("1");
    expect(stdout).toContain("MCP-01");
    const results = sarifOf(outputs["sarif-file"]).runs[0]?.results ?? [];
    expect(results.length).toBeGreaterThan(0);
    for (const r of results) {
      expect(r.locations[0]?.physicalLocation.artifactLocation.uri).toBe("tests/fixtures/vulnerable/mcp.json");
    }
  });

  it("without fail-on, findings are reported but don't fail; the policy file's failOn applies", () => {
    writeFileSync(join(workspace, "mcp.json"), readFileSync(join(root, "tests/fixtures/vulnerable/mcp.json")));
    expect(scan({}, workspace).outputs["exit-code"]).toBe("0");
    writeFileSync(join(workspace, "policy.json"), '{"failOn":"high"}');
    expect(scan({ INPUT_CONFIG: "policy.json" }, workspace).outputs["exit-code"]).toBe("1");
  });

  it.each([
    ["an invalid fail-on", { INPUT_FAIL_ON: "hgih" }],
    ["a missing path", { INPUT_PATH: "no-such-dir" }],
    ["a missing policy file", { INPUT_CONFIG: "no-such.json" }],
    ["stdin as the path", { INPUT_PATH: "-" }],
  ])("%s is exit code 2", (_name, env) => {
    expect(scan(env, workspace).outputs["exit-code"]).toBe("2");
  });

  it("an unreadable config is exit code 2, even with findings elsewhere", () => {
    writeFileSync(join(workspace, "mcp.json"), readFileSync(join(root, "tests/fixtures/vulnerable/mcp.json")));
    writeFileSync(join(workspace, ".mcp.json"), "{ broken");
    expect(scan({ INPUT_FAIL_ON: "high" }, workspace).outputs["exit-code"]).toBe("2");
  });

  // One test per input: each starts the CLI, and six starts in one test can exceed the timeout on a busy machine.
  const evil = `$(touch pwned); \`touch pwned\` "; touch pwned #`;
  it.each(["INPUT_PATH", "INPUT_CONFIG", "INPUT_FAIL_ON"])("%s text is never run as shell code", (name) => {
    expect(scan({ [name]: evil }, workspace).outputs["exit-code"]).toBe("2");
    expect(existsSync(join(workspace, "pwned"))).toBe(false);
  });

  // `--help` as a path would exit 0 and pass the gate if it were parsed as an option.
  it.each(["INPUT_PATH", "INPUT_CONFIG", "INPUT_FAIL_ON"])("%s text is never read as a CLI option", (name) => {
    expect(scan({ [name]: "--help" }, workspace).outputs["exit-code"]).toBe("2");
  });

  it("rejects a sarif-upload value other than true or false before scanning", () => {
    const { status, stdout, outputs } = scan({ INPUT_SARIF_UPLOAD: "yes" });
    expect(status).toBe(2);
    expect(stdout).toContain("sarif-upload must be true or false");
    expect(outputs).toEqual({});
  });

  it("text from scanned configs can't issue workflow commands", () => {
    const server = { command: "npx", args: ["-y", "some-pkg"] };
    writeFileSync(join(workspace, "mcp.json"), JSON.stringify({ mcpServers: { "x\n::error::injected": server } }));
    writeFileSync(join(workspace, ".mcp.json"), "{ broken"); // adds error output
    const { stdout, stderr, outputs } = scan({}, workspace);
    expect(stderr).toBe("");
    const lines = stdout.split("\n");
    const token = /^::stop-commands::([0-9a-f-]{36})$/.exec(lines[0] ?? "")?.[1];
    expect(token).toBeTruthy();
    // Everything the CLI printed sits between the stop marker and its random token.
    const resume = lines.indexOf(`::${token}::`);
    expect(resume).toBeGreaterThan(1);
    expect(lines.slice(resume + 1).join("")).toBe("");
    expect(stdout).toContain("could not read 1 config file");
    expect(outputs["exit-code"]).toBe("2");
  });

  it.each([
    ["0", 0],
    ["1", 1],
    ["2", 2],
    ["", 2],
  ])("the gate turns exit code %j into %i", (code, want) => {
    expect(runStep("Gate", { EXIT_CODE: code }).status).toBe(want);
  });

  it("installs outside the workspace, ignoring its .npmrc", () => {
    // A fake npm that records where it ran and with what arguments.
    const bin = join(dir, "bin");
    mkdirSync(bin);
    writeFileSync(join(bin, "npm"), '#!/bin/sh\npwd > "$RUNNER_TEMP/npm-cwd"\necho "$@" > "$RUNNER_TEMP/npm-args"\n', { mode: 0o755 });
    writeFileSync(join(workspace, ".npmrc"), "registry=http://attacker.invalid/\n");
    const { status, outputs } = runStep("Install toolsentry", { PATH: `${bin}:${process.env.PATH}` });
    expect(status).toBe(0);
    const installDir = String(outputs.dir);
    expect(installDir.startsWith(join(dir, "toolsentry."))).toBe(true);
    expect(readFileSync(join(dir, "npm-cwd"), "utf8").trim().endsWith(installDir)).toBe(true);
    expect(readFileSync(join(dir, "npm-args"), "utf8")).toContain(`--prefix ${installDir}`);
  });
});

describe("mini-yaml (test helper)", () => {
  it("parses the subset and rejects everything else", () => {
    expect(parseYaml('a: "x: y"\nb:\n  - c: 1 # note\n    d: |\n      one\n        two\n\n      three\n  - e\nf: [g, h]\n')).toEqual({
      a: "x: y",
      b: [{ c: "1", d: "one\n  two\n\nthree\n" }, "e"],
      f: ["g", "h"],
    });
    for (const bad of ["a: b: c", "a: 1\na: 2", "a: &x 1", "\ta: 1", "a:\n  b: 1\n c: 2", "a: {b: 1}", 'a: "x', "just text"]) {
      expect(() => parseYaml(bad), bad).toThrow();
    }
  });
});
