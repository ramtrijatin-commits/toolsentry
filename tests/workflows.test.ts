import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { discover, discoverFromText } from "../src/core/discovery.js";
import { Engine } from "../src/core/engine.js";
import { runRules } from "../src/core/rules.js";
import { toSarif } from "../src/core/scorer.js";
import { AI_AGENT_ACTIONS, parseWorkflow } from "../src/core/workflows.js";

const ROOT = join(import.meta.dirname, "..");
const fixture = (name: string) => join(import.meta.dirname, "fixtures", "workflows", name);
const temp = mkdtempSync(join(tmpdir(), "toolsentry-workflows-"));
afterAll(() => rmSync(temp, { recursive: true, force: true }));

/** A temp project whose workflows are the given fixtures (or literal text). */
function project(name: string, files: Record<string, string>): string {
  const dir = join(temp, name);
  mkdirSync(join(dir, ".github", "workflows"), { recursive: true });
  for (const [file, from] of Object.entries(files)) {
    const to = join(dir, ".github", "workflows", file);
    if (from.endsWith(".yml")) copyFileSync(fixture(from), to);
    else writeFileSync(to, from);
  }
  return dir;
}

const scan = (text: string) => runRules(discoverFromText(text, "w.yml"));
const SHA = "0123456789abcdef0123456789abcdef01234567";
/** One agent job, pinned and read-only by default; `step` lines are added to the agent step, `job` lines to the job. */
const workflow = ({ on = "issues", step = "", job = "", uses = `openai/codex-action@${SHA}`, top = "", end = "permissions: { contents: read }\n" }) =>
  `${top}on: ${on}\njobs:\n  a:\n${job}    steps:\n      - uses: ${uses}\n${step}${end}`;
const prompt = (text: string) => scan(workflow({ on: "push", step: `        with:\n          prompt: "${text}"\n` }));
const KEY = "        with:\n          openai-api-key: ${{ secrets.OPENAI_API_KEY }}\n";

describe("MCP-12 fixtures", () => {
  it("fires on untrusted triggers with secrets and on pasted event text, with lines", async () => {
    const result = await new Engine().scan(project("bad", { "triage.yml": "unsafe.yml" }));
    expect(result.findings.map((f) => [f.ruleId, f.severity, f.serverName, f.line, f.detail])).toEqual([
      ["MCP-12", "critical", ".github/workflows/triage.yml", 9, "Job `triage` runs `anthropics/claude-code-action` on `issues`, `issue_comment`, which people without write access can trigger, and uses secrets: `ANTHROPIC_API_KEY`."],
      ["MCP-12", "critical", ".github/workflows/triage.yml", 14, 'Job `triage` pastes `github.event.issue.title`, `github.event.issue.body` into the "prompt" input of anthropics/claude-code-action.'],
      ["MCP-12", "critical", ".github/workflows/triage.yml", 22, "Job `shell` pastes `github.event.issue.title` into a run script."],
      ["MCP-12", "high", ".github/workflows/triage.yml", 9, "Job `triage` runs `anthropics/claude-code-action` without `permissions`, so its `GITHUB_TOKEN` gets the repository's default, which can be write access to everything."],
      ["MCP-12", "high", ".github/workflows/triage.yml", 18, "Job `shell` runs `google-github-actions/run-gemini-cli` without `permissions`, so its `GITHUB_TOKEN` gets the repository's default, which can be write access to everything."],
      ["MCP-12", "medium", ".github/workflows/triage.yml", 11, "Job `triage` runs `anthropics/claude-code-action@v1` without a full commit SHA or image digest, so the code can change without a change to the workflow."],
      ["MCP-12", "medium", ".github/workflows/triage.yml", 23, "Job `shell` runs `Google-GitHub-Actions/run-gemini-cli@v0` without a full commit SHA or image digest, so the code can change without a change to the workflow."],
    ]);
    expect(result.inventory).toMatchObject({ serverCount: 0, workflowCount: 1, errors: [] });
  });

  it("stays quiet on a pull_request-triggered, SHA-pinned, read-only agent workflow", async () => {
    const result = await new Engine().scan(project("good", { "review.yaml": "safe.yml" }));
    expect(result.findings).toEqual([]);
    expect(result.inventory).toMatchObject({ workflowCount: 1, errors: [] });
  });

  it("reports an alias bomb in under 100 ms instead of crashing", () => {
    const dir = project("laughs", { "w.yml": "billion-laughs.yml" });
    const times = [0, 1, 2].map(() => {
      const start = performance.now();
      expect(discover(dir).errors).toMatchObject([{ kind: "error", message: expect.stringContaining("aliases") }]);
      return performance.now() - start;
    });
    expect(Math.min(...times)).toBeLessThan(100);
  });
});

describe("MCP-12 triggers and secrets", () => {
  it.each(["pull_request_target", "[push, issue_comment]", "{ discussion: { types: [created] } }", "discussion_comment", '"issues"'])(
    "on: %s with a secret is Critical", (on) => {
      expect(scan(workflow({ on, step: KEY }))).toMatchObject([{ severity: "critical", line: 4 }]);
    });

  it.each(["pull_request", "push", "[schedule, workflow_dispatch]", "{ workflow_call: { secrets: { K: { required: true } } } }"])(
    "on: %s with a secret is clean", (on) => expect(scan(workflow({ on, step: KEY }))).toEqual([]));

  it("reads secrets from every level and spelling, and ignores GITHUB_TOKEN", () => {
    const names = (parts: Parameters<typeof workflow>[0]) => scan(workflow(parts))[0]?.detail.split("secrets: ")[1];
    expect(names({ top: "env:\n  K: ${{ secrets.TOP }}\n" })).toBe("`TOP`.");
    expect(names({ job: "    env:\n      K: ${{ SECRETS['IN_JOB'] }}\n" })).toBe("`IN_JOB`.");
    expect(names({ job: "    env:\n      K: ${{ toJSON(secrets) }}\n" })).toBe("`all secrets`.");
    expect(names({ step: "        env:\n          K: ${{ secrets.GITHUB_TOKEN }}\n" })).toBeUndefined();
    expect(names({ top: "%YAML 1.1\n---\n", step: KEY })).toBe("`OPENAI_API_KEY`.");
  });

  it("matches every listed action, in any case and with a sub-path, and nothing similar", () => {
    for (const action of AI_AGENT_ACTIONS) {
      expect(scan(workflow({ uses: `${action.toUpperCase()}/sub@${SHA}`, step: KEY })), action).toHaveLength(1);
    }
    for (const uses of ["openai/codex-action-docs@v1", "./openai/codex-action", "actions/checkout@v4"]) {
      expect(scan(workflow({ uses, step: KEY })), uses).toEqual([]);
    }
  });

  it("finds steps and triggers behind anchors", () => {
    const text = `x: &s\n  - uses: openai/codex-action@${SHA}\n    env: { K: "\${{ secrets.K }}" }\non: issues\njobs:\n  a: { steps: *s }\n  b: { steps: *s }\npermissions: read-all\n`;
    expect(scan(text).map((f) => f.line)).toEqual([6, 7]);
  });
});

describe("MCP-12 pasted event text", () => {
  it.each([
    "${{ github.event.comment.body }}", "${{github.event.pull_request.head.ref}}", "${{ github.head_ref }}",
    "${{ GitHub.Event.Issue.Title }}", "${{ github.event['issue']['body'] }}", "${{ github . event . issue . title }}",
    "${{ toJSON(github.event) }}", "${{ toJson( github.event.issue ) }}", "${{ join(github.event.commits.*.message) }}",
    "${{ github.event.review.body || 'none' }}", "ok ${{ github.sha }} ${{ format('{0}', github.event.discussion.title) }}",
  ])("%s in a prompt is Critical", (text) => {
    expect(prompt(text)).toMatchObject([{ severity: "critical", line: 7 }]);
  });

  it.each([
    "${{ github.event.issue.number }}", "${{ github.event.pull_request.head.sha }}", "${{ github.event.pull_request.base.ref }}",
    "${{ github.event.repository.name }}", "${{ github.event.inputs.message }}", "${{ github.event.label.name }}",
    "${{ contains(github.event.comment.body, '/review') }}", "github.event.issue.title", "${{ github.event.issue.title",
    "${{ github.event.issue.body_length }}", "${{ github.event.issue.title.length }}", "${{ env.OTHER }}",
  ])("%s in a prompt is clean", (text) => expect(prompt(text)).toEqual([]));

  it("follows env values, lets an inner value replace an outer one, and only checks inputs the model reads", () => {
    const top = "env:\n  T: ${{ github.event.issue.title }}\n";
    const step = "        with:\n          prompt: ${{ env.T }}\n";
    expect(scan(workflow({ top, step }))).toHaveLength(1);
    expect(scan(workflow({ top, step: `        env: { T: fixed }\n${step}` }))).toEqual([]);
    expect(scan(workflow({ step: "        with:\n          branch: ${{ github.head_ref }}\n" }))).toEqual([]);
  });
});

describe("MCP-12 permissions and pinning", () => {
  const brief = (text: string) => scan(text).map((f) => [f.severity, f.line]);

  it("reports write-all and a tag in a fixture with a safe trigger, and nothing in its narrowed job", async () => {
    const { findings } = await new Engine().scan(project("permissive", { "review.yml": "permissive.yml" }));
    expect(findings.map((f) => [f.ruleId, f.severity, f.line, f.detail])).toEqual([
      ["MCP-12", "high", 4, "Job `inherits` runs `openai/codex-action` with `permissions: write-all`, so its `GITHUB_TOKEN` can change everything in the repository."],
      ["MCP-12", "medium", 9, "Job `inherits` runs `actions/checkout@v4` without a full commit SHA or image digest, so the code can change without a change to the workflow."],
    ]);
  });

  it.each(["", "permissions:\n", "permissions: ~\n"])("no permissions (%j) is High on the job", (end) => {
    expect(brief(workflow({ end }))).toEqual([["high", 4]]);
  });

  it.each(["write-all", '"write-all"', "Write-All", "' write-all '"])("permissions: %s is High on its own line, at either level", (value) => {
    expect(brief(workflow({ end: `permissions: ${value}\n` }))).toEqual([["high", 6]]);
    expect(brief(workflow({ job: `    permissions: ${value}\n` }))).toEqual([["high", 4]]);
  });

  it.each(["{}", "read-all", "{ contents: read, pull-requests: write }"])("permissions: %s is clean, and replaces the workflow's in a job", (value) => {
    expect(scan(workflow({ end: `permissions: ${value}\n` }))).toEqual([]);
    expect(scan(workflow({ job: `    permissions: ${value}\n`, end: "permissions: write-all\n" }))).toEqual([]);
  });

  it.each(["@v1", "@main", "", "@", "@0123456", `@${SHA}0`, `@v1-${SHA}`, `@${SHA}@v1`])("openai/codex-action%s is an unpinned Medium", (ref) => {
    expect(brief(workflow({ uses: `"openai/codex-action${ref}"` }))).toEqual([["medium", 5]]);
  });

  it("accepts an upper-case SHA and a trailing comment", () => {
    expect(scan(workflow({ uses: `openai/codex-action@${SHA.toUpperCase()} # v1` }))).toEqual([]);
  });

  it("checks the other actions of the job, and only jobs that run an agent", () => {
    const steps = (...uses: string[]) => uses.map((u) => `      - uses: ${u}\n`).join("");
    expect(brief(workflow({ step: steps("./local", `docker://a@sha256:${"0".repeat(64)}`, `a/b@${SHA}`) }))).toEqual([]);
    for (const uses of ["docker://alpine:3", `docker://alpine:${SHA}`, `docker://a@${SHA}`, "a/b@v1"]) {
      expect(brief(workflow({ step: steps(uses) })), uses).toEqual([["medium", 6]]);
    }
    const plain = "  build:\n    permissions: write-all\n    steps:\n      - uses: actions/checkout@v4\n";
    expect(scan(workflow({ end: `${plain}permissions: read-all\n` }))).toEqual([]);
  });

  it("names each action once, lists at most five, and masks secrets", () => {
    const step = ["a/b@v1", "a/b@v1", "a/c@v1", "a/d@v1", "a/e@v1", "a/f@v1", "a/g@v1"].map((u) => `      - uses: ${u}\n`).join("");
    expect(scan(workflow({ step }))[0]?.detail).toContain("runs `a/b@v1`, `a/c@v1`, `a/d@v1`, `a/e@v1`, `a/f@v1` and 1 more without");
    const secret = `ghp_${"FAKE".repeat(9)}`;
    expect(scan(workflow({ step: `      - uses: a/b@${secret}\n` }))[0]?.detail).not.toContain(secret);
  });

  it.each(["@", "a@", "0", "docker:", "sha256:", "./", " "])("handles a 100 KB uses: made of %j in under 50 ms", (unit) => {
    const text = JSON.stringify({ jobs: { a: { steps: [{ uses: `openai/codex-action@${SHA}` }, { uses: `x${unit.repeat(Math.ceil(100_000 / unit.length))}x` }] } } });
    const times = [0, 1, 2].map(() => {
      const start = performance.now();
      scan(text);
      return performance.now() - start;
    });
    expect(Math.min(...times)).toBeLessThan(50);
  });
});

describe("MCP-12 input handling", () => {
  it("fails closed on a broken workflow that names an agent action, without quoting it", () => {
    const broken = "on: issues\njobs:\n  a: [hunter2\n";
    expect(discover(project("other-broken", { "ci.yml": broken })).errors).toEqual([]);
    const { errors } = discover(project("agent-broken", { "ci.yml": `${broken}# openai/codex-action\n` }));
    expect(errors).toMatchObject([{ kind: "error", line: expect.any(Number), message: expect.stringMatching(/^Invalid YAML \(/) }]);
    expect(JSON.stringify(errors)).not.toContain("hunter2");
  });

  it("leaves ordinary CI files out of a directory scan, and says so for an explicit file", async () => {
    const dir = project("plain", { "ci.yml": "on: push\njobs: { a: { steps: [{ run: npm test }] } }\n" });
    expect((await new Engine().scan(dir)).inventory).toMatchObject({ sources: [], workflowCount: 0, errors: [] });
    expect(discover(join(dir, ".github", "workflows", "ci.yml")).errors).toMatchObject([{ kind: "warning" }]);
    expect(discoverFromText("services: {}\n", "compose.yaml").errors).toMatchObject([{ kind: "error" }]);
    expect(discover(ROOT).workflows).toEqual([]);
  });

  it("honours --exclude, recursion, and never follows symlinks out of the project", () => {
    const dir = project("outer/inner", { "w.yml": "unsafe.yml" });
    expect(discover(join(temp, "outer")).workflows).toEqual([]);
    expect(discover(join(temp, "outer"), { recursive: true }).workflows).toHaveLength(1);
    expect(discover(dir, { exclude: [".github/workflows/*.yml"] }).workflows).toEqual([]);
    const linkedFile = project("linked-file", {});
    symlinkSync(fixture("unsafe.yml"), join(linkedFile, ".github", "workflows", "w.yml"));
    const linkedDir = join(temp, "linked-dir");
    mkdirSync(linkedDir);
    symlinkSync(join(dir, ".github"), join(linkedDir, ".github"));
    expect([discover(linkedFile).sources, discover(linkedDir).sources]).toEqual([[], []]);
  });

  it("survives unexpected shapes and doesn't print control characters", () => {
    for (const text of ["", "- a", "jobs: 3", "jobs: { a: null, b: { steps: 3 }, c: { steps: [null, 1, { uses: 5 }] } }", "on: 5\njobs: {}", "a: 1\n---\nb: 2"]) {
      expect(() => scan(text), text).not.toThrow();
    }
    const text = `on: issues\njobs:\n  "a\\e[2J\`\\u200b":\n    steps:\n      - uses: openai/codex-action@v1\n${KEY}`;
    const [finding] = scan(text);
    expect(finding!.detail).toContain("Job `a [2J <U+200B>`");
  });

  it.each(["${{ ", "${{ }}", "github.event.", "github.event.a.", "github.event['a']", "contains(", "secrets.", "env.", "tojson( ", "[ '", " . "])(
    "handles 100 KB of %s in under 50 ms", (unit) => {
      const evil = unit.repeat(Math.ceil(100_000 / unit.length));
      const text = JSON.stringify({ on: "issues", jobs: { a: { steps: [{ uses: "openai/codex-action@v1", with: { prompt: evil, input: `\${{ ${evil} }}` } }] } } });
      const times = [0, 1, 2].map(() => {
        const start = performance.now();
        parseWorkflow(text, "w.yml");
        return performance.now() - start;
      });
      expect(Math.min(...times)).toBeLessThan(50);
    });

  it.each(["[", "{a: ", "- ", "&a ", "? ", "a:\n", "*a ", "!!x ", "'"])("survives 20 KB of YAML made of %s", (unit) => {
    expect(parseWorkflow(unit.repeat(Math.ceil(20_000 / unit.length)), "w.yml").status).toMatch(/^(unreadable|not-a-workflow)$/);
  });

  it("doesn't resolve aliases past the limit (quadratic in the parser), or parse files over 512 KB", () => {
    const jobs = `jobs: { a: { steps: [{ uses: openai/codex-action@v1 }] } }\n`;
    const aliases = (n: number) => parseWorkflow(`${jobs}x: &x 1\ny: [${"*x, ".repeat(n)}]\n`, "w.yml");
    expect(aliases(90).status).toBe("agent");
    expect(aliases(101)).toMatchObject({ status: "unreadable", message: expect.stringContaining("aliases") });
    expect(parseWorkflow(`${jobs}#${"x".repeat(512 * 1024)}`, "w.yml")).toMatchObject({ status: "unreadable", message: expect.stringContaining("512 KB") });
  });

  it("gates in the CLI, can be suppressed by file, and carries SARIF metadata", async () => {
    const cli = (file: string) =>
      spawnSync(process.execPath, ["--import", "tsx", join(ROOT, "src/cli/index.ts"), "scan", fixture(file), "--no-save", "--fail-on", "low"], {
        env: { ...process.env, DATA_DIR: temp, NO_COLOR: "1" },
        encoding: "utf8",
      });
    expect(cli("unsafe.yml")).toMatchObject({ status: 1, stdout: expect.stringContaining("1 workflow") });
    expect(cli("safe.yml")).toMatchObject({ status: 0, stdout: expect.stringContaining("No findings") });
    expect(cli("billion-laughs.yml").status).toBe(2);
    const suppressions = [{ rule: "MCP-12", server: "unsafe.yml", reason: "reviewed test fixture" }];
    expect((await new Engine().scan(fixture("unsafe.yml"), { suppressions })).score).toBe(100);
    const run = toSarif(runRules(discover(fixture("unsafe.yml")))).runs[0]!;
    expect(run.tool.driver.rules.find((r) => r.id === "MCP-12")?.properties.tags).toEqual(expect.arrayContaining(["CWE-829", "MCP06:2025", "ASI01"]));
    expect(run.results.map((r) => r.locations[0]!.physicalLocation.region.startLine)).toEqual([9, 14, 22, 9, 18, 11, 23]);
  });
});
