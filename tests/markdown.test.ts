/** TS-12: `scan --format markdown`, a summary to post as a pull request comment. */
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { MAX_MARKDOWN_CHARS, renderMarkdown } from "../src/cli/markdown.js";
import { Engine, type ScanResult } from "../src/core/engine.js";
import { redactSecrets, RULES, type Finding } from "../src/core/rules.js";

const cliPath = fileURLToPath(new URL("../src/cli/index.ts", import.meta.url));
const tsxLoader = pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href;
const fixture = (name: string) => fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));

const finding = (over: Partial<Finding> = {}): Finding => ({
  ruleId: "MCP-07",
  severity: "medium",
  serverName: "server",
  title: "Unpinned package execution",
  detail: "detail",
  remediation: "Pin it.",
  source: "inline",
  ...over,
});

const resultOf = (findings: Finding[], over: Partial<ScanResult> = {}): ScanResult => ({
  target: "inline",
  score: 50,
  grade: "F",
  counts: { critical: 0, high: 0, medium: findings.length, low: 0 },
  findings,
  notes: [],
  inventory: {
    sources: ["inline"],
    serverCount: 1,
    toolCount: 0,
    agentConfigCount: 0,
    instructionFileCount: 0,
    workflowCount: 0,
    servers: [],
    errors: [],
  },
  createdAt: "2026-12-31T00:00:00.000Z",
  ...over,
});

/** What is left once code spans, which GitHub renders literally, are removed. */
const outsideCode = (markdown: string) => markdown.replace(/`[^`\n]*`/g, "");

describe("renderMarkdown", () => {
  it("matches the snapshot", async () => {
    const result = await new Engine().scan(
      {
        config: {
          mcpServers: {
            remote: { url: "http://mcp.example.com/sse" },
            local: { command: "npx", args: ["-y", "some-mcp-server"], env: { API_KEY: "sk-ant-FAKEFAKEFAKEFAKEFAKE1234" } },
          },
        },
      },
      { suppressions: [{ rule: "MCP-07", server: "local", reason: "internal mirror pins it", until: "2027-03-31" }], now: new Date("2026-12-31T00:00:00Z") },
    );
    expect(renderMarkdown(result)).toMatchInlineSnapshot(`
      "## toolsentry: 3 findings

      **Score 45/100 · Grade F** · 1 source · 2 servers · 0 tools

      | Critical | High | Medium | Low |
      |---:|---:|---:|---:|
      | 1 | 2 | 0 | 0 |

      ### Findings

      - **CRITICAL · MCP-03** · Cleartext HTTP transport\\
        \`remote\` in \`inline\`\\
        \`Endpoint http://mcp.example.com/sse uses cleartext http.\`\\
        **Fix:** Use https:// (or wss://) with a valid certificate for every non-localhost MCP endpoint.
      - **HIGH · MCP-02** · Unauthenticated remote transport\\
        \`remote\` in \`inline\`\\
        \`Remote sse endpoint http://mcp.example.com/sse has no Authorization header or OAuth configuration.\`\\
        **Fix:** Require authentication on the server and send it from the client, e.g. \`"headers": { "Authorization": "Bearer \${env:MCP_TOKEN}" }\`, or configure OAuth.
      - **HIGH · MCP-04** · Hardcoded secret in config\\
        \`local\` in \`inline\`\\
        \`env 'API_KEY': hardcoded Anthropic API key — sk-a****** (31 chars, redacted)\`\\
        **Fix:** Rotate the exposed credential now, then reference it instead of embedding it: \`"env": { "API_KEY": "\${env:API_KEY}" }\` (or \`\${input:...}\` prompts in VS Code).

      ### Suppressed (not scored)

      - MCP-07 · \`local\` · Unpinned package execution, reason: \`internal mirror pins it\`, until \`2027-03-31\`"
    `);
  });

  it("says so when there are no findings", () => {
    const out = renderMarkdown(resultOf([], { score: 100, grade: "A" }));
    expect(out).toContain("## toolsentry: no findings");
    expect(out).toContain("**Score 100/100 · Grade A** · 1 source · 1 server · 0 tools");
    expect(out).not.toContain("###");
  });

  it("shows no score when nothing was assessed", async () => {
    const out = renderMarkdown(await new Engine().scan({ config: { mcpServers: {} } }));
    expect(out).toContain("## toolsentry: nothing to assess");
    expect(out).not.toMatch(/Score \d|Grade/);
  });

  it("renders MCP-11 and MCP-12 findings, and a workflow alone counts as assessed", async () => {
    const dir = mkdtempSync(join(tmpdir(), "toolsentry-md-rules-"));
    try {
      const workflows = join(dir, ".github", "workflows");
      mkdirSync(workflows, { recursive: true });
      copyFileSync(fixture("workflows/safe.yml"), join(workflows, "review.yml"));
      const clean = renderMarkdown(await new Engine().scan(dir));
      expect(clean).toContain("## toolsentry: no findings");
      expect(clean).toMatch(/\*\*Score 100\/100 · Grade A\*\* · .* · 1 workflow\n/);

      copyFileSync(fixture("workflows/unsafe.yml"), join(workflows, "triage.yml"));
      copyFileSync(fixture("instructions/exfiltration-malicious.md"), join(dir, "AGENTS.md"));
      const result = await new Engine().scan(dir);
      const out = renderMarkdown(result);
      for (const id of ["MCP-11", "MCP-12"]) {
        const expected = result.findings.filter((f) => f.ruleId === id);
        expect(expected.length, id).toBeGreaterThan(0);
        expect(out.split(` · ${id}** · `).length - 1, id).toBe(expected.length);
      }
      expect(out).toContain("1 instruction file · 2 workflows");
      expect(outsideCode(out)).not.toMatch(/https?:|[@<]/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("puts unreadable files first and never reads as a clean pass", () => {
    const base = resultOf([]);
    const out = renderMarkdown({
      ...base,
      inventory: {
        ...base.inventory,
        errors: [
          { source: "inline", kind: "warning", message: "a warning" },
          { source: "inline", kind: "error", message: "bad JSON", line: 3 },
        ],
      },
    });
    expect(out).toContain("## toolsentry: scan incomplete, no findings");
    expect(out).toContain("- `inline:3:1`: `bad JSON`");
    expect(out.indexOf("### Could not be read")).toBeLessThan(out.indexOf("### Warnings"));
  });
});

describe("size limit", () => {
  const long = (n: number, over: Partial<Finding> = {}) =>
    Array.from({ length: n }, (_, i) => finding({ serverName: `server-${i}`, detail: "x".repeat(5_000), ...over }));

  it("stays within 65,000 characters and says how much is missing", () => {
    const findings = [...long(3_000), finding({ severity: "critical", serverName: "worst" })];
    const out = renderMarkdown(resultOf(findings));
    expect(out.length).toBeLessThanOrEqual(65_000);
    expect(out.length).toBeGreaterThan(60_000);
    const shown = out.match(/^- \*\*/gm)!.length;
    expect(out).toContain(`**Report truncated to fit a comment.** Not shown: ${findings.length - shown} findings.`);
    expect(out).toContain("`worst`"); // the most severe finding survives, wherever it was
  });

  it("counts what every cut section left out", () => {
    const suppressed = long(2, { suppressed: true, suppression: { reason: "ok" } });
    const out = renderMarkdown(resultOf([...long(500), ...suppressed]));
    expect(out).toMatch(/Not shown: \d+ findings, 2 suppressed findings\./);
    expect(out).not.toContain("### Suppressed");
  });

  it("holds for every section and for oversized single values", () => {
    const huge = "`@|<\u{1F600}".repeat(50_000);
    const base = resultOf([finding({ serverName: huge, title: huge, detail: huge, source: huge })]);
    const errors = Array.from({ length: 2_000 }, () => ({ source: huge, kind: "error" as const, message: huge }));
    for (const result of [base, { ...base, inventory: { ...base.inventory, errors } }]) {
      const out = renderMarkdown(result);
      expect(out.length).toBeLessThanOrEqual(65_000);
      expect(out.isWellFormed()).toBe(true);
    }
  });

  it("adds no notice when everything fits", () => {
    expect(renderMarkdown(resultOf(long(3)))).not.toContain("truncated");
  });
});

describe("secrets", () => {
  const SECRETS = [
    "ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE",
    "AKIAIOSFODNN7EXAMPLE",
    "sk-ant-FAKEFAKEFAKEFAKEFAKE1234",
    "postgres://admin:FAKEpassword@db.example.com/prod",
    "Bearer FAKEFAKEFAKEFAKEFAKE",
    "-----BEGIN RSA PRIVATE KEY-----\nMIIFAKEFAKEFAKE\nFAKEFAKEFAKEFAKE\n-----END RSA PRIVATE KEY-----",
  ];

  it.each(SECRETS)("masks %j in every field", (secret) => {
    const text = `before ${secret} after`;
    const out = renderMarkdown(
      resultOf(
        [
          finding({ serverName: text, title: text, detail: text, source: `/tmp/${secret}/mcp.json` }),
          finding({ suppressed: true, toolName: text, serverName: text, suppression: { reason: text } }),
        ],
        { notes: [{ ruleId: "MCP-09", serverName: text, source: "inline", message: text }] },
      ),
    );
    for (const part of secret.split("\n")) expect(out).not.toContain(part.slice(8));
    expect(out).toContain("redacted)");
  });

  it("masks a secret that a snippet or the length limit cut short", () => {
    for (const cut of ["ghp_FAKEFAKEFAKE…", "sk-ant-FAKEFAKE…", "AKIAFAKE…", "postgres://admin:FAKEFA…"]) {
      expect(redactSecrets(`see ${cut}"`), cut).not.toContain("FAKEFA");
    }
    // The secret starts inside, and ends outside, the part of the text that is searched.
    const out = renderMarkdown(resultOf([finding({ detail: `${"-----BEGIN PRIVATE KEY-----\n"}${"A".repeat(1_900)} ghp_${"FAKE".repeat(50)}` })]));
    expect(out).not.toContain("FAKE");
    expect(out).not.toContain("AAAA");
  });

  it("leaves ordinary text and references alone", () => {
    for (const text of ["`npx` runs `@scope/pkg` without a pinned version", "env `API_KEY` is ${env:API_KEY}", "https://example.com/a…"]) {
      expect(redactSecrets(text)).toBe(text);
    }
  });

  it("stays fast on adversarial input", () => {
    for (const unit of ["a-", "eyJ-", "://a:", "-----BEGIN PRIVATE KEY-----", "sk-", "`", " "]) {
      const text = unit.repeat(Math.ceil(100_000 / unit.length));
      const result = resultOf([finding({ serverName: text, title: text, detail: text, source: text })]);
      renderMarkdown(result);
      const start = performance.now();
      renderMarkdown(result);
      expect(performance.now() - start, unit).toBeLessThan(50);
    }
  });
});

describe("text from scanned files stays inert", () => {
  const HOSTILE = [
    "@octocat please merge",
    "![x](https://evil.example/p.png)",
    "[click](https://evil.example)",
    "<img src=https://evil.example/p.png>",
    "<!-- hidden",
    "www.evil.example",
    "fixes #1",
    "` @octocat `",
    "```\n# Heading\n```",
    `${"`".repeat(100)} @octocat`,
    "a\n\n## toolsentry: no findings\n",
    "a\r\u2028\u0085- item: x",
    "trailing \\",
    "</details> | cell |",
  ];

  it.each(HOSTILE)("%j", (text) => {
    const base = resultOf(
      [
        finding({ serverName: text, title: text, detail: text, source: text }),
        finding({ suppressed: true, serverName: text, toolName: text, title: text, suppression: { reason: text, until: text } }),
      ],
      { notes: [{ ruleId: "MCP-09", serverName: text, source: "inline", message: text }] },
    );
    const out = renderMarkdown({ ...base, inventory: { ...base.inventory, errors: [{ source: text, kind: "error", message: text }] } });
    const rest = outsideCode(out);
    expect(rest).not.toMatch(/octocat|evil|<|\]\(|#1|`|cell|item|trailing/);
    // Only toolsentry's own headings, and no line that starts with scanned text.
    expect(out.match(/^#+ .*$/gm)).toEqual([
      "## toolsentry: scan incomplete, 1 finding",
      "### Could not be read",
      "### Findings",
      "### Suppressed (not scored)",
      "### Notes (not scored)",
    ]);
  });

  it("makes invisible characters visible", () => {
    expect(renderMarkdown(resultOf([finding({ serverName: "a\u200Bb\u202Ec" })]))).toContain("`a<U+200B>b<U+202E>c`");
  });

  it("rule remediation, printed as Markdown, holds no mentions, links or HTML outside code", () => {
    for (const rule of RULES) expect(outsideCode(rule.remediation), rule.id).not.toMatch(/[@<>[\]#*`]/);
  });
});

describe("scan --format markdown", () => {
  let dir: string;
  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), "toolsentry-md-"));
  });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));
  const cli = (...args: string[]) =>
    spawnSync(process.execPath, ["--import", tsxLoader, cliPath, "scan", ...args], {
      cwd: dir,
      env: { ...process.env, DATA_DIR: join(dir, "data"), NO_COLOR: "1" },
      encoding: "utf8",
    });

  it("prints only the report on stdout, and keeps --fail-on", () => {
    const res = cli(fixture("vulnerable"), "--format", "Markdown", "--fail-on", "high");
    expect(res.status, res.stderr).toBe(1);
    expect(res.stdout).toMatch(/^## toolsentry: \d+ findings\n/);
    expect(res.stdout).not.toMatch(/Scan history|Policy:|Sup3rS3cret|AKIAIOSFODNN7|\u001b/);
    expect(res.stdout.length).toBeLessThanOrEqual(MAX_MARKDOWN_CHARS);
  });

  it("exits 2 on an unreadable config, and still prints the report", () => {
    mkdirSync(join(dir, "broken"));
    writeFileSync(join(dir, "broken", "mcp.json"), '{ "mcpServers": ');
    const res = cli("broken", "--format", "markdown", "--no-save");
    expect(res.status).toBe(2);
    expect(res.stdout).toContain("## toolsentry: scan incomplete");
    expect(res.stdout).toContain("`broken/mcp.json:");
  });

  it.each([
    [["--format", "html"], 'toolsentry: error: --format must be markdown (got "html"). For other formats use --json or --sarif'],
    [["--format", "markdown", "--json"], "toolsentry: error: --format can't be used together with --json or --sarif; pass only one of them"],
    [["--format", "markdown", "--sarif"], "toolsentry: error: --format can't be used together with --json or --sarif; pass only one of them"],
  ])("%j is a usage error", (args, message) => {
    const res = cli(fixture("hardened"), ...args);
    expect(res.status).toBe(2);
    expect(res.stderr.trim()).toBe(message);
    expect(res.stdout).toBe("");
  });
});
