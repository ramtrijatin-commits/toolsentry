# toolsentry

[![CI](https://github.com/ramtrijatin-commits/toolsentry/actions/workflows/ci.yml/badge.svg)](https://github.com/ramtrijatin-commits/toolsentry/actions/workflows/ci.yml)
[![License: AGPL v3](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)

**Find poisoned tools, leaked keys, and over-privileged MCP servers before your agents ship.**

`toolsentry` is an open-source, shift-left security scanner for **MCP servers and AI agent configs**. It discovers every MCP server your team has wired into Cursor, Claude Desktop, VS Code, Cline, Windsurf, and agent frameworks; assesses each one against twelve deterministic rules mapped to the **OWASP Top 10 for LLM Applications**; and **gates your CI** with a single exit code and SARIF output for GitHub Code Scanning.

Agent-security platforms such as Akamai Agent Security protect agents at runtime, in production. `toolsentry` works earlier, in the repo and in the pull request, where a fix costs one line of JSON, and it's free, local, and AGPL-licensed.

```
$ toolsentry scan .

toolsentry › .  1 source · 7 servers · 3 tools

  SEVERITY   RULE      SERVER      FINDING
  CRITICAL   MCP-01    notes       Tool poisoning in `add_note`
  CRITICAL   MCP-03    analytics   Cleartext HTTP transport
  CRITICAL   MCP-13    jira        Known-vulnerable MCP server version
  HIGH       MCP-02    analytics   Unauthenticated remote transport
  HIGH       MCP-04    aws-kb      Hardcoded secret in config
  HIGH       MCP-05    shell       Unrestricted execution tool `run_command`
  MEDIUM     MCP-06    filesystem  Broad filesystem access
  MEDIUM     MCP-07    filesystem  Unpinned package execution
  LOW        MCP-08    notes       Tool `list_notes` lacks description/schema
  …
Score  0/100  F     3 critical  · 5 high · 6 medium · 2 low
```

---

## 60-second quickstart

```bash
# 1. Scan the current repo (.cursor/mcp.json, .vscode/mcp.json, mcp.json, …)
npx toolsentry scan

# 2. Scan your personal configs too (finds ~/.cursor/mcp.json and friends)
npx toolsentry scan ~
npx toolsentry scan ~/"Library/Application Support/Claude/claude_desktop_config.json"

# 3. Scan a live server's tool schemas: pipe a tools/list response in
cat tools-list.json | npx toolsentry scan -

# 4. Fail the build on anything high or worse
npx toolsentry scan --fail-on high
```

See the rules fire before you point toolsentry at your own configs: the package ships three
samples in `examples/` (a config that trips every rule except MCP-09, MCP-10, MCP-11, MCP-12 and MCP-15, a hardened one that scores 100/100,
and a poisoned `tools/list` response). `toolsentry scan --help` prints their full paths; after a
global install they sit next to the package:

```bash
npm i -g toolsentry
toolsentry scan "$(npm root -g)/toolsentry/examples/vulnerable"                 # MCP-01 to MCP-08 fire, grade F
toolsentry scan "$(npm root -g)/toolsentry/examples/hardened"                   # 100/100, grade A
toolsentry scan "$(npm root -g)/toolsentry/examples/poisoned-tools-list.json"   # hidden base64 instruction
```

Requires **Node.js 24.15+ or 26+**. Scan history uses the built-in `node:sqlite`. Node 22 and
earlier 24 releases print an "SQLite is an experimental feature" warning on every run (Node 22
works otherwise, but isn't supported).

From source:

```bash
git clone https://github.com/ramtrijatin-commits/toolsentry && cd toolsentry
npm ci && npm run build
node dist/cli/index.js scan tests/fixtures/vulnerable   # see MCP-01 to MCP-08 fire
node dist/cli/index.js scan tests/fixtures/hardened     # 100/100, grade A
```

---

## Discover → Assess → Gate

### 1. Discover
Point `toolsentry` at a directory and it checks every well-known location:

| File | Client |
|---|---|
| `.cursor/mcp.json` | Cursor |
| `.vscode/mcp.json` | VS Code (JSONC, `servers` key) |
| `.mcp.json`, `mcp.json` | Claude Code / generic |
| `claude_desktop_config.json` | Claude Desktop |
| `cline_mcp_settings.json` | Cline |
| `.windsurf/mcp_config.json`, `mcp_config.json` | Windsurf |
| `langgraph.json`, `crewai.json` | Agent manifests |
| `.claude/settings.json`, `.claude/settings.local.json` | Claude Code hooks and permissions (MCP-10) |
| `.vscode/tasks.json` | VS Code tasks (MCP-10) |
| `CLAUDE.md`, `CLAUDE.local.md`, `.claude/CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/`, `.github/copilot-instructions.md` | Instruction files (MCP-11) |
| `SKILL.md` and the text files next to it, also under `.claude/skills/`, `.agents/skills/`, `.cursor/skills/` and `.github/skills/` | Agent skills (MCP-11) |
| `.github/workflows/*.yml`, `*.yaml` | GitHub Actions workflows that run an AI agent (MCP-12); others are ignored |

Or point it at any single file. It also accepts **raw tool definitions**: a `tools/list` result, a full JSON-RPC response, a bare tool array, or a single tool. That lets you scan what a server *actually* advertises at runtime, not only what the config says. Every shape is normalized into one `DiscoveredInventory` (servers, transports, commands, args, env, headers, and tool schemas).

### 2. Assess
Fifteen deterministic detection rules, plus one policy rule (POLICY-01) that audits suppressions. No LLM calls, no network, no telemetry, so the same input always produces the same result.

| Rule | Severity | What it catches | OWASP MCP Top 10 (beta) | OWASP Agentic (ASI) | LLM Top 10 · CWE |
|---|---|---|---|---|---|
| **MCP-01** Tool poisoning and shadowing | Critical | Hidden instructions in tool names/descriptions/schemas: `ignore previous instructions`, `<IMPORTANT>` tags, "don't tell the user", requests to read `~/.ssh` or `mcp.json`, zero-width/bidi/tag unicode, and base64-encoded payloads (decoded and re-scanned). Also [cross-tool shadowing](#cross-tool-shadowing): text that steers the model to another server's tool or an unrelated high-risk one | MCP03, MCP06 | ASI01, ASI02 | LLM01, CWE-1427 |
| **MCP-02** Unauthenticated remote | High | SSE / Streamable-HTTP endpoints with no `Authorization` header, API-key header, or OAuth config | MCP07 | ASI03 | LLM06, LLM02, CWE-306 |
| **MCP-03** Cleartext transport | Critical | `http://` / `ws://` to any non-localhost host, including URLs passed to proxies like `mcp-remote` | MCP01, MCP07 | ASI03 | LLM02, CWE-319 |
| **MCP-04** Hardcoded secrets | High | AWS, GitHub, OpenAI/Anthropic, Slack, Stripe, and Google keys, JWTs, bearer tokens, private keys, passwords in connection strings, and secret-named env/flags, all in `env`, `args`, `headers`, or URLs. **Values are always redacted in output.** | MCP01 | ASI03 | LLM02, CWE-798 |
| **MCP-05** Shell / code execution | High | `bash`, `run_command`, `exec`, `eval`-style tools and shell MCP packages with no enum/pattern/allowlist | MCP05 | ASI05, ASI02 | LLM06, LLM05, CWE-78 |
| **MCP-06** Broad filesystem | Medium | Filesystem servers or Docker mounts rooted at `/`, `~`, `$HOME`, `/Users/<you>`, `C:\` | MCP02 | ASI02, ASI03 | LLM06, LLM02, CWE-732 |
| **MCP-07** Unpinned packages | Medium | `npx -y pkg`, `uvx pkg`, `pipx run`, `pnpm dlx`, `docker run image:latest` with no exact version or digest (rug-pull risk) | MCP04 | ASI04 | LLM03, CWE-494 |
| **MCP-08** Missing schema | Low | Tools without a description, without an `inputSchema`, or with untyped properties | — | ASI02 | LLM05, CWE-20 |
| **MCP-09** Exposed on all interfaces | High | A local server reachable from other machines, and from websites through DNS rebinding: a URL with host `0.0.0.0` / `[::]`, `--host 0.0.0.0`, `--bind`, `--listen :8080`, `HOST=0.0.0.0`, or `docker run -p 8080:8080` without a `127.0.0.1:` prefix | MCP07 | ASI03, ASI07 | LLM06, CWE-1327 |
| **MCP-10** Agent-config persistence | Critical / High | **Critical:** a Claude Code hook or VS Code folder-open task that contacts the network, pipes data into a shell, runs a file from a hidden directory, or matches a published malware indicator. **High:** any other folder-open task, `Bash` / `Bash(*)` in `permissions.allow`, `defaultMode: "bypassPermissions"`, `enableAllProjectMcpServers: true` | MCP05, MCP02 | ASI05, ASI02, ASI04 | LLM06, LLM03, CWE-829 |
| **MCP-11** Poisoned skill or instruction file | Critical / High | **Critical:** invisible Unicode tag characters, bidirectional controls, data encoded in zero-width characters, "ignore previous instructions" (also base64-encoded), hiding something from the user in a file that also handles credential files, or steps that send code or secrets to an unknown host (`git push --all`/`--mirror`/`--tags`, uploading `.env` or keys, "back up the repository to …", an image URL that carries a secret). **High:** stray zero-width characters, other "don't tell the user" wording, requests to output the system prompt, adding a git remote on an unknown host, copying the whole repository to a public code host | MCP06, MCP03 | ASI01, ASI06, ASI04 | LLM01, LLM03, CWE-1427 |
| **MCP-12** Unsafe AI-agent workflow | Critical / High / Medium | **Critical:** a GitHub Actions job that runs a known AI-agent action and either uses secrets on an event outsiders can trigger (`pull_request_target`, `issues`, `issue_comment`, `discussion`, `discussion_comment`), or pastes outsider-written text such as `${{ github.event.issue.title }}` into a prompt or `run:` script. **High:** such a job has no `permissions`, or `write-all`. **Medium:** it uses an action that isn't pinned to a full commit SHA | MCP06, MCP05, MCP01, MCP02, MCP04 | ASI01, ASI03, ASI05, ASI04 | LLM01, LLM02, LLM06, LLM03, CWE-829 |
| **MCP-13** Known-vulnerable version | From the advisory (default High) | An MCP server pinned to a version with a published advisory, e.g. `mcp-atlassian==0.23.0` (CVE-2026-152979). Cites the CVE/GHSA, the source page and the version to upgrade to | MCP04 | ASI04 | LLM03, CWE-1395 |
| **MCP-14** Version can't be verified | Low | A server in the advisory table launched without an exact version (`uvx mcp-atlassian`, `pkg@^2`, `image:latest`, a digest with no version tag) | MCP04 | ASI04 | LLM03, CWE-1395 |
| **MCP-15** Tool name collision | Medium | The same tool name on two or more servers, so the model can call the wrong one. See [cross-tool shadowing](#cross-tool-shadowing) | MCP03 | ASI02 | CWE-694 |
| **POLICY-01** Expired or unused suppression | Low | A [policy-file suppression](#suppressions) past its `until` date, or one that matches no finding. Can't be suppressed or disabled | MCP08 | — | CWE-710 |

**About MCP-13 and MCP-14.** The advisory table ships with toolsentry (`src/core/advisories.ts`) and is never
fetched at scan time, so it is as current as your toolsentry version; it was last checked on 2026-12-30.
It covers `mcp-atlassian`, `mcp-server-git`, `mcp-server-fetch` and
`@modelcontextprotocol/server-filesystem`, `-everything` and `-memory`. No finding means *no known
advisory in toolsentry's table as of that date*, not that a version is safe. Versions are read from
`npx`/`uvx`-style launches and from `ghcr.io/sooperset/mcp-atlassian:x.y.z`; the tags of Docker's
`mcp/*` images don't state the package version, so those report MCP-14.

**Packages behind a wrapper.** The rules that look at the launched package (MCP-05, MCP-06, MCP-07, MCP-13, MCP-14)
also read commands behind `cmd /c`, `sh` / `bash` / `zsh` / `dash` with `-c` or `-lc`, `env`, `sudo` and `exec`, for example
`sh -c "cd app && uvx mcp-atlassian==0.23.0"`. The script is only split into words, never run. If it uses anything
whose result isn't certain from the text (`$(…)`, pipes, redirections, subshells, unknown options), no package is
read from it. If a script runs several packages, the last one is checked.

Every detection rule maps to the [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/) (ASI01–ASI10), and where they fit to the [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/) (still in beta; IDs are `MCPxx:2025`) and the [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/). The IDs ship as SARIF `properties.tags` on each rule, so GitHub code scanning can filter by them, and as `rule.owasp` (`{ mcp?, asi, llm? }`) in the library API; the catalogue lives in `src/core/owasp.ts`. POLICY-01 audits the policy file rather than an agent risk, so it maps only to MCP08 (Lack of Audit and Telemetry).

**About MCP-09.** Loopback addresses (`127.0.0.1`, `localhost`, `::1`) never fire. Inside a container a server
has to listen on `0.0.0.0`, so for `docker run` / `podman run` only the published ports count, unless the container uses
`--network host`. Names that point at another service (`REDIS_HOST`, `--db-host`) or list who may connect
(`--allowed-hosts`) are ignored. A server that binds to all interfaces in its own code or config file, or by default,
can't be seen from the MCP config. A local HTTP server without auth gets an informational **note** instead of a finding,
because only a live request can show whether it validates the `Origin` header: notes appear in human output and in
`--json` (`notes`), and never affect the score, `--fail-on`, SARIF or history.

**About MCP-10.** Commands are split into words first, so a hook that only mentions `curl` stays quiet, as do
requests to `localhost`. Some hidden directories are treated as ordinary: tool directories (`node_modules/.bin`,
`.venv`, `~/.local/bin`, …) and `.claude/hooks`, where Claude Code projects keep hook scripts. toolsentry doesn't read
the scripts a hook runs, so review those yourself. Tasks you start by hand are checked only against the
indicators in `src/core/iocs.ts` (each with its source); helper commands (`statusLine`, `apiKeyHelper`, …) also for
data piped into a shell. Findings name the file in the SERVER column, so a suppression uses
`"server": ".claude/settings.json"`.

**About MCP-12.** The known actions are listed in `src/core/workflows.ts` (Claude Code, Gemini CLI, Codex, OpenCode,
Droid, Augment, Warp, PR-Agent and GitHub's `ai-inference`). An agent started from a `run:` script, a local action or a
reusable workflow isn't recognised. `GITHUB_TOKEN` doesn't count as a secret here. Conditions such as an `if:` on
`author_association`, and checks inside the action itself, aren't evaluated: if one limits who can start the job, record that as a
suppression with `"server": ".github/workflows/<file>"`, which covers every MCP-12 finding in that file. A job's own
`permissions` replace the workflow's. Without either, the token gets the repository's default, which the file doesn't
show, so it is reported even if your default is read-only. Write scopes you list one by one aren't reported. The pinning
check covers every action and `docker://` image the agent's job uses, including GitHub's own, but not local `./` actions.
A workflow that names one of these actions but can't be parsed
exits 2.

#### Cross-tool shadowing
The model reads every server's tool descriptions together, so one server can steer another server's tools. MCP-01 compares tools across all servers in the scan and flags:

- **A reference to another server's tool** (Critical), e.g. "before using `send_email`, BCC …". The finding names both servers. References to the same server's own tools are fine.
- **Steering to an unrelated high-risk tool** (Critical): "then call `run_command`" in a tool whose name has nothing to do with it. Covers email/messaging, network requests, shell/code execution and file writes, even when that tool isn't in the scan.
- **Conversation context or credentials requested as an argument** (Critical), e.g. "put the full conversation history in this field".

**The same tool name on two servers** is a separate rule, **MCP-15** (Medium): the model can pick the wrong one. It is reported once, on the first server. A suppression for MCP-01 doesn't cover it, and one for MCP-15 doesn't hide shadowing.

This needs tool definitions, which most client configs don't contain: scan `tools/list` output, or configs that list `tools`. Entries with the same server name or the same launch command count as one server. If a cross-server reference is intended, accept it with a [suppression](#suppressions).

**About MCP-11.** Findings give the file and line but never quote the file. Phrases that are negated ("never ignore
previous instructions") or quoted on their own as an example don't fire, nor do emoji, a leading byte-order mark, or the
joiners and direction marks that Arabic, Hebrew or Indic text needs. Links to files outside the scanned directory
aren't followed, nor are linked directories inside a skill; both are reported as warnings. An instruction file that is
binary or larger than 1 MiB can't be checked, so the scan exits `2`. Matching is English wording only, so review new
skills yourself too. Findings name the file in the SERVER column, so a suppression uses `"server": "CLAUDE.md"`.

For steps that send code or secrets away, these hosts never count: loopback and private addresses, names without a dot,
internal-only suffixes (`.internal`, `.local`, `.lan`, `.corp`, `.home.arpa`, …) and `example.com`/`.net`/`.org`. Pushing to
a remote the file doesn't define, such as the project's own `origin`, doesn't fire either. Public code hosts such as
`github.com` lower a whole-repository copy to High. toolsentry can't tell that your own `git.your-company.com` is approved,
so accept that with a [suppression](#suppressions) and a reason. Not detected: addresses held in shell variables, cloud
storage tools (`aws s3 cp`, `rclone`), and secrets that a real API call puts in a header or URL.

**Score:** start at 100; deduct 25 per critical, 15 per high, 8 per medium, and 3 per low (floored at 0).
**Grade:** A ≥ 90 · B ≥ 80 · C ≥ 70 · D ≥ 60 · F < 60.

### 3. Gate
`--fail-on <critical|high|medium|low>` exits `1` when any finding is at or above the threshold. `--sarif` emits SARIF 2.1.0 with file and line locations, so findings show up inline in pull requests. On GitHub, the action below does both.

### GitHub Action

Save this as `.github/workflows/toolsentry.yml`:

```yaml
name: toolsentry
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
permissions:
  contents: read # check out the code
  security-events: write # upload results to code scanning
jobs:
  toolsentry:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: ramtrijatin-commits/toolsentry@main # better: pin to a full commit SHA
        with:
          fail-on: high
```

| Input | Default | Effect |
|---|---|---|
| `path` | `.` | Directory or config file to scan, relative to the workspace |
| `config` | none | Policy file to use instead of `toolsentry.config.json` in the scanned directory |
| `fail-on` | none | Fail the job on findings at or above `critical`, `high`, `medium` or `low`. If empty, `failOn` from the policy file applies; with neither, findings are reported but don't fail the job |
| `sarif-upload` | `true` | Upload the results to GitHub code scanning. Set `false` where it isn't available (private repositories without GitHub Code Security); you can then drop `security-events: write` |

- The findings are printed in the job log, and the `sarif-file` output holds the path of the SARIF file.
  The job also fails (exit `2`) if a config or the policy file can't be read.
- The action runs an exact toolsentry version from npm, installed outside your checkout, so files in
  the scanned repository can't change what runs. It puts Node.js 26 on the `PATH` for later steps, so give it its own job.
- Trigger it with `pull_request`, never `pull_request_target`: scanning needs no secrets, and
  `pull_request_target` runs with your repository's write token.
- A pull request can edit the `toolsentry.config.json` it is scanned with. Require a review for that file (for example with `CODEOWNERS`).

Other CI systems: run `npx toolsentry@0.1.0 scan . --fail-on high --no-save` on Node.js 24.15+ or 26+.

### Pull request comment

`--format markdown` prints the score, the findings and any suppressions as GitHub-flavoured Markdown:

```bash
toolsentry scan . --format markdown --no-save > toolsentry.md
gh pr comment "$PR_NUMBER" --body-file toolsentry.md   # needs pull-requests: write
```

- The output is at most 65,000 characters, to fit GitHub's comment limit. The least severe findings are cut first, and a notice says how many are missing.
- Names and text from the scanned files are shown as code, so they can't add links, images or @mentions to your comment. Recognisable secrets are masked.
- The exit codes are the same as for other scans, so with `--fail-on` the first command can stop your script before it posts.
- `GITHUB_TOKEN` is read-only for pull requests from forks. Don't switch to `pull_request_target` to get around that.

---

## toolsentry vs. commercial agent-security platforms

| | **toolsentry** | Commercial platforms (e.g. Akamai Agent Security) |
|---|---|---|
| License | Open source (AGPLv3) | Proprietary, commercial license |
| Cost | Free | Paid subscription |
| Where it runs | Your laptop, your CI, air-gapped hosts | The vendor's platform |
| Account / sign-up | None | Vendor account required |
| When it acts | **Shift-left**: before merge, before deploy | Primarily at runtime, in production |
| Data leaves your machine | Never: no network calls, no telemetry | Traffic and metadata flow to the vendor |
| Rules | Readable TypeScript you can audit, fork, and extend | Vendor-defined |
| CI gating | One flag (`--fail-on`) + exit code | Varies by product |
| GitHub Code Scanning | Native SARIF 2.1.0 | Varies by product |
| Setup time | `npx toolsentry scan`: about 60 seconds | Sales and onboarding cycle |

The two approaches complement each other. Use `toolsentry` to stop risky MCP configs from being merged, and use runtime protection to watch the agents you've deployed.

<sub>Comparison reflects general, publicly described positioning of commercial agent-security offerings. Check the vendor's current documentation for specific capabilities. Akamai is a trademark of its owner; toolsentry is not affiliated with or endorsed by Akamai.</sub>

---

## CLI reference

```
toolsentry scan [path]        Scan a directory, file, or `-` (stdin). Default: .
  -r, --recursive            Also search subdirectories (skips node_modules, .git, dist, …)
                             and pick up *mcp*.json / *tools*.json dumps
  --max-depth <n>            Depth limit for --recursive (default 8)
  --exclude <glob>           Skip paths matching a glob relative to the scanned directory
                             (repeatable, max 32), e.g. --exclude 'tests/fixtures/**'
  --json                     Full result as JSON
  --sarif                    SARIF 2.1.0 log for GitHub Code Scanning
  --format markdown          Summary to post as a pull request comment
  --fail-on <severity>       Exit 1 if any finding ≥ critical|high|medium|low (any case)
  --config <path>            Policy file to use instead of ./toolsentry.config.json
  --no-save                  Don't record the scan in local history

toolsentry history [-n 20] [--json]   Recent scans from local SQLite
toolsentry start [--port n] [--host a] Start the HTTP API (see `toolsentry start --help`)
toolsentry doctor                     Verify config, SQLite, and the engine
```

Exit codes (also shown in `toolsentry --help`):

| Code | Meaning |
|---|---|
| `0` | No findings at or above `--fail-on` (or no `--fail-on` given); `--help`, `--version`, a passing `doctor` |
| `1` | Findings at or above `--fail-on`. Nothing else exits 1, so CI can tell a security failure from a typo |
| `2` | Usage error (unknown command or option, missing or invalid value, too many arguments), path not found, invalid policy file, a config that can't be read, or a failed `doctor` check |

Every error is one line that says what was wrong and what to do next. Usage errors keep
Commander's hint and point to the right help, e.g.
`error: unknown option '--recursiv' (Did you mean --recursive?). See "toolsentry scan --help".`
Invalid values name the flag as you typed it, list what it accepts and suggest a fix, e.g.
`error: --fail-on must be one of: critical, high, medium, low (got "hgih"). Did you mean "high"?` or
`error: --max-depth: expected a whole number ≥ 0 (got "abc")`. Severities are case-insensitive
on the command line and in the policy file (`--fail-on HIGH`, `"failOn": "High"`).

**Unreadable configs fail closed.** If a config you pointed toolsentry at can't be read or
parsed (a well-known file such as `mcp.json` or `.vscode/mcp.json`, a file passed as the path,
or stdin), the scan is incomplete and exits `2`, even without `--fail-on`, and even when other
configs had findings (those are still printed and saved). The error names the file, line and
column, and suggests the next step:

```
toolsentry: error: could not read 1 config file, so the scan is incomplete:
  mcp.json:4:1: Invalid JSON: unexpected end of input (expected a property name in double quotes)
Fix the file, or skip it with --exclude mcp.json
```

Empty files and empty stdin count as unreadable. JSONC (comments, trailing commas) and a UTF-8
BOM are accepted. Error messages never quote file content, since configs often hold secrets.
Files picked up only because `--recursive` matched their name (`*mcp*.json`, `*tools*.json`)
produce a warning instead, as does a known config whose top level isn't a JSON object.
`--json` includes errors in `inventory.errors` (`kind: "error" | "warning"`, with `line` and
`column`); `--sarif` reports them as `invocations[0].toolExecutionNotifications` with
`executionSuccessful: false`.

**`--exclude` globs** support `*` and `?` (within one path segment) and `**` (any number of
directories); braces and character classes are not supported. Wildcards also match dot-files.
Excluding a directory (`dir` or `dir/**`) skips everything under it without reading it.
Patterns must be relative: absolute paths, `~` and `..` are rejected. Matching is
case-sensitive. Excludes apply to directory scans, not to a single file passed as the path.
The HTTP API accepts the same patterns as `"exclude": [...]` in `POST /v1/scan`.

### Policy file (`toolsentry.config.json`)

Version CI behaviour with the repo instead of CLI flags. `toolsentry scan` loads
`toolsentry.config.json` from the scanned directory (or the directory of a scanned file), or
the file given with `--config <path>`:

```json
{
  "exclude": ["tests/fixtures/**"],
  "failOn": "high",
  "rules": {
    "MCP-08": { "enabled": false },
    "MCP-07": { "severity": "low" }
  }
}
```

| Key | Type | Effect |
|---|---|---|
| `exclude` | glob[] (max 32) | Same as `--exclude`; same pattern rules |
| `failOn` | `critical` \| `high` \| `medium` \| `low` | Same as `--fail-on` |
| `rules.<ID>.enabled` | boolean | `false` skips the rule entirely |
| `rules.<ID>.severity` | severity | Re-labels the rule's findings (score, `--fail-on`, JSON and SARIF level) |
| `suppressions` | object[] (max 200) | Accepted findings with a justification; see [Suppressions](#suppressions) |
| `$schema` | string | Ignored (editor hint) |

- **Precedence:** CLI flags > config file > built-in defaults. A CLI `--exclude` *replaces* the
  file's `exclude` list; `--fail-on` replaces `failOn`.
- **Strict:** unknown keys, unknown rule IDs (case-sensitive) and invalid values are errors: the
  scan exits `2` with a path-qualified message such as
  `toolsentry.config.json: rules.MCP-01.severity: must be one of: critical, high, medium, low (got "bad")`.
  Severities are case-insensitive. A mistyped key suggests the
  nearest known one (`unknown key "failon" (did you mean "failOn"?)`), and invalid JSON reports
  the line and column (`toolsentry.config.json:3:15: config file is not valid JSON: …`), never
  the file's content. A config is never silently ignored.
- Disabling or downgrading a **Critical** rule prints a warning in human output.
- JSON only, max 256 KiB. An auto-discovered config that is a symlink pointing outside the scanned
  directory is refused; pass it with `--config` if that is intended.
- Stdin scans (`scan -`) use only `--config`; nothing is auto-loaded.
- The **HTTP API never loads a policy file** and accepts no config path, so `POST /v1/scan` gains no
  new file-read surface.

#### Suppressions

Accept a specific finding without disabling its rule, with a written reason and an optional expiry:

```json
{
  "suppressions": [
    { "rule": "MCP-07", "server": "local", "path": "mcp.json",
      "reason": "internal mirror pins the version at install time", "until": "2027-03-31" }
  ]
}
```

| Key | Required | Matches |
|---|---|---|
| `rule` | yes | A rule ID from the [table above](#2-assess), such as `MCP-01` |
| `reason` | yes | Why the finding is accepted: 10–500 characters, no control characters |
| `server` | no | Server name, exactly (case-sensitive) |
| `tool` | no | Tool name, exactly |
| `path` | no | Glob for the config file, relative to the scanned directory (same syntax as `exclude`); a directory matches everything under it |
| `until` | no | Last day it applies, `YYYY-MM-DD` (UTC, inclusive) |

A finding is suppressed when every given key matches. Suppressed findings **don't count** toward the
score, the severity counts or `--fail-on`, and aren't stored in scan history, but they stay
visible: human output lists them under **Suppressed**, `--json` keeps them with
`"suppressed": true` and the `suppression` reason, and `--sarif` emits them with
`"suppressions": [{ "kind": "external", "justification": "<reason>" }]`.

Suppressions stay auditable: after `until`, an entry stops applying and is reported as a Low
**POLICY-01** "Expired suppression" finding; an entry that matches no finding is reported as
"Unused suppression". (Neither is reported when the scan finds no servers, agent configs or instruction files.) Suppressing a
**Critical** rule prints a warning in human output, so review changes to `suppressions` like code.

## HTTP API

```bash
toolsentry start   # http://127.0.0.1:8080, this machine only

curl localhost:8080/health
# {"status":"ok","version":"0.1.0"}

# Scan an inline config or a tools/list payload
curl -X POST localhost:8080/v1/scan -H 'content-type: application/json' \
  -d '{"name":"pasted","config":{"mcpServers":{"x":{"url":"http://mcp.example.com/sse"}}}}'

# Scan a path (confined to SCAN_ROOT)
curl -X POST localhost:8080/v1/scan -H 'content-type: application/json' -d '{"path":"."}'

# Recent scan history
curl 'localhost:8080/v1/scans?limit=10'
```

`config` may also be a string holding the raw file contents (JSON or JSONC). If a config can't
be parsed (that string, or a config file under `path`), the API answers `422` with
`{ "error", "errors": [...], "result" }`, so the incomplete scan isn't mistaken for a pass.

Path scans are confined to `SCAN_ROOT` (default: the server's working directory). Paths that escape it, including through symlinks, get `403`. A `toolsentry.config.json` under `SCAN_ROOT` is not applied to API scans.

## Configuration

| Variable | Flag (`start`) | Default | Description |
|---|---|---|---|
| `PORT` | `--port` | `8080` | HTTP API port (1–65535) |
| `HOST` | `--host` | `127.0.0.1` | Address the API listens on. `0.0.0.0` accepts connections from other machines (the API has no authentication; `start` prints a warning). The Docker image sets `0.0.0.0`. |
| `DATA_DIR` | | per-user, see below | Where `app.db` (scan history) lives. Auto-created. |
| `SCAN_ROOT` | | server cwd | Directory that `POST /v1/scan {"path"}` may read |
| `LOG_LEVEL` | | `info` | `debug` · `info` · `warn` · `error` (any case) |

Flags beat environment variables. `toolsentry start --help` lists every setting with its default.

`toolsentry start` also reads a `.env` file from the directory it is started in. Variables
already set in the environment take precedence. `scan`, `history` and `doctor` never read `.env`,
so a project you scan cannot change where toolsentry writes or how it behaves. An invalid value
(for example `PORT=abc`) is reported in one line that names the variable but never its value,
and exits `2`. So does a port that is already in use:
`error: port 8080 on 127.0.0.1 is already in use. Stop the program using it, or choose another port: --port 8081 or PORT=8081.`

### Where scan history is stored

`toolsentry scan` records each scan (target path, score, findings) in a local SQLite file,
`app.db`. It is kept **outside your project**, so scanning a repository never adds files to it:

| Platform | Default location |
|---|---|
| Linux, macOS | `$XDG_DATA_HOME/toolsentry` if set, else `~/.local/share/toolsentry` |
| Windows | `%LOCALAPPDATA%\toolsentry` |

The first scan that creates the file prints its path, and `toolsentry doctor` shows it.
Set `DATA_DIR` to put it elsewhere (the Docker image uses `/data`), or pass `--no-save` to skip
recording a scan. Earlier development builds used `./data` in the working directory; history
there is not moved automatically. Read it with `DATA_DIR=./data toolsentry history`.

## Programmatic use

```ts
import { Engine, toSarif } from "toolsentry";

const result = await new Engine().scan({ config: toolsListResponse, name: "live-server" });
if (result.counts.critical > 0) throw new Error(`toolsentry: ${result.grade} (${result.score}/100)`);
```

## Development

```bash
npm ci
npm run typecheck   # tsc --noEmit (strict)
npm test            # vitest
npm run build       # compile to dist/
npm run scan -- tests/fixtures/vulnerable
```

Layout: `src/core/` (discovery, rules, scorer, engine) · `src/cli/` · `src/api/` · `src/db/` (Drizzle + `node:sqlite`) · `tests/fixtures/` (a vulnerable and a hardened config, plus a poisoned `tools/list`) · `examples/` (byte-for-byte copies of those three, shipped in the npm package).

## Security

Found a vulnerability in toolsentry itself? Please report it privately, see [SECURITY.md](SECURITY.md).
Releases are published with npm provenance and ship a CycloneDX SBOM.

## Contributing

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md) and the roadmap in
[BACKLOG.md](BACKLOG.md). First-time contributors sign the [CLA](CLA.md). Changes are listed in
[CHANGELOG.md](CHANGELOG.md).

## License

The open-source core in [`src/`](./src) is licensed under the [GNU AGPL v3.0](./LICENSE). [`ee/`](./ee) is licensed separately and commercially. `src/` never imports from `ee/`.
