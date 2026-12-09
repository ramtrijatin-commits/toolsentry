# toolsentry backlog

The work queue for both humans and the autonomous builder (see [agentic-sdlc.md](agentic-sdlc.md)).
Why each item exists is in [threat-landscape.md](threat-landscape.md).

## How this file works

- **Order = priority.** The builder takes the **first** item whose status is `ready` and whose
  `Depends on` items are all `done`.
- **Status values:** `ready` · `in-progress (#PR)` · `done (#PR)` · `blocked (reason)` ·
  `human` (only a person may do this: CI, permissions, process files).
- **One item = one PR.** If an item turns out bigger than its size, the builder splits it here
  (new IDs, same priority) in its PR instead of shipping a giant change.
- **Sizes:** S ≈ under 150 changed lines, M ≈ under 400. Nothing larger goes in one PR.
- New ideas go at the bottom with status `proposed`; a human promotes them to `ready`.

Every item must ship with tests, and every new or changed rule must ship with:
a fixture that **must** trigger it, a fixture that **must not**, README rule table update,
and SARIF metadata. Anything taken from an advisory (CVE, version range, IOC) cites its
primary source in the PR.

---

## P0 — foundations

### B-01 · `scan --exclude <glob>` (repeatable)
- **Status:** ready · **Size:** S · **Owner:** agent
- **Why:** lets CI self-scan the repo without tripping on the deliberately vulnerable fixtures.
- **Done when:** `--exclude` accepts globs, can repeat, applies to recursive discovery, is in
  `--help` and README; tests cover file and directory excludes.

### B-02 · Self-scan the repository in CI
- **Status:** human · **Depends on:** B-01 · **Size:** S
- **Why:** dogfooding; catches risky agent config committed to this repo (cf. Mini Shai-Hulud).
- **Done when:** CI runs `toolsentry scan . --recursive --exclude 'tests/fixtures/**' --fail-on high`
  and uploads SARIF to Code Scanning. Workflow files are human-owned, so a person makes this change.

### B-03 · Map every rule to OWASP Agentic Top 10 (ASI) and OWASP LLM Top 10
- **Status:** ready · **Size:** S · **Owner:** agent
- **Why:** the 2026 Agentic list is now the reference frame buyers and reviewers use.
- **Done when:** each rule carries `owasp: { asi: [...], llm: [...] }`; SARIF rules get matching
  `properties.tags` and a `helpUri`; README rule table gains an OWASP column.

## P1 — new attack surfaces (2026 incidents)

### B-04 · Rule: malicious agent hooks in `.claude/settings.json` (MCP-09, Critical)
- **Status:** ready · **Depends on:** B-03 · **Size:** M · **Owner:** agent
- **Why:** Mini Shai-Hulud persists via `SessionStart` hooks.
- **Done when:** discovery picks up `.claude/settings.json` and `.claude/settings.local.json`;
  the rule flags hooks (any event) that fetch from the network (`curl`, `wget`, `Invoke-WebRequest`),
  pipe into a shell, run `node`/`bun`/`python` on files inside hidden dirs, or reference reported
  IOCs (`router_runtime.js`, `setup.mjs`, `gh-token-monitor.sh`), each IOC cited to a primary source.
  Benign hooks (formatters, linters on changed files) must not fire.

### B-05 · Rule: auto-run on folder open in `.vscode/tasks.json` (MCP-10, High)
- **Status:** ready · **Depends on:** B-03 · **Size:** S · **Owner:** agent
- **Why:** the second persistence vector of the same worm.
- **Done when:** tasks with `runOptions.runOn: "folderOpen"` are flagged; severity raised to
  Critical when the command matches the B-04 network/shell/IOC patterns. JSONC (comments,
  trailing commas) must parse.

### B-06 · Scan agent skills (`SKILL.md` + companion files) for poisoning (MCP-11, Critical)
- **Status:** ready · **Depends on:** B-03 · **Size:** M · **Owner:** agent
- **Why:** skills are a growing supply chain; ~4.8% of surveyed public skills had issues.
- **Done when:** discovery finds `**/SKILL.md` (incl. `.claude/skills/`) and scans the markdown
  *and* text companions in the same folder with the MCP-01 detectors (imperatives, hidden
  Unicode incl. Tag characters, base64). Findings point at file and line.

### B-07 · Scan always-loaded instruction files for hidden content (MCP-11 extension)
- **Status:** ready · **Depends on:** B-06 · **Size:** S · **Owner:** agent
- **Why:** `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/*`,
  `.github/copilot-instructions.md` are read by agents on every session.
- **Done when:** those files are scanned for hidden Unicode and base64 payloads (High) and
  concealment/exfiltration imperatives (Critical). Ordinary instructions ("run the tests") must
  not fire — add a realistic benign fixture.

### B-08 · Rule: unsafe AI-agent GitHub Actions workflows (MCP-12, Critical/High)
- **Status:** ready · **Depends on:** B-03 · **Size:** M · **Owner:** agent
- **Why:** "Comment and Control" and Clinejection.
- **Done when:** discovery reads `.github/workflows/*.yml`; for jobs using a known AI agent action
  (Claude Code, Gemini CLI, Copilot agent, OpenAI Codex, others listed in one place), flag:
  untrusted triggers (`pull_request_target`, `issues`, `issue_comment`, `discussion*`) combined with
  secrets (Critical); `${{ github.event.* }}` text interpolated into prompts or `run:` (Critical);
  `permissions: write-all` or missing `permissions` (High); action refs not pinned to a commit SHA
  (Medium). Needs a YAML parser: justify the dependency in the PR.

### B-09 · Rule: over-privileged agent permissions (MCP-13, High)
- **Status:** ready · **Depends on:** B-04 · **Size:** S · **Owner:** agent
- **Why:** broad allowlists turn any injection into execution (ASI03/ASI05).
- **Done when:** in Claude Code settings flag `Bash(*)`/`Bash` with no pattern, `defaultMode:
  "bypassPermissions"`, `enableAllProjectMcpServers: true`; Cursor/VS Code equivalents where a
  documented setting exists (cite docs).

## P2 — deeper MCP detection

### B-10 · Detect tool shadowing (cross-server references) in descriptions
- **Status:** ready · **Size:** S · **Owner:** agent
- **Done when:** a tool description that names a tool belonging to a *different* server and
  instructs behaviour around it raises MCP-01 with a "shadowing" indicator.

### B-11 · Rule: tool name collisions across servers (MCP-14, Medium)
- **Status:** ready · **Size:** S · **Owner:** agent
- **Done when:** the same tool name exposed by two servers in one inventory is flagged, naming both.

### B-12 · Rug-pull detection: `scan --baseline`
- **Status:** ready · **Size:** M · **Owner:** agent
- **Why:** the spec still has no re-approval for changed tool definitions.
- **Done when:** a stable hash per tool definition is stored with each scan; `--baseline` (last
  scan of the same target, or a JSON file) reports added/removed/changed tools; a changed
  description or schema is a High finding. Works with `--no-save` when given a file.

### B-13 · Update MCP-02 for the MCP 2026-07-28 auth model
- **Status:** ready · **Size:** S · **Owner:** agent
- **Done when:** remote entries with OAuth configuration recognised by current clients are not
  flagged as unauthenticated; README notes that stdio is outside the OAuth profile. Cite the
  client docs for each config field recognised.

### B-14 · Rule: known-vulnerable MCP packages (MCP-15, High/Critical)
- **Status:** ready · **Size:** M · **Owner:** agent
- **Done when:** an offline advisory file (`src/core/advisories.json`: package, ecosystem,
  vulnerable range, fixed version, CVE/GHSA, source URL) is matched against `npx`/`uvx`/`pip`
  package specs. Start with entries verified against NVD or GHSA only. Unpinned specs of a
  package with advisories are reported as "possibly vulnerable".

### B-15 · Extend MCP-05/06/07 to container-launched servers
- **Status:** ready · **Size:** S · **Owner:** agent
- **Done when:** `docker`/`podman run` servers are flagged for `--privileged`, docker socket
  mounts, host root mounts (MCP-06), `--network host`, and image tags that are not digests
  (MCP-07, `:latest` worst). Also cover `bunx`, `pnpm dlx`, `pipx run`.

## P3 — usability

### B-16 · `--format markdown` for PR comments
- **Status:** ready · **Size:** S · **Owner:** agent

### B-17 · Suppressions file `.toolsentry.json` with mandatory justification
- **Status:** ready · **Size:** M · **Owner:** agent
- **Done when:** findings can be suppressed by rule + path (+ optional server/tool) with a
  required `reason`; suppressed findings still appear in JSON/SARIF as suppressed; an expired
  `until` date re-enables them.

## Proposed (needs a human to promote)

_(empty)_
