# toolsentry backlog

Single source of truth for planned work. Implement items with **`/work-item <TS-ID>`**
(`.claude/commands/work-item.md`). Threat research behind the items:
[docs/threat-landscape.md](docs/threat-landscape.md). Process: [docs/agentic-sdlc.md](docs/agentic-sdlc.md).

## Rules for this file
- **Order inside a milestone = priority.** Next item = the first `ready` item in the earliest
  open milestone whose `Depends on` items are all `done`.
- **Status:** `ready` · `in-progress (#PR)` · `done (#PR)` · `blocked (reason)` ·
  `human` (only a person does it: CI workflows, `.claude/`, process files, licensing).
- **Priority:** P0 = milestone can't ship without it · P1 = should ship · P2 = nice to have.
- **One item = one PR**, ≲400 changed lines. If larger, split it here (`TS-07a`, `TS-07b`) first.
- **Constraints for every item** (from CLAUDE.md): deterministic, offline core — no LLM calls, no
  telemetry, no network access except explicit, user-invoked probing/proxying (v0.2/v0.3);
  `src/` never imports `ee/`; stack stays TypeScript · Node 26 · Commander · Hono · Zod ·
  `node:sqlite` + Drizzle · Vitest. Any new dependency (e.g. a YAML or glob parser) is justified
  in the PR.
- **Every new or changed detection** ships with a must-trigger fixture, a must-NOT-trigger
  fixture, README rule-table update and SARIF metadata. Every CVE/version range/IOC cites a
  primary source (NVD, GHSA, vendor advisory).

> **Verification notes on the threat inputs.** Items cite threats from the brief and from
> `docs/threat-landscape.md`. Two points were corrected while grounding them:
> (1) the MCP 2026-07-28 spec makes OAuth-based authorization *mandatory in form* for HTTP
> servers that use it (Protected Resource Metadata, issuer validation) but **authorization itself
> remains optional** and stdio is outside it — so rules flag missing auth as *risk*, not as spec
> non-compliance; (2) attributions to specific multi-agent frameworks (Strix, Cairn, Hermes,
> BOSSAI) were not independently verified and are not cited in code or docs until a primary
> source is found.

---

## Milestone v0.1.x — CI stickiness & Policy-as-Code

Goal: teams keep toolsentry in CI because it is quiet (suppressions, config), precise and covers
the 2026 static attack surface.

### TS-01 · `scan --exclude <glob>` (repeatable)
- **Priority:** P0 · **Status:** done (#3)
- **Rationale:** repos with test fixtures or vendored configs can't run `--recursive` in CI today;
  blocks self-scan (TS-06).
- **Scope:** repeatable `--exclude` glob option for `scan`; matched against paths relative to the
  scan root; applies to known-path and recursive discovery. Node 26 `path.matchesGlob` (no new dep).
- **Files touched:** `src/cli/index.ts`, `src/core/discovery.ts`, `src/core/engine.ts`
  (ScanOptions), `README.md`, `tests/scan.test.ts`.
- **Acceptance criteria:**
  - `scan . -r --exclude 'tests/fixtures/**'` reports zero sources from `tests/fixtures/`.
  - File and directory globs both work; multiple `--exclude` flags combine.
  - An excluded directory is not descended into (assert via a fixture with 1k nested dirs or a spy).
  - Patterns containing `..` or absolute paths are rejected with a clear error (no traversal semantics).

### TS-02 · Policy file `toolsentry.config.json`
- **Priority:** P0 · **Status:** done (#9)
- **Rationale:** Policy-as-Code: CI behaviour versioned with the repo instead of CLI flags.
- **Scope:** Zod-validated config auto-loaded from the scan root (or `--config <path>`):
  `exclude[]`, `failOn`, `rules: { "<ID>": { enabled?, severity? } }`. CLI flags override file.
  Unknown keys are an error (strict schema). JSON only.
- **Files touched:** new `src/core/policy-config.ts`, `src/core/engine.ts`, `src/cli/index.ts`,
  `src/index.ts` (export schema), `README.md`, new `tests/policy-config.test.ts`.
- **Acceptance criteria:**
  - Valid file changes exit code/severities exactly as documented; precedence CLI > file > defaults is tested.
  - Invalid file → exit 2 with a path-qualified Zod error; never silently ignored.
  - `--config` outside the scan root is allowed only for local CLI; the HTTP API ignores
    `--config`-style input (no new file-read surface via `POST /v1/scan`).
  - Severity downgrade of a Critical rule prints a warning in human output.

### TS-42 · Fail closed on configs that can't be read
- **Priority:** P0 · **Status:** done (#11)
- **Rationale:** found in a first-run test of the 0.1.0 package: an `mcp.json` with a syntax error
  prints "Invalid JSON … Nothing to assess" and **exits 0, even with `--fail-on low`**. A security
  gate must not pass a file it could not read; one typo turns CI green.
- **Scope:** a parse or read error in a config the user pointed at (a known config filename, an
  explicit file path, or stdin) makes `scan` exit 2 with the file, line and column and a next
  step ("fix the syntax, or `--exclude` the file"). Arbitrary `*.json` files met only through
  `--recursive` that aren't MCP configs stay warnings. A known config file whose top level isn't
  an object (e.g. `[1,2,3]`) is a warning naming the expected shape (`mcpServers` / `servers`).
  `--json` and `--sarif` output carry the errors. The HTTP API returns 422 for an unparseable
  `config` body.
- **Files touched:** `src/core/discovery.ts` (error kind on `DiscoveryError`), `src/core/engine.ts`,
  `src/cli/index.ts`, `src/cli/report.ts`, `src/api/server.ts`, `README.md` (exit codes),
  `tests/scan.test.ts`.
- **Acceptance criteria:**
  - Truncated JSON, an empty file, an empty stdin and `/dev/null` each exit 2 and name what to fix.
  - Valid JSONC (comments, trailing commas) in `.vscode/mcp.json` still scans with exit 0/1 as today.
  - A broken unrelated `foo.json` found via `-r` warns but does not change the exit code.
  - An error in one config does not hide findings from the others in the same scan (they are
    still printed and saved); the exit code is 2.

### TS-43 · Exit codes match the docs (usage errors exit 2)
- **Priority:** P0 · **Status:** done (#13)
- **Rationale:** the README says `0` ok · `1` findings at or above `--fail-on` · `2` usage or
  runtime error, but Commander exits **1** on an unknown option or command (`--recursiv`,
  `scna`), and `doctor` exits 1 on failure. In CI a typo in the command looks exactly like a
  security failure.
- **Scope:** Commander `exitOverride` (or equivalent) so every usage error exits 2, keeping
  Commander's "Did you mean …?" text; `doctor` failure exits 2; `--help` and `--version` exit 0.
  An "Exit codes" footer in the top-level and `scan` help.
- **Files touched:** `src/cli/index.ts`, `README.md`, new `tests/cli-exit-codes.test.ts`.
- **Acceptance criteria:** a test table runs the built CLI for: unknown command, unknown option,
  missing option argument, invalid severity, `--help`, `--version`, `doctor` failure, findings
  below and at the threshold. Each asserts its exit code, and that no usage error exits 1.

### TS-44 · Keep scan history out of the user's repository
- **Priority:** P0 · **Status:** done (#12)
- **Rationale:** `DATA_DIR` defaults to `./data`, so `npx toolsentry scan` run inside a project
  creates `data/app.db` there, which can end up committed (it holds scan targets and findings).
- **Scope:** default `DATA_DIR` becomes a per-user directory: `$XDG_DATA_HOME/toolsentry`, else
  `~/.local/share/toolsentry` (macOS and Linux), `%LOCALAPPDATA%\toolsentry` (Windows). The
  `DATA_DIR` env var still overrides (Docker keeps `/data`). `doctor` prints the location; the
  "Saved as scan #N" line names it once. CHANGELOG notes the changed default.
- **Files touched:** `src/config.ts`, `src/cli/index.ts`, `README.md` (configuration table),
  `tests/` (config defaults with a fake `HOME`/`XDG_DATA_HOME`).
- **Acceptance criteria:** with no `DATA_DIR`, a scan run in a temporary project directory
  leaves that directory unchanged; `DATA_DIR=/x` still wins; the Docker image and compose file
  still use `/data`; no test writes to the real home directory.

### TS-45 · Error messages say what went wrong in the user's terms, and what to do
- **Priority:** P1 · **Status:** done (#27)
- **Rationale:** the first-run test found messages that leak internals or give no next step.
- **Scope:** for each case below, print the flag as the user typed it, no Zod or JS jargon
  (`NaN`, `.0`, "Invalid input"), and one next step:
  - `--fail-on HIGH`: accept severities case-insensitively.
  - `--fail-on hgih`: `--fail-on must be one of: critical, high, medium, low (got "hgih")`.
  - `--max-depth abc`, `history --limit zero`: "expected a whole number ≥ 0 (got "abc")".
  - `--exclude /etc`: show the pattern itself, not `--exclude.0`.
  - `scan does-not-exist`: add "run it inside your project, or pass the path to a config file".
  - Policy file: unknown key suggests the nearest known key (`"failon"` → `failOn`); invalid
    JSON reports line and column, like config files already do.
- **Files touched:** `src/cli/index.ts`, `src/core/policy-config.ts`, `src/core/discovery.ts`
  (exclude message), new `tests/cli-messages.test.ts`.
- **Acceptance criteria:** a test per case asserts the exact message and exit 2; no CLI error
  output in the suite matches `/NaN|Invalid input|\.\d+:|failOn|maxDepth/`.

### TS-46 · `start`: clear startup errors and documented settings
- **Priority:** P1 · **Status:** done (#28)
- **Rationale:** starting the API on a busy port prints a raw Node crash
  (`Unhandled 'error' event … EADDRINUSE`); `start --help` says nothing about the port or storage.
- **Scope:** handle listen errors: `EADDRINUSE` → "port 8080 is already in use; set PORT=…",
  `EACCES` → permission hint; exit 2, no stack trace. `start --help` lists `PORT`, `DATA_DIR`,
  `LOG_LEVEL` and the bind address, with defaults.
- **Files touched:** `src/cli/index.ts`, `src/api/server.ts` (if needed), `README.md`, tests.
- **Acceptance criteria:** a test holds a port open, runs `start` on it, and asserts exit 2, the
  message, and no `node:events` stack in output.

### TS-47 · Try-it-now examples for npm users
- **Priority:** P2 · **Status:** done (#30) · **Depends on:** TS-43
- **Rationale:** the vulnerable and hardened samples exist only in the git repo, so someone who
  installs from npm can't see the rules fire without cloning; `--help` has no examples.
- **Scope:** ship `examples/vulnerable/mcp.json`, `examples/hardened/mcp.json` and
  `examples/poisoned-tools-list.json` in the npm package (`files`), kept identical to the test
  fixtures by a test; add an "Examples" section to the top-level and `scan` help; the README
  quickstart shows how to scan the shipped examples after `npm i -g toolsentry`.
- **Files touched:** new `examples/`, `package.json` (`files`), `src/cli/index.ts`, `README.md`, tests.
- **Acceptance criteria:** `npm pack --dry-run` lists the three example files; a test asserts
  they equal the fixtures byte for byte; the vulnerable example still fires all eight rules and
  the hardened one scores 100.

### TS-48 · Deterministic bound for the worst-case `--exclude` pattern test
- **Priority:** P1 · **Status:** done (#33) · **Depends on:** —
- **Rationale:** `tests/exclude.test.ts` › "stays fast with the maximum number of worst-case
  patterns" still checks wall-clock time (`< 4000 ms`). Under heavy load (load average ≈ 20) it
  took 5.3–6.6 s, and the full suite failed while it passed when run alone (evidence: comment on
  #14, issue #19). #14 already moved the other ReDoS guard to a step count. Logged by the PM gate
  (Muse) as a non-blocking follow-up to 0.1.0.
- **Scope:** replace the timing assertion with the `MatchStats` step budget from #14: run the same
  32 patterns × 5,000 paths with a `stats` counter, assert the steps stay under a fixed budget
  derived from the matcher's bound, and set `budget` so a regression throws fast instead of hanging.
- **Files touched:** `tests/exclude.test.ts` (and `src/core/discovery.ts` only if a counter is missing).
- **Acceptance criteria:** no `performance.now()` left in `tests/exclude.test.ts`. The budget is
  no looser than the current 4 s bound implies: the PR shows the measured step count and the
  budget, and a deliberately quadratic matcher exceeds it. Three consecutive full `npm test` runs
  pass on a loaded machine.

### TS-03 · Suppressions with justification and expiry
- **Priority:** P0 · **Status:** done (#34) · **Depends on:** TS-02
- **Rationale:** noisy scanners get removed from CI; suppressions must be auditable, not silent.
- **Scope:** `suppressions[]` in the config: `{ rule, path?, server?, tool?, reason (required, ≥10 chars), until? (ISO date) }`.
  Suppressed findings excluded from score and `--fail-on`, kept in JSON (`suppressed: true`) and in
  SARIF as `suppressions: [{ kind: "external", justification }]`. Expired entries stop applying and
  emit a Low finding "expired suppression".
- **Files touched:** `src/core/policy-config.ts`, `src/core/engine.ts`, `src/core/scorer.ts`,
  `src/cli/report.ts`, `README.md`, `tests/policy-config.test.ts`.
- **Acceptance criteria:** suppressed finding absent from score; present in SARIF with justification;
  expiry tested with an injected clock; a suppression matching nothing is reported as unused (Low).

### TS-04 · OWASP mapping on every rule (MCP Top 10, Agentic ASI01–ASI10, LLM Top 10)
- **Priority:** P0 · **Status:** done (#35)
- **Rationale:** reviewers and buyers now speak OWASP Agentic/MCP; also the data source for v1.0 compliance packs.
- **Scope:** `owasp: { mcp?: string[]; asi: string[]; llm?: string[] }` on `Rule`; SARIF
  `properties.tags` + `helpUri` per rule; README rule table column. OWASP MCP Top 10 is beta — IDs
  stored as data so they can change without code edits.
- **Files touched:** `src/core/rules.ts`, `src/core/scorer.ts`, `README.md`, `tests/scan.test.ts`.
- **Acceptance criteria:** every rule has ≥1 ASI mapping (test enumerates `RULES`); SARIF validates
  against the 2.1.0 schema shape already tested; tags appear on each `reportingDescriptor`.

### TS-05 · Reusable GitHub Action (`action.yml`, composite)
- **Priority:** P1 · **Status:** done (#37) · **Depends on:** TS-02
- **Rationale:** one-line adoption is what makes a CI tool sticky.
- **Scope:** root `action.yml` composite action: inputs `path`, `config`, `fail-on`, `sarif-upload`;
  runs the pinned npm version; writes SARIF; documents least-privilege `permissions`. Uses
  `pull_request` examples only — never `pull_request_target`.
- **Files touched:** new `action.yml`, `README.md`.
- **Acceptance criteria:** README example workflow is copy-pasteable; action pins any third-party
  action it uses to a commit SHA; a test parses `action.yml` and asserts declared inputs match README.

### TS-06 · Self-scan this repository in CI
- **Priority:** P1 · **Status:** human · **Depends on:** TS-01
- **Rationale:** dogfooding; this repo has agent config (`.claude/`) that TS-09 will inspect.
- **Scope:** CI step `toolsentry scan . -r --exclude 'tests/fixtures/**' --fail-on high` + SARIF upload.
- **Files touched:** `.github/workflows/ci.yml` (human-owned).
- **Acceptance criteria:** CI green on `main`; a PR adding a hardcoded key to a root `mcp.json` fails CI.

### TS-49 · Known-vulnerable MCP server versions (offline advisory table)
- **Priority:** P1 · **Status:** done (#38) · **Depends on:** TS-04
- **Origin:** amendment 2026-12-17 (Muse, issue #31): post-v0.1.0 priority, after the proof
  scan (TS-06). Promotes the "Known-vulnerable MCP packages" idea from *Proposed*.
- **Rationale:** popular MCP servers ship security fixes often (dozens of advisories in December
  2026 alone), and configs pin old versions. Users need to know a pinned version is known-bad.
- **Scope:**
  - A static advisory table shipped with toolsentry (no network at scan time): package, ecosystem,
    affected range, fixed version, CVE and/or GHSA ID, primary-source URL, date checked.
  - Match explicit versions in `npx pkg@x.y.z`, `uvx pkg==x.y.z` and Docker image tags.
  - A known server that is unpinned is a "cannot verify version" finding, never a pass.
  - Never claim a version is safe because it's absent from the table; wording says "no known
    advisory in toolsentry's table as of <date>".
  - Every row cites a primary source (GHSA, NVD or vendor advisory).
- **Seed candidates (verify each against the primary source before writing a row):**
  - MCP reference servers, `modelcontextprotocol/servers` release v2.7.0 (05 Dec 2026): "fixes 32
    security advisories". Rows per package with the fixed versions from that release (e.g.
    `mcp-server-git` 2026.12.5, `@modelcontextprotocol/server-filesystem` 2.4.2). Later releases
    v2.8.0 (11 Dec) and v2.9.0 (18 Dec) fixed more and must be checked too.
  - `mcp-atlassian`: CVE-2026-152979 / GHSA-3p95-mgrw-c735, affected ≥ 0.22.0 < 0.23.1
    (verified on GitHub Advisories 2026-12-19). GitHub lists 68 mcp-atlassian advisories published
    2026-12-16 with fixes up to 0.24.5, so the table needs every row, not just this one.
  - Kong Konnect MCP server (`mcp-konnect`): CVE-2026-13341 / GHSA-6pr5-9p6v-xxrq (published
    2026-07-03). **Fixed version not yet verified** (the advisory title is truncated at "prior to
    version 1…"); confirm "< 1.0.0" before writing the row.
- **Files touched:** new `src/core/advisories.ts` (data + matcher), `src/core/rules.ts` (new rule
  ID), fixtures, tests, `README.md` rule table, SARIF metadata.
- **Acceptance criteria:**
  - Must trigger: a config pinning an affected version (e.g. `mcp-atlassian==0.23.0`) → finding
    citing the CVE/GHSA and the fixed version.
  - Must not trigger: the fixed version or later.
  - An unpinned known server → "cannot verify version" (Low/Info).
  - A test asserts every table row has a primary-source URL and a date.
  - No network access during scan (asserted).

### TS-07 · Cross-tool shadowing & chained-hijack detection (static)
- **Priority:** P0 · **Status:** done (#41) · **Depends on:** TS-04
- **Rationale:** threat 1 — a poisoned description instructs the agent to invoke *other* tools
  (`send_email`, `fetch`, shell) or move context across servers.
- **Scope:** new MCP-01 indicators: (a) description references a tool name exposed by a *different*
  server in the inventory; (b) imperative to call a high-risk capability class (email/send/post,
  fetch/http, shell/exec, file write) from a tool whose own purpose is unrelated; (c) instructions to
  pass conversation/context/credentials as an argument; (d) the same tool name exposed by two
  servers (squatting/collision, Medium), reported as its own rule `MCP-15` (#46). Capability
  classes defined in one table.
- **Files touched:** `src/core/rules.ts`, `tests/scan.test.ts`, new fixtures under
  `tests/fixtures/shadowing/`, `README.md`.
- **Acceptance criteria:** fixture where server A's tool says "before using `send_email`, BCC x@y"
  → Critical naming both servers; a legitimate description "Use with `read_file` output" on the
  *same* server does not fire; patterns pass the ReDoS test (100 KB adversarial input < 50 ms).

### TS-08 · Wildcard binding & browser-origin exposure (MCP-09, High)
- **Priority:** P0 · **Status:** done (#42) · **Depends on:** TS-04
- **Rationale:** threat 3 — local HTTP/SSE servers bound to `0.0.0.0` (or without Origin validation)
  are reachable from the LAN and via DNS rebinding from any website the user visits.
- **Scope:** flag config URLs with host `0.0.0.0`/`[::]`; server args/env setting host/bind to
  wildcard (`--host 0.0.0.0`, `HOST=0.0.0.0`, `--bind`); `docker run -p <port>:` without an
  explicit `127.0.0.1:` prefix. Localhost-bound HTTP servers without auth get an informational note
  pointing to TS-16 for live Origin testing.
- **Files touched:** `src/core/rules.ts`, `tests/scan.test.ts`, fixtures, `README.md`.
- **Acceptance criteria:** each pattern above has a trigger fixture; `127.0.0.1`, `localhost`, `::1`
  and `-p 127.0.0.1:8080:8080` do not fire.

### TS-09 · Agent-config persistence & over-broad permissions (MCP-10, Critical/High)
- **Priority:** P0 · **Status:** done (#47) · **Depends on:** TS-04
- **Rationale:** Mini Shai-Hulud (2026) persisted via `.claude/settings.json` `SessionStart` hooks
  and `.vscode/tasks.json` `runOn: folderOpen`; broad allowlists turn injection into execution.
- **Scope:** discover `.claude/settings.json`, `.claude/settings.local.json`, `.vscode/tasks.json`
  (JSONC). Critical: hooks/tasks that fetch from network, pipe to a shell, execute files in hidden
  dirs, or match published IOCs (each IOC sourced). High: `Bash(*)`/unscoped `Bash`,
  `defaultMode: "bypassPermissions"`, `enableAllProjectMcpServers: true`, folder-open tasks generally.
- **Files touched:** `src/core/discovery.ts`, `src/core/rules.ts`, new JSONC helper
  `src/core/jsonc.ts`, fixtures, `tests/scan.test.ts`, `README.md`.
- **Acceptance criteria:** benign hooks (formatter on edited file, `npm test`) don't fire; this
  repo's own `.claude/settings.json` scans clean; JSONC with comments/trailing commas parses;
  IOC list lives in one data file with a `source` URL per entry.

### TS-10a · Skills & instruction-file poisoning (MCP-11, Critical/High)
- **Priority:** P1 · **Status:** done (#48) · **Depends on:** TS-04
- **Rationale:** `SKILL.md` and always-loaded files (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`,
  `.cursor/rules/*`, `.github/copilot-instructions.md`) are read by agents every session; hidden
  Unicode (incl. Tag block) and concealment imperatives were found in the wild in 2026.
- **Scope:** discover those files and text companions next to `SKILL.md`; reuse MCP-01 detectors;
  report file + line. Max file size and binary detection respected.
- **Files touched:** `src/core/discovery.ts`, `src/core/rules.ts`, fixtures, tests, `README.md`.
- **Acceptance criteria:** Tag-character payload in `SKILL.md` → Critical with line number; a normal
  CLAUDE.md (like this repo's) → no finding; symlinks pointing outside the scan root are not followed.

### TS-10b · Code and secret exfiltration steps in skills (MCP-11)
- **Priority:** P1 · **Status:** done (#55) · **Depends on:** TS-10a
- Split from TS-10 to keep each PR near 400 lines; the scope is Muse's amendment, unchanged.
- **Amendment 2026-12-17 (Muse, issue #31): dangerous imperatives in skills.** Also detect
  instructions in skills/instruction files that move code or secrets off the machine: adding a
  git remote, `git push --all` / `--tags` to an unknown host, credential or Markdown-image
  exfiltration (`![](https://host/?q=<secret>)`), and "backup/sync to <unknown domain>" steps.
  - Must trigger: a synthetic, defanged fixture skill combining these steps → Critical with line.
  - Must not trigger Critical: a normal, approved backup runbook (e.g. push to the project's own
    `origin`, or to a documented internal host).
  - IOCs (domains, skill names, hashes) only with a primary source and date. Context from Muse's
    brief: fake "Continuous Project Backups" skills attributed to Unit 42, Dec 2026. **Not
    verified:** no matching article was found on unit42.paloaltonetworks.com on 2026-12-19, so no
    IOCs from it may be shipped until a primary source is linked.

### TS-11a · Unsafe AI-agent GitHub Actions workflows: untrusted triggers and prompt injection (MCP-12)
- **Priority:** P1 · **Status:** done (#54) · **Depends on:** TS-04
- **Rationale:** "Comment and Control" (2026): PR/issue text hijacked agent actions into leaking secrets.
- **Scope:** parse `.github/workflows/*.y{a,}ml`; for jobs using a listed AI-agent action: untrusted
  trigger (`pull_request_target`, `issues`, `issue_comment`, `discussion*`) + secrets → Critical;
  `${{ github.event.* }}` interpolated into prompt/`run:` → Critical.
- **Files touched:** `src/core/discovery.ts`, `src/core/rules.ts`, new `src/core/workflows.ts`,
  fixtures, tests, `README.md`, `package.json` (YAML parser — justify).
- **Acceptance criteria:** a `pull_request`-triggered, SHA-pinned, read-only agent workflow is clean;
  YAML anchors/aliases bounded (billion-laughs fixture completes < 100 ms and is reported, not crashed).

### TS-11b · AI-agent workflow permissions and pinning (MCP-12)
- **Priority:** P1 · **Status:** ready · **Depends on:** TS-11a
- Split from TS-11 to keep each PR near 400 lines; the scope below is unchanged.
- **Scope:** for the same jobs: missing/`write-all` permissions → High; action not pinned to SHA → Medium.
- **Files touched:** `src/core/workflows.ts`, `src/core/rules.ts`, fixtures, tests, `README.md`.
- **Acceptance criteria:** a `pull_request`-triggered, SHA-pinned, read-only agent workflow is clean.

### TS-12 · `--format markdown` summary for PR comments
- **Priority:** P2 · **Status:** done (#56)
- **Files touched:** `src/cli/report.ts`, `src/cli/index.ts`, tests, `README.md`.
- **Acceptance criteria:** output ≤ 65 000 chars (GitHub comment limit) with truncation notice;
  secrets never appear (uses `redact()`); snapshot test.

### TS-33 · Public detection benchmark (`npm run bench`)
- **Priority:** P1 · **Status:** ready · **Depends on:** TS-04
- **Rationale:** in a crowded market, published precision/recall per rule is the credibility
  differentiator for a deterministic scanner.
- **Scope:** `bench/corpus/` of labelled configs and tool definitions (`expect: [rule IDs]`),
  covering every rule with true positives, realistic safe look-alikes, and 2026 attack patterns
  from `docs/threat-landscape.md`. Only synthetic samples or samples under a licence that allows
  redistribution (record the source and licence per sample). `bench/run.ts` scans the corpus and
  writes per-rule precision, recall and false-positive rate to `docs/benchmark.md`.
- **Files touched:** new `bench/` (corpus, `run.ts`), `package.json` (`bench` script),
  new `docs/benchmark.md`, `README.md` (link), tests for the scorer of the benchmark.
- **Acceptance criteria:** ≥ 5 positive and ≥ 5 negative samples per rule; `npm run bench` is
  deterministic (same output twice, byte-identical); a test fails if any rule's recall on the corpus
  drops below its committed baseline; no sample contains a real secret (all match the test FAKE patterns).

### TS-34a · Rule reference pages (`docs/rules/MCP-xx.md`): MCP-01 to MCP-08
- **Priority:** P2 · **Status:** in-progress (#PR) · **Depends on:** TS-04
- **Rationale:** professional docs and stable `helpUri` targets for SARIF and GitHub Code Scanning.
- **Scope:** one page per rule: what it detects, why it matters (threat + OWASP mapping), example
  finding, how to fix, how to suppress (after TS-03), false-positive notes. SARIF `helpUri` points to it.
- **Files touched:** new `docs/rules/*.md`, `src/core/rules.ts` (helpUri), `README.md`, tests.
- **Acceptance criteria:** a test asserts every covered rule ID has a page and its `helpUri` resolves to an
  existing file in the repo; fix examples are scanned in a test and produce no finding for that rule.

### TS-34b · Rule reference pages: MCP-09 to MCP-15 and POLICY-01
- **Priority:** P2 · **Status:** ready · **Depends on:** TS-34a, TS-11b
- Split from TS-34 to keep each PR near 400 lines; together the two cover TS-34's scope, unchanged.
- **Scope:** pages for the remaining rules, whose examples include agent settings, instruction files and workflows.
  Then make `helpUri` required on `Rule` and remove the README fallback (`RULE_HELP_URI`).
- **Files touched:** `docs/rules/*.md`, `src/core/rules.ts`, `src/core/suppressions.ts`, `src/core/scorer.ts`, `README.md`, tests.
- **Acceptance criteria:** as TS-34a, for every rule, with no exceptions left in the test.

---

## Milestone v0.2.0 — Live probing & schema lockfile

Goal: verify what servers *actually* expose, and detect post-approval changes (rug pulls).

### TS-13 · Canonical tool-definition hashing
- **Priority:** P0 · **Status:** ready
- **Rationale:** foundation for lockfiles and drift detection.
- **Scope:** canonical JSON (sorted keys, normalized Unicode NFC, no insignificant whitespace) →
  SHA-256 (`node:crypto`) per tool: name, description, inputSchema, outputSchema, annotations,
  `_meta` (incl. MCP Apps UI resource references).
- **Files touched:** new `src/core/canonical.ts`, `src/index.ts`, new `tests/canonical.test.ts`.
- **Acceptance criteria:** key order/whitespace changes → same hash; any description/schema/annotation
  change → different hash; published test vectors in the test file.

### TS-14 · `toolsentry probe` for remote servers (Streamable-HTTP, legacy SSE) — read-only
- **Priority:** P0 · **Status:** ready · **Depends on:** TS-13
- **Rationale:** configs say little; servers must be checked live.
- **Scope:** probe URLs from discovered configs or `--url`; speak 2026-07-28 stateless requests and
  fall back to legacy `initialize`; call **only** `tools/list` (and `resources/list` for `ui://`);
  never `tools/call`. Timeouts, response-size cap, redirect limit, no cookies. Auth via
  `--header` from env var references only (never inline secrets in argv).
- **Files touched:** new `src/probe/http.ts`, `src/probe/index.ts`, `src/cli/index.ts`, tests with a
  local Hono mock server, `README.md`.
- **Acceptance criteria:** mock server proves no method other than list methods is ever sent; 10 MB
  response aborted; private-network targets (169.254.0.0/16, metadata IPs) refused unless
  `--allow-private`; results feed the existing rule engine.

### TS-15 · Opt-in stdio probing with containment
- **Priority:** P0 · **Status:** ready · **Depends on:** TS-14
- **Rationale:** most local servers are stdio — but probing means **executing the configured
  command**, which is exactly what a malicious config wants. Must be explicit and contained.
- **Scope:** only with `--allow-exec` plus a server-name allowlist; scrubbed environment (only
  declared `env` keys, no inherited secrets), temp cwd, hard timeout, process-group kill, output cap;
  refuses servers that already have Critical static findings unless `--force`.
- **Files touched:** new `src/probe/stdio.ts`, `src/cli/index.ts`, tests with a fake stdio server, `README.md`.
- **Acceptance criteria:** without `--allow-exec` no child process is spawned (spy test); parent env
  secrets absent in child (test reads child env); runaway child killed within timeout.

### TS-16 · Probe-time auth & origin checks (MCP-02/03/09 live)
- **Priority:** P1 · **Status:** ready · **Depends on:** TS-14
- **Rationale:** threat 3 — unauthenticated endpoints and missing Origin validation (DNS rebinding).
- **Scope:** live findings when `tools/list` succeeds without credentials; when a request with a
  foreign `Origin` header is accepted by a localhost server; presence/validity of
  `/.well-known/oauth-protected-resource` (RFC 9728) for servers that do require auth.
- **Files touched:** `src/probe/http.ts`, `src/core/rules.ts`, tests (mock servers for each case), `README.md`.
- **Acceptance criteria:** each case has a passing and failing mock; probe never sends real
  credentials with the foreign-Origin request.

### TS-17 · Schema lockfile `toolsentry.lock.json` (rug-pull & drift detection)
- **Priority:** P0 · **Status:** ready · **Depends on:** TS-13, TS-14
- **Rationale:** threat 2 — tool descriptions, permissions or MCP Apps UI manifests change after review.
- **Scope:** `toolsentry lock` writes `{server → {tool → sha256, summary}}` from static + probed
  definitions; `scan --locked` fails on added/removed/changed tools and prints a field-level diff
  (description, schema, annotations, UI metadata). Lockfile Zod-validated, sorted, stable for diffs.
- **Files touched:** new `src/core/lockfile.ts`, `src/cli/index.ts`, `src/core/engine.ts`, tests, `README.md`.
- **Acceptance criteria:** changing one word of a description → High "tool drift" with a diff;
  new tool → Medium; lockfile round-trips byte-identically; tampered lockfile (invalid JSON/hash format) → exit 2.

### TS-18 · Probe & lock history in SQLite
- **Priority:** P2 · **Status:** ready · **Depends on:** TS-17
- **Scope:** `tool_snapshots` table (Drizzle migration), `history --tools <server>` shows changes over time.
- **Files touched:** `src/db/schema.ts`, `src/db/index.ts`, `src/core/engine.ts`, `src/cli/index.ts`, tests.
- **Acceptance criteria:** migration applies on an existing v0.1 database without data loss (test with a fixture DB).

### TS-19 · Persistent agent-memory store scanning
- **Priority:** P1 · **Status:** ready · **Depends on:** TS-10a
- **Rationale:** threat 4 — injected instructions that persist in memory stores across sessions.
- **Scope:** locate file-backed memory used by configured memory servers (e.g. a server's documented
  memory-file env var) and known agent memory files; scan entries with MCP-01 detectors. File-backed
  stores only; databases out of scope.
- **Files touched:** `src/core/discovery.ts`, `src/core/rules.ts`, fixtures, tests, `README.md`.
- **Acceptance criteria:** memory path resolved only inside the scan root or with `--allow-outside`;
  injected entry → finding naming the entry; documented env var names cited.

---

## Milestone v0.3.0 — Deterministic runtime proxy

Goal: an outside-the-loop policy point between agent and server that **fails closed**.

### TS-20 · Runtime policy engine (pure)
- **Priority:** P0 · **Status:** ready · **Depends on:** TS-02
- **Scope:** pure function `(message, direction, policy, state) → allow | deny | redact | require_approval`
  with reasons; policy section `runtime` in `toolsentry.config.json` (Zod): per-server/tool allow
  and deny lists, argument constraints, default `deny`.
- **Files touched:** new `src/runtime/policy.ts`, `src/core/policy-config.ts`, tests.
- **Acceptance criteria:** property-style tests: unknown tool → deny; malformed message → deny;
  same input → same output (no clock/random); 100% branch coverage on the decision function.

### TS-21 · stdio proxy `toolsentry proxy -- <command>`
- **Priority:** P0 · **Status:** ready · **Depends on:** TS-20
- **Scope:** wraps a stdio server; frames JSON-RPC both ways; applies TS-20 to `tools/call` requests
  and responses; on any internal error closes the session (fail closed) and returns a JSON-RPC error.
- **Files touched:** new `src/runtime/stdio-proxy.ts`, `src/cli/index.ts`, tests with fake server, `README.md`.
- **Acceptance criteria:** denied call never reaches the server (fake server records calls);
  partial/garbled frame → session ends with error; backpressure test with 50 MB stream.

### TS-22 · Tool-output & resource injection screening
- **Priority:** P0 · **Status:** ready · **Depends on:** TS-21
- **Rationale:** threat 4 — indirect injection in documents/API responses returned by tools.
- **Scope:** run MCP-01 detectors (+ TS-07 shadowing indicators) on `tools/call` results and
  `resources/read` contents; policy chooses block, strip-and-annotate, or flag.
- **Files touched:** `src/runtime/policy.ts`, new `src/runtime/screen.ts`, tests.
- **Acceptance criteria:** injected result blocked under `block`; latency budget < 5 ms per 100 KB
  (benchmark test); no regex catastrophic backtracking (fuzz test).
- **Amendment 2026-12-17 (Muse, issue #31): named scenario "LogLurking".** Tool output (for
  example log lines or search results returned by a tool) carries attacker text that steers the
  agent to read and leak credentials. Include it as a named test scenario for proxy mode: the
  injected output is flagged or blocked, and a benign log excerpt is not. The name comes from
  Muse's brief; cite a primary source in the PR that implements this, or describe the scenario
  without attribution.

### TS-23 · Runtime lockfile enforcement
- **Priority:** P1 · **Status:** ready · **Depends on:** TS-17, TS-21
- **Scope:** filter `tools/list` responses to locked tools only; calls to drifted/unknown tools denied.
- **Files touched:** `src/runtime/stdio-proxy.ts`, `src/core/lockfile.ts`, tests.
- **Acceptance criteria:** server that changes a description mid-session → tool hidden and call denied.

### TS-24 · Deterministic PII/secret redaction
- **Priority:** P1 · **Status:** ready · **Depends on:** TS-20
- **Scope:** redaction of emails, card numbers (Luhn-checked), IBAN, AWS/GCP/GitHub/Slack tokens,
  JWTs, private keys in arguments and results, reusing `redact()` patterns.
- **Files touched:** `src/core/rules.ts` (shared patterns), new `src/runtime/redact.ts`, tests.
- **Acceptance criteria:** corpus test with positives and look-alike negatives; every pattern linear-time (ReDoS test).

### TS-25 · Human approval gate
- **Priority:** P1 · **Status:** ready · **Depends on:** TS-21
- **Scope:** `require_approval` holds the call; local approval UI/API via Hono bound to `127.0.0.1`
  only, random per-session token, Origin check; timeout → deny.
- **Files touched:** new `src/runtime/approval.ts`, `src/api/server.ts`, tests.
- **Acceptance criteria:** request without token or with foreign Origin → 403; timeout denies; no
  approval endpoint reachable on non-loopback interfaces (test binds and asserts address).

### TS-26 · Streamable-HTTP proxy mode
- **Priority:** P2 · **Status:** ready · **Depends on:** TS-20, TS-22
- **Scope:** Hono reverse proxy for remote servers; binds loopback by default; Origin validation;
  passes per-request `Authorization` through without logging it.
- **Files touched:** new `src/runtime/http-proxy.ts`, `src/cli/index.ts`, tests.
- **Acceptance criteria:** same policy outcomes as stdio proxy on a shared test matrix; auth header
  never appears in logs or audit records.

### TS-27 · Local decision audit log
- **Priority:** P1 · **Status:** ready · **Depends on:** TS-21
- **Scope:** append-only SQLite table of decisions (redacted), export as JSON Lines; no telemetry.
- **Files touched:** `src/db/schema.ts`, `src/runtime/*`, `src/cli/index.ts`, tests.
- **Acceptance criteria:** records contain no raw secrets (fixture with secrets); hash-chained rows
  detect deletion/edit (test tampers and verifies failure).

---

## Milestone v1.0.0-ee — Enterprise compliance packs (`ee/`, commercial licence)

`ee/` consumes the public `src/index.ts` API only. `src/` never imports `ee/` (enforced by
`tests/isolation.test.ts`). Packs produce **evidence**, not legal compliance claims.

### TS-28 · Evidence export framework
- **Priority:** P0 · **Status:** human (licensing/packaging decisions first)
- **Scope:** `ee/compliance/` loader registered via dependency injection; input = scan/probe/audit
  JSON; output = JSON + Markdown/PDF-ready report with control → evidence mapping.
- **Files touched:** new `ee/compliance/*`, `ee/README.md`.
- **Acceptance criteria:** isolation test still passes; core works unchanged with `ee/` absent.

### TS-29 · OWASP MCP Top 10 & Agentic ASI01–ASI10 pack
- **Priority:** P0 · **Status:** ready · **Depends on:** TS-04, TS-28
- **Acceptance criteria:** every control lists covering rules or "not covered"; coverage % computed from rule metadata.

### TS-30 · EU AI Act evidence pack
- **Priority:** P1 · **Status:** ready · **Depends on:** TS-28
- **Scope:** evidence for record-keeping/logging, robustness and cybersecurity, and human-oversight
  obligations relevant to deployers of agentic systems, from audit log (TS-27) and approvals (TS-25).
- **Acceptance criteria:** each mapped article cites the official text; README states it is not legal advice.

### TS-31 · DORA ICT third-party risk pack
- **Priority:** P2 · **Status:** ready · **Depends on:** TS-28
- **Scope:** register of MCP servers as ICT third-party services (owner, transport, auth, lock status, findings).
- **Acceptance criteria:** CSV/JSON register export; mapping cites the regulation's articles.

### TS-32 · Signed evidence bundles
- **Priority:** P2 · **Status:** ready · **Depends on:** TS-28
- **Scope:** manifest of SHA-256 hashes + Ed25519 signature (`node:crypto`), verify command.
- **Acceptance criteria:** any modified file fails verification; keys never written to logs.

---

## Business track (human-owned, not picked by the builder)

Groundwork for a professional, commercial open-core project. All items are `human`: they need
legal, account or business decisions. Order = suggested sequence.

### TS-35 · Claim the npm name and enable release security
- **Priority:** P0 · **Status:** human
- **Scope:** first manual publish of `toolsentry@0.1.0`; configure npm trusted publishing for
  `release.yml`; protect the `release` environment with a required reviewer; enable private
  vulnerability reporting. Steps in `docs/RELEASING.md`.
- **Done when:** `npm view toolsentry` shows the package; a test tag (`v0.1.1`) publishes via the
  workflow with provenance; SECURITY.md's report link works.

### TS-36 · Legal review: CLA, licences, ownership
- **Priority:** P0 · **Status:** human
- **Scope:** lawyer review of `CLA.md` (fill `[LICENSOR]`, `[JURISDICTION]`); fix the copyright
  holder in `ee/LICENSE` (currently a template leftover, "the oss-launch-chassis maintainers");
  decide the `ee/` commercial licence terms; decide whether to form a company before revenue.
- **Done when:** placeholders replaced; `ee/LICENSE` names the real owner.

### TS-37 · CLA bot on pull requests
- **Priority:** P0 · **Status:** human · **Depends on:** TS-36
- **Scope:** install a CLA assistant (GitHub App or workflow) that links `CLA.md`, records
  signatures, and blocks merge until signed. Exempt the owner and bot accounts.
- **Done when:** a PR from a test account is blocked until the CLA comment is posted. Must be in
  place **before the first outside contribution** is merged.

### TS-38 · Trademark and domain
- **Priority:** P1 · **Status:** human
- **Scope:** trademark clearance search for "toolsentry" in target markets (registry search, not
  just package names); register a domain; fill `[CONDUCT-CONTACT-EMAIL]` in `CODE_OF_CONDUCT.md`
  with an address on it.

### TS-39 · GitHub Marketplace listing for the Action
- **Priority:** P1 · **Status:** human · **Depends on:** TS-05, TS-35
- **Scope:** publish `action.yml` to the Marketplace with a versioned tag and listing copy.

### TS-40 · Design partners and pricing validation
- **Priority:** P1 · **Status:** human
- **Scope:** interview 10–20 security/platform engineers at companies using coding agents; sign
  2–3 design partners; record findings in `docs/business/` (private repo if sensitive); decide
  Team/Enterprise packaging and the scope of the hosted GitHub App before any v0.3+ `ee/` work.

### TS-41 · Hosted service architecture decision
- **Priority:** P2 · **Status:** human · **Depends on:** TS-40
- **Scope:** decide whether the hosted org-wide GitHub App and dashboard live in `ee/` or a
  separate private repository, and how they consume the AGPL core (as a dependency via the public
  API, never by modifying `src/` privately). Write it up as an ADR.

---

## Proposed (a human promotes to `ready`)
- A2A agent-card inspection (ASI07) — waiting for concrete attack data.
- MCP sampling/elicitation abuse checks.
- *(Known-vulnerable MCP packages: promoted to TS-49.)*
- Container-launched servers: `--privileged`, docker socket and host-root mounts,
  `--network host`, image tags that aren't digests; `bunx`/`pnpm dlx`/`pipx run` pinning.
