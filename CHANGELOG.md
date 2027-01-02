# Changelog

All notable changes to toolsentry are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). Before 1.0.0, minor versions may contain breaking
changes; they are called out under **Changed** or **Removed**.

## [Unreleased]

## [0.1.1] - 2027-01-02

**Before you upgrade: a project that passed with 0.1.0 can now fail.** The library API also has one
breaking change, which a patch version would not normally contain.

- **More findings.** Seven new detection rules (MCP-09 to MCP-15) also read agent settings, skills,
  instruction files and GitHub Actions workflows. MCP-01 compares tools across servers, and MCP-05,
  MCP-06 and MCP-07 see packages behind wrappers such as `sh -c`. To adopt this step by step, run once
  without `--fail-on`, then fix each finding, add a suppression with a reason, or disable a rule in
  `toolsentry.config.json`.
- **More scans exit `2`.** That now includes an agent settings file that can't be parsed, an instruction
  file that is binary or larger than 1 MiB, and a workflow that names a known AI-agent action but can't
  be parsed.
- **`start` listens on `127.0.0.1` only.** Use `--host 0.0.0.0` to accept other machines.
- **Library API:** `Rule.owasp` is an object instead of an array of strings.

### Added
- **`scan --format markdown` (TS-12).** Prints a summary to post as a pull request comment: at most
  65,000 characters, with a notice when findings are cut. Text from scanned files is shown as code, so
  it can't add links or mentions, and recognisable secrets are masked.
- **MCP-11 now finds steps that send code or secrets away (TS-10b).** Critical: skills and instruction files that push
  every branch or tag to an unknown git host, upload credential files, tell the agent to back up the project to an
  unknown host, or put a secret in an image URL. High: adding a git remote on an unknown host, and copying the whole
  repository to a public code host. **Projects that were clean before can now fail a gate.**
- **New rule MCP-12 (Critical): unsafe AI-agent GitHub Actions workflows (TS-11a).** Scans now read
  `.github/workflows/*.yml` and `*.yaml`, and check the jobs that run a known AI-agent action. Reported: secrets on an
  event outsiders can trigger, and outsider-written event text pasted into a prompt or `run:` script.
  **Projects that were clean before can now fail a gate, and such a workflow that can't be parsed exits 2.**
  A `.yml` file given as the path is read as a workflow. `ScanResult.inventory` gains `workflowCount`; library
  `DiscoveredInventory` gains `workflows`. New dependency: `yaml`.
- **New rule MCP-10 (Critical/High): agent-config persistence and over-broad permissions (TS-09).** Scans now
  read `.claude/settings.json`, `.claude/settings.local.json` and `.vscode/tasks.json`. Hooks and
  folder-open tasks that contact the network, pipe into a shell, run files from hidden directories or
  match a published malware indicator are Critical; other folder-open tasks, unscoped `Bash`,
  `bypassPermissions` and `enableAllProjectMcpServers` are High. **Projects that were clean before can
  now fail a gate, and one of these files that can't be parsed exits 2.** `ScanResult.inventory` gains
  `agentConfigCount`; library `DiscoveredInventory` gains `agentConfigs`.
- **New rule MCP-11 (Critical/High): poisoned skills and instruction files (TS-10a).** Scans now read
  `SKILL.md` with the text files next to it, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/` and
  `.github/copilot-instructions.md`, and report invisible Unicode, instruction overrides and concealment from the
  user, with file and line. **Projects that were clean before can now fail a gate, and an instruction
  file that is binary or larger than 1 MiB exits 2.** `ScanResult.inventory` gains
  `instructionFileCount`; library `DiscoveredInventory` gains `instructionFiles`.
- **New rule MCP-09 (High): server exposed on all network interfaces (TS-08).** Flags URLs with host
  `0.0.0.0` / `[::]`, listen settings in args or `env` (`--host 0.0.0.0`, `--bind`, `HOST=0.0.0.0`), and
  `docker run -p` without a loopback prefix. Configs that were clean before can now fail a
  `--fail-on high` gate. Local HTTP servers without auth get an informational note (`notes` in `--json`
  and `ScanResult`) that is never scored.
- **Cross-tool shadowing and chained-hijack detection (TS-07).** MCP-01 now compares tools across
  servers. Critical: a description that refers to another server's tool, steers the model to an
  unrelated high-risk tool (email, network, shell, file write), or asks for conversation context
  or credentials as an argument. Configs that were clean can gain findings, so a `--fail-on` gate
  can start failing.
- **New rule MCP-15 (Medium): tool name collision (TS-07).** Reports a tool name that two or more
  servers expose, once, on the first server. It has its own ID so that code scanning shows it as
  Medium and a suppression for MCP-01 doesn't hide it. It can fail a `--fail-on medium` gate.
- **Suppressions with justification and expiry (TS-03).** `suppressions[]` in
  `toolsentry.config.json` accepts a finding by `rule` and optionally `server`, `tool` and `path`,
  with a required `reason` and an optional `until` date. Suppressed findings leave the score and
  `--fail-on` but stay in human output, JSON (`suppressed: true`) and SARIF
  (`suppressions[].justification`). Expired or unused suppressions are reported as a new Low
  rule, **POLICY-01**.
- **Reusable GitHub Action (TS-05).** `uses: ramtrijatin-commits/toolsentry@<ref>` scans the
  checkout, prints the findings, uploads SARIF to code scanning and fails the job at `fail-on`.
  Inputs: `path`, `config`, `fail-on`, `sarif-upload`. It runs an exact npm version installed
  outside the workspace, and pins the actions it uses to commit SHAs.
- **`start --port` and `start --host`**, and a `HOST` variable. Flags beat `PORT` / `HOST`.
  `start --help` now lists every setting (`PORT`, `HOST`, `DATA_DIR`, `SCAN_ROOT`, `LOG_LEVEL`)
  with its default (TS-46).
- **Try-it-now examples in the npm package (TS-47).** `examples/vulnerable/mcp.json`,
  `examples/hardened/mcp.json` and `examples/poisoned-tools-list.json` now ship with the package,
  and `toolsentry --help` / `toolsentry scan --help` end with an **Examples** section that prints
  their full install path, so you can see MCP-01 to MCP-08, MCP-13 and MCP-14 fire without cloning the repository.
- **OWASP Agentic (ASI01–ASI10) and OWASP MCP Top 10 mapping on every rule (TS-04).** Each detection
  rule maps to at least one OWASP Top 10 for Agentic Applications 2026 entry, and where it fits to the
  OWASP MCP Top 10 (beta) and the LLM Top 10 2025. SARIF rules carry the IDs in `properties.tags`
  and a `helpUri`; the README rule table has a column per list. The catalogue is exported as
  `OWASP_CATALOG`.
- **Known-vulnerable MCP server versions (TS-49).** Two new rules check pinned versions against an
  advisory table that ships with toolsentry (147 advisories, checked 2026-12-30, no network at scan
  time). `MCP-13` reports a version with a published advisory, with its CVE/GHSA, source and the
  version to upgrade to; severity follows the most severe advisory. `MCP-14` (Low) reports a listed
  server launched without an exact version. **These can add findings to configs that were clean.**

### Changed
- **Library API: `Rule.owasp` is now an object** `{ mcp?: string[]; asi: string[]; llm?: string[] }`
  holding bare IDs (e.g. `"ASI02"`, `"LLM06:2025"`) instead of an array of `"LLM06:2025 Excessive
  Agency"` strings, and SARIF rule tags use the bare IDs. Use `owaspLabels(rule.owasp)` for the
  old ID-plus-title text (TS-04).
- **Error messages say what went wrong in your terms, and what to do next (TS-45).** Every
  user-input error in `scan`, `history`, `start` and `doctor` is one line and exits `2`:
  - **Flags.** Invalid values name the flag as typed (`--fail-on`, not `failOn`), quote the
    value, list what is accepted and suggest a fix: `--fail-on must be one of: critical, high,
    medium, low (got "hgih"). Did you mean "high"?`. `--max-depth` and `--limit` accept digits
    only (`""`, `0x10` and `1e1` were silently accepted). `--exclude` errors show the pattern,
    not `--exclude.0`.
  - **Usage errors** (unknown command or option, missing or extra arguments) end with
    `See "toolsentry <command> --help".`
  - **Paths.** A missing scan path says to run inside your project or pass a config file.
  - **Policy file.** A mistyped key suggests the nearest one (`"failon"` → `failOn`), invalid
    JSON reports line and column without quoting content, and invalid values get plain
    messages instead of Zod wording (`Invalid option`, `expected array, received string`).
- **Severities are case-insensitive**, in `--fail-on` and in the policy file's `failOn` and
  `rules.*.severity` (`HIGH`, ` High ` → `high`).
- **`start` listens on `127.0.0.1` by default** (was every interface). The API has no
  authentication, so it is no longer reachable from other machines unless you pass
  `--host 0.0.0.0` / `HOST=0.0.0.0`, which prints a warning. The Docker image and compose file
  set `HOST=0.0.0.0`, so containers behave as before (TS-46).
- **Runs on Node.js 24 LTS, not only 26.** `engines` is now `^24.15.0 || >=26.0.0` (was
  `>=26.11.0`), so installing on Node 24.15 or later no longer prints `EBADENGINE`. 24.15.0 is
  the first 24 release whose built-in `node:sqlite` doesn't print an "experimental feature"
  warning on every run. Node 22 still prints it, so it stays unsupported. CI now tests 24.15.0,
  the latest 24, and 26, and fails if that warning appears.

### Fixed
- **Package rules now see through wrappers (#50).** A server launched as `sh -c "uvx pkg"`, or behind
  `bash -lc`, `zsh`, `dash`, `env VAR=x`, `sudo` or `exec`, was skipped by the rules that look at the
  launched package. MCP-05, MCP-06, MCP-07, MCP-13 and MCP-14 now check it, so **configs that were clean
  can gain findings**. Scripts are split into words, never run; anything ambiguous is left alone.
- **`start` on a busy port** printed Node's raw `Unhandled 'error' event … EADDRINUSE` crash. It
  now prints one line with the port and how to choose another (`--port` / `PORT`) and exits `2`.
  Permission (`EACCES`), unknown-address and unresolvable-host errors get the same treatment.
- **Invalid `PORT`, `HOST`, `LOG_LEVEL`, `DATA_DIR` or `SCAN_ROOT`** values give plain messages
  (`PORT: must be a whole number from 1 to 65535. Fix or unset PORT.`) instead of Zod wording
  (`Invalid input: expected number, received NaN`), still without echoing the value.
  `PORT` accepts digits only (`0x1F90`, `8e3` were accepted), and `LOG_LEVEL` any case (TS-46).

## [0.1.0] - 2026-12-17

First public release. Nothing was published before this version, so every entry below is new
relative to npm.

### Added
- Discovery of MCP servers and tools in Cursor, Claude Desktop, VS Code, Cline, Windsurf and
  agent-framework configs, plus `tools/list` JSON from stdin.
- Rules MCP-01 to MCP-08 (tool poisoning, unauthenticated or cleartext remote transport,
  hardcoded secrets, unrestricted execution, broad filesystem access, unpinned packages,
  missing schemas), a 0–100 score and A–F grade, SARIF 2.1.0 output.
- CLI (`scan`, `history`, `start`, `doctor`), HTTP API, and local scan history in SQLite.
- `scan --exclude <glob>` (repeatable) and `exclude` in `POST /v1/scan`, with a linear-time glob
  matcher; excluded directories are pruned without being read (TS-01, #3).
- Policy file `toolsentry.config.json` (or `--config <path>`): `exclude`, `failOn` and per-rule
  `enabled` / `severity`, validated strictly; CLI flags take precedence, and the HTTP API never
  loads a policy file (TS-02, #9).
- An "Exit codes" section in `toolsentry --help` and `toolsentry scan --help` (TS-43).
- `POST /v1/scan` accepts `config` as raw JSON/JSONC text as well as an object (TS-42).
- Project groundwork: CI checks that `src/` never imports `ee/` and a smoke test of the built
  CLI (#1); security policy, contributing guide, CLA, code of conduct, issue templates,
  Dependabot, and a release workflow publishing to npm with provenance and a CycloneDX SBOM (#6).

### Changed
- Project renamed from `agentward` to `toolsentry`.
- Scan history (`app.db`) is stored in a per-user directory (`$XDG_DATA_HOME/toolsentry`,
  `~/.local/share/toolsentry`, or `%LOCALAPPDATA%\toolsentry`) instead of `./data`, so `scan`
  never writes into the scanned project. `DATA_DIR` still overrides it, and the Docker image
  keeps `/data` (TS-44).

### Fixed
- **Unreadable configs fail closed.** A syntax error, empty file or empty stdin in a config the
  user pointed at made `scan` print "Nothing to assess" and exit `0`, even with `--fail-on`. It
  now exits `2` and names the file, line, column and a next step. `--json` and `--sarif`
  carry the errors, and the HTTP API answers `422`. JSON error messages no longer quote file
  content, which could contain secrets (TS-42).
- **Exit codes match the documentation.** Unknown commands and options, missing arguments and
  failed `doctor` checks exited `1`, the code for "findings found". They now exit `2`, keeping
  Commander's "Did you mean …?" hint. Exit `1` only means findings at or above `--fail-on` (TS-43).
- A ReDoS guard test for `--exclude` measured wall-clock time and failed intermittently under
  load. It now counts the matcher's steps against a fixed budget.
- **A scanned project's `.env` no longer configures toolsentry.** Every command loaded `.env`
  from the working directory, so a `DATA_DIR=./data` line put scan history back inside the
  scanned project, and an invalid value such as `PORT=abc` crashed `scan` with a stack trace
  and exit `1`. Now only `start` reads `.env`. An invalid environment value is a one-line error
  with exit `2` (`doctor` reports it as a failed check), and the message names the variable,
  never its value. Library users: `config` is replaced by `getConfig()`, which validates on
  first use instead of at import (#18).

[Unreleased]: https://github.com/ramtrijatin-commits/toolsentry/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/ramtrijatin-commits/toolsentry/compare/e9946a9...v0.1.1
[0.1.0]: https://github.com/ramtrijatin-commits/toolsentry/commits/main
