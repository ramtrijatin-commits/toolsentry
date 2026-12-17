# Changelog

All notable changes to toolsentry are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). Before 1.0.0, minor versions may contain breaking
changes; they are called out under **Changed** or **Removed**.

## [Unreleased]

### Added
- `scan --exclude <glob>` (repeatable) and `exclude` in `POST /v1/scan`, with a linear-time glob
  matcher; excluded directories are pruned without being read (TS-01, #3).
- CI checks that `src/` never imports `ee/`, and a smoke test of the built CLI (#1).
- Security policy, contributing guide, CLA, code of conduct, issue templates, Dependabot, and a
  release workflow publishing to npm with provenance and a CycloneDX SBOM.

### Changed
- Project renamed from `agentward` to `toolsentry`.
- Scan history (`app.db`) now defaults to a per-user directory (`$XDG_DATA_HOME/toolsentry`,
  `~/.local/share/toolsentry`, or `%LOCALAPPDATA%\toolsentry`) instead of `./data`, so `scan`
  no longer writes into the scanned project. `DATA_DIR` still overrides it (TS-44).

## [0.1.0]

### Added
- Discovery of MCP servers and tools in Cursor, Claude Desktop, VS Code, Cline, Windsurf and
  agent-framework configs, plus `tools/list` JSON from stdin.
- Rules MCP-01 to MCP-08 (tool poisoning, unauthenticated or cleartext remote transport,
  hardcoded secrets, unrestricted execution, broad filesystem access, unpinned packages,
  missing schemas), a 0–100 score and A–F grade, SARIF 2.1.0 output.
- CLI (`scan`, `history`, `start`, `doctor`), HTTP API, and local scan history in SQLite.

[Unreleased]: https://github.com/ramtrijatin-commits/toolsentry/commits/main
[0.1.0]: https://github.com/ramtrijatin-commits/toolsentry/commits/main
