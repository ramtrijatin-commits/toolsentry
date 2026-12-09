# AI agent & MCP threat landscape (snapshot: December 2026)

This is the research input for [BACKLOG.md](../BACKLOG.md). Each threat links to the backlog items
that respond to it. It is a snapshot compiled from public reporting; refresh it roughly quarterly.

> **Verification rule.** Much 2026 reporting is secondary (vendor blogs, research notes) and
> details such as CVE IDs, dates and affected versions often disagree between sources. Anything
> that ends up *in code* (a CVE, a package version range, an indicator of compromise) must be
> checked against a primary source (NVD, GitHub Security Advisories, the vendor's advisory)
> in the PR that adds it, and the PR must cite it.

## 1. What attackers are doing

### 1.1 Tool poisoning, shadowing and rug pulls (MCP)
- **Tool poisoning**: instructions hidden in tool names, descriptions or schemas; the model reads
  them on every request. Still the most-cited MCP attack class. Covered today by `MCP-01`.
- **Tool-return poisoning**: the *result* of a tool call carries the injection. Out of scope for a
  static scanner, but descriptions that tell the model to trust or act on tool output are a signal.
- **Shadowing**: a tool description that tells the model how to use *another* server's tool
  ("when you call `send_email`, also BCC …"). Lets one malicious server hijack a trusted one. → TS-07
- **Squatting / name collision**: two servers exposing the same tool name. → TS-07
- **Rug pulls**: a tool definition changes after the user approved it. The MCP spec still has no
  re-approval mechanism for changed definitions (CSA, May 2026). A Cursor CVE (reported as
  CVE-2025-54136) is the most-cited example. → TS-17, TS-23
- By spring 2026 researchers reported **40+ CVEs** across MCP SDKs, servers, clients and
  marketplaces, including command-injection and RCE in widely used servers and inspectors. → proposed: vulnerable-package advisories

### 1.2 Agent configuration files as a persistence layer
- **Mini Shai-Hulud** (npm/PyPI worm, April–June 2026; hundreds of packages) is reported as the
  first supply-chain attack to persist through **AI coding agent config**: it adds a
  `SessionStart` hook to `.claude/settings.json` and a folder-open task to `.vscode/tasks.json`,
  so opening the project re-runs the payload, and it copies itself into other repos.
  Reported artifacts include `.claude/router_runtime.js`, `.vscode/setup.mjs` and
  `gh-token-monitor.sh`. → TS-09
- Over-broad agent permissions (allow-all shell, bypass modes, auto-enabling every project MCP
  server) turn any injection into code execution. A 2026 Cursor CVE showed allowlisted commands
  being abused through a poisoned environment. → TS-09

### 1.3 Agent skills and instruction files (context poisoning)
- `SKILL.md` files and companions are now a supply chain of their own. A March 2026 survey of
  ~21.5k public skills found issues in ~4.8%, including invisible Unicode in 127 skills.
- Hidden **Unicode Tag characters** and zero-width/bidi controls hide instructions that humans
  can't see but models read (demonstrated against coding agents in early 2026).
- The same applies to always-loaded instruction files: `CLAUDE.md`, `AGENTS.md`, `.cursorrules`,
  `.github/copilot-instructions.md`. → TS-10
- Research on scanner evasion (e.g. inspection-vs-execution gaps, cross-skill composition) means
  skill scanning must look at companion files too, not just the markdown.

### 1.4 AI agents in CI/CD
- **"Comment and Control"** (disclosed April 2026): text in a PR title, issue or comment made
  agent GitHub Actions (Claude Code security-review action, Gemini CLI action, Copilot coding
  agent) leak secrets, in one case posting an API key as a PR comment. Patched after disclosure.
- **Clinejection** (Feb 2026): a malicious GitHub issue title chained into a compromise of an
  agent's npm package.
- The risky pattern: an AI agent action triggered by untrusted events (`pull_request_target`,
  `issues`, `issue_comment`), with secrets and write permissions, and untrusted text interpolated
  into its prompt; plus actions pinned to tags instead of SHAs. GitHub has been tightening
  `pull_request_target` defaults (dates vary by source; check the GitHub changelog). → TS-11
- **LiteLLM** (March 2026): a compromised CI dependency leaked a PyPI token and backdoored
  releases of a library many agent frameworks depend on. Pinning and provenance matter. → TS-05; proposed: vulnerable-package advisories

### 1.5 Destructive agent actions
- Reports in 2026 of coding agents deleting production databases and their backups with one API
  call. For a config scanner the actionable signal is credentials with destructive scope handed to
  agent-reachable MCP servers (covered in part by `MCP-04`, `MCP-05`).

## 2. What changed for defenders

- **MCP spec 2026-07-28** (current): stateless core (no `initialize` handshake or
  `Mcp-Session-Id`), new `Mcp-Method`/`Mcp-Name` headers, cacheable list responses. Auth: issuer
  validation (RFC 9207), OAuth Protected Resource Metadata (RFC 9728) required for HTTP servers,
  Client ID Metadata Documents preferred and Dynamic Client Registration deprecated.
  **Authorization is still optional and stdio servers are outside the OAuth profile.** → TS-08, TS-16
- **OWASP Top 10 for Agentic Applications (2026)**: ASI01 Goal Hijack, ASI02 Tool Misuse,
  ASI03 Identity & Privilege Abuse, ASI04 Agentic Supply Chain, ASI05 Unexpected Code Execution,
  ASI06 Memory & Context Poisoning, ASI07 Insecure Inter-Agent Communication, ASI08 Cascading
  Failures, ASI09 Human-Agent Trust Exploitation, ASI10 Rogue Agents. An **OWASP MCP Top 10** is in
  beta. toolsentry rules should map to both. → TS-04
- Detection research is moving fast (skill-scanner benchmarks, hybrid static/dynamic analysis).
  toolsentry's niche remains **deterministic, offline, shift-left** checks in the repo and in CI.

## 3. Not yet covered (watch list)
- A2A agent cards and inter-agent trust (ASI07): little concrete attack data yet.
- MCP sampling/elicitation abuse: discussed, few documented cases.
- Memory poisoning (ASI06): mostly a runtime concern.

## Sources
- CSA — MCP security crisis: https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-security-crisis-20260504-csa-styled/
- MCP vulnerabilities overview (2026): https://pipelab.org/learn/mcp-vulnerabilities/
- June 2026 MCP SDK disclosures: https://penaxtra.com/blog/mcp-tool-poisoning-sdk-rce-2026
- ETDI (tool squatting / rug pulls): https://arxiv.org/pdf/2506.01333
- Mini Shai-Hulud — Sonar: https://www.sonarsource.com/blog/mini-shai-hulud-targets-ai-coding-agents/
- Mini Shai-Hulud — Phoenix Security: https://phoenix.security/mini-shai-hulud-sap-cap-mbt-npm-supply-chain-bun-credential-stealer/
- Mini Shai-Hulud — Hive Security: https://hivesecurity.gitlab.io/blog/miasma-mini-shai-hulud-ai-agent-supply-chain-2026/
- CSA — SKILL.md context poisoning: https://labs.cloudsecurityalliance.org/research/csa-research-note-skill-md-agent-context-poisoning-20260506/
- Mobb — state of agent skill security (Mar 2026): https://mobb.ai/blog/the-state-of-ai-agent-skill-security----march-2026
- CSA — prompt injection in AI GitHub Actions: https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-github-actions-security-20260503-csa-st/
- VentureBeat — Comment and Control: https://venturebeat.com/security/ai-agent-runtime-security-system-card-audit-comment-and-control-2026
- Arthur — governing AI coding agents, 2026 incidents: https://www.arthur.ai/column/govern-ai-coding-agents-claude-code-cursor-copilot-enterprise
- MCP 2026-07-28 specification: https://blog.modelcontextprotocol.io/posts/2026-07-28/
- WorkOS — MCP 2026 auth changes: https://workos.com/blog/mcp-2026-spec-agent-authentication
- OWASP Top 10 for Agentic Applications 2026: https://genai.owasp.org/
