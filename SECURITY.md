# Security policy

toolsentry is a security tool, so we hold it to a higher bar than ordinary software. Thank you
for helping keep it and its users safe.

## Reporting a vulnerability

**Please do not open a public issue, pull request or discussion for security problems.**

Report privately through GitHub:
**[Report a vulnerability](https://github.com/ramtrijatin-commits/toolsentry/security/advisories/new)**
(repository → *Security* → *Report a vulnerability*).

Include what you can: affected version or commit, a minimal reproduction (config, command,
request), the impact you observed, and any suggested fix. Please don't include real secrets.

## What to expect

| Step | Target |
|---|---|
| Acknowledgement | within 3 business days |
| Initial assessment and severity | within 7 business days |
| Fix or mitigation for Critical/High | within 30 days of confirmation |
| Public advisory and credit | when a fixed release is available, coordinated with you |

We follow coordinated disclosure and will credit reporters in the advisory unless you prefer
otherwise. We don't currently run a paid bug bounty.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x (latest minor) | ✅ security fixes |
| older | ❌ please upgrade |

## In scope

Vulnerabilities in toolsentry itself, for example:
- reading or writing files outside the scan root or `SCAN_ROOT` (path traversal, symlinks)
- secrets reaching output, logs, SARIF, JSON or the SQLite history unredacted
- denial of service through crafted input (ReDoS, unbounded parsing, decompression bombs)
- code or command execution triggered by scanning a malicious config
- a runtime proxy or approval gate that fails open (v0.3+)
- tampering with release artifacts or the supply chain of the npm package

## Out of scope (please open a normal issue instead)

- A risky config that toolsentry **does not detect** (a false negative) or flags wrongly (a
  false positive). These are important, but they're detection-quality bugs, not
  vulnerabilities, unless they let an attacker bypass a security boundary toolsentry enforces.
- Vulnerabilities in the MCP servers or agents that toolsentry scans: report those to their maintainers.
- Findings that require an already-compromised machine or a malicious local user with the same privileges.

## Release integrity

Releases are published to npm from GitHub Actions with
[npm provenance](https://docs.npmjs.com/generating-provenance-statements), and each GitHub
release carries a CycloneDX SBOM. Verify with `npm audit signatures`.
