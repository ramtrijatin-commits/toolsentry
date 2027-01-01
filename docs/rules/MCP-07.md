# MCP-07: Unpinned package execution

**Severity:** Medium · **Maps to:** MCP04:2025 Software Supply Chain Attacks & Dependency Tampering, ASI04 Agentic Supply Chain Vulnerabilities, LLM03:2025 Supply Chain, CWE-494

## What it detects
A server started through a package runner (`npx`, `bunx`, `pnpm dlx`, `uvx`, `pipx run`, `docker run` and similar) without an exact
version. Ranges such as `@^2`, tags such as `@latest` and a missing version all count.

## Why it matters
The newest release is downloaded and run with your rights, without a review. If the package or its maintainer's account is
taken over, the malicious release reaches you the next time the runner resolves it.

## Example finding
```json
{ "mcpServers": { "weather": { "command": "npx", "args": ["-y", "example-weather-mcp"] } } }
```

```text
`npx` runs `example-weather-mcp` without a pinned version with auto-install (`-y`).
```

## How to fix
Pin the exact version you reviewed, and change it deliberately. For Python use `pkg==1.2.3`; for images, a digest
(`image@sha256:…`):

```json
{ "mcpServers": { "weather": { "command": "npx", "args": ["-y", "example-weather-mcp@1.2.3"] } } }
```

## How to suppress
Accept one finding, with a reason, in `toolsentry.config.json`:

```json
{ "suppressions": [{ "rule": "MCP-07", "server": "weather", "reason": "Internal registry serves one reviewed version only" }] }
```

`path`, `tool` and an expiry date (`until`) narrow it further: see [Suppressions](../../README.md#suppressions).

## False positives and limits
- A version fixed elsewhere, such as by a lockfile or an internal registry, isn't visible and is still reported.
- Local paths and full git commit hashes count as pinned.
- Any image tag except `latest` counts as pinned, although a tag can be moved. A digest can't.
- Pinning covers the package itself, not the versions of its dependencies.
