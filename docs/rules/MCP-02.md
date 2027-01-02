# MCP-02: Unauthenticated remote transport

**Severity:** High · **Maps to:** MCP07:2025 Insufficient Authentication & Authorization, ASI03 Identity and Privilege Abuse, LLM06:2025 Excessive Agency, LLM02:2025 Sensitive Information Disclosure, CWE-306

## What it detects
A server with a remote URL (SSE or Streamable HTTP) whose config sends no credential: no `Authorization`, API-key or token
header, no key in the query string, and no OAuth settings.

## Why it matters
If the server really has no authentication, anyone who can reach the URL can call its tools and read what they return,
with whatever access the server has to your data.

## Example finding
```json
{ "mcpServers": { "tickets": { "type": "http", "url": "https://mcp.example.com/mcp" } } }
```

```text
Remote streamable-http endpoint https://mcp.example.com/mcp has no Authorization header or OAuth configuration.
```

## How to fix
Require authentication on the server, and send the credential from the client by reference:

```json
{ "mcpServers": { "tickets": { "type": "http", "url": "https://mcp.example.com/mcp",
  "headers": { "Authorization": "Bearer ${env:MCP_TOKEN}" } } } }
```

## How to suppress
Accept one finding, with a reason, in `toolsentry.config.json`:

```json
{ "suppressions": [{ "rule": "MCP-02", "server": "tickets", "reason": "Public read-only documentation server, no user data" }] }
```

`path`, `tool` and an expiry date (`until`) narrow it further: see [Suppressions](../../README.md#suppressions).

## False positives and limits
- A server that is public on purpose, or protected by a VPN, mutual TLS or an OAuth sign-in that the client starts by
  itself, is still reported: the config doesn't show that protection.
- `localhost`, `127.x.x.x`, `::1`, `0.0.0.0` and `host.docker.internal` are never reported. Other private addresses are.
- Only the presence of a credential is checked, not whether the server verifies it.
