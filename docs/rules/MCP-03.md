# MCP-03: Cleartext HTTP transport

**Severity:** Critical · **Maps to:** MCP01:2025 Token Mismanagement & Secret Exposure, MCP07:2025 Insufficient Authentication & Authorization, ASI03 Identity and Privilege Abuse, LLM02:2025 Sensitive Information Disclosure, CWE-319

## What it detects
An `http://` or `ws://` address that isn't on the local machine, as the server's URL or anywhere in its arguments, such as a
URL passed to a proxy like `mcp-remote`.

## Why it matters
Without TLS, anyone on the network path can read tool calls, results and tokens. They can also change them, which lets them
put instructions in front of the model.

## Example finding
```json
{ "mcpServers": { "tickets": { "type": "http", "url": "http://mcp.example.com/mcp",
  "headers": { "Authorization": "Bearer ${env:MCP_TOKEN}" } } } }
```

```text
Endpoint http://mcp.example.com/mcp uses cleartext http.
```

## How to fix
Serve the endpoint over `https://` (or `wss://`) with a valid certificate:

```json
{ "mcpServers": { "tickets": { "type": "http", "url": "https://mcp.example.com/mcp",
  "headers": { "Authorization": "Bearer ${env:MCP_TOKEN}" } } } }
```

## How to suppress
Accept one finding, with a reason, in `toolsentry.config.json`:

```json
{ "suppressions": [{ "rule": "MCP-03", "server": "tickets", "reason": "Only reachable through the WireGuard tunnel, which encrypts it" }] }
```

`path`, `tool` and an expiry date (`until`) narrow it further: see [Suppressions](../../README.md#suppressions). Suppressing a
Critical rule prints a warning in the scan output.

## False positives and limits
- Every `http://` URL in the arguments counts, even one that isn't an MCP endpoint, such as a link to documentation.
- Traffic inside an encrypted tunnel or a private network is reported too: the config doesn't show the tunnel.
- `localhost`, `127.x.x.x`, `::1`, `0.0.0.0` and `host.docker.internal` are never reported.
- URLs in `env` aren't checked.
