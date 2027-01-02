# MCP-06: Broad filesystem access

**Severity:** Medium · **Maps to:** MCP02:2025 Privilege Escalation via Scope Creep, ASI02 Tool Misuse and Exploitation, ASI03 Identity and Privilege Abuse, LLM06:2025 Excessive Agency, LLM02:2025 Sensitive Information Disclosure, CWE-732

## What it detects
A filesystem server, or a `docker run` / `podman run` mount, that is given `/`, a home directory (`~`, `$HOME`,
`/Users/<name>`, `/home/<name>`) or a whole drive (`C:\`).

## Why it matters
The agent can then reach SSH keys, cloud credentials, browser profiles and every other project, so one injected instruction is
enough to read or overwrite them.

## Example finding
```json
{ "mcpServers": { "filesystem": { "command": "npx",
  "args": ["-y", "@modelcontextprotocol/server-filesystem@2.5.0", "/"] } } }
```

```text
Filesystem access is granted to `/`.
```

## How to fix
Give the server only the project directory. For containers, also mount it read-only (`:ro`) where you can:

```json
{ "mcpServers": { "filesystem": { "command": "npx",
  "args": ["-y", "@modelcontextprotocol/server-filesystem@2.5.0", "${workspaceFolder}"] } } }
```

## How to suppress
Accept one finding, with a reason, in `toolsentry.config.json`:

```json
{ "suppressions": [{ "rule": "MCP-06", "server": "filesystem", "reason": "Runs on a dedicated VM that holds no other data" }] }
```

`path`, `tool` and an expiry date (`until`) narrow it further: see [Suppressions](../../README.md#suppressions).

## False positives and limits
- A path inside a container is reported like one on the host, for example `/` passed to a filesystem image.
- A read-only mount of a broad path is still reported: reading is enough to leak credentials.
- Outside container mounts, only servers with `filesystem` or `fs` in their name or package are checked. Other broad folders,
  such as `~/Documents`, aren't reported.
