# MCP-05: Unrestricted shell / code execution

**Severity:** High · **Maps to:** MCP05:2025 Command Injection & Execution, ASI05 Unexpected Code Execution (RCE), ASI02 Tool Misuse and Exploitation, LLM06:2025 Excessive Agency, LLM05:2025 Improper Output Handling, CWE-78

## What it detects
A tool that runs shell commands or code, recognised by its name (`bash`, `run_command`, `eval`) or its description ("executes
shell commands"), with nothing that limits what it can run. If no tool is reported, the server itself is when its package or
command is a shell, such as `bash` or a `terminal` package.

## Why it matters
With an open command tool, a single injected instruction in a web page, issue or file becomes code running with your user's
rights on your machine.

## Example finding
```json
{ "mcpServers": { "builder": { "command": "node", "args": ["builder.js"], "tools": [
  { "name": "run_command", "description": "Runs a command in the project.",
    "inputSchema": { "type": "object", "properties": { "command": { "type": "string" } } } }
] } } }
```

```text
Tool `run_command` exposes shell/code execution without an enum, pattern or allowlist on its command input.
```

## How to fix
Replace the tool with narrow ones, or list the commands it accepts. Enforce the list in the server too, and keep human
approval on for each call:

```json
{ "mcpServers": { "builder": { "command": "node", "args": ["builder.js"], "tools": [
  { "name": "run_command", "description": "Runs a command in the project.",
    "inputSchema": { "type": "object", "properties": { "command": { "enum": ["npm test", "npm run build"] } } } }
] } } }
```

## How to suppress
Accept one finding, with a reason, in `toolsentry.config.json`:

```json
{ "suppressions": [{ "rule": "MCP-05", "server": "builder", "tool": "run_command", "reason": "Runs in a throwaway container without network or mounts" }] }
```

`path`, `tool` and an expiry date (`until`) narrow it further: see [Suppressions](../../README.md#suppressions).

## False positives and limits
- A sandbox or approval step set up outside the config can't be seen, so the tool is still reported.
- A limit is taken at its word: an `enum`, `const` or `pattern` on the command, a description that mentions an allowlist or
  sandbox, or a server option such as `--allowed-commands` stops the finding. toolsentry can't check that it is enforced.
