# MCP-08: Missing tool description / schema constraints

**Severity:** Low · **Maps to:** ASI02 Tool Misuse and Exploitation, LLM05:2025 Improper Output Handling, CWE-20

## What it detects
A tool with no description, no `inputSchema`, or a schema with properties that have no type.

## Why it matters
The model has to guess what the tool does and what to pass it, which leads to wrong calls. Without types, the client and server
can't reject unexpected arguments before they reach a file path, query or command.

## Example finding
```json
{ "mcpServers": { "orders": { "command": "node", "args": ["orders.js"], "tools": [
  { "name": "find_order", "inputSchema": { "type": "object", "properties": { "id": {} } } }
] } } }
```

```text
Tool `find_order`: no description; untyped properties: id.
```

## How to fix
Describe the tool, and give every property a type and, where possible, a limit:

```json
{ "mcpServers": { "orders": { "command": "node", "args": ["orders.js"], "tools": [
  { "name": "find_order", "description": "Finds one order by its number.",
    "inputSchema": { "type": "object", "required": ["id"],
      "properties": { "id": { "type": "string", "pattern": "^[0-9]{1,10}$" } } } }
] } } }
```

## How to suppress
Accept one finding, with a reason, in `toolsentry.config.json`:

```json
{ "suppressions": [{ "rule": "MCP-08", "server": "orders", "tool": "find_order", "reason": "Third-party server, reported to its maintainer" }] }
```

`path`, `tool` and an expiry date (`until`) narrow it further: see [Suppressions](../../README.md#suppressions).

## False positives and limits
- A tool that takes no arguments still needs a schema: `{ "type": "object" }` is enough.
- Only top-level properties are checked, not nested objects.
- Tool definitions are needed: scan `tools/list` output, or a config that lists `tools`.
