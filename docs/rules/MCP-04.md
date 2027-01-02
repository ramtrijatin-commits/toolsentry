# MCP-04: Hardcoded secret in config

**Severity:** High · **Maps to:** MCP01:2025 Token Mismanagement & Secret Exposure, ASI03 Identity and Privilege Abuse, LLM02:2025 Sensitive Information Disclosure, CWE-798

## What it detects
A credential written into the config itself, in `env`, `args`, `headers` or the URL:

- values in a known format: AWS, GitHub, OpenAI, Anthropic, Slack, Stripe and Google keys, JWTs, bearer tokens, private keys,
  and passwords in connection strings
- any other value of 8 characters or more under a name such as `API_KEY`, `DB_PASSWORD` or `--token`

Findings show at most the first 4 characters of the value.

## Why it matters
MCP configs are committed, synced and pasted into issues. A key in one is usable by everyone who sees the file, and stays in
git history after it is removed.

## Example finding
```json
{ "mcpServers": { "crm": { "command": "node", "args": ["crm.js"],
  "env": { "CRM_API_KEY": "FAKE-not-a-real-key" } } } }
```

```text
env `CRM_API_KEY`: hardcoded credential — FAKE****** (19 chars, redacted)
```

## How to fix
Revoke the exposed credential and create a new one, then refer to it instead of writing it down:

```json
{ "mcpServers": { "crm": { "command": "node", "args": ["crm.js"],
  "env": { "CRM_API_KEY": "${env:CRM_API_KEY}" } } } }
```

## How to suppress
Accept one finding, with a reason, in `toolsentry.config.json`:

```json
{ "suppressions": [{ "rule": "MCP-04", "server": "crm", "reason": "Documented test key of the local emulator, grants no access" }] }
```

`path`, `tool` and an expiry date (`until`) narrow it further: see [Suppressions](../../README.md#suppressions).

## False positives and limits
- An ordinary setting under a secret-sounding name is reported, for example `AUTH_MODE=interactive`.
- References (`${VAR}`, `${env:VAR}`, `${input:id}`, `$VAR`), placeholders such as `your-key-here`, and plain numbers
  aren't reported.
- A secret in an unknown format under a neutral name is missed. Run a dedicated secret scanner on the repository as well.
