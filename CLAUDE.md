# oss-launch-chassis — Engineering & Architecture Rules

## Stack
- Runtime: Node.js 26 LTS (ESM, `"type": "module"`), TypeScript strict mode
- HTTP/API: Hono (`@hono/node-server`)
- CLI: Commander.js
- Validation: Zod
- Database: Built-in `node:sqlite` (`Database` class in Node 26.11+, with `DatabaseSync` fallback) + Drizzle ORM (`drizzle-orm/node-sqlite`), persisted to `/data/app.db` (or `./data/app.db` locally)
- Testing: Vitest

## Commands
- `npm run dev` — Run CLI/server in watch mode via `tsx`
- `npm run build` — Compile TypeScript to `dist/`
- `npm run typecheck` — Run `tsc --noEmit`
- `npm test` — Run `vitest run`

## Open-Core Architectural Guardrails
1. **Strict `src/` vs `ee/` Isolation:** All AGPLv3 open-source logic lives in `src/`. Enterprise commercial extensions live in `ee/`.
2. **No Reverse Imports:** Files in `src/` MUST NEVER statically import from `ee/`. Use dependency injection or dynamic feature loaders so `src/` compiles and runs cleanly if `ee/` is removed.
3. **Security Defaults:** Validate all CLI flags, env vars, and HTTP payloads with Zod (`src/config.ts`). Never log raw secrets, tokens, or PII payloads.
4. **Zero-Config Boot:** `start` must boot cleanly with sensible defaults and auto-create the SQLite directory if missing.
