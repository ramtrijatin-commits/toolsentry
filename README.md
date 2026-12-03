# oss-launch-chassis

An open-core starter chassis for shipping a small, production-shaped
service fast: a [Hono](https://hono.dev) HTTP API, a
[Commander](https://github.com/tj/commander.js) CLI, and
[Drizzle ORM](https://orm.drizzle.team) over Node's built-in `node:sqlite`
— all validated end-to-end with [Zod](https://zod.dev), typed strictly in
TypeScript, and tested with [Vitest](https://vitest.dev).

## Why "open-core"?

This repository is split into two parts with a hard boundary between them:

| Directory | License | Contents |
|---|---|---|
| [`src/`](./src) | AGPLv3 (see [`LICENSE`](./LICENSE)) | The complete, open-source core. Boots, serves, and persists data with nothing else required. |
| [`ee/`](./ee) | Commercial (see [`ee/LICENSE`](./ee/LICENSE)) | Optional paid extensions. See [`ee/README.md`](./ee/README.md). |

**`src/` never statically imports from `ee/`.** Enterprise features are
wired in only via dependency injection or dynamic (`import()`) feature
loaders, so the open-source core compiles, boots, and passes its tests
with `ee/` deleted entirely.

## Requirements

- Node.js **26 LTS** (see [`.nvmrc`](./.nvmrc)) with built-in `node:sqlite`
  support
- npm

## Quick start

```bash
npm install
cp .env.example .env
npm run dev
```

This starts the API on `http://localhost:8080` (configurable via `PORT`)
and auto-creates `./data/app.db` on first boot — no manual setup required.

```bash
curl http://localhost:8080/health
# {"status":"ok","version":"1.0.0"}

curl -X POST http://localhost:8080/v1/execute \
  -H 'content-type: application/json' \
  -d '{"input":"hello"}'
# {"ok":true,"output":"processed: hello","receivedAt":"..."}
```

## CLI

The CLI is installed as `chassis` (see `bin` in `package.json`) once the
package is built/installed, or can be run directly via `tsx` in
development:

```bash
# start the HTTP API server (reads PORT / DATA_DIR / LOG_LEVEL from env)
npx chassis start

# verify config, SQLite write access, and the core engine — exits non-zero
# on any failed check, so it's CI/health-check friendly
npx chassis doctor
```

## Configuration

All configuration is environment-driven and validated with Zod at boot
(`src/config.ts`) — invalid values fail fast with a clear error instead of
surfacing as a confusing runtime failure later. See [`.env.example`](./.env.example):

| Variable | Default | Description |
|---|---|---|
| `PORT` | `8080` | Port the HTTP API listens on |
| `DATA_DIR` | `./data` | Directory for the SQLite database file (auto-created) |
| `LOG_LEVEL` | `info` | One of `debug`, `info`, `warn`, `error` |

## Project layout

```
src/
  config.ts        # Zod-validated env config
  core/engine.ts    # Placeholder domain service (healthCheck / execute)
  db/
    index.ts        # node:sqlite + Drizzle ORM wiring, auto-migrates on boot
    schema.ts        # Drizzle schema (events audit table)
  api/server.ts      # Hono app: GET /health, POST /v1/execute
  cli/index.ts        # Commander CLI: start, doctor
ee/                    # Commercial extensions (see ee/README.md)
tests/
  smoke.test.ts        # Vitest smoke tests for the API and `doctor`
```

## Development

```bash
npm run dev         # run the CLI's `start` command in watch mode via tsx
npm run typecheck   # tsc --noEmit (strict)
npm test            # vitest run
npm run build        # compile to dist/
```

## Docker

```bash
docker compose up --build
```

Builds a multi-stage `node:26-alpine` image and runs `chassis start`,
exposing port `8080` with a persistent named volume mounted at `/data`.

## CI

[`.github/workflows/ci.yml`](./.github/workflows/ci.yml) runs
`typecheck`, `test`, and `build` on Node 26 for every push and pull
request against `main`.

## License

The open-source core in [`src/`](./src) is licensed under the
[GNU Affero General Public License v3.0](./LICENSE). The contents of
[`ee/`](./ee) are licensed separately and commercially — see
[`ee/LICENSE`](./ee/LICENSE).
