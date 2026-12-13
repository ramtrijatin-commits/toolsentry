# Contributing to toolsentry

Thanks for your interest! toolsentry is an open-core project: the core in `src/` is
[AGPL-3.0](LICENSE), and `ee/` holds separately licensed commercial extensions.

## Before you start

- **Security issues:** don't open an issue. Follow [SECURITY.md](SECURITY.md).
- **Bugs and false positives/negatives:** open an issue using the templates.
- **New features:** check [BACKLOG.md](BACKLOG.md) first. Planned work lives there as `TS-xx`
  items with acceptance criteria. For something new, open a *Backlog proposal* issue so it can
  be scoped before you write code.

## Contributor License Agreement (required)

Before we can merge your first pull request, you must agree to the
[Contributor License Agreement](CLA.md). It lets the project keep offering toolsentry under the
AGPL **and** under commercial licences, which funds its development. You keep the copyright to
your contribution. A bot comments on your first PR with instructions; agreeing takes one comment.

## Development setup

Requires Node.js 26+.

```bash
npm ci
npm run typecheck   # strict TypeScript
npm test            # Vitest
npm run build       # compile to dist/
node dist/cli/index.js scan tests/fixtures/vulnerable
```

## Rules for every pull request

These come from [CLAUDE.md](CLAUDE.md) and apply to humans and AI agents alike:

1. **One backlog item (or one bug) per PR**, ideally under ~400 changed lines.
2. **Tests are required.** Every new or changed detection ships with a fixture that must trigger
   it and one that must not, plus a README rule-table update and SARIF metadata.
3. **Deterministic and offline core.** No LLM calls and no telemetry in `src/`. Network access
   only in explicitly user-invoked probe/proxy features.
4. **`src/` never imports `ee/`** (enforced by `tests/isolation.test.ts`).
5. **Security hygiene:** new regexes need a ReDoS timing test; new path inputs must stay inside
   the scan root; secrets must go through `redact()`.
6. **Sources:** any CVE, version range or indicator of compromise cites a primary source (NVD,
   GHSA, vendor advisory).
7. **No new runtime dependency** without a justification in the PR.
8. **Conventional commits**, e.g. `feat(scan): add --exclude globs (TS-01)`. Add a line under
   *Unreleased* in [CHANGELOG.md](CHANGELOG.md) for user-visible changes.

`npm run typecheck`, `npm test` and `npm run build` must pass, and CI must be green before review.

## Process files

`.github/`, `.claude/`, `CLAUDE.md`, `docs/agentic-sdlc.md` and licence files define how the
project is built and governed. Changes to them need a maintainer's review (see
`.github/CODEOWNERS`).

## Code of conduct

Participation is governed by our [Code of Conduct](CODE_OF_CONDUCT.md).
