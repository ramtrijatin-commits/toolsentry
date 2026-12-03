# Enterprise Extensions (`ee/`)

This directory contains commercial, closed-source extensions to
**oss-launch-chassis**. Unlike everything in [`src/`](../src), which is
licensed under the GNU Affero General Public License v3.0 (see the root
[`LICENSE`](../LICENSE)), the code in this directory is **not open source**.
See [`LICENSE`](./LICENSE) in this directory for the terms that apply here.

## Why this split exists

`oss-launch-chassis` follows an **open-core** model:

- **`src/`** — the full, AGPLv3-licensed core. It is complete and useful on
  its own: it boots, serves its API, persists data, and passes its own
  tests with `ee/` entirely absent.
- **`ee/`** — optional commercial add-ons (e.g. SSO, advanced auditing,
  multi-tenant controls, premium support hooks) layered on top of the core
  for paying customers.

## The isolation rule

Per the project's architectural guardrails:

> Files in `src/` MUST NEVER statically import from `ee/`.

`src/` is built to run correctly with this entire directory deleted. Any
integration point `ee/` needs is exposed by `src/` as a dependency-injected
hook or a dynamic (`import()`) feature loader — never a static import from
`src/` into `ee/`. This keeps the AGPLv3 core legally and architecturally
self-contained.

## Access

If you don't have a commercial license for this directory, you should not
have received its contents. Contact the project maintainers for licensing
and access.
