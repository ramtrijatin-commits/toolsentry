# Releasing toolsentry

Releases are cut by a maintainer by pushing a version tag. `.github/workflows/release.yml` then
re-runs the checks, publishes to npm with **provenance** via **trusted publishing** (OIDC, no
stored npm token), and creates a GitHub release with a **CycloneDX SBOM** attached.

## One-time setup

1. **First publish (claims the package name).** Trusted publishing can only be configured for a
   package that already exists, so the very first version is published from a maintainer's machine:
   ```bash
   npm login
   npm run build && npm test
   npm publish --access public
   ```
   On the day of this first publish, and before running `npm publish`, merge a PR that replaces
   `Unreleased` in the `## [0.1.0]` heading of `CHANGELOG.md` with that day's date (YYYY-MM-DD).
   The heading is undated until then, because the date must be the actual publish date.
2. **Configure the trusted publisher** on npmjs.com: package `toolsentry` → *Settings* →
   *Trusted publishing* → GitHub Actions, repository `ramtrijatin-commits/toolsentry`,
   workflow `release.yml`, environment `release`. Then, in the same settings, require
   trusted publishing / disallow token publishing.
3. **Protect the `release` environment** on GitHub (*Settings → Environments → release*): add
   yourself as a required reviewer so every publish waits for a manual approval, and restrict it
   to tags matching `v*.*.*`.
4. **Enable private vulnerability reporting** (*Settings → Code security*) so SECURITY.md's link works.

## Cutting a release

1. Move the *Unreleased* entries in `CHANGELOG.md` under a new version heading with today's date,
   and update the compare links at the bottom.
2. Bump the version on a branch and open a PR:
   ```bash
   npm version <patch|minor|major> --no-git-tag-version
   ```
   In the same PR, set the new version in `action.yml` (`toolsentry@X.Y.Z`; `tests/action.test.ts`
   fails until it matches) and in the README's "Other CI systems" line. From the merge until the
   package is on npm, the action on `main` fails to install, so tag soon after merging.
   Merge it once CI is green.
3. Tag the merged commit on `main` and push the tag:
   ```bash
   git checkout main && git pull --ff-only
   git tag -s v0.2.0 -m "v0.2.0"     # -s signs the tag if you have a signing key; else use -a
   git push origin v0.2.0
   ```
4. Approve the `release` environment when GitHub asks. The workflow refuses to publish if the tag
   doesn't match `package.json`.
5. Check the result: `npm view toolsentry version`, and `npm audit signatures` in a project that
   installs it.

## Versioning

[Semantic Versioning](https://semver.org/). Before 1.0.0, a minor bump may break compatibility
(CLI flags, config keys, JSON/SARIF shape); say so in the changelog. Rule IDs (`MCP-xx`) are
never reused for a different check.
