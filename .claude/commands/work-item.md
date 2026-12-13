---
description: Implement one BACKLOG.md item end-to-end and open a PR for human review
argument-hint: <TS-ID, e.g. TS-01>
---

Implement backlog item **$ARGUMENTS** for toolsentry, following CLAUDE.md
("Agentic SDLC & PR Governance"). Work through the phases in order; do not skip a phase.
If a phase fails and you cannot fix it within the item's scope, stop and report.

## 0. Preconditions
- `$ARGUMENTS` must match `TS-\d+[a-z]?` and exist in `BACKLOG.md`. Otherwise stop.
- The item's status must be `ready` and every `Depends on` item must be `done`. Otherwise stop and
  report what blocks it. Items with status `human` are never implemented by this command.
- The working tree must be clean (`git status --porcelain` empty). Otherwise stop.
- `gh auth status` must succeed. Otherwise stop and tell the user to run `gh auth login`.
- No open PR may already exist for this item (`gh pr list --search "$ARGUMENTS in:title" --state open`).

## 1. Branch from an updated main
```
git switch main && git pull --ff-only origin main
git switch -c feat/<ts-id-lowercase>-<short-kebab-slug>
```
Example: `feat/ts-01-scan-exclude`.

## 2. Plan
- Read the item in `BACKLOG.md` (Rationale, Scope, Files touched, Acceptance criteria) and the
  code in the files it lists. Read `docs/threat-landscape.md` for the threat behind it.
- Restate the acceptance criteria as a checklist. If the change will exceed ~400 changed lines,
  stop and propose a split (`<ID>a`, `<ID>b`) instead of implementing.
- Stay inside the item's scope. Note anything else you notice for the PR body; don't fix it.

## 3. Implement with tests
- Write the Vitest tests for each acceptance criterion **first or alongside** the code.
- Detection changes need a must-trigger fixture AND a must-NOT-trigger fixture under `tests/fixtures/`.
- Security tests where relevant: malicious inputs, oversized inputs, malformed JSON/JSONC/YAML,
  symlinks and `..` paths, Unicode tricks (zero-width, bidi, Tag block), and a ReDoS timing test
  (≥100 KB adversarial input completes in < 50 ms) for every new regex.
- Constraints: deterministic and offline (no LLM calls, no telemetry, no network except the
  user-invoked probe/proxy paths of the item itself); `src/` never imports `ee/`; Zod for every new
  input; no new dependency unless the item names it — then justify it in the PR.
- Never weaken, skip (`.skip`, `.todo`) or delete an existing test.

## 4. Adversarial review pass (before committing)
Review your own diff (`git diff main...`) as an attacker and as a strict reviewer. For each
point, write one line in the PR body: what you checked and the result.
1. **Path traversal:** can any new path input (CLI, config, API body, discovered file, symlink)
   read or write outside the scan root? Are `..`, absolute paths and symlinks handled?
2. **Secret leaks:** can a secret reach stdout, logs, SARIF, JSON, SQLite, error messages or test
   snapshots unredacted? Use `redact()`.
3. **ReDoS:** every new or changed regex — nested quantifiers, overlapping alternations? Timing test present?
4. **Boundary:** `src/` → `ee/` imports (run `npx vitest run tests/isolation.test.ts`); no
   protected path edited (`.github/`, `.claude/`, `CLAUDE.md`, `docs/agentic-sdlc.md`, `LICENSE`, `ee/LICENSE`).
5. **False positives:** run the scanner on `tests/fixtures/hardened` and on this repo
   (`node dist/cli/index.js scan . -r --no-save`, excluding fixtures once TS-01 exists). Would an
   ordinary, safe config trip the new logic? Add a must-not-trigger fixture for each case found.
6. **False negatives / bypass:** case changes, extra whitespace, encodings, JSONC comments,
   alternate field names. Add tests for the realistic ones.
7. **Fail-closed** (probe/proxy items): every error path denies or exits non-zero.
Fix every real issue found, then repeat the pass once.

## 5. Verify
Run and require all to pass:
```
npm run typecheck
npm test
npm run build
node dist/cli/index.js scan tests/fixtures/hardened --fail-on low --no-save
```

## 6. Docs and backlog
- Update `README.md` if any CLI flag, config key, rule or output format changed.
- In `BACKLOG.md`, set the item's status to `in-progress (#<PR>)` once the PR number is known
  (follow-up commit on the same branch).
- Before picking work, reconcile statuses on your branch: for each item marked `in-progress (#N)`,
  check `gh pr view N --json state`. If GitHub reports `MERGED`, set it to `done (#N)`; if `CLOSED`
  (not merged), set it back to `ready` and mention it in the PR body. Never mark `done` on any other
  evidence, and never edit other items' scope or acceptance criteria.

## 7. Commit, push, open the PR
- Conventional commit(s), e.g. `feat(scan): add --exclude globs (TS-01)`.
- `git push -u origin <branch>`
- `gh pr create --base main --title "<TS-ID>: <item title>" --body-file <file>` using
  `.github/pull_request_template.md`, including the acceptance-criteria checklist (checked),
  the adversarial review results, and primary sources for any CVE, version range or IOC.
- **Never** merge, approve, enable auto-merge, or push to `main`.

## 8. Report
Reply with the PR URL, the acceptance-criteria checklist, anything out of scope you noticed,
and anything you could not verify.
