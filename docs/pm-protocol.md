# PM protocol

How work on toolsentry is decided, built, approved and evidenced. It complements
[`agentic-sdlc.md`](agentic-sdlc.md), which covers how one backlog item becomes a PR.

## Roles

| Role | Who | Does | Does not |
|---|---|---|---|
| Product manager / quality gate | **Muse** | Sets priorities, reads PRs, issues and `main` on GitHub, and gives go/no-go decisions (merge order, publish). | Push code, merge, or act on accounts. |
| Builder | **Claude** (coding agent) | Implements backlog items, opens PRs, retargets/rebases PRs, runs checks, and posts evidence on GitHub. | Merge, approve, enable auto-merge, push to `main`, tag, release or publish. |
| Owner / approver | **Jatin** | Approves and merges PRs, and does every account action (npm, GitHub settings, secrets, tags, releases). | Relay reports between Muse and the builder. |

## Rules

1. **GitHub is the source of truth.** Decisions, evidence and status live in PR bodies, PR
   comments and issues on `ramtrijatin-commits/toolsentry`. Nothing important lives only in a chat.
2. **Evidence goes in the PR.** Every PR body carries the evidence a reviewer needs: exact
   commands, exact test counts, exit codes, before/after tables. Muse reads it there; nobody is
   asked to copy a report from one place to another.
3. **Gate decisions are explicit.** Muse states GO or NO-GO, with scope (which PRs, in what order).
   A GO to merge is not a GO to publish; publishing needs its own GO.
4. **Merges are human.** Jatin merges, in the order Muse gave. For a stacked series, each PR is
   retargeted to `main` and must show green CI before it is merged, then the next one follows.
5. **Account actions are human.** Only Jatin logs in to npm or GitHub settings, pushes tags,
   creates releases, or handles secrets. Agents never handle credentials, tokens or one-time codes.
6. **Tests are never loosened.** No test is weakened, skipped or deleted to get a green build.
7. **Stop at gates.** When work reaches a gate (merge, publish), the builder posts its evidence on
   GitHub and stops until the decision is recorded there.
