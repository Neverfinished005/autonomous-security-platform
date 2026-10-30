# Task 045: rollback after merge (Phase A4)

Status: DONE (2026-10-30). Live on autosp-test: revert PR #7 (app/db.py byte-identical to pre-fix;
regression test removed), merged by the founder; job ROLLED_BACK, finding `confirmed` (reason
"rolled back"), chain verified (1828 rows).
Approved with all three defaults: finding back to `confirmed` (reason "rolled back"); an open
retention PR stays open with a "do not merge" comment; any changed file refuses the whole rollback.
Window: Phase A (docs/BLUEPRINT_V2.md), freeze lifted for Phase A only. Depends on: 012-015
(GitHub App, PR flow, merge gate), 032 (retention loop), 044. (043 stays reserved for parked C1.)

## Goal
A merged autosp fix can be undone cleanly, under the same human gate as the fix itself, with the
undo recorded in the audit log and reflected honestly in every report.

## Command
`python -m autosp rollback --tenant <id> --job <id> --reason "<free text>"`

- `--reason` is required and stored in the audit log (who wanted it undone and why).
- Allowed only for a job in COMPLETED whose fix PR is recorded as merged (merge commit known).
- Idempotent: if an open rollback PR already exists for the job, it prints that PR and does nothing.

## How the revert is built (no force-push, ever)
GitHub has no REST "revert" endpoint, so autosp builds the revert commit itself through the Git
Data API, the same way it builds fix PRs today:

1. Take the files the fix changed (merge commit vs its first parent), plus the regression test file
   if the retention PR was merged.
2. For each file, compare the **current** default-branch content with the content the fix left.
   - Unchanged since the merge: restore the pre-fix content (or delete the file if the fix or the
     retention PR added it).
   - **Changed since the merge: refuse the whole rollback** (`rollback.conflict`, naming the files).
     Nothing is opened. autosp never three-way merges and never reverts half a fix; a human reverts
     it by hand.
3. Create a new branch `autosp/rollback/<job>` from the current head and open a PR. If the branch
   already exists with a different head, refuse; never overwrite a ref.

The PR body states: the reason, the original fix PR and merge commit, each file and what happens to
it, that **merging this reintroduces the vulnerability** and the finding reopens, and that autosp
will not merge it.

## The human gate and the finding
- autosp never merges the revert. Opening it changes nothing about the job or finding (only
  `rollback.opened`).
- When the webhook sees the revert PR **merged by a human** (not the bot login):
  - job COMPLETED -> new terminal state **ROLLED_BACK** (allowed only from COMPLETED and only with a
    recorded human merge; a merge by the bot is refused, like the fix gate);
  - finding status returns to an open state (decision 1), with `finding.reopened`
    `{reason: "rolled back", revert_pr, by}`.
- Revert PR closed without merging: `rollback.abandoned`; the job stays COMPLETED.
- Audit entries: `rollback.requested`, `rollback.opened`, `rollback.conflict`, `rollback.merged`,
  `rollback.abandoned`, `finding.reopened`, `job.transition`. The chain stays verifiable.

## Effect on reports (honesty)
- Compliance export: a ROLLED_BACK job is no longer a verified, merged fix. It moves to the
  excluded list with the reason "rolled back".
- Cost report: outcome `rolled_back`; not counted in cost per verified fix (its spend still counts).
- Speed (044): not COMPLETED, so not in the medians; counted under "not completed: ROLLED_BACK".
- Evidence pack: a short "Rolled back" line per job (reason, revert PR). The full history table is
  A5.
- False-closure audit: a rollback is **not** automatically a false closure (it may be a functional
  break). The reason is recorded; a human verdict decides, as today.

## Decisions needed from you
1. **The finding's status after a rollback.** (a) Recommended: `confirmed`, the existing open status
   (the vulnerability was proven, and is now back), with reason "rolled back" in the audit entry.
   (b) A new `rolled-back` finding status.
2. **A retention PR that is still open (not merged) when you roll back.** (a) Recommended: leave it
   open and add a comment saying "do not merge: the fix is being rolled back". (b) Close it.
3. **A file that changed since the merge.** (a) Recommended: refuse the whole rollback and name the
   files. (b) Revert only the unchanged files (a half revert, which I advise against).

## Tests
- Pure: revert tree for modified, added and deleted files; regression test file removed when the
  retention PR was merged; conflict when any file changed since the merge, with nothing created.
- Refusals: job not COMPLETED; fix PR not merged; existing branch with a different head;
  idempotent re-run returns the open PR.
- Gate: a human merge makes COMPLETED -> ROLLED_BACK and reopens the finding; a bot merge is refused;
  a close without merge is abandoned; no path to ROLLED_BACK without a recorded merge.
- Reports: compliance export excludes the job with its reason; cost, speed and evidence pack as
  above; audit chain verifies afterwards.
- No test or code path calls a merge endpoint or a force update of a ref (asserted on the fake
  client's request log).

## Live test (autosp-test, free tier)
autosp-test main still carries the dry-run fix (PR #5) and its retention test (PR #6), both
merged, so no baseline restore is needed. I'll run `autosp rollback` on that job with the webhook
relay up, check that the revert PR removes exactly the fix and the regression test, and **stop at
the revert PR** for you to review and merge (or close). After you merge it I confirm
`rollback.merged`, ROLLED_BACK, the reopened finding and the audit chain. Merging puts autosp-test
back on the vulnerable baseline, which is fine for later tests.

## Acceptance
Never force-pushes; never merges; the audit chain is intact; it works live on autosp-test; reports
stop counting a rolled-back fix as verified.
