# Task 049: per-job status and verification records

Status: DONE (2026-11-01). Migration 0007, pg_dump taken first. Real backfill on the dev database
after the founder saw the dry run: 105 jobs (8 report-file, 1 finding-row-hash, 24 none-needed, 72
not-recoverable); chain verified. PR #8's job (a founder demo run from before the migration, the
105th job and the one hash match) then merged with its gates and patch hash in its report.

Founder's decisions, which replace the brief's recommendations where they differ:
1. A new append-only `job_records` table that keeps every version, with the latest per job read
   for reports (the brief recommended columns on `jobs`). Cost: one read helper. A version is
   written only when something changed.
2. The `findings` row is the latest event anywhere; a later scan is never hidden.
3. A group member with no RED test is left out and named; the rest get their follow-up PR.
4. The 9 time-matched jobs are not-recoverable, not copied.
A fifth `record_source`, `none-needed`, marks jobs that were never verified. The regression test
failed on unchanged code at `2e5c643` (`app/db.py:33` reported None, not VERIFIED_FIXED) and
passes now.

## The problem
`findings` has one row per `finding_id`, shared across assessments, and every assessment overwrites
it. Ingest alone resets its status and blanks its verification record. Jobs are per assessment, so a
job waiting in review can lose the evidence it depends on.

Reproduced on 2026-10-31 with a group PR held open while a later assessment closed one member:

| | Result |
|---|---|
| Merge gate | Not affected: approval is bound to the job and exact patch hash |
| That finding's report | "verified", with no outcome, no gates and no patch hash |
| Regression-test PR | Skipped for the whole group |
| Finding status | Overwrites what the later assessment recorded |

No job waiting in review has a PR today, so nothing live is affected. The problem predates grouping.

## The fix
Each job owns its result. New nullable columns on `jobs` (decision 1):

| Column | Holds |
|---|---|
| `finding_status` | this job's finding status |
| `verification_record` | this job's latest Tri-Gate record, including RED test and patch hashes |
| `patch_ref` | this job's patch |
| `cost_to_close` | this job's closed cost |
| `record_source` | `live`, `report-file`, `finding-row-hash` or `not-recoverable` |

`_persist` writes them on every step, in the same transaction as the job. Group members each keep
their own record.

The `findings` row stays as the finding's identity plus a latest view: what most recently happened
to it, anywhere (decision 2). **No per-job fact is read from it again.**

## Which readers switch

| Reader | Today | After |
|---|---|---|
| Per-finding report (`github/service.py` finalize) | shared row | job record; status set on the job and the latest view |
| Retention (`github/service.py` retain) | shared row, for RED test hash | job record |
| Evidence pack (`evidence_pack.py`) | shared row, can show another run's gates | job record, status and cost per job |
| Compliance export (`compliance.py`) | shared row with a hash guard | job record; the guard stays as a cross-check |
| False-closure audit (`false_closure.py`) | refuses unless the shared status is `verified` | checks the job's own status |
| Assessment export (`export.py`) | shared row | job record per assessment. Not on your list; it reads the same row |
| Rollback (`rollback.py`) | writes the shared status | writes the job status and the latest view |

No change needed:
- The PR body (`pr_flow.py`) is built in the same run from its own in-memory record.
- Speed reads only the class. The cost report reads `cost_entries`, already per job.
- The notifier reads only the class. The merge gate never read this row.

## Group retention
Today one member with no RED test stops the follow-up PR for the whole group. After this, that
member is left out and named in the audit entry and the PR body; the others still get their tests
(decision 3).

## Existing rows: what can be recovered
The audit log keeps each job's outcome, but never its gates, RED test hash or patch hash. The record
lived only in the shared row, which has kept only the latest write. So most history is gone, and the
backfill says so rather than guessing.

Measured on the dev database, 2026-11-01:

| Jobs | Case | What the backfill does |
|---|---|---|
| 24 | Never verified (inconclusive, interrupted, escalated before verification) | Nothing to recover; status from `finding.closed` where recorded |
| 8 | A report JSON with gates exists, **including both merged fixes** | Copied, `record_source = report-file` |
| 0 | Shared row's patch hash matches the job's PR or approval | Would be copied as `finding-row-hash` |
| 72 | Outcome known, gates and hashes gone (65 in review, 7 rejected) | `not-recoverable` |

Rules:
- **A report file is used only if** its job id matches, its outcome equals `jobs.verification`, and
  its patch hash matches the job's PR or approval where one exists. Otherwise the job is
  `not-recoverable`, and the reason is recorded.
- **A time match is not proof.** 9 of the 72 have a shared row written around the time they were
  verified. Without a hash match, that could be another job's record, so they stay
  `not-recoverable` (decision 4).
- **Job state alone sets status only where the code makes it certain:** MERGE_REVIEW
  (`remediation-ready`), COMPLETED (`verified`), ROLLED_BACK (`confirmed`). A REJECTED or interrupted
  job with no `finding.closed` keeps a null status.
- **Report files aren't in the audit chain,** so `report-file` is labelled wherever it's shown. Each
  backfilled job gets a `job_record.backfilled` audit entry with the file's sha256, which puts that
  evidence in the chain from now on.

Migration 0007 only adds the columns, so it can run without artifact files. The backfill is a
separate command, `autosp backfill-records --artifacts <dir> [--dry-run]`: safe to re-run, fills only
null records, never touches `live` ones. I'll show you the dry-run counts before the real run.

## What a reader shows for an unrecoverable job
- Report, evidence pack and export: the outcome from `jobs.verification`, plus "gate details not
  recoverable for this job (recorded before per-job records)". Never an empty table that reads as
  "no gates ran".
- Compliance export: the `verified` evidence kind needs a real job record. Without one, the job is
  listed as missing that evidence.
- False-closure audit: a verdict is still allowed, and notes that the gates aren't available.
- Retention: the job has no RED test hash, so it is left out, with the reason.
- These jobs are never counted as verified on the strength of the shared row.

## Tests
- **The probe becomes a regression test.** Hold a group PR, let a later assessment close one member
  and blank the shared row, then approve and merge. It must assert: all members complete, each
  report has its own outcome, gates and patch hash, the regression PR has all three tests, and the
  later assessment's result stays on its own job. **I'll run it before changing any code and show it
  failing, then show it passing after.**
- A later assessment and an earlier held job each keep their own status, record and cost, in both
  orders, including for a rollback.
- Each reader in the table: given another assessment's newer row, it returns this job's data.
- Backfill: a report with a wrong job id, outcome or hash is refused; a time-only match stays
  `not-recoverable`; a re-run changes nothing; `--dry-run` writes nothing; the chain still verifies.
- A group with one member's RED test missing still opens the PR for the others, and names the gap.
- Tenant isolation holds for the new columns. A static check fails if a listed reader reads
  `verification_record` from `findings` again.

## Decisions needed from you
1. **Where it lives.** (a) Recommended: columns on `jobs`; one job, one result, and RLS already
   applies. (b) A new append-only `job_records` table with every version; fuller history, but more
   to read.
2. **What the `findings` row means.** (a) Recommended: the latest event anywhere, labelled as such
   and read by no per-job logic. (b) Protect a merged fix's status from later inconclusive runs; a
   later scan reporting it again would then be hidden.
3. **A group member with no RED test.** (a) Recommended: leave it out, name it, and open the PR for
   the rest. (b) Keep today's behaviour and skip the whole follow-up.
4. **The 9 time-only matches.** (a) Recommended: `not-recoverable`. (b) Copy them with a
   `time-match` label; more history, but it could be the wrong job's evidence.

## Acceptance
A later assessment can't change what an earlier job reports. The probe scenario fails before and
passes after. Every listed reader uses the job's record. Unrecoverable history is stated, never
guessed.
