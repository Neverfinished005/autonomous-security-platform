# Task 024: false-closure sampling and tracking

Status: DONE (2026-10-14). Approved as written, including migration 0003.
Window: hardening after the first live run. Depends on: 011, 015, 019, 023.

## Goal
Make the primary trust metric real: a deterministic sample of verified fixes goes to a human
auditor, the auditor's verdict is recorded with identity and evidence, and autosp reports the
false-closure rate per tenant, with its sample size. Until this task is DONE, reports say tracking
is "planned and not yet active" (commit 05d1990).

A **false closure** is a fix autosp marked verified that a human auditor finds did not close the
finding. For example: the vulnerability is still exploitable, it's exploitable by another input
path in the changed code, or the reproduction test was too weak to show the issue.

## Scope
- **Sampling, at completion.** When `finalize` moves a finding to verified, it decides whether the
  job is sampled, deterministically: `sha256(job_id) mod 10_000 < rate * 10_000`. The default rate
  is 1.0 while a tenant has fewer than 20 verified fixes, then 0.2 (both in
  `config/false_closure.toml`). Recomputing the decision always gives the same answer, so it can be
  checked. The decision and its inputs go into the audit log (`false_closure.sampled` or
  `false_closure.not_sampled`).
- **Recording, by a human only.** New CLI commands:
  - `autosp audit pending --tenant T` lists sampled jobs that have no verdict yet.
  - `autosp audit record --tenant T --job J --verdict confirmed|false_closure --auditor NAME
    --notes TEXT [--evidence REF]` records a verdict.

  The rules:
  - A verdict is accepted only for a sampled job that is COMPLETED with a verified finding.
  - The auditor name must not be blank, and false_closure needs notes.
  - Rows are append-only. A correction is a new row with `--corrects <id>` and a reason, and the
    latest row per job counts.
  - Every row writes an audit entry. No model is ever involved.
- **Metric.** `autosp audit summary --tenant T` shows: verified fixes, sampled, audited, pending,
  false closures, and the rate, with a 95% Wilson interval. Below 10 audited fixes it says "sample
  too small to state a rate" and shows counts only. The same block is added to the assessment
  export and to the cost report.
- **Reports.** The limitation line becomes: "A verified outcome can still be a false closure.
  autosp audits a sample of verified fixes by hand; current audited sample for this tenant: N." Each
  report states whether this fix was sampled and whether its verdict is pending.
- **Docs.** `docs/false-closure-audit.md`: what an auditor checks, what counts as a false closure,
  how to record a verdict and a correction.

## Database
New table `false_closure_audits`: tenant_id, id, job_id, finding_id, verdict, auditor, notes,
evidence_ref, corrects_id, recorded_at. It has RLS like other tenant tables, and the app role
gets SELECT and INSERT only, with an append-only trigger. **This is migration 0003.** It's additive
(a new table; no existing row is changed), but the standing rule says to STOP before migrations, so
approving this brief approves 0003. The sampling decision lives in the audit log, so no new column
is needed on existing tables.

## Files to touch
- migrations/0003_false_closure.sql
- src/autosp/false_closure.py (new: sampling, record, summary, Wilson interval)
- src/autosp/db/repo.py (insert and load)
- src/autosp/github/service.py (sample at finalize; report fields)
- src/autosp/pipeline.py (`finalize_completed`: the same sampling path)
- src/autosp/report.py, src/autosp/export.py, src/autosp/cost_report.py, src/autosp/cli.py
- config/false_closure.toml, docs/false-closure-audit.md
- tests/test_false_closure.py (new)

## Tests
- **Sampling:** it's deterministic (same job id, same answer). With the rate at 0, nothing is
  sampled; at 1, everything is. Rate 1 applies below the 20-fix threshold and 0.2 above it. Over
  10,000 synthetic ids the observed rate is within ±2% of 0.2.
- **Sampling applies only to verified, COMPLETED jobs.** Escalated, inconclusive and unresolved
  jobs are never sampled.
- **Recording is refused when:**
  - the job wasn't sampled, isn't COMPLETED, or belongs to another tenant (RLS);
  - the auditor name is blank;
  - the verdict is false_closure with no notes.

  Every refusal writes nothing.
- **Append-only:** the app role cannot UPDATE or DELETE. A correction supersedes the original, and
  both rows remain. The audit chain still verifies.
- **Summary:**
  - counts and rate on a seeded set;
  - the Wilson interval matches known values;
  - "sample too small" below 10 audited;
  - pending excludes jobs that have a verdict.
- **The report** states the sampled or pending status, and its limitation line no longer says
  "planned" once the tracking is active.
- **CLI:** each command's exit codes. No secret or note text is logged.
- **End to end with real Postgres and the existing webhook test:** approval and merge, then the job
  is sampled, a verdict is recorded, and the summary shows 1 audited.

## Acceptance criteria
- No verified fix can skip the sampling decision, and every decision can be recomputed from the
  audit log.
- Only a human-entered verdict changes the metric, and the metric always shows its sample size.
- No claim of active tracking appears anywhere until this code runs. The test in
  tests/test_report_claims.py is updated to match.
- Migration 0003 only adds a table. No new dependency, and no change to the state machine or the
  merge gate.
- `bash scripts/verify.sh` exits 0; pushed via push.sh with CI green.

## Out of scope
A dashboard, notifications to auditors, auditing escalated or inconclusive outcomes, and
cross-tenant benchmarks of the rate.
