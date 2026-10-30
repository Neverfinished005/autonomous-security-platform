# Task 044: speed metrics (Phase A1)

Status: DONE (2026-10-30). Approved with: n >= 10 before a median or p90, wall-clock time (stated), dependency upgrades on their own row.
Window: Phase A (docs/BLUEPRINT_V2.md). The freeze is lifted for Phase A only. Depends on: 011,
023, 024, 034. (Task 043 is reserved for the parked C1 command-injection class.)

## Goal
Real, measured numbers for "how fast autosp closes findings", per finding and per tenant, taken
only from the hash-chained audit log. The numbers must keep **autosp's own time** apart from **time
spent waiting on a human**, so nobody reads reviewer delay as product speed, or the reverse.

## What is measured (all from `audit_log.at`, nothing estimated)
For each job, the stage boundaries are:

| Point | Audit entry |
|---|---|
| ingest | `assessment.ingested` for the job's assessment |
| verified | the last `verification.completed` with outcome VERIFIED_FIXED (D-012a for dependencies) |
| PR opened | `pr.opened` |
| approved | the first `merge.approved` for the exact patch hash |
| completed (merged) | `job.transition` to COMPLETED (written when GitHub reports the merge) |

Durations:
- **autosp time:** ingest to verified, and verified to PR opened;
- **human time:** PR opened to approved, and approved to merged;
- **time to close:** ingest to completed, the end-to-end number.

## Statistics and honesty rules
- **Median and p90** (nearest-rank) for each duration, always with the sample size `n`.
- **Below 10 completed jobs, no median or p90 is shown**, only the count and "sample too small to
  state a speed (n of 10)". This is the Task 024 rule.
- **Excluded jobs are counted, never dropped silently.** Jobs not completed are counted by state.
  Completed jobs missing a boundary (older jobs from before some entries existed) are counted as
  "incomplete timeline" and listed by id.
- Wall-clock time, weekends included, stated as such. No business-hours adjustment.
- **The free tier inflates autosp time:** dev-model runs include rate-limit retries. Any range
  containing them is labelled "dev model: autosp time includes free-tier retries, not
  representative".
- No new claims in any copy beyond what the numbers show. Nothing says "fast"; only the figures and
  `n`.

## Where it appears
- `python -m autosp speed --tenant <uuid> [--since/--until]`: a table per duration, plus the
  exclusions.
- **Per-job report** (completed jobs): one line, "Measured: ingest to merge X (autosp Y, waiting on
  review Z)", written at finalize.
- **Evidence pack:** a "Speed (measured from the audit log)" section, with the same sample-size
  rule.
- **Cost report:** the same section next to cost, so cost and time can be read together.
- No migration, no model calls, and no new dependency (stdlib `statistics` isn't needed for
  nearest-rank).

## Decisions needed from you
1. **Minimum sample of 10** before a median or p90 is shown (reusing 024). I recommend this.
2. **Wall-clock, not business hours.** I recommend this; it's simple and honest, and stated.
3. **Dependency upgrades are included,** with no RED stage, so their "ingest to verified" is the
   planner plus the gates. They're also shown as a separate row per class, so a fast class can't
   mask a slow one.

## Tests
- **Synthetic timelines** with known timestamps give exact durations per stage, and exact median
  and nearest-rank p90.
- **Below 10 completed:** no median or p90 is shown, and the count is stated.
- **Exclusions:** a non-completed job is counted by state; a completed job missing `pr.opened` is
  counted as an incomplete timeline and named.
- **Tenant isolation:** another tenant's jobs never count.
- **Integrity:** human and autosp time are never summed into one number except "time to close".
- **Labelling:** a dev-model job in range brings the label.
- **Dev data:** the dev tenant has only 2 completed jobs (live run 2, dry run), so the real output
  must show "sample too small".

## Acceptance
- Every figure comes from audit-log timestamps, with `n`. Nothing is shown below 10, and
  exclusions are counted.
- autosp time and human waiting time are reported separately everywhere.
- `bash scripts/verify.sh` exits 0; pushed via push.sh with CI green.
