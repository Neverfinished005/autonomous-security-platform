# Task 028: link findings to every assessment that reported them

Status: DONE (2026-10-14). Approved with migration 0004; triage decisions go to brief 029.
Window: hardening (gap item 4). Depends on: 011, 015, 023.

## Problem
`findings` is keyed by (tenant, finding_id), and finding IDs don't depend on the assessment. The
upsert in `save_finding` never updates `findings.assessment_id`, so a finding stays tied to the
**first** assessment that reported it. As a result, `autosp export` for a later assessment leaves
out its findings. The first-live-run evidence export came out nearly empty for this reason. Jobs are
fine since 023, because job IDs include the assessment.

## Proposed change
- **New table `finding_assessments`**: tenant_id, finding_id, assessment_id, first_seen_at. Primary
  key (tenant_id, finding_id, assessment_id). It has RLS like every tenant table, and the app role
  gets SELECT and INSERT only, append-only.
- **Writing links:** `_record_assessment` inserts a link for every ingested finding, including
  suppressed ones (`ON CONFLICT DO NOTHING`), in the same transaction as the ingest audit entry.
- **`findings.assessment_id` stays.** Its meaning is documented as "first assessment that reported
  this finding". Removing or renaming it would be a breaking schema change and gains nothing.
- **Export** lists findings through the link table, so every assessment shows its own findings,
  whether new or seen before.

## Migration 0004 (the STOP)
1. Create the table, policy, grants and append-only trigger. This part is additive.
2. **Backfill existing rows. This writes to existing data, so it needs your approval:**
   - a. One link per existing finding from `findings.assessment_id`: its first assessment, which is
     exact.
   - b. One link per job whose ID is exactly `'job-' || a.assessment_id || '-' || j.finding_id` for
     an assessment `a` in the same tenant. These are the post-023 jobs, and this is also exact.
   - c. No guessing beyond that. Legacy `job-f-…` rows predate 023 and carry no assessment, so they
     get only link (a). The migration counts the rows it couldn't link and writes the number to the
     audit log.
3. **Nothing existing is changed or deleted:** no UPDATE or DELETE on any existing table. It's
   idempotent (`ON CONFLICT DO NOTHING`) and runs in one transaction.

**Where it would run today:**
- The dev database: one tenant, live run 2, about 2 findings and 1 job.
- CI's throwaway databases.

No customer data exists. On the dev database, I'd take a `pg_dump` first, saved to
artifacts/evidence/, as before the reset.

## Files to touch
- migrations/0004_finding_assessments.sql
- src/autosp/db/repo.py (`link_findings`), src/autosp/pipeline.py (`_record_assessment`)
- src/autosp/export.py (findings through the link table)
- docs/architecture.md (Storage section)
- tests/test_finding_links.py (new), tests/test_export.py

## Tests
- **The gap itself:** two assessments report the same finding, and both exports list it. Each export
  still shows only its own jobs, as in 023.
- **Suppressed findings** are linked too: an export shows the suppression for that assessment.
- **Backfill:**
  - Apply 0001–0003, seed a pre-0004 shape: a finding first seen in A, a post-023 job for
    assessment B, and a legacy `job-f-…` job.
  - Apply 0004. Links (A, f) and (B, f) exist, and there's no link for the legacy job beyond A. The
    audit entry records 1 unlinked job.
  - Re-applying the backfill SQL adds nothing (idempotent).
  - Row counts in every existing table are unchanged.
- **Security:** RLS stops one tenant reading or inserting another tenant's links, and the app role
  can't UPDATE or DELETE links.
- **Regression:** the existing export and pipeline tests pass unchanged.

## Acceptance
- An export for any assessment lists exactly the findings that assessment reported.
- 0004 only adds a table and inserts link rows: no existing row changes, idempotent, one
  transaction, with the unlinked count audited.
- No new dependency, and no change to the state machine, merge gate or recorded decisions.
- `bash scripts/verify.sh` exits 0; pushed via push.sh with CI green.

## Out of scope
- `triage_decisions` is also keyed by finding only, so an export shows every assessment's triage
  decisions for that finding. Fixing it needs an `assessment_id` column on an existing table, which
  is another migration on existing data. I'd suggest it as a follow-up if you want it. Say so and
  I'll fold it into 0004 instead.
- Dropping or renaming `findings.assessment_id`.

## Build notes (2026-10-14)
- 0004 creates the table, then backfills (a) first assessments and (b) exact post-023 job links.
  It refuses to run under a role that cannot bypass RLS: every tenant table is FORCE RLS, so such a
  role would see no rows and silently link nothing.
- The per-tenant audit entry (`migration.0004`: links backfilled, jobs without assessment) is
  written by a Python post-step in migrate.py inside the migration's transaction, because the audit
  hash chain is computed in Python.
- Dev database: pg_dump and row counts saved to artifacts/evidence/before-0004/ first. After 0004:
  17 links, 0 unlinked jobs, every existing table's row count unchanged (audit_log +1 for the
  migration entry), audit chain verified.
- Exported finding rows show the finding's current state (one shared row per finding); which
  assessment reported it is what the link adds.
