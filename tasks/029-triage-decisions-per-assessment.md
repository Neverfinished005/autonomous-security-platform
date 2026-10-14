# Task 029: record which assessment each triage decision belongs to

Status: DONE (2026-10-14). Approved with the nullable column and migration 0005; pg_dump first.
Window: hardening, after 028. Depends on: 003, 011, 015, 028.

## Problem
`triage_decisions` rows carry `finding_id` but no assessment. When the same finding comes up in two
assessments, an export of either one lists **both** assessments' triage decisions, for example two
"duplicate" or two "accepted" rows. That makes the export's record of why something was suppressed
ambiguous. 028 fixed this for findings; this task does it for triage decisions.

## Proposed change
- `triage_decisions` gets a new nullable column, `assessment_id text`, with a foreign key to
  `assessments`.
- `record_triage` takes the assessment ID and always fills the column for new rows. The
  `triage.decision` audit entry gains `assessment_id` too.
- Export lists only the decisions with `assessment_id` equal to the exported assessment.
  - **Legacy rows** whose assessment couldn't be determined (see below) appear in a separate,
    labelled list: "triage decisions recorded before Task 029 whose assessment is unknown".
  - They're never silently dropped, and never attributed to the wrong assessment.

## Migration 0005 (the STOP)
Unlike 0004, this one **changes an existing table and existing rows**, which is why it's its own
brief.

1. `ALTER TABLE triage_decisions ADD COLUMN assessment_id text` (nullable), plus the foreign key and
   an index.
2. **Backfill only the new column, and only where it's provable**, by a Python post-step in
   `migrate.py`, as in 0004:
   - Each ingest writes its `assessment.ingested` audit entry, then one `triage.decision` entry per
     decision, in one transaction under a per-tenant lock. So in each tenant's audit log, every
     `triage.decision` entry belongs to the most recent preceding `assessment.ingested` entry.
   - The k-th `triage.decision` audit entry corresponds to the k-th `triage_decisions` row for that
     tenant, by id. The step pairs them **and checks** that finding_id, rule, reason and proceed
     match.
   - At the first mismatch it stops for that tenant, leaves the rest NULL, and counts them. Nothing
     is guessed.
   - The rows it updates have only `assessment_id` set, going from NULL to a value. No other column
     or row is touched, and nothing is deleted.
3. A per-tenant `migration.0005` audit entry records how many rows were backfilled and how many were
   left NULL. It runs in one transaction, is idempotent (it only fills NULLs), and refuses a role
   that can't bypass RLS, like 0004.

**An additive alternative**, if you'd rather never update existing rows: a separate
`triage_decision_assessments(decision_id, assessment_id)` link table, like 0004. That leaves
`triage_decisions` untouched, at the cost of a join in every query. **I recommend the column:** it's
simpler, it keeps one row per decision, and the update only fills a column that didn't exist before.
I'll build whichever you choose.

**Where it would run today:** the dev database (17 triage decisions) and CI's throwaway databases. A
`pg_dump` of the dev database comes first.

## Files to touch
- migrations/0005_triage_assessment.sql, src/autosp/db/migrate.py (post-step)
- src/autosp/db/repo.py (`record_triage(…, assessment_id)`), src/autosp/pipeline.py
- src/autosp/export.py (decisions by assessment, plus the labelled legacy list)
- docs/architecture.md
- tests/test_triage_assessment.py (new), tests/test_export.py

## Tests
- **New rows:** two assessments of the same SARIF each export only their own triage decisions.
- **Backfill on a pre-0005 database** (as in the 0004 test):
  - seed two ingests whose decisions are known; apply 0005; every row gets the right assessment;
  - the audit entry counts are right;
  - every other column and every other table is unchanged;
  - running it again changes nothing.
- **Mismatch:** a seeded audit log that doesn't line up with the rows leaves those rows NULL and
  counted, never wrongly assigned. Export shows them in the labelled legacy list.
- **Guard and security:** the 0005 guard refuses a role that can't bypass RLS, and RLS still isolates
  tenants.

## Acceptance
- An export shows exactly the triage decisions made in that assessment, plus any legacy rows of
  unknown assessment, labelled as such.
- 0005 adds one nullable column, fills it only where it's provable from the audit log, changes
  nothing else, audits its counts, and is idempotent.
- No new dependency, and no change to the triage rules, state machine or recorded decisions.
- `bash scripts/verify.sh` exits 0; pushed via push.sh with CI green.

## Out of scope
Making `assessment_id` NOT NULL, which would need every legacy row resolved, and changes to the
triage rules themselves.

## Build notes (2026-10-14)
- Dev database: pg_dump + row counts saved to artifacts/evidence/before-0005/ (taken after the
  overstated 027 dependency job was closed as REJECTED, so the dump includes that). After 0005:
  17 of 17 decisions backfilled, 0 left NULL, every row count unchanged (audit_log +1 for the
  `migration.0005` entry), audit chain verified.
- The backfill pairs the k-th `triage.decision` audit entry with the k-th triage_decisions row and
  checks finding_id, rule, reason and proceed; tested with a deliberate mismatch (rows from the
  mismatch on stay NULL and appear in the export's labelled "assessment unknown" list).
- New `triage.decision` audit entries also carry `assessment_id`.
