# Task 023: one job per assessment of a finding

Status: DONE (2026-10-14). Approved with all five extras; no cleanup migration.
Window: hardening after the first live run (2026-10-14). Depends on: 013, 019, 021.

## Problem
`_process` and `_process_dependency` build the job id from the finding id only
(`job-{finding_id}`), and finding ids are assessment-independent (the same finding gets the same id
in every assessment). So every assessment of one finding in a tenant reuses one `jobs` row. In the
live run on 2026-10-14, the two smoke runs and the live run share `job-f-62396319b6c0ca29792b`: 27
transitions from three runs, and the first smoke run's CLOSED_INCONCLUSIVE ending was overwritten.

Things that follow from the same keying, found while checking the live run:
- `WebhookService.finalize` loads usage by finding (`load_usage(conn, finding_id)`), so the report's
  cost sums all three runs (28 llm events; the live run had 8).
- The PR branch is `autosp/fix/{finding_id}`, so a second assessment of a finding fails when it
  tries to create a branch that already exists (the merged branch was not deleted).
- Reports are written to `reports/{finding_id}.*`, so a later run overwrites an earlier report.
- `export` selects jobs by finding id, so exporting one assessment pulls in other assessments' jobs.
- `finalize` writes `evidence_tier: null` (the run was E2) and leaves out the
  "dev model, not for pricing" label that the pipeline's own report sets.

## Proposed change
- Job id: `job-{assessment_id}-{finding_id}`, built in one helper (`job_id_for(assessment_id,
  finding_id)`) used by both pipeline paths.
- `assessment_id` is validated when `PipelineConfig` is built: `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`
  (it now ends up in job ids, branch names and file names). A bad id gets a clear error before any
  work starts.
- Branch: `autosp/fix/{assessment_id}/{finding_id}`.
- `load_usage` is keyed by job id; `finalize` uses it.
- Report files: `reports/{job_id}.json|.md`.
- `export` selects jobs by assessment: `job_id = 'job-' || assessment_id || '-' || finding_id`
  (exact match; a prefix match would let assessment `a` pick up `a-f-...`). Cost entries by job.
  No new column, no migration.
- `finalize` reads the evidence tier from the stored finding/audit record and sets `cost.dev_model`
  the same way `pipeline.report_data` does (shared helper, so the two reports cannot drift).

## Cleanup of the current mixed row: recommendation is no migration
- The mixed history exists only in the dev database (tenant ja7m1n-dev); no customer data exists.
- `job_transitions` and `audit_log` are append-only and the audit log is hash-chained (D-032).
  Splitting or rewriting the old rows would break that, which is worse than a messy dev row.
- New ids have a different shape (`job-<assessment>-f-...`), so they never collide with old
  `job-f-...` rows; old rows stay readable as legacy history.
- I'll note the legacy row in PROGRESS. If you want a clean dev database, that's dropping the
  autosp-dev-pgdata volume and re-running migrations, which is your call, not part of this task.

## Files to touch
- src/autosp/pipeline.py (job id helper, assessment id validation, report path)
- src/autosp/github/pr_flow.py (branch name)
- src/autosp/github/service.py (finalize: usage by job, evidence tier, dev-model label, report path)
- src/autosp/db/repo.py (`load_usage` by job id)
- src/autosp/report.py (shared report-cost helper)
- src/autosp/export.py (jobs by assessment)
- tests: test_pipeline*.py, test_github.py, test_github_service.py, test_export.py, new
  tests/test_job_identity.py

## Tests
- Two assessments of the same SARIF finding in one tenant (real Postgres, scripted models): two
  distinct job rows, each with only its own transitions, each ending in its own final state (e.g.
  first CLOSED_INCONCLUSIVE, second MERGE_REVIEW); neither overwrites the other.
- Same for the dependency path (osv input).
- Re-running the same assessment id is still the same job (no accidental duplicates).
- Branch names differ between the two assessments; second PR opens against a fake GitHub where the
  first branch still exists.
- finalize after two runs: the report's cost includes only the completed job's usage; evidence tier
  is E2; dev-model label present when usage came from gemini.
- Invalid assessment ids (`../x`, empty, spaces, 65 chars) are refused before any DB write.
- Export of assessment A contains no jobs from assessment B.

## Acceptance criteria
- Job identity is (tenant, assessment, finding); all of the tests above pass.
- No change to the state machine, the merge gate or any recorded decision.
- No migration and no new dependency.
- `bash scripts/verify.sh` exits 0; pushed via push.sh with CI green.

## Out of scope
Deleting merged branches, a `jobs.assessment_id` column, cleaning up existing dev rows.

## Build notes (2026-10-14)
- Export uses an exact job-id match instead of the prefix match first written here (stricter).
- The fake GitHub now rejects a branch that already exists (422, as GitHub does) and numbers PRs
  from 7 upward, so the test proves a second assessment opens its own branch and PR.
- The CLI reports an invalid assessment id as `rejected: ...` (exit 3), like other scope errors.
- Known limitation, not fixed here: `findings.assessment_id` keeps the first assessment that saw a
  finding (the upsert does not change it), so exporting a later assessment lists its jobs but not
  that finding row. A proper fix is a finding-to-assessment link table, which is a migration; I'm
  proposing it as a separate task.
