# Task 011: PostgreSQL persistence, hash-chained audit log, merge-approval records

Status: NOT STARTED, awaiting user approval.
Window: Days 31-60. Depends on: 001-010.

## Goal
Persist findings, jobs, triage decisions, cost entries and approvals in PostgreSQL with tenant
isolation from day one, and keep an append-only, tamper-evident audit log.

## New dependencies (approval needed)
- `psycopg[binary]` 3.x: the standard PostgreSQL driver for Python. No ORM; plain SQL keeps the
  schema auditable.
- Test database: `postgres:16` Docker image (pinned minor version), started by a pytest fixture.

## Files to touch
- src/autosp/db/__init__.py, src/autosp/db/repo.py, src/autosp/db/audit.py (new)
- migrations/0001_init.sql (new; plain SQL, applied in order by a tiny runner in db/)
- tests/test_db.py, tests/test_audit_log.py (new; real Postgres via the docker fixture)
- docs/architecture.md, docs/decisions.md (storage decisions), docs/tools.md

## Acceptance criteria
- Tables: tenants, projects, assessments, findings, raw_reports (sha256 + S3 key placeholder),
  jobs, job_transitions, triage_decisions, usage_events, cost_entries, merge_approvals, audit_log.
- Every tenant-owned table has `tenant_id` and Postgres row-level security with FORCE RLS. The app
  role cannot bypass RLS. Tenant is set per transaction (`SET LOCAL`). A test proves tenant A cannot
  read or write tenant B's rows.
- Audit log: each row stores sha256(prev_hash || canonical_json(entry)). UPDATE and DELETE are
  rejected by a trigger. `verify_chain()` detects any edited, deleted or reordered row (tested by
  tampering as the superuser).
- Every state transition, triage decision, tool rejection, verifier outcome and approval writes an
  audit entry in the same transaction as the change.
- merge_approvals stores approver identity, source (e.g. GitHub review id), timestamp and the exact
  patch hash approved. A stored approval for a different patch hash cannot complete the job.
- No agent code path can insert approvals (test scans agents/ for db approval calls).
- Secrets are never stored in these tables. Raw scanner reports are referenced by hash; storage on S3
  comes later.

## Proof
`bash scripts/verify.sh` exits 0 with the Postgres tests passed (not skipped) locally and in CI.

## Out of scope
AWS Aurora provisioning, S3 upload, migrations framework (Alembic) until schema churn justifies it.
