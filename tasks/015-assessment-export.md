# Task 015: assessment report and audit-trail export

Status: NOT STARTED, awaiting user approval.
Window: Days 61-90 (weeks 7-8). Depends on: 011, 013.

## Goal
One command exports everything about an assessment as a self-contained, verifiable bundle: what was
ingested, what was suppressed and why, what happened to each finding, what it cost, and proof the
audit trail was not altered.

## Files to touch
- src/autosp/export.py (new)
- src/autosp/cli.py (new `export` subcommand)
- tests/test_export.py (new; real Postgres)

## Acceptance criteria
- `python -m autosp export --tenant T --assessment A --out DIR` writes `assessment.json` and
  `assessment.md`.
- Contents: raw report hashes; every finding with final status and suppression reason; every triage
  decision; every job's transition history; verification records; PR links and approvers; cost per
  finding and totals (unpriced entries flagged, never shown as $0); the audit entries for this
  assessment.
- Integrity: the export runs `verify_chain()` and includes the result plus the chain head hash. A
  broken chain is reported prominently and the command exits non-zero.
- Tenant-scoped through RLS: exporting another tenant's assessment returns nothing.
- Markdown summary uses the report limitations wording; no compliance "satisfaction" claims (test
  asserts on banned phrases).

## Proof
`bash scripts/verify.sh` exits 0; tests cover a full exported assessment, a tampered chain (exit
non-zero) and cross-tenant isolation.

## Out of scope
PDF output, dashboard UI, S3 anchoring of chain heads (post-launch).
