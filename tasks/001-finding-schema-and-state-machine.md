# Task 001: harden finding schema and state machine

Status: NOT STARTED, awaiting user approval.

## Goal
Make the core model and job state machine a reliable base for the first vertical slice
(one scanner finding through to a human-approved, verified outcome).

## Files to touch
- src/autosp/models.py
- src/autosp/state_machine.py
- tests/ (new tests first)
- docs/architecture.md if behavior changes

## Acceptance criteria
- Semgrep SARIF/JSON sample can be normalized into a `Finding` (adapter stub plus fixture).
- Every state transition in docs/architecture.md has a passing test and every illegal one a failing-path test.
- Verification outcomes other than VERIFIED_FIXED provably cannot reach MERGE_REVIEW.
- `bash scripts/verify.sh` exits 0 with real output pasted in PROGRESS.md.
