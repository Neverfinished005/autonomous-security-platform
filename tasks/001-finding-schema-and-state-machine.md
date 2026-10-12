# Task 001: harden finding schema and state machine

Status: NOT STARTED, awaiting user approval.
Window: Days 1-30 (docs/ROADMAP.md). Depends on: nothing.

## Goal
Make the core model and job state machine a reliable, fully tested base for the first vertical slice,
matching blueprint Part C.7 (data model) and C.9.1 (state machine).

## Files to touch
- src/autosp/models.py
- src/autosp/state_machine.py
- tests/test_models.py (new), tests/test_state_machine.py (new), existing tests as needed
- docs/architecture.md if behavior changes

## Acceptance criteria
- `Finding` has every C.7 field, asserted by a test that lists them: finding_id, source_tool,
  assessment_id, title, category, location, severity, confidence, status, suppression_reason,
  evidence_refs, reproduction, root_cause, patch_ref, verification_record, cost_to_close,
  model_provenance, created_at, updated_at. (Present in code today; the test locks them in.)
- `model_provenance` becomes a list of typed records (stage, provider, model, prompt_template_version),
  not bare strings, so D-003 model swapping stays traceable.
- `cost_to_close` stays None until a cost ledger sets it (Task 007); a negative value is rejected.
- `FindingStatus.SUPPRESSED` is only reachable via `suppress(reason)` with a non-empty reason.
- `State.MERGE_REVIEW` exists and is the only path to COMPLETED after VERIFICATION (already true;
  covered by a table-driven test).
- Every legal transition in docs/architecture.md has a passing test; every other (from, to) pair is
  proven illegal by a generated test over all state pairs.
- Verification outcomes other than VERIFIED_FIXED provably cannot reach MERGE_REVIEW (parametrized
  over all VerificationOutcome values).

## Proof
`bash scripts/verify.sh` exits 0; new tests appear in the pytest count; output pasted in PROGRESS.md.

## Out of scope
SARIF parsing (Task 002), persistence, any LLM call.
