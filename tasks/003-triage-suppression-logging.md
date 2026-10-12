# Task 003: triage with suppression logging

Status: NOT STARTED, awaiting user approval.
Window: Days 1-30. Depends on: 002.

## Goal
Deterministic triage rules decide which findings proceed to investigation; every discarded finding is
retained with a recorded reason (blueprint C.4 suppression accountability, D-013).

## Files to touch
- src/autosp/triage.py (new)
- tests/test_triage.py (new)

## Acceptance criteria
- `triage(findings, policy) -> TriageResult(proceed, suppressed)`; `len(proceed) + len(suppressed)`
  equals the input length (no finding is ever dropped).
- Rules in code, no LLM: unsupported CWE class (only CWE-89 enabled for now), out-of-scope path
  (policy allow/deny globs), duplicate fingerprint (earliest kept, others suppressed with
  "duplicate of <id>"), below severity floor.
- Each suppressed finding has status SUPPRESSED and a non-empty `suppression_reason` naming the rule.
- A `TriageDecision` record (finding_id, rule, reason, timestamp) is emitted per finding for the audit
  log. Persistence comes in Task 011; for now an in-memory list returned to the caller.
- Rule order is fixed and documented in the module docstring.

## Proof
`bash scripts/verify.sh` exits 0; tests include a mixed batch asserting counts, reasons, and that no
finding disappears.
