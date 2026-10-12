# Task 006: BLUE patch generation in a disposable workspace only

Status: NOT STARTED, awaiting user approval.
Window: Days 1-30. Depends on: 004, 005.

## Goal
BLUE proposes a minimal patch for a confirmed (E2) SQLi finding, working only on a throwaway copy of the
repo inside the sandbox, and returns a diff. It never touches the real repo and never marks anything fixed.

## Files to touch
- src/autosp/agents/blue.py (new)
- src/autosp/workspace.py (new): create and destroy disposable copies, with git history stripped
- tests/test_blue.py (new)

## Acceptance criteria
- The workspace is a fresh copy with `.git` removed, and is destroyed after the run even on failure.
- BLUE runs with `--network none`. Its tools are limited to reading and writing files inside the
  workspace and running the project's tests in the sandbox. No git push, no network, and no access to
  verifier, policy, audit or state-machine code.
- BLUE never sees RED's exact exploit payload, only the finding, the location and a CWE-level
  description, to reduce overfitting.
- Output per C.6: diff, root-cause analysis, affected files, test additions, test commands/results,
  residual concerns, rollback instructions.
- Diffs touching tests, CI config, lint config or suppression markers (`nosemgrep`, `.semgrepignore`)
  are rejected and the job goes to NEEDS_HUMAN_REVIEW. Tasks 009 and 010 re-check this independently.
- At most `max_remediation_attempts` (3) candidates, enforced by the state machine. BLUE's result can
  only move the job to TESTING, never to VERIFICATION or beyond.
- A usage event is recorded per model call.

## Proof
`bash scripts/verify.sh` exits 0. With FakeModelClient, a scripted parameterized-query patch applies in
the workspace, the real repo is byte-identical afterwards, and a test-editing patch is rejected.
