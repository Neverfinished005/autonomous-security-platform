# Task 009: test/regression runner on a pristine copy of the test tree

Status: NOT STARTED, awaiting user approval.
Window: Days 31-60. Depends on: 004, 006.

## Goal
Run the project's own functional and regression tests against BLUE's patched code, with the test tree
restored from the original repo, so a patch can never pass by changing or deleting tests.

## Files to touch
- src/autosp/testing.py (new)
- tests/test_testing.py (new)
- docs/architecture.md (data flow: TESTING step)

## Acceptance criteria
- `run_regression(original_repo, patched_workspace, job, ...) -> RegressionReport` builds a fresh
  disposable copy of the patched code, then overwrites every protected path (blue.PROTECTED_GLOBS)
  with the original repo's version. BLUE's copy of tests is never executed.
- Runs the declared test command in the sandbox (network none, read-only workspace) and records
  ran / passed / failed / errors / skipped, exit code, timed_out, and usage events (stage "testing").
- Test-count guard: fewer tests collected than on the unpatched baseline means FAIL, even if all pass.
  The baseline runs once per job on the original repo and is cached on the report.
- Outcome: all pass and count >= baseline -> job TESTING -> RETEST. Any failure -> TESTING ->
  REMEDIATION (consumes an attempt; budget exhaustion is enforced by the state machine). Unrunnable
  (crash, timeout, no tests found) -> recorded as INCONCLUSIVE evidence, job TESTING -> REMEDIATION.
- The protected-path list is shared with BLUE (one source of truth), not duplicated.

## Proof
`bash scripts/verify.sh` exits 0. Tests (real Docker) show: the Task 006 patch passes; a patch that
breaks `find_user` fails; a workspace whose tests/ was edited still runs the original tests; a
workspace with a test deleted fails the count guard.

## Out of scope
Customer CI mode, `.autosp.yml` parsing (a fixed command per test app for now).
