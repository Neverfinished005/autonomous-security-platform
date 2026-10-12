# Task 005: RED reproduction for SQLi on a deliberately vulnerable Python test app

Status: NOT STARTED, awaiting user approval.
Window: Days 1-30. Depends on: 002, 003, 004.

## Goal
Given a triaged SQLi finding, RED produces executable reproduction evidence (a failing security test)
inside the sandbox, or honestly reports that it could not.

## Files to touch
- testapps/sqli_app/ (new): a tiny Python web app with one string-concatenated SQL query over SQLite,
  its own pytest suite, and a Dockerfile. Never deployed; only ever run inside the sandbox.
- src/autosp/agents/model_client.py (new): `ModelClient` protocol plus `FakeModelClient` for tests. The
  real provider adapter sits behind an env var and is not exercised by verify.sh.
- src/autosp/agents/red.py (new)
- tests/test_red.py (new)
- docs/decisions.md (record any new dependency and why)

## Acceptance criteria
- RED output matches blueprint C.6: hypothesis, prerequisites, test identifier, target within scope,
  observed result, expected result, evidence refs, confidence, cleanup status.
- Evidence tier is recorded. E2 only if the generated test fails against the vulnerable app inside the
  sandbox and is stored as an artifact; otherwise E0/E1, and the finding cannot proceed to remediation as
  "confirmed".
- RED's tools are a fixed allowlist enforced by the orchestrator, not the prompt: read the repo
  (read-only), write a test file in its own scratch dir, run tests in the sandbox. Any other tool call is
  rejected and logged.
- Scanner text reaches the model only inside a delimited untrusted-data block (see Task 008).
- Every model call records a usage event (tokens in/out, model id, stage) on the job, for Task 007.
- Any new dependency (a web framework for the test app, an optional provider SDK) is stated with a
  reason. Test-app dependencies live in testapps/, not in autosp's runtime dependencies.

## Proof
`bash scripts/verify.sh` exits 0. Using FakeModelClient with a scripted test, the generated test fails
on the vulnerable app in the sandbox (E2), and a bogus test yields E0, not "confirmed".
