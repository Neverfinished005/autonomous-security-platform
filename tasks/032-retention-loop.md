# Task 032: retention loop (keep RED's reproduction test as a lasting regression test)

Status: DONE (2026-10-15; D-043: follow-up PR, default follow_up_pr, RED tests shipped as written).
Window: last item of the approved hardening order. Depends on: 005, 010, 012, 019, 023, 024.

## Goal
A verified, merged fix should stay fixed. RED's reproduction test is the strongest evidence autosp
has for a finding:
- it failed on the original code and passed on the fix (Gate 1);
- it's stored by content hash;
- Gate 2 used it as the base for its variants (for XSS since D-041, only for its entry points).

D-029 already says that test is "committed later via the retention loop" (BLUE may never touch test
paths). This task builds that loop: after a human merges an autosp fix, autosp offers RED's test
back to the customer's repository as a regression test, with the same human gate as the fix.

## Proposed flow
1. **Trigger:** a job reaches COMPLETED (verified, human-approved, merged; existing webhook flow) and
   the tenant's retention policy is on.
2. **The test**, by its stored content hash (re-checked; a hash mismatch means no PR):
   - placed at `tests/autosp/test_<finding-id>.py`, since RED's test imports from the app root, the
     same way Gate 1 ran it;
   - with a header comment naming the finding, the job, the report and the patch hash, saying it was
     written by autosp's reproduction agent and verified to fail before the fix and pass after it;
   - with an `__init__.py` if the directory is new.
3. **Before opening anything, autosp re-runs the test in the sandbox** on the *merged* tree (the
   merge commit GitHub reports). It must pass there. If it doesn't, for example because the code
   changed between verification and merge, there's no PR. The job's report gets a note, and the
   audit log gets an entry.
4. **A second, small PR**, from branch `autosp/regression-test/{assessment}/{finding}`, adds only
   that test file (and the `__init__.py`).
   - Its body links the original fix PR and states what the test proves.
   - It gets the same check run and the same human merge gate as a fix PR. autosp never merges.
5. **Tracking:** the regression-test PR is recorded like a fix PR, so its approval and merge are
   audited. The job itself stays COMPLETED. Retention is a follow-up, never a condition for
   completing the fix.

## Decisions needed from you
- **(1) Same PR or a follow-up PR.**
  - **I recommend the follow-up PR above.** It matches D-029's "later", and it keeps the merge gate's
    binding unchanged: today an approval is tied to the exact commit and patch hash autosp created.
  - The alternative is adding RED's test as a separate commit inside the fix PR: one review instead
    of two, but it changes D-029 and what the approval covers.
- **(2) Default retention policy per tenant:** `follow_up_pr` or `off`, in
  config/tenant_policies.toml as with 030's major-version switch. I'd default to `follow_up_pr`,
  since it's opt-out and every PR still needs a human. Say if you'd rather it be opt-in.
- **(3) RED tests that check payload-specific text** (the 027 finding) are still *correct*
  regression tests: they fail on the vulnerable code and pass on the fix. They can just be
  narrower. I'd ship them as they are, with the header naming the payload they exercise. Rewriting
  them would mean autosp editing a verified artifact.

## Not in this task (proposed follow-up)
Re-running retained tests on later assessments of the same repo, to detect a fix that regressed and
reopen the finding as a new job. It needs a "retained tests" registry and scheduling. I'd brief it
separately once this loop exists.

## Files to touch
- src/autosp/retention.py (new: build the test file, re-run on the merged tree, open the PR)
- src/autosp/github/pr_flow.py and src/autosp/github/service.py (trigger after COMPLETED; record
  the second PR)
- src/autosp/tenant_policy.py, config/tenant_policies.toml (`retention`)
- src/autosp/report.py (retention status in the report)
- docs/decisions.md (D-029 note: the retention loop is built; chosen option recorded as D-042)
- tests/test_retention.py (new)

## Tests
- **Happy path** (fake GitHub, real Postgres, real sandbox): webhook approval and merge, then
  COMPLETED.
  - RED's test is re-run on the merged tree and passes.
  - A regression-test PR is opened with exactly one test file (plus `__init__.py`).
  - The branch name, the header text and the body's link to the fix PR are right.
- **Re-run fails on the merged tree:** no PR, a report note, an audit entry, and the job stays
  COMPLETED.
- **Artifact integrity:** a stored test whose content no longer matches its hash gives no PR, plus
  an audit entry.
- **Policy:** `off` means no PR. Per-tenant overrides work, and an unknown value is refused.
- **Human gate:** the regression-test PR's approval and merge are recorded through the same webhook
  path. autosp never calls the merge API.
- **No model calls** anywhere in the loop (asserted).
- **Idempotency:** a replayed merge webhook doesn't open a second regression-test PR.

## Acceptance
- Every COMPLETED fix under policy `follow_up_pr` gets either a regression-test PR containing RED's
  hash-verified test, proven to pass on the merged tree, or a recorded reason why not.
- No change to the fix PR, the merge gate or the state machine, no migration expected, no model
  calls. The PR record table is reused; if a migration turns out to be needed, it comes back to you
  first.
- `bash scripts/verify.sh` exits 0; pushed via push.sh with CI green.
