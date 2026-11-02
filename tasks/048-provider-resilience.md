# Task 048: provider failures don't end the assessment

Status: DONE (2026-11-02). Run set: 5 of 5 finished unpaced, see
docs/reliability/2026-11-02-provider-resilience.md. Corrections made while building: the verifier makes
no model calls, so a member can't fail during verification; a failed ADVISOR keeps the finding's
outcome and loses only the advice; only ProviderUnavailable is caught, so a bad key still stops
the run; the longer budget applies to dev providers only, and paid stays at 5 attempts.
Decisions: new
INTERRUPTED state that only `resume` can leave; 8 attempts within 120 seconds; restart from RED;
no automatic resume. Depends on: 013, 046, 049.

## Why
In the A3 run set, 6 of 11 attempts ended with `ProviderUnavailable`. Today:
- nothing outside `providers.py` catches it, so one failed model call ends the whole assessment and
  leaves its jobs in INVESTIGATION;
- 5 attempts wait about 10 seconds in total, too short to outlast a per-minute limit, although
  `max_total_wait` allows 120;
- the log gives the error class but not the HTTP status, so 429 and 5xx can't be told apart.

## 1. Record the real error, on every retry
- `RateLimited` and `TransientError` carry the HTTP status, or the error type for a timeout or
  connection failure.
- Every retry logs and audits `provider.retry`: provider, stage, job, attempt, status or error type,
  wait, and whether Retry-After was honoured.
- Exhausted retries audit `provider.unavailable` with the same fields and the total wait.
- Never logged: response bodies, prompts, keys. A test plants them and checks.
- `autosp speed` and the evidence pack are unaffected. A small `provider.retry` count goes in the
  run's report.

## 2. Wait long enough
Up to 8 attempts, with waits capped at 60 seconds and the existing 120-second total (decision 2).
Retry-After is honoured when given, within that total. Paid-provider behaviour stays the same unless
you change it.

## 3. A failure stops one finding, not the assessment
- `_process` and `_process_group` catch `ProviderUnavailable`. The finding ends with a recorded
  reason, `provider unavailable`, and the next finding runs.
- **Group:** a member failing in RED leaves the group, as with no reproduction. A failure in shared
  BLUE work returns every member to the "not finished" list, with no PR. A member failing during
  verification is split, never counted as verified.
- **Breaker:** after 3 findings fail this way in a row, autosp stops calling the model and marks the
  rest "not started", with the reason. This avoids burning the retry budget during an outage.
- Reports list these separately from escalated and inconclusive: a provider failure says nothing
  about the code. They are never counted as a verification result.
- Nothing is ever marked verified because a step was skipped, and no PR opens for a finding that
  didn't finish.

## 4. Resume
`python -m autosp resume --tenant <id> --assessment <id>` re-runs only the findings that did not
finish. It reuses the same scope and authorization, and never re-opens a finished job or a PR.
Each resume is audited. An unfinished finding restarts from RED; decision 3 covers why.

## Decisions needed from you
1. **Unfinished findings.** (a) Recommended: a new terminal state, `INTERRUPTED`, that only
   `resume` can leave, the same way only a human merge can leave COMPLETED for ROLLED_BACK. (b) Use
   the existing FAILED, which can't be resumed without a new job id.
2. **Retry budget.** (a) Recommended: 8 attempts within 120 seconds. (b) Keep today's 5 attempts,
   and rely on resume.
3. **Resume point.** (a) Recommended: restart the finding from RED; simpler, and evidence stays from
   one run. (b) Keep a finished RED test and start from BLUE; cheaper in model calls, but more states
   to get right.
4. **Automatic resume.** (a) Recommended: none, an operator runs it, so nothing spends or opens PRs
   unattended. (b) Retry automatically after a delay.

## Order
Build this after the fix for the shared finding row. `resume` re-saves findings, which would make
that overwrite more frequent.

## Tests
- A scripted provider failing with 429, 503, a timeout and an auth error: each is recorded correctly,
  and auth is still never retried.
- Failure at each stage (RED, BLUE, regression's model use, ADVISOR, group BLUE, group member): only
  that work stops; the other findings finish; states and reports are right.
- The breaker trips after 3 in a row and resets on a success.
- `resume` runs only unfinished findings, is safe to run twice, and refuses a finished assessment.
- No finding becomes verified, and no PR opens, from an interrupted run.

## Run set
Repeat 5 runs on `sqli_group_app` with the free tier and no pacing, to see the real 429/5xx split and
whether a run now finishes. Dev-model labelled, with a reliability note.

## Acceptance
A provider outage affects only the finding in progress, or pauses the rest with a recorded reason;
`resume` finishes the assessment; every retry shows its real status.
