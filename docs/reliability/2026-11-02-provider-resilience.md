# Provider resilience run set (Task 048)

Date: 2026-11-02. Code: `5dbedcc`. Target: `testapps/sqli_group_app`, three CWE-89 findings grouped
in one helper. **Dev model (free tier), not for pricing (D-038), toy app, small sample.** Runs back
to back with no pacing, the condition under which 6 of 11 attempts crashed on 2026-10-31. No GitHub
connection, so no PR was opened.

## Result

| Run | Finished | Verified | Retries | Interrupted | Took |
|---|---|---|---|---|---|
| resil-20261102-1 | yes | 3 of 3 | 5 (HTTP 429, 18.5 s) | 0 | 2m 45s |
| resil-20261102-2 | yes | 3 of 3 | 0 | 0 | 2m 53s |
| resil-20261102-3 | yes | 3 of 3 | 0 | 0 | 8m 55s |
| resil-20261102-4 | yes | 3 of 3 | 0 | 0 | 3m 36s |
| resil-20261102-5 | yes | 3 of 3 | 0 | 0 | 4m 23s |

- **5 of 5 runs finished, 15 of 15 findings verified**, one group each, none interrupted. The audit
  chain verified afterwards (2,786 rows).
- **Run 1 is the useful one.** One RED call got HTTP 429 five times in a row and then succeeded on
  the sixth attempt. The old limit of 5 attempts would have ended the assessment there.

## What the errors were
All 5 retries were HTTP 429, all at the RED stage. **No 5xx or connection errors were seen.**

That points to rate limiting for the earlier crashes, but it doesn't prove it. Those failures were
not recorded with a status, and this set is one day and 5 retries.

## What this does not show
- **The interruption path did not fire live.** No run exhausted its retries, so INTERRUPTED, the
  breaker and `resume` are covered by the scripted tests only.
- **The free tier may simply have been quieter today.** The crashes clustered on one day, so these
  runs compare a new budget with a different day's limits, not like with like.
- **Run 3 took about 9 minutes with no retries recorded.** The cause was not established.
- A toy app and a small sample, as before.
