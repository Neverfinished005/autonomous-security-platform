# RED "test does not fail yet" (Task 037), 2026-10-15

**Dev model (Gemini free tier, `gemini-3.5-flash-lite`), not for pricing (D-038).**
- Setup: testapps only, no GitHub delivery; code as of `e9bec91`.
- Raw evidence (not committed): `artifacts/evidence/red037-20261015/runs.jsonl`.

## Results
| Class | Runs | RED E2 | Verified | Deferrals triggered | RED model calls per run | All model calls per run |
|---|---|---|---|---|---|---|
| SQLi | 5 | 5 | 5 | **0** | 4 each | 9 each |
| XSS | 5 | 5 | 5 | **0** | 4 each | 9-11 |

## What this does and doesn't show
- **The deferral never fired.** In all 10 runs, RED's first test already failed on the vulnerable
  code, so `finish` was accepted on the first call. The 10/10 can't be credited to Task 037.
- The earlier baselines had one E1 stop in 5 runs per class (SQLi 4/5 and XSS 4/5 on 2026-10-15;
  SQLi 4/5 in the Task 033 runs). 10/10 here is within the free model's run-to-run variation.
- The behaviour itself is covered by tests (tests/test_red.py):
  - a deferral followed by a revised test reaches E2;
  - a second finish is accepted exactly as before;
  - a test that was never run is deferred;
  - no test at all is not deferred;
  - the step budget is unchanged, and the hypothesis is kept;
  - the tier still comes only from the independent run.
- **The cost when it doesn't fire is zero:** RED used 4 calls per run, as before.
- The tool log will show `finish: deferred (test does not fail yet)` whenever it does fire. The
  evidence pack (Task 034) surfaces that per job, so its real-world effect will show up in pilot
  data rather than in a 10-run sample.
