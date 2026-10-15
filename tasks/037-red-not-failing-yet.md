# Task 037: tell RED when its test doesn't fail yet

Status: DONE (2026-10-15; measurement: deferral never fired in 10 runs, see docs/reliability/2026-10-15-red-not-failing-yet.md).
Window: reliability, before a design partner. Depends on: 005, the RED tool log (892ecba).

## Why
- In the Task 033 runs, run 5 stopped at E1 and the RED tool log showed why: RED wrote a test,
  ran it, saw `failures=0` (the test **passed** on the vulnerable code), and called `finish`.
- Run 3 got the same first result, rewrote the test and reached E2.
- So the model sometimes gives up one step too early, with steps still left in its budget. Both
  baseline misses (2026-10-15) were also E1 stops, but that was before the tool log, so whether
  they stopped for this reason is unknown.

## Change (src/autosp/agents/red.py only)
When RED calls `finish`, the code checks RED's own latest test run. The finish is deferred **once**
if either of these holds:
- RED wrote a test and its last `run_tests` result doesn't count as a reproduction (no failure, or
  an error); or
- RED wrote a test but never ran it.

The tool reply is then:
> not finished: your test does not fail on the current code yet (ran=N failures=0 errors=E). It
> must FAIL while the vulnerability exists. Revise it with write_test and run it, or call finish
> again to stop.

- The loop then continues within the **existing step budget** (`max_steps`, 8). The deferred
  finish uses up that step, as every model call does, so there is no extra budget.
- A second `finish` is accepted as is, so there's no loop and no extra model calls beyond what the
  budget already allows.
- **Nothing else changes:**
  - the evidence tier is still decided only by the independent final run;
  - E2 still needs failures >= 1, errors == 0 and an import of the target module;
  - there's no change to the system prompt, the tools or the allowlist.
- RED with no test at all (a hypothesis only) is untouched. That stays E1, as today.
- The tool log records it as `finish: deferred (test does not fail yet)`, so every deferral is
  visible in the audit entry and the report.

## Tests (tests/test_red.py, fake model and fake runner)
- A non-failing test, then finish: the finish is deferred and the reply says so. The model rewrites
  the test, it fails, and it finishes. Result: E2, with both finishes in the tool log.
- A non-failing test, then finish twice: the second finish is accepted. The result is E1, exactly
  as today. The model sees exactly one deferral.
- A test written but never run, then finish: deferred once.
- No test at all, then finish: accepted immediately (unchanged).
- At the step limit, a deferral never adds steps: the call count stays <= max_steps.
- The tier is still decided by the independent run (the fake runner is scripted to disagree with
  RED's own last run).

## Measurement
Re-run the 5 SQLi and 5 XSS free-tier runs (dev model, not for pricing). Report:
- how many runs reached E2 after a deferral;
- E1 stops before and after;
- the model calls per run.

With 5 runs per class this can only show direction, and the dated reliability note will say so.

## Acceptance
- Exactly one deferral per RED run, at most, and no change to any tier rule, prompt or budget.
- Deferrals are in the tool log, and the measurement is committed under docs/reliability.
- `bash scripts/verify.sh` exits 0; pushed via push.sh with CI green.

## Out of scope
Changing RED's prompt or step budget, and retrying RED as a whole after an E1 close.
