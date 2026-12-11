# Task 055: `autosp check-repo`, a readiness check with no model calls (Phase P3)

Status: BRIEF, waiting for founder approval. Window: Phase P, P3 (gaps doc section 7 step 22; U3).
Depends on: 053 (test plan), 054 (dependencies). No migration. No decision record: no sandbox or
policy change, it only runs what a real run already runs, in the same sandbox.

## 1. Why
Today a repo that can't run its own suite in our sandbox is found out only after RED has spent
model calls, and the job ends INCONCLUSIVE. `check-repo` runs the same steps a run takes before
RED, on the unpatched repo, and says "ready" or exactly what stopped it. It is what we run before
onboarding a partner repo, and before any P5 real-repo run.

## 2. Command
```
python -m autosp check-repo --repo PATH [--tenant UUID --github-repo owner/name]
                            [--test-runner ...] [--test-arg ...] [--python ...] [--dependencies ...]
                            [--json]
```
- Settings resolve exactly as for `run` (`plan_for`): flags, then tenant/repo settings, then the
  repo's files. Same code path, so the check can't disagree with a run about which plan it uses.
- No database, no GitHub, no model client: the command never builds a model factory, so it can't
  make a model call, and it works on the free tier for any repo.
- Exit codes: 0 ready, 1 not ready (the suite ran but isn't usable), 3 refused before running
  (setup refused: unsupported Python, image not built, dependency lock refused), the same 3 as
  `run`'s "rejected".

## 3. What it checks, in order (each a PASS / FAIL / SKIP line, stopping at the first FAIL)
1. **Test plan**: runner, Python version, arguments, dependencies setting, and where each came from
   (flag, tenant setting, `.python-version`, `requires-python`, default).
2. **Test image** present (`require_image`).
3. **Dependencies**: "off", or prepared through `autosp.deps.prepared` (wheel count, lock sha256),
   or the refusal message it already gives (unhashed lines and the fix, no wheel for X, ...).
4. **Baseline**: the unpatched suite, through `testing.measure_baseline` (the code the regression
   gate uses), in the normal test sandbox (network `none`, /deps mounted read-only when on).
   Ready means ran >= 1, failures == 0, errors == 0, not timed out.
5. **Stable**: the baseline run a second time must give the same counts. A suite that differs
   between two runs would make the regression gate flaky. (Question 2.)

## 4. Saying why (the diagnosis)
When step 4 or 5 fails, autosp reads the test output (untrusted data: matched, never followed, and
quoted only in short, labeled excerpts) and names the likeliest cause, with the fix:
- `ModuleNotFoundError: No module named 'x'`: "missing package x". With dependencies off: "turn
  dependencies on for this repo (needs a hash-pinned lock)"; with them on: "x is not in the lock".
- Connection refused / name resolution / `OperationalError` to a host or port: "the suite needs a
  service or the network (for example a database); not supported yet (P4 sidecar, item 5)".
- Ran 0 tests: under unittest with pytest config or `def test_` functions present, "looks like a
  pytest suite: set test_runner = \"auto\" or \"pytest\""; otherwise "no tests found by <runner>
  with <args>".
- Timed out: "suite took longer than <limit>s".
- `SyntaxError` / version errors: "code may need another Python version than <X>".
- Otherwise: "N failures, M errors on the unpatched repo" and the first failing test names.
Each cause says "likely" unless it is certain (exit codes, counts, timeouts are certain; parsing
messages is not). Unknown output is never guessed at: it gets the counts and the excerpt.

## 5. Output
Plain text by default, one line per step, then the cause and fix. `--json` gives the same as an
object (steps, plan, counts, cause, fix) for scripts and the P5 run set.

## 6. Not in this task
Running RED or any model; checking SARIF findings; fixing the repo; a hosted or partner-run version
(partners don't run autosp; we run it for them); storing results in the database (Question 1).

## 7. Acceptance
- [ ] testapps/sqli_app: ready, exit 0. pytest_sqli_app with runner auto: ready on Python 3.13.
- [ ] deps_sqli_app with dependencies off: not ready, "missing package markupsafe" and the
      turn-on hint; with `--dependencies requirements.txt`: ready.
- [ ] pytest_sqli_app forced to unittest: not ready, "looks like a pytest suite".
- [ ] A fixture repo whose tests connect to 127.0.0.1:5432: not ready, "needs a service".
- [ ] A fixture repo with one failing test: not ready, names the test. Stability is tested with a
      fake runner that returns different counts on the two runs (a real flaky suite can't keep
      state between runs: the workspace is read-only and /tmp is new in each container).
- [ ] Unhashed lock and unsupported Python: exit 3 with the existing messages.
- [ ] A test proves no model factory is built (the command has no `--model-factory` and imports
      no provider module on its path).
- [ ] Runbook (operator step before onboarding), gaps doc U3 and section 7 step 22, PROGRESS.
- [ ] `bash scripts/verify.sh` green, output pasted, last line "recorded for <sha>".

## Questions for the founder
1. **Audit record.** Default: no database and no audit entry; the check changes nothing and runs
   only in the sandbox. Alternative: with `--tenant`, append a `repo.checked` audit event (needs
   the DSN). I recommend no audit now and adding it if partners ask to see readiness history.
2. **Stability run.** Default: run the baseline twice and require equal counts (doubles the time).
   Alternative: once, with `--runs N` to ask for more. I recommend twice by default: P5 needs to
   know a suite is stable before it measures RED on it.
3. **Authorization.** `run` requires `--authorization`. `check-repo` runs the customer's own tests
   in our sandbox and touches nothing else. Default: not required. Say if you want it required.
