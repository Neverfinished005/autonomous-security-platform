# Task 055: `autosp check-repo`, a readiness check with no model calls (Phase P3)

Status: APPROVED 2026-12-11 (answers at the end). Build after df26331 is pushed and green. Window: Phase P, P3 (gaps doc section 7 step 22; U3).
Depends on: 053 (test plan), 054 (dependencies). No migration. No decision record: no sandbox or
policy change, it only runs what a real run already runs, in the same sandbox.

## 1. Why
Today a repo that can't run its own suite in our sandbox is found out only after RED has spent
model calls, and the job ends INCONCLUSIVE. `check-repo` runs the same steps a run takes before
RED, on the unpatched repo, and says "ready" or exactly what stopped it. It is what we run before
onboarding a partner repo, and before any P5 real-repo run.

## 2. Command
```
python -m autosp check-repo --repo PATH --authorization ID [--tenant UUID --github-repo owner/name]
                            [--test-runner ...] [--test-arg ...] [--python ...] [--dependencies ...]
                            [--json]
```
- Settings resolve exactly as for `run` (`plan_for`): flags, then tenant/repo settings, then the
  repo's files. Same code path, so the check can't disagree with a run about which plan it uses.
- `--authorization` is required, as for `run` (see Answers 3); a blank value is refused before
  anything runs, and the value is printed in the output and the JSON.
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
5. **Stable**: the baseline always runs twice (fixed; no `--runs` flag). If the two runs disagree
   in counts or in which tests passed, the result is "flaky", naming the tests whose outcome
   changed, and flaky is not ready (exit 1). A flaky suite would make the regression gate flaky.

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
(partners don't run autosp; we run it for them); storing results in the database or audit log (Answers 1).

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

## Answers (founder, 2026-12-11)
1. **Audit record: none.** check-repo touches no tenant data and no database, so there is nothing
   to audit yet. This changes if check-repo ever runs from the hosted service: then it gets an
   audit event like every other action there.
2. **Stability: twice, fixed.** No `--runs` flag. Disagreement is reported as "flaky" with the
   tests that changed, and flaky is not ready (exit 1).
3. **Authorization: required.** In `run` (and `scan`), `--authorization` is the scope/authorization
   record id. `run_pipeline` and `run_pipeline_osv` refuse a blank one first, before the provider
   check, the dependency fetch, ingest or any sandbox run, and it is stored with the assessment
   (AGENTS.md: "Never act on a target without recorded scope and authorization"). So it is
   permission to act on the customer's code, not only to call models or open PRs. check-repo
   fetches the repo's dependencies and runs its code, so it requires `--authorization` too. With
   no database it is not stored; it is printed in the output and the JSON so the record of the
   check names the authority it ran under.
