# Task 059: E2 by traced execution, not an import check (D-050)

Status: BUILT 2026-12-12 (D-050 DECIDED; the founder's answers are in D-050 and override sections
2 and 6 below where they differ). Window: Phase P, P5. No migration, no new dependency, no model
call.

## As built
- Target: the innermost statement containing the finding's line (`red_trace.target_lines`, `ast`);
  for a compound statement its header lines only. No statement there, or a file that doesn't parse:
  no trace, never E2, observed result says "target code could not be located".
- Tracer: a generated `autosp_red/_trace/sitecustomize.py` put first on PYTHONPATH for the trace run
  only, then deleted (RED never sees it or its nonce). `sys.settrace` + `threading.settrace`, line
  events only in frames whose real path is the finding's file; at exit it prints
  `AUTOSP-TRACE-<nonce> executed=0|1`. No such line: `unknown`.
- E2 = independent run fails (failures >= 1, errors == 0) and the trace run reports `yes` and fails
  the same way. Log: `independent run: ...; executed target: yes|no|unknown|not checked`.
- Hint to RED once at finish, when its last run fails but the trace says `no`.
- Prompt `red-v2`. `_imports_module` deleted.
- Tests: tests/test_red_trace.py (span units; fail closed on missing and garbled markers; traced run
  that passes; hint; unlocatable line; Docker on testapps/route_sqli_app: route test under unittest
  and pytest, worker thread, module-level finding, and refused: other function, import only, early
  return). One testapp instead of two. Fake runners in tests/test_red.py now print the marker in
  trace runs; sandbox-run counts in two tests went from 2 to 4.
- Cost as built: up to two extra sandbox runs per RED attempt (the finish-time check and the final
  trace), each only after a failing run.

## 1. Goal
E2 ("RED reproduced it") requires that RED's failing test actually ran the finding's code, seen
in the sandbox, instead of a static "the test imports the module" check. Route-level web tests
become acceptable, and tests that import a module without running the bug stop being accepted.

## 2. Change
1. **Target span** (new, small, in agents/red.py or a helper next to grouping.py's
   `enclosing_function`): from the finding's `path:line`, by `ast` on the original file. The finding
   is inside a function: that function's body lines (first body statement to `end_lineno`; the
   `def` line and decorators excluded). The finding is at module level: that line. A file that
   doesn't parse, or a line outside the file, gives no span, so E2 is impossible: the run says
   "target code could not be located".
2. **Trace wrapper** (new module `autosp/agents/red_trace.py`, about 60 lines): generates
   `autosp_red/test_autosp_trace.py`, which imports RED's test module, runs RED's test methods under
   `sys.settrace` (and `threading.settrace`), traces only frames whose `co_filename` is the
   finding's file, records the first line event inside the span, then reports through its own test
   outcome. Written by autosp, mounted read-only like RED's test (Task 057), never shown to RED.
3. **Independent run** (red.py, where `_imports_module` is called today): RED's test runs alone as
   now (its pass/fail is the evidence). The trace wrapper then runs in its own sandbox run with the
   same plan. E2 = independent run failures >= 1, errors == 0 **and** the wrapper reports
   "executed". The `imports target` log entry becomes `executed target: yes|no|unknown`.
4. **Hint to RED** once at finish, same step budget: "your test fails but never runs
   `<file>:<function>`; drive the code path that reaches it (a route is fine)".
5. **Prompt**: "The test must import the vulnerable module" becomes "The test must run the
   vulnerable code; going through the app's routes or entry points is fine". Prompt version
   `red-v1` to `red-v2` (PROMPT_VERSIONS in pipeline.py), so the records show which rule a run used.
6. `_imports_module` is deleted, with its tests.

## 3. Tests
New, with real Docker (the existing `docker` fixture), on two small testapps added under testapps/:
- **Route test accepted:** a Flask-style app whose view (in `app/views.py`) builds SQL from a form
  field; RED's (fixture) test only imports `create_app` and POSTs to the route, never importing
  `app.views`, and fails. Result: E2.
- **Never reaches the code, refused:** a test that imports the vulnerable module, calls a
  different function, and fails on its own assertion. Result: not E2, `executed target: no`, and
  the finding is not CONFIRMED.
- **Import alone doesn't count:** the module is imported (its `def` lines execute) but the function
  is never called. Not E2.
- **Module-level finding:** a finding at a top-level line counts when the import runs it.
- **Fails closed:** the wrapper errors, or its result can't be parsed. Not E2,
  `executed target: unknown`.
- **Threads:** the vulnerable function runs in a worker thread started by the app. Counted (the
  reason for `threading.settrace`).
Unit tests for the target span: function body vs `def`/decorator lines, nested functions (the
innermost), a line outside any function, a file that doesn't parse.
Updated: the RED tests that assert today's import rule; the stub-model pipeline tests whose fixture
tests import the module (they should still reach E2, which shows the new rule doesn't lose them).

## 4. Cost and risk
- One more sandbox run per RED attempt that reaches a failing test (about the cost of a baseline
  run: 2-30 s on the P5 repos). Only when the independent run already failed; skipped otherwise.
- `sys.settrace` slows only frames from one file; the rest of the suite runs untraced.
- Trust: same as today's test result (same process, code under test can lie in both). Gates 1 to 3
  and the human merge gate are unchanged and still decide VERIFIED_FIXED.

## 5. Acceptance
- The six Docker tests and the span unit tests pass in verify.sh; nothing in Gates 1 to 3 changes.
- Known effect, stated up front: the pilot's flaskr test (Task 058) **would be E2 under this
  rule**. It runs `auth.login` and it fails, but for the wrong reason (the password check still
  rejects `' OR '1'='1`), so it would fail on fixed code too. E2 says "the test fails and runs the
  vulnerable code", not "the failure is caused by the bug". Gate 1 (the test must pass after the
  fix) is what catches this test: it keeps failing on the patch, so no VERIFIED_FIXED. Expect more
  E2 then Gate 1 failures than today, and fewer E0s.
- PROGRESS.md and D-050 marked DECIDED with the founder's answers; then the P5 batch can resume.

## 6. Questions for the founder
1. Function body as the target (proposed) or the exact line? The line is stricter, but a finding's
   line is often a multi-line call whose reported line isn't the one that executes last.
2. Keep the extra sandbox run (proposed, clean separation), or trace inside the independent run
   itself (cheaper, but RED's test result and the trace share one run)?
