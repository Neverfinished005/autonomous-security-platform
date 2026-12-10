# Task 053: pytest runner, configurable test command, Python version per repo (Phase P1)

Status: DONE (2026-12-10). Approved 2026-12-10 with option A for question 1 (D-047) and the
recommended CI split for question 2.

Corrections made while building:
- **RED style (founder, 2026-12-10).** Section 3 said RED could write plain pytest functions with
  conftest fixtures. Both code-owned Gate 2 rules (D-041, D-042) drive RED's unittest.TestCase
  classes outside pytest, so a fixture-based test would end in review. RED keeps writing TestCase
  classes; under pytest they run with the repo's pytest config and root conftest. Fixture-based
  RED tests wait for the P5 measurement.
- **Crash vs failure under pytest.** pytest reports any exception in a test as "failed"; unittest
  calls a non-assertion exception an error. The parser reads `-vv -rfEs` summary lines and counts
  a failure only for AssertionError / `assert` / `pytest.fail`, so a crashing RED test can't reach
  E2. `-rs` keeps the SQLi rule's skip reasons visible.
- **Module name** `src/autosp/testplan.py`, not test_runner.py (a `test_*.py` name matches
  collection and protection globs).
- **`--pull never`** for `autosp-*` images in the sandbox, so a same-named registry image can never
  run. `doctor` gained a "test images" line.
- pytest 9.2.0 pinned; images report Python 3.10.22, 3.11.18, 3.12.16, 3.13.18, 3.14.11.
Window: Phase P, P1 (docs/V2_PHASED_PROMPTS.md; gaps doc section 7 steps 19-20; L2 parts a and c,
L6). Depends on: nothing. No migration. Needs one decision record (D-047, question 1), which is
its own STOP.

## Goal
A repo whose suite is pytest, or that needs Python 3.10/3.12/3.13/3.14, runs through RED, BLUE, the
regression gate, Gate 1 and retention the same way a unittest repo on 3.11 does today. Unknown
versions and unknown runners are refused with a reason, never guessed. The test sandbox keeps
network `none`, and no customer dependency is installed (that is P2). Python behaviour for today's
unittest repos is unchanged.

## What's there today
- `python:3.11.9-slim-bookworm` is a tag (not a digest) in five constants: testing.py:27,
  agents/red.py:36, agents/blue.py:31, verifier/trigate.py:47, retention.py:42.
- The unittest command is written out in five places: testing.py:28 (`DEFAULT_TEST_COMMAND`, also
  the default of `PipelineConfig.test_command`), agents/blue.py:123, agents/red.py:165 (scratch dir
  `autosp_red`), verifier/trigate.py:133, retention.py:175.
- One parser, unittest_output.py, read by RED, BLUE, testing.py, trigate and retention.
- RED's prompt asks for "ONE Python unittest file" (agents/red.py:44); E2 needs ran >= 1,
  failures >= 1, errors == 0 and an import of the target (agents/red.py:321).
- Nothing reads `requires-python` or `.python-version`.

## 1. One place for "how this repo's tests run"
New `src/autosp/test_runner.py` (small): a frozen `TestPlan(runner, python, image, args)` and two
functions every caller uses:
- `command(plan, target_dir)` gives the argv for the repo suite (`target_dir=None`) or for one
  directory (RED's scratch, Gate 1, retention).
- `parse(plan, result)` gives the existing `UnitTestRun` shape (ran, failures, errors, skipped,
  exit code, timed out, output), so the regression gate, E2 rule and Gate 1 logic don't change.

The five constants and five commands are replaced by the plan. `PipelineConfig.test_command`
becomes `test_plan`. Callers: pipeline.py (three call sites), testing.py, red.py, blue.py,
trigate.py, retention.py, cli.py, and the tests that pass `test_command` today.

## 2. pytest runner and parser
- Command: `python -m pytest -p no:cacheprovider -rN --tb=short [args]`; for RED's scratch and Gate 1
  the scratch path is passed as the only target. `-p no:cacheprovider` because the workspace is
  read-only where it is today.
- Parser: reads pytest's final summary line (`== 2 failed, 5 passed, 1 skipped in 0.31s ==`).
  failed -> failures; error/errors -> errors; skipped, xfailed and xpassed -> skipped; ran = passed
  + failed + errors + skipped (unittest's `ran` counts skips too, so the count-drop guard compares
  like with like).
- Exit codes mapped explicitly: 0 pass; 1 failures; 2 interrupted, 3 internal error and 4 usage
  error (for example `addopts = --cov` with no pytest-cov installed) count as errors with the reason
  in the output; 5 "no tests collected" is ran = 0, which the existing rules already treat as
  INCONCLUSIVE. A missing summary line is an error, never a pass.
- The repo's own pytest config (pytest.ini, `[tool.pytest.ini_options]`, setup.cfg, tox.ini,
  conftest.py) is used as is; it is the customer's suite. Overriding `addopts` would change what
  their tests mean.

## 3. RED prompt and baseline guard for pytest
- The prompt names the runner from the plan. For pytest: "ONE pytest test file; plain `def test_`
  functions and the repo's conftest fixtures are allowed". This is the real unlock: RED can use the
  repo's existing app or client fixtures instead of building an app context by hand (L4).
- E2 rule unchanged: ran >= 1, failures >= 1, errors == 0, imports target. Under pytest a fixture or
  collection error is an *error*, so a test that only fails because a fixture broke doesn't reach
  E2. Added guard: xfail and skip never count as the failure (a RED test marked `xfail` or
  `skip` would otherwise look like "fails on original").
- Test first: parser tests on recorded pytest output (pass, fail, error, collection error, exit 4,
  exit 5, xfail, timeout, no summary), and a RED test that an `xfail`-marked test stays below E2.

## 4. Protected paths
Add `pytest.ini`, `*/pytest.ini` and `.python-version` to PROTECTED_GLOBS
(conftest.py, pyproject.toml, setup.cfg and tox.ini are already there). A BLUE patch touching them
is ignored and reported, as today.

## 5. Configuration: per tenant and per repo, set by the operator
In config/tenant_policies.toml, never in a repo file (repo files are untrusted data, and the test
command is policy):

```toml
[default]
test_runner = "unittest"          # unittest | pytest | auto

[tenant."<id>".repo."owner/name"]
test_runner = "pytest"
test_args = ["tests/"]            # optional; argv items, no shell
python = "3.12"                   # optional; overrides what the repo declares
```

- Keyed by `github_repo`, which the pipeline already has. `run` gains `--test-runner`, `--test-arg`
  (repeatable) and `--python` for one-off runs; flags win over the file.
- `auto`: pytest when the repo has pytest.ini, `[tool.pytest.ini_options]`, or a root conftest.py;
  otherwise unittest. Default stays `unittest`, so nothing changes for existing tenants.
- Validation: runner from the fixed set; each `test_args` item is a plain string without NUL, at
  most 20 items. Args go straight into argv (no shell), and the command runs in the same sandbox,
  so a bad arg can break the run but not widen it.

## 6. Python version and images
- Order: operator setting, then `.python-version` (first `X.Y` or `X.Y.Z` line), then
  `requires-python` from pyproject.toml, then default 3.11.
- `requires-python` is a range (`>=3.10`): pick the newest supported minor that satisfies it.
  A small specifier check for `>=, >, <=, <, ==, !=, ~=` and `.*` on X.Y (stdlib only; `packaging`
  isn't a runtime dependency and isn't worth adding for this).
- Supported minors: 3.10, 3.11, 3.12, 3.13, 3.14 (3.9 is end of life). A version outside the set,
  or a range none of them satisfies, refuses the run with the reason. It never falls back to 3.11.
- New `config/python_images.toml`: per minor, the base image by digest
  (`python:3.X-slim-bookworm@sha256:...`). The five tag constants go.
- The used Python version and image are recorded on the run (job record and evidence pack line
  "Tests ran on Python 3.12, image ...").

## Question 1 (decision, D-047, its own STOP): where pytest comes from
pytest isn't in the python base images, the sandbox has no network, and P1 installs nothing from
the customer. Options:
- **A (recommended): autosp builds its own test image per minor version.** `docker/python-test/`
  Dockerfile: `FROM` the digest-pinned base, then `pip install --require-hashes --only-binary=:all:
  --no-deps` of a committed, hash-pinned requirements file (pytest and its few pure-Python
  dependencies). Built by a new `scripts/setup-test-images.sh` on the operator's machine and in CI:
  network at build time, no customer code anywhere near it. Tagged `autosp-python:3.X-<first 12 of
  sha256(base digest + requirements)>`, so a changed input is a new tag; the run checks the tag
  exists and refuses with "run scripts/setup-test-images.sh" if not. unittest repos use the same
  image (pytest present but unused).
- B: mount a pytest wheel directory read-only and install at run start. This is P2's mechanism
  arriving early, without P2's decision. No.
- C: unittest only on new versions, pytest later. Leaves the main L2 gap open.

## Question 2: CI cost
Option A builds five small images in CI (one `pip install` each on a cached base). I'd build only
3.11 in CI by default plus a single test that builds and runs one other version, to keep CI time
flat. The full five run in `doctor` and setup on the operator machine. OK?

## Not in this task
Installing customer dependencies (P2). `check-repo` (P3). Repo-file configuration (`.autosp.yml`
stays protected and unread). Coverage plugins, pytest-xdist and other plugins inside the sandbox.
Storing per-repo settings in the database (P4, step 14).

## Acceptance criteria
- [x] D-047 recorded (after approval of question 1).
- [x] Parser tests on recorded pytest output: pass, fail, error, collection error, exit codes 2-5,
      xfail/xpass, skip, timeout, missing summary. (tests/test_testplan.py)
- [x] RED: a crashing, xfail- or skip-marked test does not reach E2 (tests/test_red.py). Written
      alongside the change, not before it.
- [x] Version resolution tests: .python-version, requires-python ranges (incl. `~=`, `!=`, `.*`),
      operator override, unknown version refused, unsatisfiable range refused.
- [x] Config tests: per-repo override, CLI flags win, unknown runner refused, bad args refused.
- [x] Docker tests: testapps/pytest_sqli_app (stdlib only, plain `def test_` functions and a
      conftest fixture) goes RED E2 -> BLUE -> regression PASS -> Tri-Gate VERIFIED_FIXED with the
      query-shape Gate 2 rule, on Python 3.13 (tests/test_pipeline.py).
- [x] Existing unittest suite unchanged and green; no `python:3.11.9` left in src/.
- [x] PROTECTED_GLOBS covers pytest.ini and .python-version, with tests.
- [x] Runbook and the evidence pack's language note say pytest or unittest, Python 3.10-3.14,
      standard-library dependencies until P2.
- [x] `bash scripts/verify.sh` green: 1191 passed, "ALL CHECKS PASSED (recorded for 1ff64ce)".
- [x] PROGRESS.md, gaps doc section 7 (steps 19, 20 marked), architecture doc, ROADMAP updated.

## Plan
1. D-047 (after approval), python_images.toml, Dockerfile, setup-test-images.sh, doctor check.
2. Tests for the parser, version resolution and config, then test_runner.py.
3. Replace the five commands and five images with the plan; pipeline and CLI wiring.
4. RED prompt and xfail/skip guard (test first); protected paths.
5. pytest test app and the Docker end-to-end test; CI image build.
6. Docs, PROGRESS, verify.sh, push.
