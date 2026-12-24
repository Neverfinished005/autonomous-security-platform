# Task 103: regression-test PRs for JavaScript

Owner: founder (JavaScript pack, D-100). Status: APPROVED 2026-12-24 with the founder's answers
(section 4a); decision D-109. Builds on Task 032 (D-043, the retention loop), Task 046 and 049 (grouped
retention), Tasks 100 and 101 (RED, Gate 2 and Gate 3 for JavaScript). No model call (retention
never uses one), no paid service. One push.

## 1. Goal
After a human merges an autosp fix in a JavaScript repo, and only if the tenant's policy is
`follow_up_pr`, offer RED's verified reproduction test back as a lasting regression test, as
Python's retention does: load it by its content hash, re-run it on GitHub's merge commit in the
sandbox, and open a second small PR that adds only that test, behind the same human merge gate.

## 2. What exists and what's missing
- Exists: `retention.py` (hash-checked RED test, merge-commit tarball, safe extraction, re-run on
  the merged tree, the follow-up PR and its audit entries), `prepared()` for npm dependencies
  (Task 100), RED's JavaScript tests (CommonJS `node:test` files, run with `node --test` whatever
  the repo's runner, D-101/D-103).
- Missing:
  1. `retention.prepare_group` refuses every language but Python ("not offered for javascript
     yet", retention.py:348).
  2. The file it writes is Python's: `tests/autosp/test_<id>.py` plus `__init__.py`, a `#` header.
  3. `rerun_on_tree` runs `plan.command(TEST_DIR)`, the repo runner's command; RED's JavaScript
     test only runs under `node --test`.
  4. RED's SQL-injection tests for Node need the test database service (D-104, D-105); the re-run
     starts none.

## 3. Design (proposed)
- **File:** `autosp-tests/<finding id>.test.cjs` (CommonJS, so it loads in `"type": "module"`
  repos too) with a `//` header (finding, job, patch sha256, fix PR, the payload, "Gate 2's
  variants are not part of this test"). Kept outside the usual jest/vitest/mocha patterns
  (`test/`, `__tests__/`, `*.test.js` under `src/`), so the repo's own runner doesn't pick up a
  `node:test` file it can't run. See Q1.
- **Re-run:** `node --test autosp-tests/` on the merged tree in the repo's Node image, with the
  merged lock's packages from `prepared()`, network none. Must pass, as today.
- **PR body:** says the file runs with `node --test autosp-tests/` and that autosp can't add that
  to package.json's scripts (package.json is a protected path for code fixes); a human adds it to
  CI if they want it there.
- **Services:** tests that need a database service (the SQL rule's pg/mysql2 tests) are offered
  only if the re-run can start the same service as RED's run did (Q3).
- **Shared code (small; Rudra affected, Yug not):** `retention.py` gains a per-language test file
  and re-run command from the language pack, so TypeScript can plug in its own later.
- **Out of scope:** converting RED's test to jest/vitest/mocha syntax; dependency upgrades (no RED
  test, as for Python); re-running retained tests on later assessments (gaps L18).

## 4. Questions for the founder
1. **Where the test lives and what runs it:** a `node:test` file in `autosp-tests/`, run by
   `node --test`, outside the repo runner's patterns (proposed). Or put it where the repo's runner
   finds it, which works for the `node` runner only; jest, vitest and mocha would load a file they
   can't run and break the customer's suite.
2. **Repos whose runner isn't `node`:** offer the PR anyway with the "run it with node --test"
   note (proposed), or offer it only to repos whose test runner is `node`?
3. **SQL-injection tests that need Postgres or MySQL:** start the same service for the re-run
   (proposed; the code exists for Gate 2), or leave those findings out and name them, as Task 049
   does for a missing RED test?
4. **Grouped fixes (Task 046):** one `.test.cjs` per member in one PR (proposed, as Python's), or
   one file for the group?

## 4a. The founder's answers (2026-12-24)
1. **Location:** `autosp-tests/<id>.test.cjs`, run with `node --test`, as proposed.
2. **Repos with another runner:** still offer the PR, with the exact `node --test` command and a
   note that their usual test command won't run it.
3. **Tests that need a database:** start Postgres or MySQL with the existing service code if the
   operator has set that service for the repo. Otherwise leave the finding out and name it.
4. **Groups:** one file per finding, all in one PR.
Pushed together with the fix for Task 102's failed audit test (scan files checked by hash).

## 5. Commits (one push at the end)
1. This brief.
2. Shared: per-language retention file and command (`LanguagePack`), Python's unchanged.
3. JavaScript retention: the file, its header, the `node --test` re-run with `prepared()`,
   services per Q3, the PR body.
4. Tests: node_sqli_app, node_cmdi_app, node_xss_app through a merged-fix webhook with a fake
   GitHub; an ES-module repo; a jest repo (Q2); a group (Q4). Docs (D-109), PROGRESS.md.

## 6. Tests
- The re-run on a merged tree passes for each of the three JavaScript classes; a RED test whose
  hash doesn't match, or that fails on the merged tree, opens no PR and says why (as Python's).
- The PR adds only `autosp-tests/` files; Python's retention tests unchanged.
- An ES-module repo (`"type": "module"`) loads the `.cjs` file.
- No network in the re-run; no install script runs (D-102).

## 7. Cost and risk
One sandbox test run per merged fix (seconds), plus a service container for SQL tests if Q3 says
so. No model call. The risk is the customer's CI: a file their runner can't load would break it,
which is why Q1 proposes a folder their runner doesn't scan.

## As built (2026-12-24)
Built as approved except the file name. Code: `node/retain.py` (the path, the header, which
database a test needs), `retention.py` (founder's, shared: language branch, re-run command, PR
body). Python's retention is unchanged; TypeScript is still refused by name ("not offered for
typescript yet"), so Rudra's pack is unaffected.

Differences from the brief:
- **The file is `autosp-tests/<finding>.cjs`, not `<finding>.test.cjs`.** Run as a customer runs
  them (no paths), jest 30.5 and vitest 5.1 both load any `*.test.cjs`, including in
  `autosp-tests/`, and fail the suite on it ("Your test suite must contain at least one test.",
  "No test suite found in file"). The brief's claim that the folder is outside their patterns
  was wrong. No default pattern of jest, vitest, mocha or a bare `node --test` matches `.cjs`
  without `.test.`; `node --test "autosp-tests/*.cjs"` runs it. tests/test_node_npm.py checks all
  four runners. Reverting is one constant (`retain.regression_path`, `retain.GLOB`).
- **No `LanguagePack` change.** retention.py branches on the plan's language instead, so the
  shared interface (Rudra's TypeScript pack builds on it) is untouched.
- **Which tests need a database** is read from code, not from the run: the test and the repo
  files it loads by relative `require()`/`import` (followed, at most 400 files, never into
  node_modules or outside the repo) loading `pg` (Postgres) or `mysql2` (MySQL). A driver loaded
  only inside another package (knex, sequelize) isn't seen: that test fails its re-run without
  the service and no PR opens (fails closed).
- A left-out member's reason travels as `"<finding>: <reason>"` in the existing `left_out` list,
  so the audit entry and the PR body name it without a new field (Task 049's entries are bare ids).
- The header strips line breaks (including U+2028/U+2029) from the values it shows, so nothing in
  a fix PR URL can end the `//` comment.

Tests: tests/test_node_retention.py (12): the three classes through the merged-fix webhook with a
fake GitHub, an ES-module repo, a test failing on the merged code, Postgres with the service set,
the same test without it (left out and named, no sandbox run), a jest repo (re-run is
`node --test`), a group (two files and one named member in one PR), the header, the database
check, the PR body. tests/test_node_npm.py: no runner picks the file up. tests/test_retention.py:
other languages still refused.

Not covered: MySQL with its service (the same code path as Postgres, not run here); a repo whose
CI already runs `node --test` with a broader glob that includes `autosp-tests/*.cjs` (it would
run the test, as intended); yarn and pnpm repos (Task 104); TypeScript (Rudra).
