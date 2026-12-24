# Task 103: regression-test PRs for JavaScript

Owner: founder (JavaScript pack, D-100). Status: PROPOSED 2026-12-24, waiting for the founder's
answers (section 4). Builds on Task 032 (D-043, the retention loop), Task 046 and 049 (grouped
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
