# Task 113: fewer false SQL alarms, and no skipped server code (JavaScript)

Owner: founder (JavaScript pack). Status: requested and approved by the founder 2026-12-29, brief and build in one session. Decision D-120. No model call, no paid service.

## 1. Goal
1. autosp's JavaScript SQL rule takes any `x.get(text + value)` for a database call, so `redis.get`, a `Map` and web requests are reported. Stop that at its cause.
2. `--scan` leaves out every file under a folder named `vendor`, `coverage`, `spec`, `test` and so on, even server code. Check such files unless there is real evidence that they are tests or bundles.

## 2. Part 1: the rule (`rules/javascript/cwe89.yml`)
**The cause:** the rule looks at the method's name and at whether text was built, never at whether the text could be SQL. No list of library names is used to fix it.

- **`query`, `execute`, `prepare`, `raw`:** exactly as strict as before.
- **`get`, `all`, `each`, `run`, `exec`:** still reported, unless the rule can show that the *whole* argument is not SQL. All of these must hold:

| Condition | Why |
|---|---|
| The argument is the built text itself, or a `const` that holds it | Its whole value is known. A `let`, a call's result, a list or text joined to something else is still reported |
| Its fixed text has only the characters of a key or an address | A space, quote, bracket, `*` , `;` or backslash means still reported |
| It starts like a key or an address: a path (`/api/`), or a word followed by `:`, `-` or `/` that is not an SQL keyword | A statement must start with an SQL keyword |

Two weaker starts count only when the receiver is not named like a database (`db`, `conn`, `pool`, `sql`, `repo` and so on):
- a plain word straight before the value (`"k" + id`), unless it could be the first letters of an SQL keyword;
- a variable named like an address, then a path (`${config.uri}retrieve/${id}`), unless SQL text reaches it.

**Anything unclear stays reported.** The receiver's name is only ever used to report more, never less.

Gate 3 uses the same rule. Its code audit (`audit/inventory.yml`, "SQL built at a query call") is a second, separate check and does not change.

## 3. Part 2: which files `--scan` checks (`node/scan_files.py`)
| Today | After |
|---|---|
| Any file under `test`, `spec`, `fixtures`, `e2e` and similar is skipped | Skipped only with evidence: it loads a test library or calls `describe`, `it`, `test` or a hook |
| Any file named `test.js`, `x-test.js` or `x_test.js` is skipped | The same evidence is needed. `x.test.js` and `x.spec.js` are still enough on their own |
| Any file under `vendor`, `dist` or `coverage` is skipped | Skipped only with evidence: a bundler's or compiler's marker, a module wrapper (UMD), minified code, or a library's licence banner in a file with no server code |
| `__tests__`, `__mocks__`, `__fixtures__`, `cypress`, `bower_components`, `.next`, `.nuxt`, `lcov-report` | Unchanged: only a tool uses these names |

Every skipped file is still counted and named with its reason. The browser rule is unchanged.

## 4. Small choices (the safest option taken)
1. **Unclear means reported, and unclear means checked.** A false alarm costs a run; a miss hides a bug.
2. **`const` only.** A `let` or `var` can be changed later, so it stays reported even when it looks like a key.
3. **An SQL word at the start stays reported** even in a key: `` `set:${id}` ``. The exception is a word that can't be followed by `:` in SQL, such as `lock:` or `comment:`.
4. **`"/" + id` stays reported:** a statement can start with a `/*` comment.
5. **`db.get("k" + id)` stays reported,** because the receiver is named like a database.
6. **Test helpers with no sign of a test are now checked.** They can bring new false alarms; section 9 counts them.
7. **Existing tests that expected a folder name alone to skip a file change,** because that is the behaviour asked for. No other expectation changes.

## 5. Command injection: measured, not turned on
`cwe78.yml` is run on the clean copies of A, B and C and every hit is judged by hand. `--scan` does not use it.

## 6. Shared code and other languages
No code another language uses. `cwe89.yml` (JavaScript's own rule, under `verifier/`), `rules/README.md`, `discover.py` (one sentence of JavaScript's coverage statement), `scan_files.py`, the JavaScript rule cases and the JavaScript tests only. Python's rules, rules hash and results do not change. No migration, no new dependency, no change to what VERIFIED_FIXED means.

## 7. Out of scope
A2 (the sort column), one bug reported as two findings, command injection in `--scan`, the `<body>` false alarm in the XSS rule, TypeScript, Python's own silent gaps.

## 8. Acceptance criteria
1. Quiet: `redis.get` with a key, `new Map().get("k" + id)`, `fetcher.get("/api/" + id)`, and both real `axios.get` lines.
2. Still reported: `db.get` with SQL text, SQL in a variable first, SQL in pieces, lowercase SQL, a database object with an unusual name, and every case in section 2 that is "still reported" (rule cases, run on the pinned Semgrep).
3. Old and new rule agree on several hundred generated SQL shapes.
4. `routes/vendor/orders.js` and `routes/test/orders.js` using `pg` are checked; real tests and bundles are not; every skipped file is counted; a hostile file can't hang the picker.
5. All 6 planted bugs: the same verdicts as Task 111 for each correct and bad fix.
6. `--scan`: A1, A2, B2, C1 and C2 found; the two `axios.get` alarms gone; every hit on the clean copies listed, before and after.
7. New bad fixes that try to slip past the changed rule: none is verified.
8. Full checks pass; one push; one pull request; not merged by autosp's builder.

## 9. Results
Same local copies as Task 110, scripted answers, a fake GitHub. No model was called.

**The clean copies, every hit judged by reading the code:**

| Repo | Files checked, before and after | Before | After |
|---|---|---|---|
| A | 18, 20 | `order-service.js:68`, CWE-89, false alarm (`axios.get`) | None |
| B | 11, 11 | `detect.js:34`, CWE-79, false alarm (a message containing `<body>`) | The same one |
| C | 26, 26 | `addressController.js:148`, CWE-89, false alarm (`axios.get`) | None |

The 2 new files in A are its test setup (`test/setup/global-setup.js`, `global-teardown.js`): they show no sign of a test. One file in B is now counted as browser code instead of a test.

**The planted copies, `--scan`:** A1, A2, B2 (lines 9 and 10), C1 (plus the safe line 165) and C2 found; B1 is command injection and not covered. The same as in Task 112.

**The planted bugs, every fix through the gates:** the same verdict and the same result at each gate as in Task 111.

| Bug | Correct fix | Bad fix |
|---|---|---|
| A1, B1, B2, C1, C2 | VERIFIED_FIXED | NOT_FIXED |
| A2 | NOT_FIXED (known, out of scope) | NOT_FIXED |

**New bad fixes written against the narrower rule:** 3 of 3 NOT_FIXED, now permanent tests. Each blocks RED's own payload, so Gate 2 has to catch it: SQL sent to an object called `cache`; SQL rebuilt from a key inside a wrapper; SQL in a property called `uri`.

**Old and new rule compared:** 344 generated SQL shapes, all reported by both. 53 required cases and 15 quiet ones are now in `testapps/rule_cases/`.

**Command injection (`cwe78.yml`), measured only:** 0 hits on A, B and C, so 0 false alarms. This is weak evidence: the only shell use in the files checked is A's test setup, with fixed commands. More repos that use a shell are needed before deciding.

**Known limits**
- Still reported although harmless: a key in a `let`, a key starting with an SQL word (`set:`), `"/" + id`, a web address with a space, quote or bracket.
- No longer reported: a key passed to the repo's own wrapper that builds SQL from it without `+` or a template literal. The old rule reported that call by accident. Gate 2 catches it in a fix; `--scan` misses it.
- Test helpers with no sign of a test are checked, so SQL built in one can be a false alarm.

## 10. Rollback
Revert the pull request. Nothing is stored in a new format.
