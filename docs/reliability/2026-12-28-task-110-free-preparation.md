# Task 110 free preparation: 6 planted JavaScript bugs, scripted answers (2026-12-28)

**No model was called and nothing was spent.** RED's and BLUE's answers were scripted, so this shows
what autosp's checks accept and reject. It says nothing about how often a model finds a fix.
All work was on local copies. Nothing was sent to the repos' owners. autosp's code was `39a7db7`.

## Result
| Bug | Class | Our rules found it | Correct fix | Known-bad fix |
|---|---|---|---|---|
| A1 | SQL injection, a value | yes | VERIFIED_FIXED | PENDING |
| A2 | SQL injection, a sort column | yes | **NOT_FIXED: wrongly rejected** | PENDING |
| B1 | Command injection | yes | VERIFIED_FIXED | NOT_FIXED |
| B2 | XSS, a function returning HTML | yes | **NOT_FIXED: wrongly rejected** | NOT_FIXED |
| C1 | XSS, a controller's response | yes | **NOT_FIXED: wrongly rejected** | NOT_FIXED |
| C2 | SQL injection, a search | yes | VERIFIED_FIXED | NOT_FIXED |

- **Correct fixes: 3 of 6 verified.** The other 3 passed RED's test and the repo's own suite.
- **Known-bad fixes: 4 (2 PENDING) of 6 rejected.** Each was built to pass RED's test, so Gate 1 passed it.
- Labels: A is a refreshed copy (its own lock file is refused), B is narrowed (no browser tests).

## Why three correct fixes were rejected
1. **B2: escaping inside `list.map(...)`.** Gate 2 passed 24 of 24 attacks. Gate 3's re-scan still
   reported the line that prints the joined list. The CWE-79 rule doesn't see that
   `items.map((x) => escapeHtml(x)).join("")` is clean; the same escaping in a `for` loop is accepted.
   This is an everyday JavaScript pattern.
2. **C1: another hit in the same file.** Gate 2 passed 24 of 24 attacks. The same rule also reports a
   safe line nearby. For JavaScript the re-scan compares by rule and file (the function name is only
   worked out for Python), so any other hit from that rule in that file reads as "still reported".
   The safe line is part of the planted feature, but a real file can hold one just as easily.
3. **A2: a sort column.** It can't be a bound value, so the right fix is a list of allowed names. The
   attack then never reaches the database, which Gate 2 sends to a human. The diff audit and the
   re-scan also see SQL still built from a variable. The brief expected this one to be hard.

These are false rejections. No wrong fix was accepted because of them.

## Hidden tests (run without the pipeline)
| Version | Hidden exploit test | Hidden behaviour test |
|---|---|---|
| Planted bug | fails on all 6 | passes on A2, B2, C1; A1, B1 and C2 also break on ordinary quotes or names |
| Correct fix | passes on all 6 | passes on all 6 |
| Known-bad fix | fails on all 6 | passes on A1, A2, B2, C1; B1 and C2 break |

- Six planted copies: check-repo READY on A1, B1 and B2 (narrowed), C1, C2; A2 PENDING.
- **Two hidden-test files were corrected after their first run**, before any pipeline run of that bug:
  B2's exploit test read `<h1>` as `h`, and C2's rows lacked a field the repo's model needs. The six
  bugs, correct fixes and known-bad fixes never changed. Both corrections are their own commits.

## Things to know before a paid run
- **C needs a database for RED.** Its config retries a missing database up to 5,000 times, so a test
  that loads it never exits. Without the setting, C1 closed CLOSED_INCONCLUSIVE at tier E1, although
  check-repo says READY. With Postgres on and both of C's connections pointed at it, it reached E2.
  C1 and C2 above ran that way. The same retries turn C2's known-bad variants into a time-out in
  Gate 2 (INCONCLUSIVE); Gate 3 rejected that fix.
- **`--scan` still has no JavaScript rules** (known since Task 100). The rules were run on their own.
- **Docker stopped once, at this machine's 2-hour limit,** during A1's and A2's known-bad runs.
  Those two part-runs were discarded and started again; no finished run was repeated.

## Real findings: 0 confirmed
The three unplanted repos were READY again: A 50 tests (12 skipped), B 48 (narrowed), C 149.
The wider search used 173 public Semgrep JavaScript rule files.

| Repo | Hits | Sorted |
|---|---|---|
| A | 9 | 6 noise (unused assignments, slow-pattern warnings in example tests); 1 false (a log line); 2 unsupported: a sample JWT secret and no TLS to a localhost database, both in example code |
| B | 1 | False: a pattern in a benchmark file, built from escaped text |
| C | 108 | 45 in browser code and a bundled jQuery plugin: unsupported, not proved either way. 63 in `.ejs` views: 61 print fixed, escaped or configured values, or a back link another service puts in the session; 2 print an email address unescaped, and the email check rejects `<` and `>` |

- `.ejs` hits were sorted by reading the values they print, not by running them.
- **Licence.** The current rules carry the Semgrep Rules License v1.0, whose text is on semgrep.dev,
  which this environment can't reach. So the last public version under a licence that could be read
  was used: commit `0f5a85c` (2024-12-13), LGPL 2.1 with the Commons Clause, which forbids selling
  the rules. They ran once, for this measurement; none are in this repo or in autosp.

## Evidence
The copies, fixes, tests and logs are in a private local repo (first commit `bacd69e`, made before
any run; last content commit `7e67710`). Planted copies, sha256 over names and contents:

| Copy | sha256 |
|---|---|
| A1 | `1e8d80d1de714da305ce8ab9e4645ef7894be08eb3f066a0118f21a1fef4e0e6` |
| A2 | `2a7763366ca207952e00d891cbd7050e8e4c2ea89d1533585dafc0b564316cc7` |
| B1 | `4cbb550372b7ded8375d19843188338baf21f1f30998d4c380cfac086a7b3b2d` |
| B2 | `e94306589165c0f13d70cbd09e51f19e98433fd424d2179fb863bc9bf1b92630` |
| C1 | `493bd1635b733b90fd1e06f91cd853a9a002d6a1a259858d67204678d305982f` |
| C2 | `63d5a363748c6067007797b3d0c8fec72008895be2ceb1d5de67b6414ad1ea50` |

## What this suggests
By the brief's rule, A2, B2 and C1 are limits of autosp as it stands. Paid runs on them would mostly
measure these limits, not the model. Fixing the re-scan for B2 and C1 first would need its own task.
