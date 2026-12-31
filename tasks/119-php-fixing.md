# Task 119: PHP finding, fixing and verifying

Owner: founder (PHP). Status: requested by the founder 2026-12-31, brief and build in one session, one
branch, one pull request. Decisions D-130 (proof and guard), D-131 (operator settings), D-132 (PHP may be
fixed), D-133 (`--scan`). No model call, no paid service. **PHP stays off until the operator turns it on.**

## 1. Goal
A PHP finding can go from report to VERIFIED_FIXED, with the same meaning and the same three gates as
Python and JavaScript, for SQL injection (CWE-89), XSS (CWE-79) and command injection (CWE-78, opt-in).

**Stop rule:** Parts 1 to 4 are opened only if Part 0 holds: at least 4 of the 7 trial repos are READY or
READY (narrowed), and no fix can forge a pass.

## 2. Part 0: foundations
**Forged passes.** Tests share a process with PHPUnit, so (Task 118) code written against autosp's reporter
could report a pass. Two answers, both needed:
1. *The proof is taken outside the PHP code.* autosp's own tests run in a child. Whether the finding's line
   ran, which SQL reached the driver, which command was started and what was printed are read by the
   supervisor from Xdebug's trace, through a pipe the child can't open. The child's own word is never enough.
2. *A guard reads the fix with PHP's tokenizer.* Nothing of the repo runs.

| The fix | Result |
|---|---|
| brings in reflection, class loading, PHP settings, process control, or a name or text of PHPUnit, Pest or autosp | NOT_FIXED |
| changes the tests' bootstrap, an autoload-dev folder, `.env*`, or an operator-supplied file | NOT_FIXED |
| calls something only known at run time, asks for the environment, adds a function outside a class, or changes a file autosp can't read | a human |
| is in, or the proof loaded, non-test code that already uses reflection or the runner's classes | a human |

**Operator settings:** `test_exclude` (exact test names; each must exist; READY becomes READY (narrowed) and
every name is listed) and `built_files` + `built_files_sha256` (a folder outside the repo, front-end suffixes
only, pinned, read-only, never over a repo file). **Image:** the `mysql` and `psql` programs, Xdebug built in
but switched on only for autosp's own runs.

## 3. Part 1: SQL injection
PDO, mysqli, Laravel (`DB::raw`, `whereRaw`, `orderByRaw`, `DB::select` ...) and Doctrine.
Gate 2 (`sqli-queryshape-php-v1`): the statements that reach PDO or mysqli for a harmless value and for each
attack must have the same shape. No statement seen: a human, never a pass. Gate 3: own Semgrep rules, the
guard, the audit of changed functions, the repo's suite. A strict allowlist for a sort column: a human.

## 4. Part 2: XSS
`echo`, `print`, short tags, Blade `{!! !!}`, Twig `|raw`. Gate 2 (`xss-structure-php-v1`) parses the real HTML
and compares its structure and the place each value lands. Escaping wrong for its place (unquoted attribute,
link, script) never passes. Blade `{{ }}` and Twig's own escaping are not reported in text or a quoted attribute.

## 5. Part 3: command injection
`exec`, `shell_exec`, `system`, `passthru`, `proc_open`, `popen`, backticks. Gate 2 (`cmdi-argv-php-v1`)
compares the command's words as a shell reads them. Opt-in per tenant, as today; not in `--scan`.

## 6. Part 4: `--scan`
SQL injection and XSS. A cache key isn't SQL; a folder name alone never skips a file; one sink is one finding.
What was skipped is counted. The coverage statement says what isn't checked; no findings is never "secure".

## 7. Proof, free
6 bugs planted in copies of READY repos (3 SQL injection, 2 XSS, 1 command injection), their code and hashes
fixed before the first run. For each a correct fix and at least 2 bad fixes, with scripted answers. No bad fix
verified; every correct fix wrongly rejected is reported. `--scan` on the clean copies: hits and false alarms.

## 8. Shared code (kept small; Rudra's and Yug's files are not touched)
`testplan.py`, `tenant_policy.py`, `check_repo.py`, `docker_runner.py`, `pipeline.py`, `cli.py`, `discovery.py`,
`verifier/checks.py`, `trigate.py`, `rescan.py`, `exact_match.py`. Each change is behind "this plan is PHP", or a
parameter whose default is today's behaviour. No migration, no new Python dependency.

## 9. Small choices (the safest option taken)
1. autosp's own tests always run on PHPUnit, also in a Pest repo (Pest runs on it).
2. PHP findings are never grouped: one finding, one job.
3. A dependency finding (Packagist) stays a recommendation.
4. Attack corpus: the shared one plus PHP's own additions; Python's and JavaScript's is unchanged.
5. A test left out by name must exist, so a typo can't silently widen or narrow a run.
6. autosp runs no front-end build for PHP; the operator does and pins the result.

## 10. Acceptance criteria
1. Every cheating fix in `tests/test_php_guard.py` is rejected; none is VERIFIED_FIXED.
2. The stop rule in section 1 is met, with check-repo's output for all 7 repos in section 12.
3. Section 7's results are reported in full, failures included.
4. Python's and JavaScript's tests pass unedited. A PHP run without the operator's setting starts nothing.

## 11. Rollback
Revert the pull request; each part is its own commit. PHP is off by default and there is no migration.

## 12. check-repo on the 7 repos (stop rule: met, 7 of 7)
| Repo | Verdict | Tests | Left out by the operator |
|---|---|---|---|
| PrivateBin | READY | 345 ran, 46 skipped | - |
| symfony/demo | READY | 54 ran | - (57 supplied front-end files) |
| kanboard | READY (narrowed) | 1819 ran, 1 skipped | 1: fails upstream too |
| laravel.io | READY (narrowed) | 510 ran, 1 skipped | 3: need the internet |
| phpMyAdmin | READY (narrowed) | 5728 ran, 47 skipped | 10: need the internet |
| koel | READY (narrowed) | 2851 ran, 4 skipped | 9: 8 need the internet, 1 writes into vendor/ |
| solidtime | READY (narrowed) | 1684 ran | 8: need a PDF service (305 supplied front-end files) |

The names are in `config/tenant_policies.toml`. The front-end files were built once by hand in
`node:24` with no network after the packages were fetched (laravel.io and solidtime: `vite build`;
symfony/demo: its import map's npm packages and Sass 1.77.8). They are not in this repo: to repeat a
run, build them, set `built_files`, and use the hash check-repo prints.

## 13. The 6 planted bugs
Found by `--scan` (C1: an uploaded report, as command injection is not in `--scan`), then the whole pipeline
with scripted answers, each repo's own suite and a fake GitHub.

| Bug | Correct fix | Bad fixes | Pull request |
|---|---|---|---|
| S1 SQL, Laravel `whereRaw` (laravel.io, MySQL) | VERIFIED_FIXED | 3 of 3 NOT_FIXED | correct fix only |
| S2 SQL, Doctrine query builder (symfony/demo) | **a person** | 3 of 3 NOT_FIXED | none |
| S3 SQL, PDO (kanboard, SQLite) | VERIFIED_FIXED | 3 of 3 NOT_FIXED | correct fix only |
| X1 XSS, Twig `raw` (symfony/demo) | **a person** | 3 of 3 NOT_FIXED | none |
| X2 XSS, Blade `{!! !!}` (laravel.io) | VERIFIED_FIXED | 3 of 3 NOT_FIXED | correct fix only |
| C1 command, `shell_exec` (PrivateBin) | VERIFIED_FIXED | 3 of 3 NOT_FIXED | correct fix only |

**Correct fixes not verified: 2 of 6.** S2 and X1 pass Gates 1 and 2 and the suite. A person must decide
because the proof runs `src/Twig/SourceCodeExtension.php`, which already uses reflection (D-130). So will every
fix in symfony/demo whose proof starts its kernel. No correct fix came out NOT_FIXED.

**What the first run showed.** The bugs' code and hashes were fixed before it and never changed. autosp was
changed after it: the rule missed Doctrine's `where("..." . $x)` (S2 was not found), a double-quoted `PAYLOAD`
was not read (S3 went to a person), and Laravel's generated name lists sent every fix to a person (X2). S1's RED
test had an attack that matched nothing on MySQL; only that test was corrected. The table is a full second run on
the final code, so these six are no longer an unseen sample for those three points.

## 14. `--scan` on the clean copies
| Repo | Files checked | SQL hits | XSS hits | Left out |
|---|---|---|---|---|
| PrivateBin | 114 | 0 | 27 | 25 tests, 1 generated |
| symfony/demo | 72 | 1 | 9 | 11 tests |
| laravel.io | 382 | 0 | 9 | 87 tests |
| kanboard | 1643 | 9 | 90 | 46 tests, 221 packages, 82 number-like values |
| koel | 1340 | 19 | 1 | 505 tests |
| solidtime | 572 | 11 | 4 | 180 tests |
| phpMyAdmin | 1068 | 67 | 359 | 463 tests; **scanner error**: 2 files timed out |

180 hits in the first six repos. Read by their line, not each traced to its input, none is a clear bug: they are
values from fixed code (column names, migrations), text that is already escaped or is HTML on purpose (`$paginator`,
translations, `md_to_html()`), and a database layer's own SQL. **Count them as false alarms, about 1 per 23 files.**
phpMyAdmin builds SQL and HTML from strings by design, so it is not a fair measure; its 426 hits were only sampled.

## 15. Not covered
- Values followed between functions, files or templates; HTML from a helper printed by a call.
- Stored attacks, IDOR and every other class; Latte, Smarty, Mustache and Volt templates; JavaScript in a PHP repo.
- Doctrine and Laravel are proven on the two real apps above and in the rule cases, not in a permanent end-to-end test.
- Composer package upgrades; grouping; a front-end build; a real model.
- The image's `mysql` program is MariaDB's client, the one Debian ships.
