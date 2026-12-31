# Task 118: the PHP pack, first stage (trial, then the base)

Owner: founder (PHP). Status: requested by the founder 2026-12-31, brief and build in one session.
Decision D-129. No model call, no paid service. **No fixing in this stage.**

## 1. Goal
1. **Trial:** find out, on 5 public PHP repos, whether autosp's sandbox can run real PHP suites.
2. **Base, only if the trial passes:** autosp can check a PHP repo (`check-repo`) and nothing more.
   PHP can't produce VERIFIED_FIXED.

## 2. The trial (throwaway code, outside the repo)
Repos, chosen before any of them was run, each with an open-source licence, a composer.lock and tests:

| Repo | Kind | Runner | Database |
|---|---|---|---|
| laravelio/laravel.io (MIT) | Laravel | Pest 5 on PHPUnit 13 | MySQL |
| solidtime-io/solidtime (AGPL-3.0) | Laravel | PHPUnit 12 | Postgres |
| symfony/demo (MIT) | Symfony | PHPUnit 13 | SQLite |
| kanboard/kanboard (MIT) | plain PHP | PHPUnit 12 | SQLite |
| PrivateBin/PrivateBin (zlib) | plain PHP | PHPUnit 9.6 | none |

Each suite runs in plain Docker (Composer's own install, scripts and plugins on, network; the suite
as a normal user, since root ignores file permissions), then under autosp's limits. Results are compared test by test.

Questions: (1) PHPUnit and Pest results read safely; (2) Composer packages without running package
code, and a lock with no hash; (3) SQL seen at PDO and mysqli, and the finding's line shown to run;
(4) MySQL, Postgres, SQLite and Redis with our services; (5) Semgrep on PHP SQL injection and XSS.

**Rule:** Part 2 only if at least 3 of 5 repos give the same results in both, and (1) and (2) have a
safe answer. Otherwise: findings only, and say whether Go looks better.

## 3. The base
- `config/php_images.toml`, `docker/php-test/`: one image per PHP line, official PHP and Composer
  images pinned by digest.
- `src/autosp/php/`: version choice, runners, Composer packages, check-repo's causes.
- `src/autosp/lang/php.py`: the language pack. No verifier checks for PHP, so a run is refused before
  any model call.
- `testapps/php_*`: a small app with a real suite.
- **Off until the operator turns it on:** only `language = "php"` in tenant_policies.toml or
  `--language php`, never detected from a repo's files.

## 4. Safety rules
1. **No package code runs at install.** No script, no plugin. autosp writes the composer.json and
   composer.lock that Composer reads, from checked fields only.
2. **No package without a content check.** GitHub packages have no hash in composer.lock, but the lock
   names a commit id, which is a hash of the content. autosp fetches by commit id and lets git check
   it. A package with no commit id, or not on github.com, is refused by name.
3. **Results come from autosp's own channel**, never from what the suite prints. Missing, repeated,
   unsigned or disagreeing results are an error. A run with no passed test is not a pass.
4. Tests have no network.

## 5. Shared code (kept small; Rudra's and Yug's files are not touched)
`testplan.py`, `deps.py`, `check_repo.py`, `docker_runner.py`, `tenant_policy.py`, `lang/__init__.py`,
`cli.py`, `doctor.py`, `policy.py`, `pipeline.py`, `triage.py`: a PHP branch in each. Python, JavaScript and Java behave as before.

## 6. Acceptance criteria
1. check-repo on the 5 repos: READY or NOT READY, with the exact reason.
2. Failing, skipped-only, crashed, cut-off and zero-test runs are never a pass (tested).
3. A repo's own code can't fake its results: the attempts in the test app are all caught (tested).
4. A changed package, or another commit under the locked id, is refused (tested).
5. PHP can't reach VERIFIED_FIXED (tested).
6. Python's and JavaScript's tests pass unedited.

## 7. Rollback
Revert the pull request. PHP is off by default and there is no migration.

## 8. Trial results (2026-12-31)
An earlier session had picked laravel.io, koel, symfony/demo, PrivateBin and phpMyAdmin. Its two other
repos were run as well, so there are seven. Compared test by test, as passed, failed, error or skipped.

| Repo | Tests | Plain Docker | Sandbox | Different |
|---|---|---|---|---|
| PrivateBin | 345 | 299 passed, 46 skipped | the same | 0 |
| kanboard | 1817 | 1816 passed, 1 skipped (one test that fails upstream left out) | the same | 0 |
| solidtime | 1692 | 1684 passed, 8 failed (PDF export: needs a Gotenberg server) | the same | 0 |
| symfony/demo | 54 | 38 passed, 16 bad (front-end files not downloaded) | the same | 0 |
| phpMyAdmin | 5738 | 5681 passed, 47 skipped, 10 failed (internet) | the same | 0 |
| laravel.io | 513 | 510 passed, 2 failed, 1 skipped | 509 passed, 3 failed, 1 skipped | 1 (internet) |
| koel | 2860 | 2853 passed, 3 failed, 4 skipped | see below | 6 |

- koel: 5 podcast tests need the internet (they fail in plain Docker too with the network off); 1 test
  writes into `vendor`, which is read-only in autosp. It needs its `.env` made first (test_setup).
- solidtime and laravel.io were given a front-end build and the `psql` / `mysql` program for the trial
  only. autosp has neither, so check-repo says NOT READY for both.
- **The rule is met:** 4 of the 5 repos in section 2, and 3 of 5 in the earlier session's list.
- *Limit of this result:* the trial ran where most of the internet is blocked. With full internet,
  symfony/demo and phpMyAdmin would do better in plain Docker than in the sandbox, which has none. The
  first list would still meet the rule (PrivateBin, kanboard, solidtime: 3 of 5); the second would not.
  Every difference seen is a test that needs the internet or writes into `vendor`.

**Answers.** (1) Yes: PHPUnit 9.6 to 13 and Pest 5; 14 cheating suites on two PHPUnit versions, none read as a pass.
(2) Yes: 682 packages fetched by commit and installed with no script or plugin; no lock had a hash.
(3) Yes: pcov shows the lines that ran, OpenTelemetry hooks or an Xdebug trace the SQL at PDO and
mysqli. Not shipped: they belong to the fixing stage. (4) Yes: MySQL, Postgres, SQLite and Redis at
localhost. (5) Yes for the start: Semgrep 1.179.0 found every planted SQL injection and XSS, with 2 false
alarms on allowlisted values. It doesn't understand Blade or Twig templates.

## 9. check-repo, as shipped
| Repo | Verdict | Reason |
|---|---|---|
| PrivateBin | READY | 299 passed, 46 skipped, the same twice |
| kanboard | NOT READY | stops at its first failure: its own `testSanitizePath` fails |
| symfony/demo | NOT READY | needs front-end files that `importmap:install` downloads |
| phpMyAdmin | NOT READY | 10 `HttpRequestTest` and version tests need www.phpmyadmin.net |
| laravel.io | NOT READY | runs the program `mysql` to load its schema dump |
| solidtime | NOT READY | runs the program `psql` to load its schema dump |
| koel | NOT READY | 9 tests: 1 writes into `vendor` (the reason shown), 8 need the internet |

## 10. Not covered
PHPUnit older than 9.6; `--parallel`; packages that aren't on github.com, are private or are a path; a
moved `vendor` folder and `composer/installers` paths; files a Composer plugin writes (Symfony's
`autoload_runtime.php`); database client programs; front-end builds; tests that need the internet;
Blade and Twig; `--scan`; MongoDB. A test that PHPUnit runs in a separate process reports through a
channel its own code shares.

**Before PHP may be fixed:** the reporter shares a process with the suite. Code written against its
internals could report a pass. The fixing stage must rule this out for a changed file, for example
by refusing a fix that uses reflection or PHPUnit's and autosp's classes.
