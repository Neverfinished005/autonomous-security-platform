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

Each suite runs in plain Docker (Composer's own install, scripts and plugins on, root, network), then
under autosp's limits. Results are compared test by test.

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
`cli.py`, `doctor.py`, `policy.py`: a PHP branch in each. Python, JavaScript and Java behave as before.

## 6. Acceptance criteria
1. check-repo on the 5 repos: READY or NOT READY, with the exact reason.
2. Failing, skipped-only, crashed, cut-off and zero-test runs are never a pass (tested).
3. A repo's own code can't fake its results: the attempts in the test app are all caught (tested).
4. A changed package, or another commit under the locked id, is refused (tested).
5. PHP can't reach VERIFIED_FIXED (tested).
6. Python's and JavaScript's tests pass unedited.

## 7. Rollback
Revert the pull request. PHP is off by default and there is no migration.
