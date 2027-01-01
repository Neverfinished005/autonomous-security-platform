# Task 120: PHP ready for a pilot

Owner: founder (PHP). Status: requested by the founder 2026-12-31, brief and build in one session, one branch,
one pull request. Decisions D-134 (two groups in a scan), D-135 (followed values), D-136 (Composer upgrades),
D-137 (regression tests and grouping). No model call, no paid service. **PHP stays off until the operator turns
it on.** Founder's decisions on Task 119: the strict reflection rule stays (such fixes go to a person).

## 1. Goal
A PHP scan a customer can be shown, bugs that cross functions, files and templates, Composer upgrades, and what
follows a fix (regression tests, one pull request per bug), proven on bugs and repos not used before.

## 2. Part 1: a scan I can show a customer (D-134)
| Group | Meaning | Default |
|---|---|---|
| **Likely bugs** | the value is shown to come from user input, with its path | go on to fixing |
| **Worth checking** | printed or used unescaped, source unknown | listed in full, never fixed on their own |

- The second group is printed, stored in the audited discovery record and written to `--out`. It is never dropped.
- A page value is left out only when the page's own code shows it is a number; a name proves nothing.
- Escaping that is wrong for its place is also found in joined strings (`'<a href=' . htmlspecialchars($x) . '>'`).
- Semgrep reads the files in parts, so one slow file can't stop the rest. A file still not read is an error.
- Every likely bug on the 7 clean repos is read and called real or false. Target: at most 1 false per 100 files.

## 3. Part 2: values followed between functions, files and templates (D-135)
`docker/php-test/autosp/flow.php` reads the repo's files with nikic/php-parser (BSD-3-Clause, pinned by version and
sha256) in the locked-down sandbox and interprets them on abstract values. Nothing of the repo is run or loaded.
- **Sources:** `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, request data in `$_SERVER`, `php://input`, the request
  objects of Laravel, Symfony and PSR-7, and a request class of the repo's own that reads one of these.
- **Followed:** arguments, returns, properties set in a constructor, class and docblock types, closures, arrays,
  and a controller's values into Blade, Twig and PHP pages, with includes and loops.
- **Sinks:** those of the Task 119 rules. The whole path is shown.
- A link that can't be followed is counted by reason. A limit reached, or a file not parsed, is an error.
- Gate 3 runs it on the original and the fixed files. It only ever adds a reason against a fix.

## 4. Part 3: vulnerable Composer packages (D-136)
osv-scanner reads `composer.lock`. The smallest version that clears every advisory, chosen by the existing rules,
is resolved by the pinned Composer from `composer.json` and `composer.lock` alone, with no scripts, no plugins and
nothing installed. The new lock is untrusted: same package homes, same settings, only the package and what it now
needs may change, every package by commit. Then the repo's suite runs on it. Same verdict rules as npm (D-012a,
D-108): a test must use the package, else a person. What can't be done safely is refused by name.

## 5. Part 4: after the fix (D-137)
- A regression-test pull request with RED's verified test, as a PHPUnit class or a Pest file, whichever the repo
  uses, in the folder its own suite runs. It is re-run on the merged code first, as for the other languages.
- PHP findings group like JavaScript's (Task 114): same class, same file, same function. Each must still prove its
  own line. Off by default, the tenant's existing setting.
- Permanent end-to-end tests on a small Laravel app and a small Symfony app with Doctrine.

## 6. Part 5: final proof, free
- 6 new bugs in repos or files not used before: 2 or more followed ones, SQL injection, XSS and command injection.
  Code and hashes fixed before the first run. For each a correct fix and 2 bad fixes. **The first run is reported
  as it is**, also if something is fixed afterwards.
- The 6 bugs of Task 119 again: no verdict may get worse, no bad fix may be verified.
- At least 2 real Composer upgrades. check-repo on 3 new public repos, with the exact reasons.
- The PHP section of the onboarding runbook, and what PHP does and doesn't support.

## 7. Shared code (kept small; Rudra's and Yug's files are not touched)
`discovery.py`, `pipeline.py`, `cli.py`, `report.py`, `grouping.py`, `remediate_deps.py`, `retention.py`,
`verifier/{trigate,dependency}.py`, `ingest/sca.py`. Each change is behind "this plan is PHP" or a default that is
today's behaviour. No migration. No new Python dependency; one approved PHP one, inside the image.

## 8. Small choices (the safest option taken)
1. Following values has no switch of its own for PHP: PHP itself is the switch, and the first group needs it.
2. "Likely" needs a followed path from a named source. A function parameter alone is "worth checking".
3. A value checked by the code before use (`in_array`, `ctype_digit`, an anchored `preg_match`), or passed through a
   quoting function, isn't "likely"; it is counted, and the plain rules still list it as "worth checking".
4. The operator can send the second group to fixing too (`--fix-worth-checking`).
5. If the follower fails, the scan is an error and everything found is "worth checking".
6. In Gate 3 a failure of the follower sends a finding it reported itself to a person. For a finding of the plain
   rules, which Gate 3 re-checks as before, the failure is only noted.
7. A major version jump follows the tenant's existing setting.

## 9. Acceptance criteria
1. Section 6's results in full, failures included. No bad fix is VERIFIED_FIXED.
2. The false-alarm number per 100 files is reported, met or not.
3. A value the follower can't follow, a file it can't read or a limit is counted or an error, tested.
4. Python's and JavaScript's tests pass unedited. A PHP run without the operator's setting starts nothing.

## 10. Rollback
Revert the pull request; each part is its own commit. No migration.

## 11. Results

### Part 1: the scan's two groups (clean trial repos, 5,191 files)
| Repo | Files | Before: SQL / XSS | Likely bugs | False | Worth checking: SQL / XSS |
|---|---|---|---|---|---|
| PrivateBin | 114 | 0 / 27 | 0 | 0 | 0 / 27 |
| Symfony demo | 72 | 1 / 9 | 0 | 0 | 1 / 16 |
| laravel.io | 382 | 0 / 9 | 0 | 0 | 0 / 50 |
| kanboard | 1,643 | 9 / 90 | 0 | 0 | 10 / 172 |
| koel | 1,340 | 19 / 1 | 0 | 0 | 19 / 1 |
| solidtime | 572 | 11 / 4 | 0 | 0 | 11 / 4 |
| phpMyAdmin | 1,068 | 67 / 359, with an error | 42 | 5 | 266 / 381 |

- **False alarms among likely bugs: 5 in 5,191 files, 0.1 per 100.** phpMyAdmin alone: 0.47 per 100. The target was 1.
- Every likely bug was read. 37 are real in the code: a request value reaches SQL or a page unquoted. Many are by
  design, because phpMyAdmin lets a logged-in user run any SQL. None is claimed to be exploitable.
- The 5 false ones: 4 privilege pages, where the branch that reads the request can't run for that page, and 1 file
  download printed with another content type.
- "Worth checking" is longer than before in some repos: page values are no longer skipped by name, and escaping that
  is wrong for its place is now listed.
- phpMyAdmin no longer times out: Semgrep 2.6 minutes, following 5 minutes. One file is still an error, a Twig file its
  own tests break on purpose, so its scan ends as an error, as it should.
- Of Task 119's planted bugs, none has a request value the reading can follow (see D-134). They are "worth checking".

### Part 2: values followed
- testapps/php_flow: 28 of 28 planted lines are likely, 8 of 8 tested or quoted ones only worth checking.
- phpMyAdmin: 714 links could not be followed, 487 of them past a size limit. kanboard 338, solidtime 157, koel 77.

### Part 3: Composer upgrades
- Planned on symfony/demo v2.7.0 (26 vulnerable packages in its lock): 21 get a checked plan, 4 go to a person
  (http-kernel, monolog-bridge, security-http, validator) and 1 is refused by name (ux-live-component: the upgrade
  changes a package it does not need to).
- Packagist's own advisory list can be newer than the OSV copy autosp scans with. A version it calls vulnerable is
  passed over for the next lowest one, and the report says so.

### Part 4: after the fix
- Grouping: two lines of one PHP bug, one pull request; off by default, two. A fix for one line leaves the other open,
  and a safe line whose test fails because of another line goes to a person.
- Regression tests: a class in a PHPUnit repo; Pest's form in a Pest repo, shown to fail on the code before the merge.
  Files land in a folder the repo's own test command already runs.
- testapps/php_laravel_app and testapps/php_symfony_app: `--scan` follows the request into SQL and the page in both.
  4 correct fixes VERIFIED_FIXED with a pull request each, 4 bad fixes never.
- Found on the way and fixed: `getString()` on a Symfony request was not read as input, and with newer Twig releases
  autosp could not tell that a template's line had run, so no Twig finding there could be proven.
- A second bug in the same request can make a correct fix fail Gate 2 (its inputs trip the other bug). Safe, but that
  fix waits until the other bug is fixed.

### Part 5: final proof
**Six new planted bugs**, in repos or files Task 119 did not use. The planted copies were hashed before the first run
(SHA-256 of the list: `fcc21c69...`). All fixes were written by hand; no model ran.

| Bug | Where | First run: correct fix | First run: 2 bad fixes | Now: correct fix |
|---|---|---|---|---|
| N1 SQL, `whereRaw` | koel, TagRepository | a person (the repo uses reflection) | cut off by the 20-minute limit | a person |
| N2 SQL, `whereRaw` from a request | solidtime, ProjectController | a person (see 1) | cut off by the 20-minute limit | VERIFIED_FIXED |
| N3 SQL, Doctrine DQL | symfony/demo, PostRepository | no proof (see 2) | no proof (see 2) | NOT_FIXED, wrongly (see 3) |
| N4 XSS, plain PHP page | kanboard, tag/index | VERIFIED_FIXED | NOT_FIXED, NOT_FIXED | the same |
| N5 XSS, plain PHP page | PrivateBin, shortenerproxy | VERIFIED_FIXED | NOT_FIXED, NOT_FIXED | the same |
| N6 command injection | PrivateBin, AbstractPersistence | VERIFIED_FIXED | NOT_FIXED, NOT_FIXED | the same |

First run: 3 of 6 correct fixes VERIFIED_FIXED, 2 to a person, 1 without proof. **No bad fix was verified, then or
later.** Repeated with more time (N1, N2)
and with a valid attack (N3), all 12 bad fixes are NOT_FIXED. In the two large repos one bad fix takes up to 28 minutes to
judge, because every one of 32 attacks starts the whole app.

1. The fix used Laravel's `where('name', 'ilike', $value)`, and autosp counted it as a link it couldn't follow. **Fixed
   in this task:** on Laravel's query builder a bound value no longer counts, if the column and the operator are the
   code's own words. Input used as the column, the operator or a whole list still counts (tested).
2. The attack written for this bug was not valid DQL, so Doctrine refused it and nothing was proven. That was a mistake
   in the test, not in autosp. The attack was corrected; the planted copy and the fixes were not changed.
3. **A correct fix that is rejected.** It is the repo's own original code: it builds the parameter's name from an array
   key (`'... LIKE :t_'.$key`), which the scanner still reports, and it makes one condition for each word searched, so
   an attack with spaces changes the query's shape in Gate 2. Safe, but wrong for the customer. Not fixed here.

**Task 119's 6 bugs again:** all 24 verdicts are the same as in Task 119. S1, S3, X2 and C1 VERIFIED_FIXED, S2 and X1 to
a person, 18 of 18 bad fixes NOT_FIXED.

**Real Composer upgrades,** from osv-scanner's finding to a pull request on a fake GitHub:

| Repo | Package | Result |
|---|---|---|
| koel v7.4.0 | guzzlehttp/guzzle 7.8.1 to 7.19.1, with promises and psr7 | VERIFIED_FIXED |
| symfony/demo v2.7.0 | symfony/http-foundation 7.2.3 to 7.4.27 | VERIFIED_FIXED |
| symfony/demo v2.7.0 | league/commonmark, symfony/routing, symfony/html-sanitizer | a person: no test uses the package |

- Both repos ran narrowed: 3 of koel's 419 tests and 15 of the demo's 51 need the front-end build and were left out by
  name. The pull request lists them.
- Planned on koel's lock (23 vulnerable packages): 15 get a checked plan, 3 go to a person (php-jwt, carbon,
  mail-mime-parser), 5 are refused by name (aws-sdk-php, http-foundation and http-kernel, because Composer also
  changed a package the upgrade doesn't need; laravel/framework and saloon, because the safe version is a new major).
- PrivateBin 1.7.6 and 2.0.0 also have an old lock, but their suites don't start: they use classes of a Google package
  that isn't in the lock.

**check-repo on 3 new public repos:** none is READY.

| Repo | Result | Exact reason |
|---|---|---|
| BookStack v25.02 (Laravel, MySQL) | NOT READY | two packages come from codeberg.org, not github.com: ssddanbrown/htmldiff and ssddanbrown/asserthtml |
| LinkAce v2.1.0 (Laravel, SQLite) | NOT READY | its packages need PHP's `ftp` extension, which autosp's image doesn't have |
| Firefly III v6.2.0 (Laravel, SQLite) | NOT READY | its own suite fails: 1 failure in 351 tests, then it stops. In plain Docker the result is the same |

With the 7 trial repos, 7 of 10 are READY or READY (narrowed).
