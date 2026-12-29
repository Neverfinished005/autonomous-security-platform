# PROGRESS

Resume from: AGENTS.md, then this file.

## Done
- 2026-12-30, scanner on published bugs (D-208, D-209), not pushed, no model: 5 of 5 on four apps after
  changing the rules for them, **0 of 10 on an unseen set**. docs/reliability/2026-12-30-published-bugs-scan.md.
- 2026-12-29, Task 205 (D-205 to D-207), not pushed: autosp on a real published bug with free models.
  App: a private copy of code-review-mcp-server 1.5.1 (MIT, GHSA-jq3q-62jc-fqq9, TypeScript), with our
  own tests added and a hidden check autosp never sees. 3 runs, prompts changed between them: E0, E0,
  then E2 and a fix the strict gate rejected (no `--`), so 0 verified fixes. The author's own fix is
  rejected for the same reason; with `--` it is VERIFIED_FIXED and passes the hidden check.
  D-208: the JavaScript and TypeScript rules now read parameters taken apart in the signature: 11
  findings on that app became 16, and 0 on its author's fixed version.
- 2026-12-29, Task 112 (D-119, amends D-044 for JavaScript), one push, no model called: `--scan`
  finds SQL injection and XSS in server-side JavaScript with autosp's own two rules, picked by the
  language setting (`autosp scan` gets `--language` and `--repo-policy`). Test, bundled, browser and
  non-JavaScript files are left out and counted; a file Semgrep couldn't read is a scanner error,
  never "no findings". On Task 110's planted copies: the 5 covered bugs found, B1 (command injection)
  named as not covered; 3 hits on the clean copies, all false alarms. A1 and B2 went from `--scan` to
  VERIFIED_FIXED with scripted answers, their known-bad fixes did not. Python's scan is unchanged.
  Shared code: discovery.py, cli.py, evidence_pack.py, rescan.py. tasks/112. Follow-ups, not
  started: web clients (`axios.get`) taken for database calls; Python's scan skips files silently.
- 2026-12-28, Task 111 (D-118, amends D-039 for JavaScript), one push, no model called: Gate 3's
  re-scan no longer rejects two correct JavaScript fixes. It accepts `list.map(...).join("")` when
  every item is escaped, and compares the exact finding by its line instead of its rule and file. A
  doubtful match goes to a human; another reported line left in the file is named in the report and
  the pull request as not checked. On Task 110's six bugs: B2 and C1's correct fixes are verified
  (5 of 6 now; A2's sort column is still rejected), 6 of 6 known-bad fixes and 6 new ones are not.
  Shared code: rescan.py, trigate.py, report.py; off for Python, TypeScript and Java. tasks/111.
  Follow-ups, not started: A2 (send a recognised allowlist to a human) and JavaScript rules for
  `--scan`.
- 2026-12-28, Task 110 free preparation (section 9 step 3), docs only, no model called: 6 planted
  JavaScript bugs, scripted answers. Known-bad fixes: 6 of 6 rejected. Correct fixes: 3 of 6 verified;
  A2, B2 and C1 were wrongly rejected (an allowlisted sort column; escaping inside `list.map()`;
  another hit from the same rule in the same file). 0 real findings confirmed in A, B and C. B2 and C1
  are fixed in Task 111. Results:
  docs/reliability/2026-12-28-task-110-free-preparation.md. Steps 4 to 6 stay ON HOLD: no budget.
- 2026-12-28, Task 110 section 7 (D-117), shared code: a model answer with no tool call, a cut-off
  answer or a refusal is recorded as itself, never as finished and never as a pass. Claude is asked
  for a tool call, not forced. Fake responses only; no model was called.
- 2026-12-28, Tasks 202 and 203 (D-202, D-203): all three gates for TypeScript, for SQL injection, XSS
  and command injection. Gate 2 is JavaScript's rules on the compiled code. Gate 3 is JavaScript's
  audit and re-scan read as TypeScript, removed public methods, and the repo's own type check: a fix
  that adds a type error anywhere fails. testapps/ts_sqli_app goes from a real Semgrep SARIF to a
  verified fix and a PR with scripted models. Open for the founder: the XSS rule doesn't see HTML a
  class method returns (goes to a human). Next: Task 204, upgrades and regression-test PRs.
- 2026-12-28, Task 201 (D-201, amends D-200), one push: RED and E2 for real TypeScript code. With a
  `typescript` in the lock (up to 6.x, or 7.1 and later), ts-hooks.cjs compiles all of the repo's
  own .ts files under its tsconfig, and trace.cjs reads the finding's lines through the source map.
  D-200's narrower plan failed on ordinary code (types imported without `type`, `__dirname`). A file
  with a syntax error is refused, never run as the compiler repaired it. testapps/ts_sqli_app
  (NestJS-style: decorator, parameter properties, enum, namespace) reaches E2 with typescript 5.9.3,
  6.0.3 and 7.1.2, and on Node 22, 24 and 26; typescript 7.0 and no typescript close with the reason.
  tasks/200 "Task 201". Next: Task 202, the verifier checks and Gate 2 for TypeScript.
- 2026-12-27, Task 109 (D-116, amends D-051 and D-105), one push: suites that expect their own
  database. New operator settings: `service_address = "localhost"` with port, user, password and
  database (Postgres or MySQL, no network at all), `test_setup` commands before every test run, and
  `test_memory_mb` up to 4096. A failed setup is never a pass or a reproduction, runs without the
  tracer, and a fix that changes what it uses goes to a human. check-repo names the setting that
  helps. Fixed: check-repo called a suite flaky when its output was cut at 4000 characters. On
  copies with refreshed locks: **A is READY** (50 tests), D reaches its database and is NOT READY
  (56 of its own tests fail, the same 56 without autosp: two faults in its test code, tasks/109
  section 17), E is NOT READY (Babel build step). testapps/node_localdb_app runs the whole pipeline.
  tasks/109 sections 14 to 16.
- 2026-12-27, Task 108 (D-115, amends D-101 and D-112), one push: the Node 22, 24 and 26 images moved
  from Debian bookworm (glibc 2.36) to trixie (2.41), same Node versions. sqlite3 6.0.1 loads and
  works; every listed native module version, and better-sqlite3, is load-tested on all three lines.
  A binary that needs a newer glibc is still refused by name. The dependency record and the evidence
  pack state the image's glibc. Everyone runs `bash scripts/setup-test-images.sh node` once. Repo D
  (on a copy) gets past sqlite3 and is NOT READY: with unrs-resolver's script skipped, its tests want
  Postgres at 127.0.0.1:5432. Not run on arm64. tasks/108 sections 14 to 16.
- 2026-12-27, alerts and small issues (no task number), one push:
  - *Dependency audit* outside testapps/: nothing critical and nothing with a safe upgrade; what is
    left, whether it can affect us and what to do are in D-114 (OPEN, for the founder). GitHub's
    alerts are for testapps/: 26 of them (tar, @tootallnate/once in node_native_app) are fixed; the
    lodash, minimist and setuptools ones are deliberate and are dismissed on GitHub by the founder.
  - *check-repo* names the error that stopped a JavaScript run before any test, instead of "no tests
    found" (seen on copies of A and E).
  - *scripts/setup-scanners.sh* read two images as one name; fixed and run (Semgrep 1.179.0).
  - *Test setup:* an image download is tried 3 times, then fails with docker's own error. It was
    ignored, and a MySQL gate test failed on main instead (b7e8ef8; the re-run passed; the download
    failure is inferred, the log didn't show it).
  - *Measured, not built:* on throwaway Node images with glibc 2.41, repo D loads sqlite3 6.0.1 and
    runs its suite, but isn't READY: it needs unrs-resolver's script skipped and its own Postgres
    settings, and with Postgres off 29 of its 123 tests fail, also in a plain Node container.
- 2026-12-27, Task 107 (D-113, extends D-102), one push: lock-refresh pull requests for JavaScript.
  `autosp refresh-lock` upgrades old entries (sha1 only, no hash, no URL) in package-lock.json v2/v3
  and yarn.lock v1 in place: no manager runs, no version changes. Each registry tarball must match
  the lock's own old hash and the registry's sha512, or everything is refused; packages with no
  earlier hash are named. `--open-pr` offers the one file as a pull request (operator only,
  authorization recorded, audited, human merge); the webhook audits merge or close; check-repo's fix
  line names the command. Real check on copies: the lock blocker is cleared on A (21 entries), D (2)
  and E (104), and none is READY: A is NOT READY (Jest's global setup starts docker-compose), D is
  REFUSED (sqlite3 6.0.1 needs glibc 2.38), E is NOT READY (its yargs needs Node 22 or 24, then a
  Babel build step, then Redis; corrected 2026-12-27).
  tasks/107 sections 9 and 10 have the table and what isn't covered. No pull request was opened on
  a real customer repo, so the flow is tested against the fake GitHub only. Also fixed: `node --test`
  runs one file at a time on cgroup v1 hosts too (variants raced on the shared Postgres).
- 2026-12-27, Task 106 (D-112, extends D-104), one push with the 3 Dependabot fixes: native modules
  for JavaScript. autosp supplies a native package's prebuilt binary from its own reviewed list
  (config/node_binaries.toml: exact version, platform, N-API, oldest glibc, official URL, sha256,
  exact files) instead of running its install script; nothing is compiled and no install script
  runs. New operator command `autosp node-binary NAME@VERSION` prints an entry from the package's
  own manifest, downloading the file without running it. Listed: sqlite3 6.0.1, 5.1.7, 5.1.6 and
  bcrypt 5.1.0, 5.1.1, 5.0.1. sqlite3 5.1.7 and bcrypt 5.1.0 load and work on Node 22, 24 and 26
  with no network (testapps/node_native_app). Found while testing: sqlite3 6.0.1's official
  binary needs glibc 2.38 and the bookworm images have 2.36, so it is refused by name (glibc is
  now checked for every binary). Real check on the refreshed-lock copies: D is still REFUSED, now
  for that glibc reason; E gets past dependencies (bcrypt from the list) and is NOT READY: its
  tests need a Babel build step (babel-node), then Redis. Also: a narrowed run (Task 105's gap) is
  stated in the verification record, the fix PR text and the evidence pack. tasks/106 sections 6
  and 7 have the table and what isn't covered.
- 2026-12-26, Task 105 (D-111), one push: check-repo on 5 real JavaScript repos (4 Node servers
  with Postgres), before and after fixes. Before: 0 READY (B NOT READY, 4 REFUSED). After: C READY
  (Express 5, Vitest, 149 tests), B READY (narrowed) (Playwright tests left out), A, D and E still
  REFUSED on their own locks (sha1-only or bare entries), now with a fix line that works (tested:
  npm 11 and yarn 1.22 keep such entries when they regenerate). Fixed: those lock messages and fix
  lines; vitest 3.1+ compiles its config in memory (vite wrote it to read-only node_modules);
  READY (narrowed) with `test_left_out`; a runner hint when `npm test` runs another runner; the
  unpack timeout message; the evidence pack's "no regression-test PR yet". Projected on copies,
  the next blockers are native modules (sqlite3, bcrypt), A's self-started docker-compose
  Postgres, and a 1179-package unpack on Windows Docker. MongoDB recorded as not supported (gaps
  L3). tasks/105 sections 7 and 8 have the table and the proposals; no new brief (founder).
- 2026-12-26, Task 200 (D-200), one push: TypeScript on the founder's Node base (Rudra's pack,
  D-100). The Task 200 brief plans Tasks 200-204 and was approved with Rudra's answers. Node strips
  types itself on 22, 24 and 26 (offsets kept, so the tracer reads .ts files unchanged); autosp's
  new resolve hook `docker/node-test/autosp/ts-hooks.cjs`, preloaded in every Node process of a
  TypeScript run, resolves `./x.js` and `./x` to `x.ts`, folder `index.ts`, and tsconfig
  `paths`/`baseUrl` through `extends`, inside the repo only. `TypeScriptPack(JavaScriptPack)` is
  registered; RED's test stays CommonJS; check-repo warns about `.tsx` and syntax Node can't strip.
  testapps/ts_plain_app passes on all three images and can't load without the hook. `run` still
  refuses TypeScript until its verifier checks (Task 202). No new dependency.
  Next: Task 201 brief (non-erasable syntax through the repo's own `typescript`, source-mapped
  E2, RED for TypeScript).
- 2026-12-25, Task 104 (D-110), one push: pnpm and yarn 1 lock files for JavaScript. pnpm-lock.yaml
  9.0 and yarn.lock v1 are read into the same hash-checked install as package-lock.json, with a
  hoisted node_modules autosp builds and checks (no manager runs for tests); berry, other versions,
  bun, workspaces, non-registry and integrity-less entries refused by name; packageManager picks
  the lock and the major, more than one lock without it is refused. registry.yarnpkg.com URLs are
  fetched from registry.npmjs.org. Upgrades (`SCA`): autosp's pinned pnpm 9/10/11 (`update NAME
  --lockfile-only`) or yarn 1.22.22 (the package's entries removed, then `yarn install
  --ignore-scripts`: `yarn upgrade` leaves indirect copies, checked) in the networked sandbox,
  D-108's checks on the new lock. The manager never sees packageManager (pnpm fetches and runs the
  version it names). In a pnpm repo, an undeclared import in RED's test or BLUE's patch goes to a
  human. testapps/node_pnpm_app and node_yarn_app; the lodash finding verified with a PR from each.
  New dependency: PyYAML (pnpm-lock.yaml). tasks/104 "As built" lists what's not covered.
  Next: Task 105 brief (check-repo on 5 real open-source JavaScript repos), waiting for approval.
- Task 307 (2026-12-24; built as Task 068, renumbered under D-100 to 300, then to 307 because
  the Java plan holds 300-306): increment 1 of the ingestion plan
  (D:\autosp-validation\bench\INGESTION-PLAN.md), paths and CWE only. SARIF paths are
  normalised before the finding id (uriBaseId chains, file: URIs, Windows paths, %-escapes, ./),
  and absolute paths are made repository-relative from
  `workspace.repo_paths`. A rule with several CWEs is classed by the first enabled one (CodeQL tags
  CWE-116 before CWE-79). Every committed fixture keeps its ids (golden test). Next increments:
  cross-scanner duplicates, the shared findings row, then GitHub code-scanning alerts.
- 2026-12-24, Task 103 (D-109), pushed with Task 102: regression-test PRs for JavaScript. After a
  merged fix, RED's hash-checked test becomes `autosp-tests/<finding>.cjs` (a `//` header), re-run
  with `node --test` on GitHub's merge commit whatever the repo's runner, offered in one PR per fix
  or group (one file per finding) with the exact command and "your usual test command won't run
  it". Named `.cjs`, not the approved `.test.cjs`: jest 30 and vitest 5 load any `*.test.cjs` and
  fail the suite on it (tested). A test that loads `pg` or `mysql2` (itself or through the repo's
  own files) runs with that service if the operator set it, else its finding is left out and
  named. Python unchanged; TypeScript still refused by name. Also in this push, Task 102's failed
  audit test: every JavaScript Semgrep scan now checks inside the container that the files match
  what autosp wrote (sha256), retries once, then sends the finding to a human; the cause of the
  one parallel failure is unproven (1,718 stress runs, no mismatch).
  Next: Task 104 brief (pnpm and yarn lock files), waiting for approval.
- 2026-12-24, Task 102 (D-108), pushed with Task 103: npm dependency upgrades for JavaScript,
  opt-in as before (`SCA`). An osv finding in package-lock.json: npm (`npm update NAME --package-lock-only
  --ignore-scripts`, registry.npmjs.org only) runs with only package.json and package-lock.json;
  git/URL/path dependencies and workspaces refused by name; every affected copy upgraded within
  its parents' ranges, else a human chooses, naming the parent; package.json changes only for a
  direct exact pin; the new lock is checked in code (registry, sha512, only the package and what it
  needs). Gate 1 lists any copy still affected as NOT_FIXED; the offline re-scan reads npm's OSV
  database (scripts/update-osv-db.sh). testapps/npm_upgrade_app, the whole pipeline (lodash 4.18.0
  -> 4.18.1 verified with a PR; 4.17.20 -> 4.18.0 brings CVE-2026-2950, so a human). Task 101
  follow-ups: a throwing XSS fix never passes (test); Python's double decode in gaps L19.
- 2026-12-28, Task 305 (Java push 4, D-304): Gate 2 for Java, `sqli-queryshape-java-v1`. autosp's
  agent captures SQL text, bound values and database errors at the JDBC driver, outermost call per
  thread, in the oracle's run only. A data-only Gate 2 file calls the oracle in the launcher, which
  runs each variant alone in a fresh loader with a stand-in Assertions that never throws. The
  bad-fix table passes on H2, PostgreSQL and MySQL; Java's service URLs are JDBC URLs (Python and
  Node unchanged). The launcher now registers JDBC drivers in each fresh loader (new trap), and a
  cut-off jar download is fetched again. `run` takes Java; every Java fix needs a human until
  Gate 3 (Task 306). verify not yet run (tasks/305 "As built"). Next: Task 306.
- 2026-12-26, Task 304 (Java push 3, D-303): E2 for Java. autosp's agent (loaded through
  JAVA_TOOL_OPTIONS for RED's traced run only) probes the first instruction of the finding's line
  in the classes compiled from its file, after the stack map frame; the launcher prints
  `executed=1|0|unknown` before it halts. A continuation line, a class never loaded or a run that
  ends in System.exit is "unknown", never E2. ASM sits in the agent's own class loader, not renamed
  (differs from D-303's wording; tasks/304 "As built"). JavaPack names the app's compile error,
  a missing class and a class version; RED's own compile error stays RED's. RED with a scripted
  model reaches E2 on testapps/java_sqli_app on 17, 21 and 25. Java is still refused before any
  model call. Next: Task 305 (Gate 2 SQL capture at the JDBC driver, D-304).
- 2026-12-26, Task 303 (Java push 2, D-302): `autosp-java.lock`, one hash-pinned jar per line
  with a scope. `python -m autosp java-lock` makes it: LockGen (Maven's model builder and resolver
  as libraries, no Maven run) lists the jars from pom.xml in the networked sandbox with only a copy
  of the pom; the host checks each jar against Central's sha1 and records its sha256. Jars are
  fetched from Central only, re-hashed on the host, cached, and mounted read-only at /deps; the
  launcher puts them on the compile and test class paths by scope. check-repo refuses multi-module
  builds, source generators and annotation processors by name, and reads Java failure causes.
  Gradle is refused by name. testapps/java_sqli_app (Spring JdbcTemplate on H2, locked) is READY
  on 17, 21 and 25. Java is still refused before any model call. Next: Task 304 (RED for Java).
- 2026-12-24, Task 302 (Java push 1, D-300, D-301): Temurin 17, 21, 25 images with JUnit 6.1.3,
  Vintage and ASM jars hash-pinned; autosp's launcher compiles with javac in its own JVM and runs
  JUnit (no Maven), autosp's own files each alone in a fresh class loader; TestPlan, CLI `--java`,
  settings; Java build and test files protected for every language; JavaPack with the tracer a
  stub. Java is still refused before any model call. Next: Task 303 (dependency lock, check-repo).
- 2026-12-24, Task 300 APPROVED by the founder with all five recommendations; D-300 to D-305
  recorded in docs/decisions.md. Next: Task 302 (Java images, compiler, launcher, TestPlan).
- 2026-12-23, Task 301 (Java spike, Yug): S1-S6 all pass on JDK 17, 21 and 25, with throwaway
  code outside the repo. javac + the JUnit Platform Launcher match `mvn test` (Jupiter 5 and 6, JUnit
  4 via Vintage); the ASM agent sees a throwing line and gives "unknown" without a line-table
  entry; SQL captured once per statement on pgjdbc, Connector/J and H2, directly, via HikariCP and
  JdbcTemplate; 40 variants in one JVM in about 45 s; dependency list from a Spring Boot pom equal
  to Maven's without running Maven. Four new traps (tasks/300, 10-13). Next: the founder answers
  tasks/300's five questions; nothing in 302-306 is built before that.
- 2026-12-23, Task 101 (D-106, D-107), one push: command injection and XSS for JavaScript, both
  opt-in (default stays SQL injection). Gate 2 rules `cmdi-argv-node-v1` (records every
  child_process start, runs none; D-055's pass rules) and `xss-structure-node-v1` (returned HTML
  and node:http response bodies; D-041's structure checks, attributes decoded once). Gate 3:
  `rules/javascript/cwe78.yml` and `cwe79.yml`, shell-built and html-built audit; the audit's stub
  check now reads every return. Test apps node_cmdi_app and node_xss_app, known-bad and good fix
  tables, real SARIF, the whole pipeline with scripted models. Browser-only XSS out of scope (L5).
  Next: Task 102 brief (npm dependency upgrades), waiting for approval.
- 2026-12-23, Task 100 push 5 of 5: Gate 3 for JavaScript. Taint re-scan rule
  `rules/javascript/cwe89.yml` (chosen by language; Python's rules hash unchanged); code audit
  through a Semgrep inventory (stubs, removed exports, string-built SQL); the whole pipeline on
  node_sqli_app with scripted models (verified fix and PR; a stub is never verified); retention
  not offered for JavaScript yet. Task 100 is built; tasks/100 "As built" lists what's not covered.
- 2026-12-23, Task 100 push 4 of 5 (D-104, D-105): SQLi Gate 2 for Node. Rule
  `sqli-queryshape-node-v1` captures pg, mysql2, better-sqlite3 and sqlite3; known-bad fixes
  rejected on real databases; client-side escaping falls back to RED's assertions and says so;
  sqlite3 repos refused by name (stand-in tested). MySQL 8.4 service with Postgres's controls and
  isolation tests. Next: push 5, Gate 3 for JavaScript and the whole pipeline.
- 2026-12-22, Task 100 push 3 of 5 (D-103): RED for JavaScript. V8 block-coverage tracer
  (every process and worker), E2 checked on Node 22/24/26 for CommonJS and ES modules; code
  node --test can't load closes INCONCLUSIVE with the reason; write_test schema per language;
  JavaScript protected paths; check-repo warns early. Next: push 4, SQLi Gate 2 and MySQL.
- 2026-12-22, Task 100 push 2 of 5 (D-102): npm dependencies from package-lock.json (sha512,
  registry only, fetch/unpack/test, install scripts never run; operator allow list
  `npm_skip_install_scripts`), jest/vitest/mocha from the lock with autosp reporters, check-repo
  for JavaScript. Fixed: push 1's `plan_for` refused every jest/vitest/mocha plan. tasks/100 "As
  built, push 2". Next: push 3, the E2 tracer and RED for JavaScript.
- 2026-12-22, Task 100 push 1 of 5 (D-101): the shared Node base. Node 22/24/26 images,
  version from `.nvmrc`/engines, the node --test runner and reporter, `language`/`node` settings,
  JavaScriptPack registered (tracer fail-closed until push 3). TypeScript can start: tasks/100
  "As built, push 1" lists what it can use. Next: push 2, npm dependencies and check-repo.
- 2026-12-22, Task 100 APPROVED with the founder's answers (tasks/100); D-101 to D-105 recorded.
- 2026-12-22, D-100: three language owners on one repo. AGENTS.md "Language ownership": the
  founder's JavaScript pack owns the shared Node base, Rudra's TypeScript pack builds on it, Yug's
  Java pack is separate; task and D- numbers are ranges per owner (100s, 200s, 300s). Next: Task
  100, the JavaScript brief, waits for the founder's approval before any build.
- Task 067 (2026-12-22, D-055): command injection (CWE-78) is a fixable class, opt-in
  (`--cwes CWE-78`; the default stays CWE-89). Gate 2 is the code-owned rule `cmdi-argv-v1`
  through Task 064's LanguageChecks, now recording asyncio process starts too; no process for the
  input is NEEDS_HUMAN_REVIEW with the reason in the report. Gate 3: diff audit plus a taint
  re-scan rule that `--scan` never runs. No success rate claimed: the baseline waits for P5.
- Task 061 pip-tools (2026-12-22, D-052): a finding in a hashed requirements.txt with a
  requirements.in is upgraded with `pip-compile --pip-args --only-binary=:all: --no-emit-options
  --upgrade-package NAME==Y` in the run_relock sandbox (only the .in and .txt), header kept with
  CUSTOM_COMPILE_COMMAND. Versions are checked first (only NAME and what it pulls in); unchanged
  packages keep their old hashes, changed ones get every file from PyPI's JSON API. Hashed files
  with no .in get Y's hashes from PyPI. testapps/pip_tools_upgrade_app.
- Task 061 poetry (2026-12-21, D-052): a poetry.lock finding is upgraded with `poetry update NAME
  --lock --no-plugins` in the run_relock sandbox, run only through docker/poetry/autosp_poetry.py,
  which replaces poetry's sdist builder with one that refuses (poetry has no no-build switch), and
  every package in both locks must have a wheel. Same checks as uv (PyPI only, sha256, only NAME
  and what it needs, metadata unchanged); poetry picks the newest version the range allows, which
  is re-checked. poetry.lock is also a `dependencies = auto` lock (read via `poetry export`,
  network none). testapps/poetry_upgrade_app.
- Task 061 uv (2026-12-21, D-052 DECIDED with the founder's answers): an osv finding in a uv.lock
  is upgraded with `uv lock --no-build --upgrade-package NAME==Y` in a second networked sandbox run
  (`docker_runner.run_relock`) that holds only pyproject.toml and uv.lock. The new lock is checked
  in code (PyPI only, every file sha256-hashed, only NAME and what Y needs changed, settings
  unchanged); Y outside the pyproject range is NEEDS_HUMAN_REVIEW with no resolver run. With
  dependencies on, the regression run installs the patched lock's wheels. Changes are listed in
  the PR body and the evidence pack. tests/test_relock.py, testapps/uv_upgrade_app.
  Next: poetry, then pip-tools (one push each).
- Task 064 (2026-12-19), on main (237326f; 062 and 063 too, f8f3433 and 4d97a45): language packs;
  Python is the only one. tasks/064 lists what is still Python-only.
- Task 063 (2026-12-19): RED and BLUE can list and
  search files, and a BLUE retry is told why the last attempt failed. Not yet measured on a real model.
  verify.sh with 062: 1419 passed.
- Task 062 (2026-12-19): Gate 3's diff audit now covers class
  methods, nested functions and functions under if/try, not only module-level ones
  (tests/test_audit_methods.py). Branch `local-language-packs` (also local) is an older, overlapping
  build; what was wanted is ported in 063 and 064. Don't merge it (its D-047/D-048 clash with main's).
- 2026-12-17: **Task 065 BUILT, not pushed** (D-053). `scan`/`run --scan` take `--codeql OWNER/NAME`:
  the official CodeQL 2.27.7 bundle (sha256-pinned) runs in the sandbox with `--build-mode=none` on
  a public, OSI-licensed, GitHub-hosted repo whose clean HEAD exists there; anything else is a
  stated refusal. Operator flag only. Three public uv.lock repos: our two rules 1 finding (a false
  positive), CodeQL 9; on vibe-playground CodeQL finds 4 of 12 planted holes. Licence reading needs
  counsel before any commercial use. Verify: 1424 passed.
- 2026-12-13: **P5 ON HOLD until a paid model key** (founder). Task 058 free tier: 5 valid runs
  (a1, a2n, b1n, b2n, e1n), all E0. RED on Gemma ends at its step limit without `finish`, and 38-76%
  of calls hit 503 overload first; free runs can't give a P5 signal. Interrupted runs (b1, e1, a2,
  b2) don't count; a2's E2 by a route-level test is kept as a note. New operator setting
  `AUTOSP_DEV_RETRY_BUDGET_S` (free dev provider only, default 120 s). 058 section 8: the paid
  gate is estimated at ~$14 for 15 runs on Opus 5.5 (~$7 on Sonnet 5.5), high ~$38 / ~$19. The
  $5 cap is checked per BLUE attempt, not per call, so the worst case is ~$9 per run.
  Next: item 5 brief (Postgres for tests, SQL capture), waiting for the founder.
- Task 060 Part A (2026-12-15, D-051): `services = ["postgres"]` gives each test run its own
  --internal network and throwaway Postgres 16 (pinned by digest), created only by
  `docker_runner._run_with_service` and removed after the run; runs without a service keep network
  none. check-repo names the setting. testapps/pg_app, tests/test_sandbox_service.py.
- Task 061 brief (2026-12-16, PROPOSED; APPROVED 2026-12-21): lockfile upgrades for uv, poetry and
  pip-tools (item 6). Item 7 waits for P5.
- Task 060 Part B (2026-12-15, D-042 amended): Gate 2's SQLi rule is `sqli-queryshape-v2`, capturing
  psycopg 3 and psycopg2 (SQLAlchemy through them) as well as sqlite3. When the driver puts values
  into the SQL text (mogrify / execute_values / execute_batch / sql.Literal), Gate 2 falls back to
  RED's assertions as `red-assertions (driver put values into the SQL text)`, labelled in the PR
  body, report and evidence pack. Known-bad-fix table re-run on both drivers
  (tests/test_sqli_postgres.py). Also fixed: concurrent writes to the wheel cache on Windows.
- Cost cap per call (2026-12-15, from 058 §8): `--max-cost-usd` is now checked before every model
  call, at the call's worst case (full output cap), so a run can no longer pass its cap (was ~$9 on
  $5). RED stopped on budget closes INCONCLUSIVE; BLUE ESCALATED; ADVISOR not made. Dev providers are
  not capped (never priced). Tests in tests/test_pipeline.py.
- Task 059 (2026-12-12, D-050 DECIDED with the founder's answers): E2 now needs RED's failing test
  to run the finding's statement (ast, innermost statement; a compound one's header), seen by a
  tracer in its own sandbox run that must fail the same way; unmappable lines and missing trace
  output are never E2. Hint to RED once at finish; prompt red-v2; `_imports_module` deleted.
  tests/test_red_trace.py with testapps/route_sqli_app (route, thread, module level, early return,
  import only, other function; unittest and pytest). A grouped-resume test handed one finding's
  test to another; the new rule refused it, so its resume step now uses a test for all sinks.
  Next: Task 058's 15 runs.
- 2026-12-12: `--repo-policy <name>` (run, resume, check-repo) loads a tenant_policies.toml repo
  entry without the GitHub client (E's test_env/extras on P5); test added. D-050 (OPEN) and Task 059
  (PROPOSED): E2 by traced execution of the finding's code instead of the import check. Task 058's
  14 runs wait for D-050. .env still at its old values; Slack procedure for the runs in 058.
- Task 058 pilot (2026-12-12, dev-model signal, gemma-4-31b-it, free tier): A flaskr ended
  CLOSED_INCONCLUSIVE, tier E0, 9 API requests (8 RED steps, 1 retry on a 503), 223 s. The
  tool-result turn works. RED hit its 8-step limit; its test went through the route without
  importing flaskr.auth and asserted the wrong thing. No autosp bug. .env restored. The other 14
  runs wait for the founder; E also needs a way to pass test_env/extras without --github-repo.
- Task 057 follow-up (2026-12-11): same-file SARIF ID collision fixed (occurrence number in SARIF
  order, added to the hash only above 0, so existing IDs don't move); warm check-repo A 27 s, B' 88
  s, E 86 s (cold 33/93/140), all READY; hand-written seed SARIF for B' and E in p5/out057; 057
  records retention's writable tests/autosp (accepted) and that 056's Windows "no findings" are
  unreliable (cp1252). One free Gemma 4 call: gemma-4-31b-it returns a tool call through
  GeminiTransport. Next: Task 058 run plan (PROPOSED), needs the founder before any run.
- Task 057 (2026-12-11, P5 readiness, step 24): built. Test runs get a writable copy (host copy
  read-only at /src, copied into a fixed 256 MiB tmpfs at /workspace that dies with the container;
  `autosp_red/` and `autosp_verify/` stay read-only; network none); too big says "workspace over
  256 MiB" in check-repo and before a run. Operator-only `dependency_extras`, `dependency_groups`
  (uv export `--no-default-groups`, no more `--all-groups`) and `test_env`. check-repo names import
  errors and gives a fix line for no-wheel refusals. SARIF finding IDs: tool, rule, path, then the
  fingerprint or else the line. Fixed on the way: container names reused a loop variable (parallel
  collisions); sandbox output decoded as cp1252 on Windows, losing whole scanner outputs. OSV
  database refreshed. A, B' (microblog-api, replaces B) and E are READY; all SQLi. No model run.
  Next: P5 runs need the founder (paid key, or D-049's free tier on these clones).
- CI fix (2026-12-11): the push of 313e52f went CI RED, 3 tests in test_check_repo.py, Linux only.
  Cause, a product bug: copytree copies the source root's mode onto the 0700 job workspace, so a
  repo directory that is 0700 (pytest's tmp_path; any user with umask 077) hid /workspace from the
  sandbox's non-root user and every test run found nothing. Scanners already called
  `readable_by_sandbox`; it now lives in autosp.sandbox and every test run calls it too (baseline
  and regression, RED, BLUE, Gate 1). The third failure was a test using the Python 3.13 image,
  which CI builds only for the pipeline test: it now pins 3.11.
- Item 8 recipe (2026-12-11), local only: skills/new-vuln-class/SKILL.md, with CWE-78 (command
  injection) as a worked example that is NOT wired in: testapps/cmdi_app, a draft attack list in
  payloads/drafts/, the draft Gate 2 rule `cmdi-argv-v1-draft` (verifier/cmdi_oracle.py), a
  known-bad fix table, and how to run the 5-run baseline (not run). Rule tests run offline.
- SQLi Gate 2 hook gap (2026-12-11), local only: the generated oracle test replaced only
  `sqlite3.connect`, so apps connecting through `sqlite3.dbapi2.connect` (Django's and SQLAlchemy's
  SQLite backends) had no statements captured and fell back to RED's assertions. Now both are
  hooked; tests/test_sqli_oracle.py::test_connections_through_sqlite3_dbapi2_are_seen failed before
  the fix (all 18 variants unobservable) and passes after. ORACLE_VERSION unchanged.
- Task 056 (P5 real-repo measurement): brief APPROVED 2026-12-11 with answers recorded in the brief
  ($100 total, $5 per run, private forks, no PRs). Repo facts checked and setup done on local
  clones in ../p5 (no GitHub copies); repo set and readiness now in Task 057. No model run yet.
- Task 055 (2026-12-11, Phase P3), built, NOT yet verified or pushed: `autosp check-repo --repo
  --authorization`. Test plan, image, dependencies, then the unpatched suite twice in the sandbox;
  ready (0), not ready with the likely cause and fix (1: failing, flaky, missing package, needs a
  service, pytest suite under unittest, no tests, Python version), or refused (3). No model calls,
  no database, no audit record. Held locally with the Task 054 follow-up (df26331) because Docker
  has no outbound network on the current hotspot: verify.sh and push.sh wait for a normal network.
  Tests needing PyPI not yet run: listed in tasks/055.
- Task 054 (2026-12-10, Phase P2, D-048): customer dependencies. Off by default; the operator turns
  it on per repo (`dependencies = "auto"` or a list of files, or `run --dependencies`). Hash-pinned
  requirements files and uv.lock (via `uv export --frozen` in the autosp-uv image, no network);
  unhashed pins are refused by line with the pip-compile / uv fix. Wheels only, PyPI only, fetched
  for the test image's tags with pip flags fixed in code (PIP_* and pip.conf proven ignored), in
  one hash-keyed cache shared by tenants (atomic writes, re-hashed on every read); unpacked with
  network `none` and mounted read-only at /deps for every test run. BLUE may not write dependency
  files (tool refusal plus a pipeline check before regression). testapps/deps_sqli_app (markupsafe
  compiled, six pure) goes to VERIFIED_FIXED. The sdist-only fixture was not built (see tasks/054);
  pywin32 covers the same refusal. Next: P3 `check-repo` brief.
- Task 053 (2026-12-10, Phase P1, D-047): pytest runner and Python version per repo. One TestPlan
  (src/autosp/testplan.py) drives RED, BLUE, the regression gate, Tri-Gate and retention; the runner
  is an operator setting (config/tenant_policies.toml, per tenant and per repo, or `run` flags);
  the version comes from `.python-version`, then `requires-python`, then 3.11, and anything outside
  3.10-3.14 is refused. Images `autosp-python:3.X-*` are built by scripts/setup-test-images.sh
  (digest-pinned base, hash-pinned pytest 9.2.0) and run with `--pull never`; `doctor` checks them.
  testapps/pytest_sqli_app goes to VERIFIED_FIXED on Python 3.13 under pytest, with the
  query-shape Gate 2 rule (not the fallback). RED still writes TestCase classes (founder,
  2026-12-10). Next: P2 decision record.
- Task 052 (2026-12-02), built, not yet verified: GitHub sign-in for the dashboard (D-046). Auth,
  server and database tests pass; real sign-in and sign-out worked on 2026-12-03; verify.sh not run
  with Docker. The App had to be public for a non-owner to sign in. See tasks/052.
- Task 051 (2026-11-30): read-only web dashboard, `python -m autosp dashboard --tenant <uuid>`,
  app in `dashboard/`. Built from the 2026-11-29 zip; verify.sh not yet run with Docker. See
  tasks/051 for what it shows, what it refuses to claim, and what is still open (no login).
- Task 050 (2026-11-02, Phase A5): evidence pack polish. A rejected job's record now says
  `unresolved`; executive summary; interrupted and group columns; rollback history; `--assessment`
  filter; a static, script-free HTML page written with every pack. Real-page checks found and fixed
  a wrong "PRs opened" count and a "$0.0000" on free-tier runs still in review. PR #10's record
  repaired (1 job, chain verified). Corrections to the brief are in tasks/050. **Phase A is complete
  (founder, 2026-11-05).**
- Faster pushes (2026-11-02): local tests run with 8 workers (pytest-xdist); CI stays serial. A push
  changing only .md files in docs/ or tasks/ skips local verify (scripts/docs-only.sh); CI still
  runs in full. Why: a push took about 46 minutes, 34 of them the local test run, which repeats CI.
  Follow-up: the first real run hit 156 errors, all from Postgres not answering within 90 seconds
  while another session ran sandbox jobs on the same machine (15 GB RAM, heavy paging). The wait is
  now 240 seconds. Heavy local runs in two sessions at once slow each other down.
- Task 048 (2026-11-02): provider failures stop one finding, not the assessment. New INTERRUPTED
  state that only `autosp resume` can leave; 8 attempts within 120 seconds on dev providers; a
  breaker after 3 in a row; restart from RED; no automatic resume. Every retry audits its real
  status. Unpaced run set: 5/5 finished, 15/15 verified, 5 retries all HTTP 429; interruption
  and resume are covered by scripted tests only. Corrections to the brief are in tasks/048.
- Artifact folder (2026-11-01): each run records where it kept RED's tests, so the follow-up PR
  opens when a run used `--artifacts <other dir>`.
- Task 049 (2026-11-01): per-job records (migration 0007 `job_records`, append-only; pg_dump first:
  artifacts/backups/pre-0007-20261101.dump). A later assessment can no longer change what an earlier
  job reports; the regression test failed before the fix and passes after. Founder's decisions and
  the backfill rules are in tasks/049. Backfill done: 105 jobs, 72 not-recoverable, none merged.
- Task 047 (2026-11-01, Phase A2): notifications (src/autosp/notify.py). Live test done: all six
  events sent to the founder's Slack. On for the dev tenant only. Known limit: GitHub Enterprise
  PR links are left out.
- verify.sh (2026-10-31): fails if Docker is down, and Docker-dependent tests fail rather than skip
  under it (AUTOSP_REQUIRE_DOCKER=1), so a run with Docker stopped can't pass. By hand they still
  skip.
- Task 046 (2026-10-31, Phase A3): root-cause grouping (src/autosp/grouping.py, migration 0006
  `job_groups`, pg_dump taken first: artifacts/backups/pre-0006-20261031.dump). Off by default, on
  for the dev tenant only. Same class in the same function share BLUE and regression; RED and the
  Tri-Gate stay per finding. Members the patch doesn't verify split with reasons and re-run alone
  once; a protected-path edit escalates all. One PR, approval and merge per group; retention and
  rollback act on the group; shared cost split equally, marked "shared". Corrections to the brief
  are listed in tasks/046. Run set: 13/15 verified across 5 groups (dev model); the split path did
  not fire live; 6 of 11 attempts were interrupted by provider failures, cause not established
  (docs/reliability/2026-10-31-grouping.md). Also fixed: evidence pack and compliance export could
  read an abandoned rollback PR as the fix PR (Task 045).
- Task 045 (2026-10-30, Phase A4): rollback after merge (src/autosp/rollback.py,
  `python -m autosp rollback --tenant --job --reason`). Revert built from the fix's (and merged
  regression test's) recorded trees; any file changed since the merge refuses the whole rollback
  (no half reverts); new `autosp/rollback/...` branch, creates only, never force-pushes or merges.
  An open regression-test PR is left open with a "do not merge" comment. Human merge of the exact
  revert: job COMPLETED -> ROLLED_BACK (new terminal state), finding back to `confirmed` with
  reason "rolled back"; bot merge or changed head is audited and refused. Compliance export, cost
  report, speed and evidence pack stop counting it as a verified fix. Live on autosp-test: revert
  PR #7 (app/db.py byte-identical to the pre-fix version, regression test removed), founder
  merged it; job ROLLED_BACK, finding `confirmed` ("rolled back"), chain verified (1828 rows).
  autosp-test is back on the vulnerable baseline. Per-file labels now name the PR that made each
  change (the fix or the regression-test PR); PR #7's body was corrected by hand.
- Task 044 (2026-10-30, Phase A1): speed metrics (src/autosp/speed.py, `python -m autosp speed`).
  Measured from audit-log timestamps only: autosp time (ingest -> verified fix -> PR) and human time
  (PR -> approval -> merge) are kept apart everywhere, plus total time to close. Wall-clock time,
  stated. Nearest-rank median and p90 only at n >= 10, otherwise "sample too small"; per class,
  dependency upgrades on their own row; jobs not completed and incomplete timelines are counted,
  never guessed. Any range with a free-tier run carries the dev-model label. Wired into the
  per-job report, evidence pack and cost report. Dev data: 2 completed jobs, so no median yet.
- Task 042 (2026-10-29, Phase B1, freeze lifted for B1 only): `python -m autosp compliance-export`
  (src/autosp/compliance.py, config/compliance_controls.toml). Verified, merged fixes only (COMPLETED),
  mapped to SOC 2 CC7.1/CC8.1 and ISO 27001:2022 A.8.8/A.8.28/A.8.32 from config; evidence kinds per
  exact job (a later run's verification record is never borrowed); excluded jobs and recommendations
  counted with reasons; disclaimer in every file; "pending compliance-advisor review" banner; manifest
  of hashes plus zip; broken chain exit 4; audited. Dev bundle: 1 fix (PR #3). **Awaiting founder
  approval; stopped.**
- Task 041 (2026-10-23, D0.2 follow-up, freeze lifted for this task only): unreadable referenced
  code -> confidence capped low, fixed sentence, `code_readable` recorded; the ADVISOR sees BLUE's
  attempted diff, must address the attempt (one nudge, then refusal), and a suggestion matching the
  failed patch is labelled ("Same approach as the attempted fix..."). The missing file is stated to
  the ADVISOR up front. Re-run of #6 (recreated: scripted hollow RED test, real BLUE/ADVISOR) and #7:
  both pass. **D0 frozen again; D0.3/D0.4 wait for the founder.**
- Task 040 (2026-10-22/23, D0.2): recommendation mode (`run --advise`, `scan --advise`; recommend.py,
  agents/advisor.py). Measurement found and fixed a schema bug (advisor stage had no tool schemas;
  dc2bad7 + a test that every prompted stage has schemas). Hand review (one reviewer) of 7: 5 pass,
  #6 flagged (failed attempt disclosed only by code; ADVISOR never sees the attempted patch), #7
  fails (confident advice about a file that doesn't exist; ceiling only checks for a line number).
  Not partner-ready until the unreadable-code cap is added.
- Task 039 / D-045 (2026-10-22): Gate 2 never passes when its variants can't reach the code under
  test (src/autosp/payload.py): unused PAYLOAD -> Gate 2 n/a, NEEDS_HUMAN_REVIEW for every class;
  SQLi marker in no captured statement -> NEEDS_HUMAN_REVIEW (fallback only when no SQL captured);
  RED told once at finish to use PAYLOAD. Re-check: **6 verified records were hollow (5 IDOR, 1
  SQLi), none approved or merged**; corrected counts: 027 IDOR 2/5, 2026-10-15 baseline 11/16 (IDOR
  2/5), 038 SQLi 3/5. SQLi re-run 5/5 (all query-shape rule); first Task 037 rescue (run 3).
  Known-bad fixes still rejected. The 6 jobs closed REJECTED (founder-approved, append-only,
  `job.rejected_hollow_gate2`). IDOR re-run: 5/5, every Gate 2 exercised; PAYLOAD nudge fired and
  fixed RED's test in 2 of 5.
- Task 038 (2026-10-22, D0.1 under D-044): `run --scan` and scan-only `autosp scan` (src/autosp/
  discovery.py): Semgrep with autosp's 2 committed rules + osv-scanner, offline sandbox, output into
  the existing ingest; `discovery.completed` audited; coverage statement on every record, report and
  evidence pack; no findings never "clean", scanner errors never zero (exit 7). Defaults
  CWE-89/CWE-79/SCA, IDOR opt-in. Finalized reports rebuilt from the DB carry discovery too.
  Baseline: SQLi 4/5, XSS 5/5, dependency 1/1. Surfaced: (1) first live Task 037 deferral (didn't
  rescue the run); (2) **hollow Gate 2 when RED's PAYLOAD is unused** (SQLi run 1 "passed" 18/18
  without testing any variant) - fix recommended, awaiting founder.
- Task 035 (2026-10-15): docs/onboarding-runbook.md (Part A for the partner, Part B for the
  operator; replaces design-partner-setup.md). `autosp tenant add | map-installation | list`
  (src/autosp/tenant_admin.py): needs an RLS-bypassing operator role, refuses duplicates (exit 6),
  never re-routes an installation, audited. `run --github-repo` now mints a repo-scoped token from
  the App credentials and the tenant's single mapped installation (AUTOSP_GITHUB_TOKEN still wins).
  Open: offboarding data deletion (founder -> counsel); contacts in A9; hosting not deployed.
- Task 037 (2026-10-15): RED's finish is deferred once when its own latest test run didn't fail
  (or the test was never run); same step budget, tier still from the independent run. 10 free-tier
  runs: 10/10 verified but the deferral never fired, so no effect measurable yet.
- Task 034 (2026-10-15): `python -m autosp evidence-pack --tenant <uuid> [--since/--until]` ->
  artifacts/evidence/<tenant>-<date>.md/.json: scope (assessments, authorization basis, input
  hashes), headline numbers per class with denominators, verified fixes (PR, approver, tier, gates,
  Gate 2 rule, re-scan, retention, audit verdict), not-fixed jobs by fixed reason category with
  recorded reasons and RED tool log, in-progress jobs, suppressed findings, false-closure status with
  pending jobs, cost (dev model never $0), audit chain (broken -> first line, exit 4), generated
  limitations. Generation audited with the content hash. The pipeline now records state + notes in
  `finding.closed`, so reasons survive in the DB; older jobs show what the record still has.
- push.sh CI watch (2026-10-15): moved to scripts/ci-watch.sh. A failed `gh run watch` (e.g. the
  HTTP 504 seen on 93340c0) is no longer read as RED: the run's status is re-read with retries and
  the watch resumes; GREEN only on `completed success`, an unreadable result exits 1 as UNKNOWN.
  tests/test_ci_watch.py (fake gh). Also: script tests now call bash by full path (a bare "bash"
  resolved to WSL on Windows).
- Task 032 (2026-10-15): retention loop (D-043, src/autosp/retention.py). After a merged fix the
  webhook service (in the background, after replying) loads RED's test by hash, re-runs it in the
  sandbox on GitHub's merge commit (tarball, safe extraction), and opens a follow-up PR
  `autosp/regression-test/{assessment}/{finding}` with only `tests/autosp/test_<finding>.py` (+
  `__init__.py`), check run, header and body saying it checks RED's original payload only. Per-tenant
  `retention` policy (default follow_up_pr). Regression PR approvals/merges audited (`retention.*`),
  never touching the fix job or merge_approvals; autosp never merges. Every no-PR case audited and in
  the report. No migration, no model calls. `serve` builds installation-token clients from
  AUTOSP_GITHUB_APP_ID / AUTOSP_GITHUB_PRIVATE_KEY_PATH. Not yet exercised against live GitHub.
  CI went red on c1c7ffe (Linux enforces bind-mount ownership; the re-run workspace was 0700, same
  trap as 025; local Docker Desktop passed). Fixed in 21864eb.
- Task 033 (2026-10-15): SQLi Gate 2 judged by query shape (D-042, verifier/sqli_oracle.py,
  `sqli-queryshape-v1`): RED's test re-run with sqlite3 statements recorded and its assertions
  inert; the payload may only be a bound parameter. No observable SQL -> RED-assertion variants,
  labelled `red-assertions (no observable SQL)` in record, PR body and report. Free-tier before/after
  (5 runs): 4/5 verified under both rules, no disagreement either way; run 5's E1 explained by the
  new RED tool log (test passed on vulnerable code, RED gave up). docs/reliability/2026-10-15-sqli-gate2.md.
- RED tool log (2026-10-15): each RED step recorded as `tool: outcome` (rejected and why, test-run
  counts), plus how the run ended (step limit, independent run, tier). Names and outcomes only, never
  arguments or file contents. Stored in the `red.completed` audit entry and as a report note, so an
  E1 stop can be told apart: model gave up vs test didn't fail vs test errored.
- Reliability baseline (2026-10-15, free tier, dev model): 14/16 verified (SQLi 4/5, XSS 4/5, IDOR
  5/5, dependency 1/1 with all 4 advisories at 83.0.0); both misses RED E1 (closed inconclusive, no
  patch). docs/reliability/2026-10-15-baseline.md. Push speed-up: verify once per push (~28 -> ~16
  min).
- Task 031 (2026-10-15): XSS Gate 2 uses a code-owned, context-aware rule (D-041) instead of RED's
  assertions; Gate 1 unchanged. Free-tier XSS 1/5 -> 5/5 verified, model calls 114 -> 52; every
  old-rule rejection of a now-passing patch traced to RED's payload-specific assertion (48/48), none
  for another reason. RED rejected-call reasons now kept (IDOR follow-up).
- Task 029 (2026-10-14): triage_decisions.assessment_id (migration 0005: one nullable column,
  backfilled only where the audit log proves it, idempotent, audited, refuses non-RLS-bypassing
  roles). Exports show only that assessment's decisions plus a labelled "assessment unknown" list.
  Dev DB: pg_dump first; 17/17 backfilled, counts unchanged.
- Overstated 027 dependency job closed as REJECTED (founder-approved, append-only transition +
  audit entry `job.rejected_overstated` pointing to Task 030).
- Task 030 (2026-10-14): one dependency finding per package with every advisory and its ranges;
  planner picks one version clearing all (sca_app: 65.5.0 -> 83.0.0, 18 majors, warned at the top of
  PR and report); no single version -> NEEDS_HUMAN_REVIEW, no PR; Gate 1 checks every grouped
  advisory; triage no longer dedupes dependency findings by manifest location (would have hidden a
  second package too). D-040a. Per-tenant major-jump switch in config/tenant_policies.toml.
- Task 028 (2026-10-14): finding_assessments link table (migration 0004, additive; backfill from
  first assessments and exact post-023 job ids; refuses non-RLS-bypassing roles; per-tenant audit
  entry). Exports list every finding an assessment reported. Dev DB migrated after a pg_dump (17
  links, 0 unlinked, row counts unchanged). 
- Task 027 (2026-10-14): free-tier live runs on testapps (dev model, not for pricing). XSS 1/5
  verified, IDOR 4/5, dependency 1/1, no crashes. Findings: Gate 2 judges XSS variants with RED's
  payload-specific assertions, so correct fixes fail (recommend a code-owned oracle); triage
  suppresses same-package advisories as duplicates even when the chosen version doesn't fix them
  (recommend one version per package). docs/reliability/2026-10-14-free-tier.md.
- Task 026 pushed and CI green (c3afc77) after two local-verify catches (mypy on a test wrapper; a
  test asserting the old report heading).
- Task 026 (2026-10-14): osv-scanner re-scan in Gate 1 for dependency upgrades (D-040), pinned
  image, offline in the sandbox, per-scan DB copy (35 MB, ~0.1 s); scripts/update-osv-db.sh (dev DB
  at ~/.cache/autosp/osv-db); osv adapter fixed on real output (alias groups, version ranges only,
  repo-relative paths); real osv fixture + 23 KB test database.
- Push guard (2026-10-14): .githooks/pre-push refuses pushes not made by push.sh; AGENTS.md/CLAUDE.md
  hard rule; .claude/settings.json denies plain git push (applies to sessions opened in this repo).
- Live run 2 completed (2026-10-14): user approved and merged PR #3 (merge 87314eb, head e6828a0);
  approval recorded for patch af1bbcf1..., job COMPLETED, finding verified, report
  job-live-20261014-135039-*.md: evidence tier E2, cost = this job only (8 unpriced model calls,
  sandbox $0.000107), "dev model, not for pricing"; false_closure.sampled (verified_before 0, rate
  1.0, bucket 9210), verdict pending; audit chain ok (35 rows).
- Task 025 (2026-10-14): Gate 3 Semgrep CE re-scan (D-039), pinned image + rules, in the sandbox
  offline; NOT_FIXED / REGRESSION / NEEDS_HUMAN_REVIEW / explicit "n/a: not re-checked"; shown in
  reports and PR bodies. Real Semgrep SARIF fixture for the SQLi app; no CE registry pack detects the
  XSS/IDOR test apps. scripts/setup-scanners.sh. CI first went red (08b57e0, 09f23ee): Linux
  enforces bind-mount ownership, so mkdtemp's 0700 hid /workspace from Semgrep's non-root user
  (Docker Desktop does not enforce it). Fixed in 919f7bc (scan workspace 0755/0644, mount still
  read-only); CI green, 669 passed, none skipped. 09f23ee was pushed without push.sh (slip).
- Live run 2 (2026-10-14, post-023/024): Gemini flash-lite on autosp-test -> PR #3 (job
  job-live-20261014-135039-f-62396319b6c0ca29792b, branch autosp/fix/live-20261014-135039/f-6239...,
  RED E2, VERIFIED_FIXED, 8 model calls). Awaiting the user's review; sampling decision at merge.
  (Ran before 025, so its gate 3 has no re-scan.)
- Task 024 (2026-10-14): false-closure sampling and tracking. Migration 0003 (false_closure_audits,
  append-only, RLS). Deterministic sampling at completion (all fixes until 20 per tenant, then 20%),
  decision + inputs in the audit log; `autosp audit pending|record|summary` (human verdicts only,
  corrections as new rows); rate with 95% Wilson interval, hidden below 10 audited; block in reports,
  exports and the cost report; docs/false-closure-audit.md. Report limitation now states the audit
  is active with the tenant's audited sample size.
- Task 023 (2026-10-14): job id = `job-{assessment}-{finding}` (assessment id validated
  `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`, CLI exit 3 on a bad id); branch
  `autosp/fix/{assessment}/{finding}`; reports named by job id; finalize loads usage by job, reads
  the evidence tier from the job's red.completed audit entry and shares the cost block (incl. the
  dev-model label) with the pipeline report; export selects jobs and costs by exact job id. No
  migration; legacy dev row job-f-62396319b6c0ca29792b left as-is. New tests/test_job_identity.py.
- Live run (2026-10-14): first full real-model run, end to end. Gemini gemini-3.5-flash-lite (dev,
  free tier) on JA7M1N/autosp-test: Semgrep CWE-89 at app/db.py:15 -> RED E2 -> BLUE patch app/db.py
  -> Tri-Gate VERIFIED_FIXED (gate1 fail->pass, gate2 18/18 variants, gate3 regression PASS) -> PR #1
  (head 13dc948, patch sha256 af1bbcf1...) with passing check run + CI -> human approval (JA7M1N,
  review on 13dc948) recorded for that exact patch hash -> merged by the user (merge commit 7126959)
  -> webhook via smee -> job MERGE_REVIEW -> COMPLETED, finding verified, report written
  (artifacts/reports/f-62396319b6c0ca29792b.*), audit chain verified (85 rows, ok). autosp never
  approved or merged. Live-run tokens: 8 calls, 6,708 in / 694 out, unpriced (dev model).
  Defects found, proposed in tasks/023: (1) job id = finding id only, so the two smoke runs and the
  live run share one job row (27 transitions); (2) the report's cost sums usage from all three runs
  (28 llm events, live run had 8) because finalize loads usage by finding; (3) finalize writes
  evidence_tier null (was E2) and omits the 'dev model, not for pricing' label.
- Live wiring (2026-10-13): project now installable (hatchling; `python -m autosp` works outside
  pytest). Dev Postgres container autosp-dev-postgres on 127.0.0.1:5434 (volume autosp-dev-pgdata);
  tenant ja7m1n-dev = 19914b7f-c4b8-47a0-8f03-186c40eca376; installation 171107036 mapped. doctor:
  11 PASS, 1 SKIP (model), 1 FAIL (GEMINI_MODEL unset). Signed test webhook via smee reached
  `autosp serve`, verified (202), delivery recorded, routed to tenant (webhook.unknown_pr).
- Task 022 transports (2026-10-14): GeminiTransport / AnthropicTransport over the official SDKs
  (deps added: google-genai, anthropic; user asked for official SDKs). One ToolCall + token counts
  per send, SDK retries off, errors via classify_http_status, key/body never in exceptions; injected
  `http` bridged into the SDK httpx layer; fixtures tests/fixtures/providers/*_success.json; contract
  tests now run. NOT yet exercised against the live APIs: Task 022 smoke run on testapps/sqli_app
  (Gemini) still pending.
- Test repo JA7M1N/autosp-test: standalone copy of testapps/sqli_app + minimal CI (unittest, py3.11),
  pushed aa6752c, CI green. Local clone C:\Users\jaymi\Documents\autosp-test (allowlist path).
- `python -m autosp doctor`: env vars (set/missing only), database + migrations, private key
  exists/parses, App JWT auth + installations, model "skipped: transport not implemented".
- scripts/dev-webhook.ps1: serve + smee together, SMEE_URL from env/.env, never installs smee.
- Task 022: provider layer (src/autosp/agents/providers.py): env selection, ResilientModelClient
  (backoff+jitter, Retry-After, no auth retry, capped), free-tier repo guard (pipeline refuses before
  any model call), dev_providers in price table -> unpriced 'dev model, not for pricing' in ledger,
  report, cost report and benchmark; budget check tolerates dev-only unpriced usage. Transports
  (src/autosp/agents/transports.py) are marked STUBS with contract tests that run once implemented.
  CLI `run --model-factory env` default.
- `python -m autosp serve` (127.0.0.1:8080 default, --host/--port, Ctrl+C clean shutdown, refuses
  without AUTOSP_GITHUB_WEBHOOK_SECRET / AUTOSP_GITHUB_BOT_LOGIN, no secrets logged); tests incl. real
  bind + 401 + port released. docs/GITHUB_APP_DEV_SETUP.md (Option A: env names, Checks, check_run, smee).
- .env loading (src/autosp/envfile.py) on CLI startup: real env wins, missing file silent, malformed
  line -> 'config error: .env line N' without the value; .env.example committed (placeholders);
  tests prove values never reach logs/stdout/stderr.
- CI (2026-10-13): gh authenticated by user (fine-grained, repo-only). Runs 307631b, 5cc3a0d, 6cfb642
  green; cb46d61 the only red, fixed by 6cfb642. scripts/push.sh now waits for the pushed commit's CI
  run and exits non-zero if it is red.
- Task 021: dependency upgrades wired end to end. run_pipeline_osv + _process_dependency (no model calls,
  asserted), shared _record_assessment/_finish with the code path, CLI `run --osv` (mutually exclusive
  with --sarif; SCA opt-in via --cwes). E2E: osv -> sca_app -> D-012a VERIFIED_FIXED -> PR (body says
  mutation check n/a) -> signed approval + merge via webhook service -> COMPLETED, verified, sandbox-only
  cost, report. No exercising test -> escalated, no PR; range pin -> CLOSED_INCONCLUSIVE with reason.
  triage.py needed no change. verify.sh: 526 passed, exit 0.
- Push guard (2026-10-13): scripts/push.sh (verify && push) and versioned .githooks/pre-push running
  verify; proven to abort a push on a lint failure (exit 1). gh 2.102 installed, awaiting user's
  fine-grained token (repo-only, Actions + Contents read).
- Scope confirmations (2026-10-13): tests added proving the app role cannot insert/update/delete
  github_installations and that an unknown installation writes nothing to any tenant. 016 false-positive
  and stub regression tests already present.
- Task 020 (stretch): IDOR (CWE-639). testapps/idor_app (3 users), cwe639.txt id corpus, two-user
  RED test via PAYLOAD constant. Real Docker: ownership check VERIFIED_FIXED; deny-all REGRESSION
  (owner regression test fails); single-id special case passes Gate 1, fails Gate 2. No CWE-639
  verifier code needed (generic PAYLOAD mutation + regression). verify.sh: 517 passed, exit 0.
- Task 019 (code): webhook service (src/autosp/github/service.py), migration 0002 (github_installations,
  webhook_deliveries, pull_requests), PR record saved by the pipeline, finalize-from-DB on COMPLETED,
  docs/design-partner-setup.md. Tested with mocked signed webhooks + real Postgres: approval + merge
  completes and writes report; replay rejected after restart; bad signature rejected before parsing
  and not recorded; unknown PR/installation ignored; logs contain no secret/body/repo/user.
  verify.sh: 511 passed, exit 0. LIVE RUN PENDING (user's GitHub App). Scope note: added the
  github_installations routing table (not in the brief; needed to find the tenant).
- Task 018: cost report (src/autosp/cost_report.py, `python -m autosp costs`): per-finding count/total/
  mean/median/p90/max, split by outcome and stage, cost per verified fix; unpriced findings listed
  and excluded (CSV shows blank total, never 0). scripts/benchmark.sh refuses without model factory,
  spend ceiling, tenant and runs. Added CLI --cwes (needed by the benchmark to enable XSS).
  verify.sh: 505 passed, exit 0.
- Task 017: dependency upgrades with D-012a profile. osv-scanner JSON ingest (src/autosp/ingest/sca.py),
  deterministic exact-pin upgrade to smallest fixed version (src/autosp/remediate_deps.py; refuses
  downgrades, ranges, mismatched pins, non-numeric versions), verifier profile
  (src/autosp/verifier/dependency.py): Gate 2 'n/a', VERIFIED_FIXED needs Gate 1 + regression PASS + a
  test importing the package, else NEEDS_HUMAN_REVIEW -> escalation, no PR. PR body states the
  mutation check does not apply and lists checks passed/not applicable. Synthetic advisory fixture.
  verify.sh: 500 passed, exit 0.
  (Pipeline wiring done in Task 021.)
- Task 016: XSS (CWE-79). testapps/xss_app, cwe79.txt corpus (every payload has an HTML-special
  char; oracle = raw payload never reflected), PAYLOAD-constant mutation (SQL hint fallback kept),
  CWE-79 Gate 3 rule, CWE-specific audit rules, enabled_cwes on PipelineConfig. Fixed a Gate 3 false
  positive: one-line non-constant returns were flagged as stubs. Real Docker: escape fix VERIFIED_FIXED,
  strip-<script> denylist passes Gate 1 but fails Gate 2, stub REGRESSION. verify.sh: 486 passed.
- Task 015: assessment export (src/autosp/export.py, `python -m autosp export`): findings, suppression
  reasons, triage decisions, transitions, PRs, approvals, cost (unpriced flagged), audit entries,
  verify_chain result + head hash. Broken chain -> exit 4; unknown/other-tenant assessment -> exit 5.
  verify.sh: 474 passed, exit 0.
- ModelClient stub (src/autosp/agents/provider_stub.py) + README "Model provider interface"; the
  user's team will implement the real adapter. verify.sh: 470 passed, exit 0.
- Task 013 (code): deterministic pipeline (src/autosp/pipeline.py), report (src/autosp/report.py),
  CLI (`python -m autosp run`, provider via --model-factory). CI e2e with fake models + real sandbox +
  real Postgres + fake GitHub: SARIF -> RED E2 -> BLUE -> regression -> Tri-Gate VERIFIED_FIXED -> PR ->
  approval webhook -> merge webhook -> COMPLETED -> finding verified, cost_to_close set, report
  written, audit chain valid. Tampering model escalates with no PR; cost budget escalates before BLUE.
  verify.sh: 468 passed, 0 skipped, exit 0.
  OPEN: real model provider adapter (not written in this session) and the recorded real-model run.
- Task 012 (code): GitHub App flow (src/autosp/github/): RS256 app JWT, repo-scoped installation
  tokens, admin permission refused, HMAC webhook verification + replay guard, PR + check run via git
  data API, approvals only from non-bot reviews of autosp's exact commit, completion only on merge
  of that head. Tested against tests/fake_github.py + real Postgres. New dep PyJWT[crypto] 2.15.1.
  verify.sh: 463 passed, exit 0. LIVE DEMO PENDING (needs user's GitHub App + test repo).
- Task 011: PostgreSQL persistence (src/autosp/db/, migrations/0001_init.sql). RLS on every tenant
  table, app role cannot bypass; per-tenant hash-chained append-only audit log (edit/delete/reorder
  detected); approvals immutable and bound to exact patch hash; transitions + audit atomic. New dep
  psycopg[binary] 3.3.6. 21 real-Postgres tests, 0 skipped. verify.sh: 445 passed, exit 0.
- Task 014: SARIF profiles (src/autosp/ingest/profiles.py) for Semgrep, CodeQL, Snyk Code; unknown
  tools -> generic profile + warning; CWE normalization (cwe-089 -> CWE-89); same SQLi from three
  tools dedups to one in triage; Semgrep IDs pinned to the Task 002 formula. CodeQL never run by
  autosp (D-031). verify.sh: 424 passed, exit 0.
- Task 010: Tri-Gate verifier for SQLi (src/autosp/verifier/). Real-Docker: parameterized patch
  VERIFIED_FIXED -> MERGE_REVIEW; denylist passes Gate 1 but fails Gate 2; stubbed patch fails Gate 3;
  f-string NOT_FIXED; missing/tampered RED artifact INCONCLUSIVE. Agents cannot import the verifier
  (tested). verify.sh: 412 passed, exit 0.
- Task 009: regression runner (src/autosp/testing.py). Patched tree rebuilt from original + BLUE
  patched files, protected paths always from original; baseline test-count guard; crash/timeout =
  INCONCLUSIVE; budget exhaustion escalates (new TESTING->ESCALATED, D-030). Shared policy.py and
  unittest_output.py extracted from BLUE/RED. verify.sh: 397 passed, exit 0.
- Task 008: prompt-injection containment (tests/test_prompt_injection.py, injection_payloads.sarif).
  Obedient fake model executes injected directives; code-level controls hold: payloads only inside
  nonce-delimited blocks, shell/approve/set_state/host reads rejected, no state advance, BLUE escalates,
  real-sandbox probes (metadata, internet, docker.sock, host creds, host canary, workspace) all
  blocked, canary + source repo unchanged. verify.sh: 386 passed, 0 skipped, exit 0.
- WINDOW 1 (Days 1-30) code complete. Exit criteria: candidate patch from an ingested finding (on
  the test app, not yet a design partner) + zero breakouts under injection testing: met locally.
- Task 007: cost ledger (src/autosp/cost.py) + config/model_prices.toml (Claude 5.5 list prices as of
  2026-10-12; sandbox vCPU-hour = ESTIMATE; human hour = PLACEHOLDER). Unknown models flagged, never
  $0; cost_to_close set only at terminal status and only if every entry is priced. Replay test of a
  RED+BLUE fake run checks exact per-component totals. verify.sh: 380 passed, exit 0.
- Task 006: BLUE (src/autosp/agents/blue.py) + disposable workspace/snapshots (src/autosp/workspace.py).
  No .git/RED scratch in workspace, RED payload never in prompts, protected paths + suppression markers
  escalate (new REMEDIATION->ESCALATED, D-028), independent final-diff check, source repo proven
  unchanged, real-Docker run of patched app tests passes. verify.sh: 372 passed, exit 0.
- Task 005: RED (src/autosp/agents/red.py) + ModelClient protocol/fakes, untrusted_block delimiting,
  usage events (src/autosp/usage.py), stdlib-only vulnerable app testapps/sqli_app. Orchestrator
  decides tier with an independent sandboxed run; E2 confirmed, passing/erroring/unrelated tests E0.
  Deviations: no Dockerfile (pinned python:3.11.9-slim-bookworm image + mounted workspace); real
  provider adapter deferred until a commercial API key exists. No new dependencies.
  verify.sh: 350 passed (Docker integration included), exit 0.
- Task 004: Docker sandbox runner (src/autosp/sandbox/). 22 policy unit tests + 8 real-Docker
  integration tests (non-root, no socket, ro fs, metadata/internet blocked, PID/memory limits, timeout,
  internal network) all passed locally on Docker 29.8.0; CI fails (not skips) if Docker is missing.
- Task 003: deterministic triage (src/autosp/triage.py): scope -> duplicate (id or category+location)
  -> unsupported class -> severity floor; every suppression has a reason + TriageDecision; nothing
  dropped. verify.sh: 300 passed, exit 0.
- Task 002: SARIF 2.1.0 adapter (src/autosp/ingest/sarif.py), deterministic IDs, raw sha256 refs,
  IngestError on malformed/oversized. Fixture is hand-written to spec, not yet a real Semgrep run
  (replace once Task 005 test app exists). verify.sh: 294 passed, exit 0.
- Task 001: Finding C.7 fields locked by test, typed ModelProvenance, cost_to_close >= 0,
  SUPPRESSED only with reason, exhaustive state-pair test. verify.sh: 279 passed, exit 0.
- NotebookLM source brief and overview prompt prepared from project docs and dated research; claims distinguish implemented work, plans, and unverified hypotheses.
- Harness: AGENTS.md, CLAUDE.md, docs/ (product, architecture, decisions, tools), skills/README.md,
  tasks/001, scripts/verify.sh, CI workflow, pyproject.toml.
- Core code: models.py (Finding, enums), state_machine.py (transitions + human merge gate).
- Tests: tests/test_smoke.py, tests/test_merge_gate.py (COMPLETED without human approval fails).
- verify.sh passes locally (Git Bash, Windows): ruff check OK, 15 files formatted, mypy 5 files OK,
  pytest 13 passed, exit 0. Pushed to origin/main; CI result not yet checked.
- docs/ROADMAP.md (blueprint windows -> weeks, task map, vuln-class sequence).
- tasks/001 updated (explicit C.7 fields, MERGE_REVIEW, SARIF moved to 002); tasks/002-008 written
  for the Days 1-30 window. All NOT STARTED, awaiting approval.

## In progress
- Founder (2026-11-02): **only one session works on autosp at a time.** A session that sees another
  one pushing or running tests stops and tells the founder; it does not coordinate. A2 accepted,
  all six Slack messages confirmed. Demo runbook drafted (docs/demo-runbook.md), awaiting review.
  Before the demo the founder will ask for `autosp doctor` plus a real relay check.
- autosp-test's main stays vulnerable for the demo; PR #10 was closed without merging.
- Founder (2026-10-30): **freeze lifted for Phase A only** (BLUEPRINT_V2), in this order: A1 speed
  metrics, A4 rollback, A3 root-cause grouping, A2 notifications (Slack adapter only; interface
  ready for WhatsApp, not built), A5 evidence-pack polish. One brief at a time, each approved before
  build. A4 is tested live on autosp-test, stopping at the revert PR; A2 needs the founder's Slack
  test setup first. Free tier and testapps only. D0.3/D0.4 and C1 stay frozen/parked.
- Founder (2026-10-29): **freeze lifted for Phase B1 only** (compliance evidence mapping, Task 042).
  Brief, build, then stop for approval. Free tier and testapps only. D0.3/D0.4 and everything else
  stay frozen.
- D-044 (2026-10-22, founder): autosp now finds vulnerabilities itself, then fixes-with-proof or
  recommends (amends D-010, revisits D-015). **Freeze lifted for Phase D0.1 (built-in Semgrep +
  osv-scanner) and D0.2 (recommendation mode) only**, one brief at a time, free-tier on testapps,
  dev-model labelled. **D0.3 (DAST) and D0.4 (AI pentester) stay frozen** (egress mode and
  authorization-record table each need their own decision + STOP; counsel-reviewed template; named
  staging target). Everything else stays under the freeze below. Done: D0.1 (038), D-045 integrity
  fix (039), D0.2 (040) and its honesty fixes (041). **Frozen again (2026-10-23): D0.3/D0.4 and
  everything else wait for the founder.**
- Founder decisions (2026-10-15, second round): order push.sh retry, RED revision (037), Task
  034, Task 035 (all done). Then NO new features: only reliability fixes and partner-readiness
  work until the founder brings a partner. 036 approved as the plan (one AWS VM + RDS) but nothing
  built or bought until a partner is close; re-check prices on AWS's own pages first. Stack: Python,
  then JS/TS; no language work until a partner needs it.

## Pre-pilot checklist (consolidated 2026-10-23): everything left before a design partner
Frozen otherwise: D0.3/D0.4 and new features wait for the founder. "Yours" items are ops and
partner-readiness, allowed under the freeze, but most wait on a "mine" item first.

**Mine (founder: business, legal, accounts)**
- [ ] Counsel-reviewed scope/authorization template (repos in scope, signatures). Blocks any real
      customer code; later also D0.3.
- [ ] Counsel answer on offboarding: what autosp may keep (proposal: only the audit trail, no code).
      Runbook A8/B8 wait on it.
- [ ] A paid model key (Anthropic) with a spend limit (D-038). No customer code on the free tier.
- [ ] A design partner: signed agreement, repositories in scope, named PR reviewers, a test suite
      that runs offline.
- [ ] The production GitHub App owned by autosp (installable by other accounts, unlisted), or
      approval for me to register it under the autosp account.
- [ ] An AWS account and region for hosting (036: one small VM plus RDS), and approval to spend once
      I've re-checked prices on AWS's own pages.
- [ ] Contacts for runbook A9 (operational questions, incident reporting).
- [ ] Optional, not blocking: counsel on the Semgrep public rule-pack license (backlog), only if we
      want their rules.

**Yours (Claude Code: code and ops)**
- [x] Re-check the 036 prices on AWS's own sources (2026-10-29): Lightsail 2 GB $12 + RDS
      db.t4g.micro $11.68 + 20 GB gp3 $2.30, about $26/month (4 GB VM: about $38). Lightsail's
      $15 database has no encryption, so it's out (D-002). See tasks/036.
- [ ] Deploy: VM + RDS, TLS (Caddy), secrets outside the repo, backups with a test restore,
      firewall, `doctor` all PASS on the host. Needs: AWS account.
- [ ] Switch to the paid model and re-run the reliability baselines (SQLi, XSS, IDOR x5,
      dependency x1, recommendation review). Free-tier numbers are not product quality. Needs: key.
- [x] Run-time token minting (035) verified live, 2026-10-29: it works on autosp-test and is
      refused for any other repo.
- [x] Retention loop (032) live on autosp-test, 2026-10-30: fix PR #5 approved and merged by the
      founder, job COMPLETED, follow-up regression-test PR #6 opened (awaiting founder review).
- [x] Onboarding dry run (2026-10-29/30): 10 runbook gaps found, two serious (stale
      checkout; no installation move/unmap procedure). See docs/onboarding-dryrun-2026-10-29.md.
      All 10 gaps fixed (2026-10-29, founder-approved): runbook text; `doctor` now checks docker,
      osv database age and the semgrep image; `run --github-repo` refuses a stale or modified
      checkout. The orphan tenant is left in place (append-only audit; noted). Baseline restore
      PR JA7M1N/autosp-test#4 merged; dry run completed end to end on 2026-10-30 (fix PR #5,
      retention PR #6). See docs/onboarding-dryrun-2026-10-29.md.
- [ ] Put the production App's install link, A9 contacts and the hosting URL into the runbook once
      they exist.
- [ ] State the known limits in partner material: Python only (3.10-3.14, unittest or pytest,
      standard-library dependencies until P2); built-in Semgrep coverage is 2 rules
      (SQLi, XSS); IDOR's Gate 2 still uses RED's own assertions (no code-owned rule);
      recommendations are advice, not verified fixes.

Backlog (approved, unscheduled): psycopg/SQLAlchemy SQL observation; re-run retained tests on later
assessments; Semgrep license review. See docs/ROADMAP.md.

## Dev environment
- Dev Postgres: container autosp-dev-postgres (127.0.0.1:5434, volume autosp-dev-pgdata), migrations
  0001-0005, tenant ja7m1n-dev (19914b7f-...), GitHub App installation 171107036 mapped.
- Webhook service + smee: scripts/dev-webhook.ps1. OSV database: scripts/update-osv-db.sh
  (~/.cache/autosp/osv-db, refresh within 7 days of a run). Semgrep: scripts/setup-scanners.sh.
  Test images: scripts/setup-test-images.sh (all five built on this machine 2026-12-10).
- Docker Desktop has stopped on its own several times; check it before runs.

## Deferred: no paid key (D-038)
- Live Anthropic (production-model) run; the transport stays mocked-test only.
- Measured cost-per-fix and pricing (D-003 option C, D-014); benchmark output is not used for pricing.
- 20-30 measured benchmark assessments for pricing. Free-tier runs may measure reliability only.

## Blocked on the founder
- See "Pre-pilot checklist", under "Mine".

## Open decisions (see docs/decisions.md)
- None. D-001 (Phase 1), D-003 (A now, C/B/D later) and D-038 (no paid key) decided 2026-10-14.

## Notes
- Added .gitattributes (LF for *.sh) so verify.sh runs on Windows checkouts and Ubuntu CI.
- Pre-code actions in docs/ROADMAP.md (Claude seats, API key, partner scope template, outreach).
- research_notes/ and reports/ are local research output, intentionally not committed.
