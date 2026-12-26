# Task 105: check-repo on 5 real open-source JavaScript repos

Owner: founder (JavaScript pack, D-100). Status: APPROVED 2026-12-26 with the answers in section
6a; built and run 2026-12-26 (section 7). Builds on Tasks 100 to 104 (D-101 to D-110). No model call, no paid service:
`autosp check-repo` runs only the repo's own suite in the sandbox (Task 055).

## 1. Goal
Find out how many real JavaScript repos autosp can work on today, and what to fix first. For 5 real
open-source repos: READY, or NOT READY / REFUSED with check-repo's reason, and one ranked list of
fixes across them. Python's P5 readiness work (Tasks 057, 058) is the model.

## 2. Repos (as run, 2026-12-26; C, D and E replaced per answer 1)
Four of the five are Node servers with Postgres. Picked with GitHub's code search and API (free),
in about 20 minutes; cloned `--depth 1` into `../p5/js-<letter>`.

| # | Repo @ commit | Server | Lock | Runner (`npm test`) | Database |
|---|---|---|---|---|---|
| A | testjavascript/nodejs-integration-tests-best-practices @ 2117875 | Express | package-lock.json v2 | jest | Postgres (Sequelize) |
| B | addyosmani/critical @ 9220d21 | none (a library and CLI) | pnpm-lock.yaml 9.0, packageManager pnpm@11.5.0 | node --test | none |
| C | UKForeignOffice/loi-user-service @ 8c7164f | Express 5 | package-lock.json | vitest run --coverage | Postgres (pg, Sequelize) |
| D | FlowFuse/file-server @ 2a33ed2 | Fastify | package-lock.json v2 | mocha | Postgres (pg, Sequelize) and SQLite |
| E | embbnux/kails @ 4c2eb57 | Koa | yarn.lock v1 | mocha (through babel-node) | Postgres (Sequelize), Redis |

The 2026-12-25 proposal (axios, express-rest-boilerplate with MongoDB, webpack) was dropped.
Other candidates checked and not used: peretch/testing-express-sequelize (mysql2, 2021),
ProboCI/probo-db, heroku/app-innovation-workshop (yarn 1, Express, pg, Mocha; a spare for E).

## 3. Method
1. Clone each at its default branch, `--depth 1`, into `C:\Users\jaymi\NexArise\p5\js-<letter>`
   (no GitHub repo is created; nothing is pushed). Record the commit hash.
2. Run `autosp check-repo --repo <clone> --authorization p5-js-readiness --json` with the
   repo's settings in a local tenant_policies entry: `language = "javascript"`, `dependencies =
   "auto"`, `test_runner` per the table (operator setting, D-101), `services = ["postgres"]` for
   A only. No setting is changed to make a repo pass; each change tried is reported as a finding.
3. One repo at a time (Windows Docker is slow at unpacking; no parallel runs), the networked fetch
   only for registry.npmjs.org tarballs (D-102). No model client exists in check-repo.
4. Report per repo: READY / NOT READY / REFUSED, the exact reason line, packages installed, time
   taken, and the first fix. Then one ranked list of fixes, by how many repos each unblocks and
   its size (S/M/L).
5. Results go into this file's section 7 and PROGRESS.md; the clones and their caches stay in p5/
   (not committed).

## 4. What I expect (to be checked, not assumed)
- A: the suite may need a fixed DATABASE_URL name or its own docker-compose; autosp gives
  `$DATABASE_URL` only.
- B: REFUSED or NOT READY: puppeteer's install script (operator allow list), and the pnpm
  overrides live in pnpm-workspace.yaml (install reads the lock, so likely fine).
- C: Vitest from the lock should work; browser tests (if any are in the default run) won't.
- D: NOT READY: MongoDB is not a service autosp offers; nyc wraps mocha (runner detection).
- E: the package limit (3000) or the 10-minute fetch, else READY for a subset.

## 5. Cost and risk
Free: registry downloads and GitHub clones only. Disk: the npm cache and clones, a few GB at most.
Risk: none to the repos (read-only clones, no PRs); the cache is hash-checked.

## 6. Questions for the founder
1. **Repos:** these 5, or swap any (spares in section 2)? Is webpack (very large) worth a slot, or
   should E be a smaller yarn 1 app?
2. **Runner setting:** use the runner the repo's `npm test` runs (my proposal), or let check-repo's
   own detection pick it and report a mismatch as a finding?
3. **MongoDB (D):** record it as "not supported" and move on (my proposal), or is a MongoDB
   service worth a brief of its own if several repos need it?
4. **Partial suites:** when a repo's default command also runs browser or e2e tests, may the
   operator `args` narrow the run to the unit tests (reported as such), or must the whole default
   suite pass to count as READY?
5. **Fixes:** report only (my proposal), or also build the S-sized fixes in the same task?

## 6a. The founder's answers (2026-12-26)
1. **Repos:** customers run servers, so at least 3 of 5 are small or medium Node servers, ideally
   with pg or mysql2. Keep A and B. Replace webpack with a smaller yarn 1 server app, axios with a
   server that uses Vitest, and D with a Mocha app on Postgres or MySQL (MongoDB would teach
   nothing). If no good match within about 30 minutes, keep the original and say so.
2. **Runner:** the operator setting follows what `npm test` runs; repo files never choose it.
   check-repo may add a one-line hint when they don't match.
3. **MongoDB:** recorded as not supported in the gaps doc (L3). No brief.
4. **Browser or end-to-end tests:** the operator may narrow the run to unit and integration tests.
   That is "READY (narrowed)" with what was left out, never plain READY.
5. **Fixes:** run all 5 first and record the results; then fix the small problems in the
   founder's code and run again, before and after. Anything big is a proposal, not built. Never
   edit a cloned repo or weaken a check to make it READY.
Also in this push: the evidence pack's "no regression-test PR yet" for JavaScript (wrong since
Task 103).

## 7. Results
Before: Task 104's code (a2b756c), settings as CLI flags. After: this task's fixes, settings recorded
in config/tenant_policies.toml (`p5/js-*`, dev tenant). Times are the whole check-repo, cold npm
cache, Windows Docker; a READY run includes two suite runs. Output: `../p5/out105/`.

| Repo | Before | After | Why (after) | Secs before / after |
|---|---|---|---|---|
| A (Express, Jest, Postgres) | REFUSED | REFUSED | 21 package-lock.json entries have a sha1 integrity only; the fix line now works | 11 / 8 |
| B (critical, node --test) | NOT READY (48 pass, 12 errors) | READY (narrowed) | 48 pass, twice; left out: 11 Playwright tests in 3 files and 1 test routed to the browser engine | 358 / 322 |
| C (Express 5, Vitest, Postgres) | REFUSED | READY | 149 pass, twice; @parcel/watcher's script skipped (operator setting), vite's temp file fixed in code | 12 / 295 |
| D (Fastify, Mocha, Postgres) | REFUSED | REFUSED | 2 lock entries with no resolved URL or integrity; the message and fix line are now right | 6 / 6 |
| E (Koa, Mocha, Postgres) | REFUSED | REFUSED | 104 yarn.lock entries have a sha1 integrity only; the fix line now works | 8 / 5 |

Before, the causes were: A, the same 21 entries, with a fix line that does nothing (npm 11 says "up
to date" and keeps them); B, 12 errors, all Playwright's missing Chromium; C, @parcel/watcher's
install script; D, "help-me@4.2.0: from None"; E, the 104 entries, with "delete yarn.lock" as the
fix (a full re-resolve).

**Projected (not counted):** A, D and E with the lock refreshed by autosp's new fix line, in a
copy (`../p5/proj105`, never the clone), same settings:
- D: REFUSED, sqlite3@6.0.1 needs its native install script (D-104). The Postgres tests can't be
  reached: the package is in the lock whichever database the run uses.
- E: REFUSED after a 565 s fetch: bcrypt@5.1.0 (native, `node-pre-gyp install`), plus core-js and
  es5-ext postinstall messages. Behind that: mocha runs through babel-node (JSX and a Babel
  config), Redis, and a database configured by separate host, user and password variables.
- A: REFUSED, first by three install scripts that only print or check versions (@nestjs/core,
  es5-ext, protobufjs; listed as an operator would, projection only), then by the unpack step:
  1179 packages took over its 600 s limit on this Windows Docker (C's 298 took about 2 minutes).
  Not measured on Linux. Behind that, read in its code: Jest's globalSetup starts Postgres with
  docker-compose on port 54310, then runs migrations and seeds; and the root `jest` also runs the
  repo's other recipes (a NestJS one in TypeScript).

**What the runs found, by repo count:**
1. Old lock entries (A, D, E; 3 of 5): sha1-only integrity or entries without resolved/integrity.
   npm 11 and yarn 1.22 keep them when they regenerate, so the old fix lines did nothing. Fixed:
   the message names the problem and the fix line says to delete those entries and reinstall
   (tested on all three real locks; npm kept every version, yarn moved 7 within their ranges).
2. Native modules (D sqlite3, E bcrypt; 2 of 5): refused by design (D-104). Big: see 8.
3. vitest with a config file (C): vite 6+ writes the compiled config under node_modules, which is
   read-only. Fixed: `--configLoader runner` for vitest 3.1 and later.
4. Browser tests (B): Playwright's Chromium isn't in the image. Handled by narrowing (D-111).
5. Install scripts that only print a message (A, C, E): the operator lists them, as designed.
6. A large lock on Windows Docker (A, projected): 1179 packages ran past the 600 s unpack limit,
   and the message ended in an empty colon. Fixed: it names the limit and the package count.

## 8. As built
- **Fixed in code:** the lock messages and fix lines (npm.py, locks.py); vitest's in-memory
  config (runners.py, testplan.py); READY (narrowed) with `test_left_out` / `--test-left-out`
  (check_repo.py, testplan.py, tenant_policy.py, cli.py); the runner hint (runners.py,
  check_repo.py); the unpack timeout's message (npm.py); the evidence pack's JavaScript line
  (evidence_pack.py).
- **Operator settings, not code:** B's narrowing (`--test-skip-pattern` and the file list), C's
  @parcel/watcher, A's three postinstall scripts (projection only).
- **Differences from the brief:** the repo mix (answer 1); results compare a before and an after
  round instead of one run; projected runs on copies were added to find the next blocker; the
  runner hint and READY (narrowed) are code (D-111).
- **Proposals, not built:**
  - *Native modules* (sqlite3, bcrypt, and likely most servers that hash passwords): run the
    install scripts of an operator-approved list in the networked fetch sandbox (D-102's first
    step), keeping the result hash-pinned; or carry prebuilt binaries for the commonest few. L.
  - *Suites that start their own services* (A's Jest globalSetup runs docker-compose, then
    migrations) and *databases configured by separate variables* (E): give the operator the
    service's host, port, user, password and database as named variables, and a pre-test command
    for migrations. M.
  - *Old locks:* offer the refreshed lock as a PR the customer merges, instead of a fix line. M.
  - *Redis service* (E): like Postgres and MySQL (D-051, D-105). M.
  - *A browser image* for Playwright suites, instead of narrowing. L.
- **Not covered:** pnpm locks with sha1 entries (no real example found; the old fix line stays);
  the unpack limit (600 s) is unchanged: A's timeout is on Windows Docker only, unmeasured on
  Linux; the runner hint reads only `scripts.test`, not a script it calls (E's `npm run mocha` matches by
  name); a narrowed run's verified fix doesn't yet say in the PR or evidence pack that the suite
  was narrowed.
