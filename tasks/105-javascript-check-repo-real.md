# Task 105: check-repo on 5 real open-source JavaScript repos

Owner: founder (JavaScript pack, D-100). Status: PROPOSED 2026-12-25, waiting for the founder's
answers (section 6). Builds on Tasks 100 to 104 (D-101 to D-110). No model call, no paid service:
`autosp check-repo` runs only the repo's own suite in the sandbox (Task 055).

## 1. Goal
Find out how many real JavaScript repos autosp can work on today, and what to fix first. For 5 real
open-source repos: READY, or NOT READY / REFUSED with check-repo's reason, and one ranked list of
fixes across them. Python's P5 readiness work (Tasks 057, 058) is the model.

## 2. Repos (proposed; facts read from GitHub's API on 2026-12-25)
A mix of npm, pnpm and yarn; Jest, Vitest, Mocha and node --test; with and without a database.
All are JavaScript (TypeScript is Rudra's), public, maintained in 2026.

| # | Repo | Lock / manager | Runner | Database | Why it's here |
|---|---|---|---|---|---|
| A | testjavascript/nodejs-integration-tests-best-practices | package-lock.json (npm) | Jest | Postgres (`pg`, Sequelize) | services = ["postgres"], D-051 |
| B | addyosmani/critical | pnpm-lock.yaml 9.0, packageManager pnpm@11.5.0 | node --test | none | pnpm 11; pnpm-workspace.yaml with catalogs and overrides; puppeteer (install script) |
| C | axios/axios | package-lock.json (npm), "type": "module" | Vitest | none | ES modules, a large real suite |
| D | danielfsousa/express-rest-boilerplate | yarn.lock v1 | Mocha (through nyc and cross-env) | MongoDB (mongoose) | yarn 1; a database autosp has no service for |
| E | webpack/webpack | yarn.lock v1, packageManager yarn@1.22.22, .yarnrc | Jest | none | a large yarn 1 lock (near the 3000-package limit?) |

Spares if one can't be cloned or is unsuitable: hagopj13/node-express-boilerplate (yarn 1, Jest,
MongoDB), louislam/uptime-kuma (npm, node --test, SQLite through an install script),
tj/commander.js (npm, node --test), winstonjs/winston (npm, Jest). Known refusals, not cloned
(each fact is enough on its own): chartjs/Chart.js (pnpm 12), sveltejs/svelte (pnpm workspace),
prettier/prettier (yarn 4, berry).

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

## 7. Results
(empty until the runs)
