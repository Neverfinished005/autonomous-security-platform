# Task 104: pnpm and yarn lock files for JavaScript

Owner: founder (JavaScript pack, D-100). Status: PROPOSED 2026-12-24, waiting for the founder's
answers (section 4). Builds on Task 100 (D-102, npm packages for tests from package-lock.json) and
Task 102 (D-108, npm lock upgrades). No model call, no paid service.

## 1. Goal
A JavaScript repo that locks with pnpm (`pnpm-lock.yaml`) or yarn (`yarn.lock`) can be tested,
verified and fixed the way an npm repo is today: its locked packages installed for the tests
(hash-checked, no install script, network none), and, opt-in as before (`SCA`), a vulnerable
package upgraded through a new lock that autosp checks in code.

## 2. What exists and what's missing
- Exists: `node/npm.py` checks package-lock.json (registry.npmjs.org tarball, sha512 integrity, no
  links), fetches every tarball by hash into a cache in a networked run, unpacks them into a
  `node_modules` tree at the lock's own paths, never runs an install script (D-102).
  `node/relock.py` re-locks with npm (D-108). osv-scanner already reads pnpm-lock.yaml and
  yarn.lock, so findings in them would ingest.
- Missing:
  1. `read_lock` refuses yarn.lock, pnpm-lock.yaml and bun.lock by name (npm.py:104-108). Those
     repos can't run tests at all today; check-repo says so.
  2. Neither lock records a `node_modules` layout. package-lock.json lists every
     `node_modules/...` path. pnpm-lock.yaml lists packages and their dependency edges (pnpm's own
     layout is a symlinked `.pnpm` store). yarn.lock (classic) lists `name@range` entries with a
     tarball URL and integrity, and no layout. Yarn 2+ ("berry") uses Plug'n'Play by default (no
     `node_modules` at all) and records a checksum of its own zip, not of npm's tarball.
  3. No pnpm or yarn binary in autosp's Node images. Node 22 and 24 carry corepack (which
     downloads a manager at run time); Node 26 doesn't carry it.
  4. Upgrades (D-108) run npm only.

## 3. Design (proposed)
Two pushes.
- **Push 1: install for tests.**
  - Supported: pnpm-lock.yaml `lockfileVersion: '9.0'` (pnpm 9 and 10) and yarn.lock v1 (yarn
    classic 1.22). Refused by name: yarn berry (Q3), older pnpm lock versions, bun, git, URL and
    local-path dependencies, workspaces (as D-108).
  - Trust as Task 100: every package from the npm registry with a sha512 integrity in the lock,
    checked on every fetched tarball; no install script runs (D-102's allow list applies).
  - Layout (Q1): autosp builds a hoisted `node_modules` itself from the lock's dependency graph
    (one copy of each name at the top, the others nested under the parent that needs them, as
    npm does), with the existing unpack code. No package manager runs.
- **Push 2: upgrades.** Re-lock as D-108 with the repo's own manager, given only package.json and
  the lock, registry.npmjs.org only, scripts off: `pnpm update NAME --lockfile-only
  --ignore-scripts` for pnpm. Yarn classic has no lockfile-only mode (Q4). The new lock is checked
  in code as D-108 (registry, integrity, only the target and what it needs changed).
- **Shared code:** none expected beyond `deps.prepared` dispatching on the lock file found
  (founder's). Rudra's TypeScript pack would get it through the same Node base.

## 4. Questions for the founder
1. **Layout:** autosp hoists from the lock and no manager runs (proposed), or the real pnpm/yarn
   runs offline in the sandbox against a store autosp filled with hash-checked tarballs? Hoisting
   is simpler and runs no third-party code on the lock, but it is laxer than pnpm's strict
   layout: a package that requires something it doesn't declare works under autosp and fails
   under pnpm. The real manager is faithful but needs its binary in the image and runs it on the
   customer's lock (network none).
2. **Versions:** pnpm lock 9.0 and yarn classic v1 only in push 1, everything else refused by
   name. Agree?
3. **Yarn berry:** its lock has no npm integrity (a checksum of yarn's own zip), so autosp can't
   check a fetched tarball against it. Refuse berry by name (proposed), or trust the registry's
   own integrity for berry repos?
4. **Yarn classic upgrades:** no lockfile-only mode. Run `yarn upgrade NAME --ignore-scripts` in a
   throwaway networked sandbox and keep only yarn.lock (D-108's other conditions unchanged), or
   send yarn classic upgrades to a human with the target version named?
5. **Manager binaries (push 2, and Q1 if the real manager runs):** pinned pnpm and yarn tarballs
   from the npm registry, checked by integrity and built into autosp's Node images (proposed), or
   corepack (absent from Node 26, and it downloads at run time)?
6. **`packageManager` in package.json** (for example `pnpm@10.12.1+sha512...`): honour its major
   and run autosp's pinned version of that major, refusing a major autosp doesn't carry
   (proposed)?
7. **registry.yarnpkg.com:** yarn classic locks often point there (yarn's proxy of the npm
   registry). Accept those URLs, fetch from registry.npmjs.org and check the lock's integrity
   (proposed), or refuse them?

## 5. Commits (two pushes)
1. This brief.
2. Push 1: lock readers and checks for pnpm 9.0 and yarn v1, hoisting, `prepared` dispatch,
   check-repo messages; testapps `node_pnpm_app` and `node_yarn_app` (the same small app and
   dependency set as an npm one); docs (D-110), PROGRESS.md.
3. Push 2: re-lock with pnpm (and yarn per Q4), the new-lock checks, the osv pipeline end to end.

## 6. Tests
- Each lock's refusals named: a non-registry tarball, no integrity, a git/URL/path dependency, a
  workspace, berry and other versions, an install script not allowed.
- The same dependency set installed from package-lock.json, pnpm-lock.yaml and yarn.lock gives
  the same packages and versions; the app's suite passes on the Node image from each.
- Push 2: a lodash finding in each lock goes through the whole pipeline with scripted model
  responses (verified with a PR, or a human with the reason).

## 7. Cost and risk
No paid service; registry downloads only. The main risk is a layout that differs from what the
customer's manager builds (Q1): a test that passes in autosp's sandbox might not in their CI,
which matters for RED's test and Gate 3's regression run. Running the real manager offline removes
that risk at the cost of running it on untrusted input.
