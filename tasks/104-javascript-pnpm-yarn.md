# Task 104: pnpm and yarn lock files for JavaScript

Owner: founder (JavaScript pack, D-100). Status: APPROVED 2026-12-25 with the founder's answers
(section 4a, D-110), built in one push (section 8, "As built"). Builds on Task 100 (D-102, npm packages for tests from package-lock.json) and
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

## 4a. Founder's answers (2026-12-25)
1. Layout: autosp hoists from the lock; no package manager runs for tests. For pnpm repos, a
   package that BLUE's patch or RED's test imports and package.json doesn't declare is never
   passed: a human, with the package named.
2. Versions: pnpm lock 9.0 and yarn v1 only, everything else refused by name. yarn v1 entries with
   no sha512 integrity are refused, saying how to refresh the lock.
3. Yarn berry: refused by name.
4. Yarn classic upgrades: the throwaway networked sandbox, keeping only yarn.lock, with all of
   D-108's conditions. First check that `yarn upgrade NAME` really updates an indirect dependency;
   if not, remove that package's entries from the lock copy and let `yarn install
   --ignore-scripts` resolve them again. If neither works safely, a human gets the target version.
5. Manager binaries: pinned tarballs checked by integrity, used only for upgrades. No corepack.
6. packageManager: its major with autosp's pinned copy; a major autosp doesn't carry is refused.
   No field: the lock's own version. More than one lock and no packageManager: refused, naming
   the files.
7. registry.yarnpkg.com: accepted, fetched from registry.npmjs.org, checked against the lock.
8. One push, not two (section 5's two pushes became one).

## 5. Commits (two pushes, as proposed; built as one push)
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

## 8. As built (2026-12-25, one push)
- `node/locks.py`: which lock (packageManager, else the only kind present), the pnpm 9.0 and yarn
  v1 readers into npm.py's `Lock`, every problem named at once, and the hoisted layout (`hoist`):
  breadth first, each package at the highest folder its parent sees that hides no copy another
  package already relies on, else under its parent; checked at the end against Node's own lookup.
  pnpm-lock.yaml is read with PyYAML's safe loader (new dependency: the standard library reads no
  YAML; a hand parser of untrusted YAML was the riskier choice), aliases refused before loading.
  yarn.lock v1 is read by a strict line parser that refuses anything outside yarn 1's format.
- Same packages from all three locks (testapps/node_pnpm_app and node_yarn_app, npm_upgrade_app's
  set). node_runners_app's own lock converted by real `pnpm import` gives npm's exact package set
  (370 resolved, 321 installed); jest, vitest and mocha pass from the pnpm layout on the Node
  image, jest and mocha from the yarn one (tests/fixtures/node_locks/runners). vitest fails from
  the yarn lock, as under yarn 1 itself: vite is vitest's required peer, and yarn 1 never installs
  peers (npm 7+ and pnpm do), so the lock has no vite. Tested as a failure, not hidden.
- `node/relock_pm.py`: the upgrade (D-108's conditions). Checked with the real managers first
  (2026-12-25): pnpm 9, 10 and 11 `update NAME --lockfile-only` upgrade an indirect copy and leave
  only the two files; yarn 1.22.22 `upgrade NAME` leaves an indirect copy unchanged, so its entries
  are removed from the lock copy and `yarn install --ignore-scripts --no-default-rc` resolves them
  again. The new lock is compared package by package (name@version): integrity and dependencies of
  every other package unchanged, nothing removed, only what the package's new copies need added,
  pnpm's settings and project entry unchanged except the package's own value.
- Managers in the Node image (docker/node-test/managers.json, managers.mjs): pnpm 9.15.9, 10.34.10,
  11.29.1 and yarn 1.22.22, sha512-checked at build; +72 MB per image.
- Pipeline: osv re-scan reads pnpm-lock.yaml and yarn.lock with npm's database; Gate 1 reads their
  copies; the lodash 4.18.0 finding goes through the whole pipeline in each lock with no model
  calls (verified, PR with the lock and package.json).
- pnpm's strictness: `javascript_checks.undeclared`, called from Gate 3 for Node plans: in a pnpm
  repo a new bare import (not relative, not node:, not a builtin) of a package package.json
  doesn't declare is NEEDS_HUMAN_REVIEW, named. Shared code touched: trigate.py (four lines, Node
  plans only; TypeScript gets it through the same Node base) and the npm/pnpm/yarn lock names in
  osv_rescan.py and dependency.py. Python unchanged.

Differences from the brief and the answers:
- **packageManager and devEngines are never given to the manager.** pnpm 10 and 11 download and run
  the exact pnpm version the field names (seen: pnpm 10.34.10 ran 10.12.1), and pnpm 11 still did
  with `manage-package-manager-versions=false`. package.json in the patch keeps the field.
- **pnpm's parents' ranges are checked after the run, not before.** pnpm-lock.yaml records only
  resolved versions for indirect dependencies, so a copy pnpm leaves affected goes to a human,
  naming the parents that keep it. yarn.lock records each parent's range, so yarn's are checked
  before the run, as npm's are.
- pnpm 11 is carried (it writes lock 9.0 too); pnpm 12 is refused (a native binary with an install
  script). pnpm-workspace.yaml or .pnpmfile.cjs, and yarn's .yarnrc, refuse an upgrade: their
  settings would not reach the manager in the sandbox.
- The package's removed old entries pair with its new ones in the PR's change list (lowest first).
- **Shared fix found by the yarn pipeline test:** package.json is protected from BLUE, so the
  regression tree of an npm upgrade never had the rewritten pin (unseen: npm's install reads only
  its lock). pipeline._upgraded_tests now writes the upgrade's package.json; Python unchanged.

Not covered:
- yarn 1's lock records no os or cpu, so every optional platform package is fetched and unpacked
  (counts against the 1 GiB limit); pnpm's are skipped by platform as npm's are.
- The undeclared-import check reads JavaScript source with a regex (require, import, import()),
  not a parser; a computed require name is not seen. It covers RED's test and BLUE's changed files
  only, not what a declared package itself loads undeclared (pnpm would also refuse that).
- pnpm locks with more than one YAML document (pnpm's env lockfile for configDependencies) are
  refused as unreadable. pnpm `workspace:` and `link:` dependencies are refused; `catalog:` specs
  install (the lock holds the resolved version) but refuse an upgrade (not a registry range).
- A yarn 1 repo whose tests need an uninstalled peer fails in autosp as under its own yarn; autosp
  does not add peers.
- No regression-test PR change: D-109 is unchanged (RED's test runs with `node --test`).
