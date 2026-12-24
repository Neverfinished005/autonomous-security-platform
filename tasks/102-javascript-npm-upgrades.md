# Task 102: npm dependency upgrades for JavaScript

Owner: founder (JavaScript pack, D-100). Status: APPROVED 2026-12-24 with the founder's answers
(section 4a, recorded as D-108); build without waiting, one push. Builds on Task 100 (D-102: npm dependencies) and Python's dependency upgrades
(Tasks 017, 026, 030, 061; D-040, D-052). No model call (dependency upgrades never use one), no paid
service. One push.

## 1. Goal
An osv-scanner finding in a JavaScript repo's `package-lock.json` (a vulnerable npm package) gets
the same treatment as a PyPI one: one upgrade that clears every advisory for that package, a new
lock checked in code, the new version installed and the repo's tests run on it, the advisory gone
in an offline re-scan, then a PR for a human. Opt-in as today (`SCA` in `--cwes`).

## 2. What exists and what's missing
- Exists: `--osv` ingest, triage, `_process_dependency` (no model), D-040's re-scan table, D-040a's
  one-upgrade-per-package choice, D-052's "re-lock with the project's own tool in a networked
  container that gets only the lock inputs, then check the new lock in code", Task 100's
  `node/npm.py` (reads package-lock v2/v3, sha512 integrity, npm registry only, install scripts
  refused unless allow-listed) and `prepared()` for installs.
- Missing:
  1. `ingest/sca.py:158` keeps PyPI findings only.
  2. `scripts/update-osv-db.sh` downloads the PyPI database only, so the offline re-scan knows no
     npm advisories.
  3. `remediate_deps.choose_version` compares versions as dotted numbers; npm needs semver
     (pre-releases, build tags).
  4. No re-lock for `package-lock.json`.

## 3. Design
- **Ingest (shared, small; Rudra affected, Yug not):** `parse_osv` keeps `npm` findings when the
  plan's language is JavaScript (TypeScript later), PyPI otherwise. Python's findings unchanged.
- **Version choice:** D-040a's rule (the smallest version that clears every advisory for the
  package; a major jump only with the tenant switch), with npm's own semver ordering. Ranges are
  evaluated by the `semver` copy bundled with npm in autosp's Node image, network none (as D-052
  used pip's `packaging` in the uv image; checked: npm 11.21.3 and its semver in the Node 24
  image).
- **Re-lock (new `node/relock.py`, D-052's shape):** a networked run in the pinned Node image with
  only `package.json` and `package-lock.json` (never the source, `.npmrc`, tokens or other files):
  `npm install NAME@Y --package-lock-only --ignore-scripts --no-audit --no-fund
  --registry=https://registry.npmjs.org/` with an empty user config, so no lifecycle script and
  no package code runs, and nothing but metadata is fetched. Transitive copies: `npm update NAME
  --package-lock-only` within the ranges its dependents declare.
- **Before any network run:** the old lock passes Task 100's checks; NAME is locked at the
  finding's version; Y is inside every range that applies (package.json for a direct dependency,
  each dependent's range for a transitive copy). Outside a range: NEEDS_HUMAN_REVIEW. autosp never
  widens a range or adds `overrides` on its own (D-052 Q3).
- **The new lock is untrusted, checked in code:** same `lockfileVersion`; the root entry and
  package.json unchanged; every package `resolved` from `https://registry.npmjs.org/` with a sha512
  `integrity`; every copy of NAME at Y or later; changes only to NAME and what NAME's new version
  needs (followed transitively); no package newly marked `hasInstallScript` unless it is on the
  tenant's install-script allow list (Task 100). Anything else refuses the upgrade, listing the
  changes.
- **Install and test Y:** `prepared()` runs on the patched tree (fetch by integrity, unpack, tests
  offline), so the regression run imports Y. Gate 1 is the offline osv-scanner re-scan of the new
  lock (D-040's table); Gate 2 N/A (D-012a); Gate 3 the full regression run.
- **Record:** old and new lock sha256, the npm version, the exact command, every changed package,
  in the verification record, the PR body and the evidence pack (as D-052).
- **Out of scope:** yarn.lock, pnpm-lock.yaml, npm workspaces (refused by name), `overrides`
  edits, packages with no fixed version, git/file/link dependencies.

## 4. Questions for the founder
1. **Resolver with network (amends D-102 as D-052 amended D-048):** run npm `--package-lock-only
   --ignore-scripts` with network, given only package.json and package-lock.json, npm registry
   only. Approve? The alternative is editing the lock ourselves from registry metadata: no npm run,
   but we own npm's resolution rules (dedupe, peer dependencies), which is where bugs would be.
2. **Transitive copies:** upgrade a transitive NAME only within its dependents' ranges and send the
   rest to a human (proposed), or also allow an `overrides` entry in package.json (listed in the
   PR)?
3. **The OSV database:** the offline re-scan needs npm's advisories. That means changing
   `scripts/update-osv-db.sh` to download the npm database as well (a free download from OSV's
   public bucket, like PyPI's; size to be measured). You said not to edit `scripts/`: may this
   task change that one script?
4. **Several vulnerable copies of NAME in one lock:** one upgrade must clear every copy (proposed;
   a copy left behind is NOT_FIXED), or upgrade what can be and list the rest?

## 4a. The founder's answers (2026-12-24, D-108)
1. **Network for npm: yes, with conditions.** The container gets only package.json and
   package-lock.json: no source, tokens or repo .npmrc. Only registry.npmjs.org; install scripts
   never run. Projects with git, URL or local-path dependencies are refused, naming them. The new
   lock is untrusted: code checks that every package comes from the npm registry with an integrity
   hash, and that only the target and the packages it needs changed. package.json changes only if
   the target is a direct dependency.
2. **Indirect dependencies:** upgraded only within the ranges their parents allow. The rest go to a
   human, naming the parent that blocks it. No overrides.
3. **The OSV database:** this task may change `scripts/update-osv-db.sh` to download npm's
   advisories, and no other script (never while a push is running).
4. **Several copies of one package:** every vulnerable copy must be cleared. Any copy left behind
   is NOT_FIXED, with its path listed.
5. **Major version jumps:** the same policy as Python's upgrades (D-040a, tenant switch).

Also in this push, from Task 101: a test that a JavaScript XSS fix throwing on every input (the
harmless one too) never passes; Python's double-decoding XSS rule (D-107) goes in the gaps doc with
its two cases, unchanged.

## 5. Commits (one push at the end)
1. This brief.
2. Shared: npm findings through `parse_osv` for JavaScript; semver ordering for npm versions.
3. `node/relock.py`, the new-lock checks, wiring into `plan_upgrade` for `package-lock.json`.
4. The OSV database for npm (Q3) and the re-scan on a package-lock.json.
5. Test app `testapps/npm_upgrade_app` (lodash 4.17.20 direct, minimist 1.2.5 through mkdirp: real
   advisories, no install scripts), the whole pipeline with `--osv`, docs (D-108), PROGRESS.md.

## 6. Tests
- Fake resolver: only the two files reach it, the fixed command; refusals for a package off the
  registry, a missing or non-sha512 integrity, a lock-version change, a package nothing needs, a
  removal, a new install script, the tool's own failure (an error, never a pass).
- Real npm in the Node image: a direct upgrade in range; a transitive one in range; Y outside a
  range sent to a human with no network run; nothing built, no script run.
- The whole pipeline: an `--osv` finding on npm_upgrade_app ends VERIFIED_FIXED with the new
  version installed for the regression run and a PR; Python's SCA tests unchanged.

## 7. Cost and risk
One resolver run per upgrade (seconds, network to registry.npmjs.org) and a second fetch. The
security-relevant part is Q1: another networked container, holding only the dependency
declarations and running the image's own npm with scripts off.

## As built (2026-12-24)
Commits: 04fbd07 (brief), 74af043 (APPROVED, D-108), 2d86d86 (shared: npm ingest, semver),
55a7008 (`node/relock.py`, Gate 1 per copy), f1db0e0 (OSV database for npm), 5fdddf4 (Task 101
follow-ups), then the docs. Tests: tests/test_npm_relock.py (scripted npm, real npm in the Node 24
image, the whole pipeline), one new test in tests/test_node_xss.py.

Differences from the brief:
- **One npm command for every case: `npm update NAME`** (the brief had `npm install NAME@Y` for a
  direct dependency). For a direct dependency pinned to an exact version, autosp rewrites that one
  spec in package.json itself (the file's formatting kept, checked by re-parsing), and npm must
  hand package.json back byte for byte. A direct range must already allow the fix. So package.json
  changes only for a direct exact pin, and npm never writes it.
- **Each affected copy gets its own fix.** A lock can hold minimist 1.2.5 and 0.0.8; each copy's
  fix is the smallest version that clears the finding's advisories from its own version (1.2.6
  and 0.2.4), checked against that copy's own parents. A blocking parent is named with its path.
- **Copies npm can't upgrade:** a copy inside another package's tarball (`inBundle`). If every
  affected copy is bundled, a human chooses before any run; beside an upgradable copy, Gate 1
  lists it as NOT_FIXED with its path.
- **Root package-lock.json only** (where the tests install from); npm-shrinkwrap.json refused.
- **Ingest reads each npm advisory's ranges from the package's own `affected` entry.** npm
  advisories also list lodash-es, lodash.template and so on with their own ranges; PyPI's ingest
  is unchanged.
- **The re-scan copies only the lock's ecosystem database** (npm's is 226 MB; PyPI's 39 MB).
- **The whole-pipeline test:** the brief expected lodash 4.17.20 to end VERIFIED_FIXED. On real
  data it can't: 4.18.0 is the smallest version clearing its four advisories, but 4.18.0 carries
  CVE-2026-2950 (4.17.23 to 4.18.0), which osv-scanner doesn't list for 4.17.20. The re-scan finds
  it new and the finding goes to a human with no PR (D-040), and a test says so. The VERIFIED_FIXED
  test starts from lodash 4.18.0 (CVE-2026-2950) and ends at 4.18.1 with a PR.
- **package.json is a protected path**, so the regression run's patched tree keeps the old one;
  the installs read only the lock, so the tests still run on the new version. The PR carries both.
- npm's user and global config point at two missing files (npm refuses `/dev/null` for both).
- Major jumps: D-040a's switch, checked per copy before the run and on what npm chose after it.
- "Tests that import the package" for JavaScript: test files (protected paths) that `require` or
  `import` it.

For TypeScript (Rudra): ingest keeps npm findings for `language = "javascript"` only; TypeScript
joins with one line in pipeline.py (`ecosystem`). `node/relock.py` and the verifier's npm branch
are language-neutral.

Not covered: TypeScript; yarn.lock and pnpm-lock.yaml; npm aliases (`npm:other@1`: `npm update
NAME` leaves an aliased copy, which Gate 1 then lists as NOT_FIXED; untested); peer-dependency
conflicts (npm fails, so the upgrade is refused with npm's message); a package no test imports
(transitive ones such as minimist) goes to a human, as Python's do (D-012a); npm in the Node 22
image is 10.9.9, tested only through 24's 11.21.3; no success rate on real repos.
