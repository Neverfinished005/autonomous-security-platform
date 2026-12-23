# Task 100: the JavaScript pack and the shared Node base

Status: APPROVED 2026-12-22 with the founder's answers (below); push 1 BUILT. Owner: founder
(D-100). Decisions D-101 (Node images and runners), D-102 (npm dependencies), D-103 (E2 for Node),
D-104 (SQLi Gate 2 rule for Node drivers), D-105 (MySQL service) are recorded in docs/decisions.md.
No migration. No new Python dependency.

## Founder's answers (2026-12-22); they override the proposal below where they differ
1. RED's test format: CommonJS node:test files run with node --test, as recommended. If the
   vulnerable code can't be loaded that way, the result is INCONCLUSIVE with the reason stated;
   check-repo warns early where it can. Tested: RED loads plain ES module code on Node 22, 24, 26.
2. Install scripts: refused by default, plus an operator-only allow list of exact `name@version`
   entries in tenant policy (never repo files), because refusing all would block core-js and
   esbuild (Vite, many Vitest setups). The script still never runs: a listed package is only
   unpacked. The refusal names every such package and prints the setting to add. A listed package
   that then fails to load because it needed its script is reported as exactly that. The
   evidence pack records which packages were installed this way.
3. sqlite3: option (a). Stand-in tests; repos using the real package are refused; in the gaps doc
   (docs/product-gaps-and-roadmap.md L5). No sixth push.
4. MySQL 8.4: yes, pinned by digest, Postgres's controls and isolation tests; D-105 amends D-051.
5. Node 22, 24, 26, default 24; 3000 packages, 1 GiB, 10 minutes. engines or .nvmrc allowing none
   of these: refused, saying so.
Build pushes 1-5 in order. Python's behaviour must not change.

## As built

### Push 1 (2026-12-22): the Node base. What TypeScript can use now
Everything below is on main and tested (tests/test_node_base.py). Names are as built.
- **Images:** `config/node_images.toml` (22.24.0, 24.24.0, 26.15.1, digest-pinned);
  `docker/node-test/` (Dockerfile; autosp's files land in `/opt/autosp/node/`, constant
  `autosp.node.images.AUTOSP_DIR`). Build: `bash scripts/setup-test-images.sh node [22 24 26]`.
- **`src/autosp/node/images.py`:** `load_node_images() -> dict[str, NodeImage]`,
  `node_image_tag(img) -> str` (`autosp-node:<major>-<hash>`), `build_node_image(major) -> str`,
  `repo_node(repo) -> str` (`.nvmrc`, then `engines.node`, then 24; refusals as D-101),
  `satisfies_range(version, spec) -> bool` (npm ranges: `>= > <= < =`, `^`, `~`, x/*, `||`,
  hyphen; anything else refused).
- **`src/autosp/node/runners.py`:** `RUNNERS` (`node`, `jest`, `vitest`, `mocha`),
  `command(runner, args, target=None, node_flags=()) -> argv` (with `target`: autosp's own
  `<target>/**/*.test.cjs` under node --test, whatever the runner; `node_flags` go right after
  `node`, for a pack's loader or type stripping), `parse(result) -> UnitTestRun`. jest, vitest and
  mocha come from the lock (push 2).
- **`docker/node-test/autosp/reporter-node.mjs`:** the node --test reporter. One `AUTOSP-TEST`
  line per test (`passed|failed|errors|skipped`; failure only for an assertion error), an
  `AUTOSP-SKIP <reason>` line per skip reason, one `AUTOSP-SUMMARY`. Test output is echoed
  prefixed (`| `, `! `) with "autosp-" defused, so a test can't forge a line.
- **`src/autosp/testplan.py`:** `NODE_LANGUAGES` (add `"typescript"` there to run on the Node
  base), `DEFAULT_NODE`, `NODE_ENV_RESERVED`; `TestPlan.node`, `.on_node`, `.version`; `image`,
  `label`, `env`, `command`, `parse` and the checks (`_check_node`) branch on `on_node`.
  `resolve` / `plan_for` take `language` and `node`; settings `language` and `node` in
  tenant_policies.toml (`tenant_policy.TEST_KEYS`); CLI `--language`, `--node`.
- **`src/autosp/sandbox/docker_runner.py`:** `COPY_WRAPPER_SH` and `NODE_IMAGE_PREFIX`: any
  `autosp-node:` image copies the workspace with `sh`/`cp` (the Node image has no Python).
- **`src/autosp/lang/javascript.py`:** `JavaScriptPack` / `JAVASCRIPT`, registered in
  `get_pack`. File rule, test kind, `red_note`, PAYLOAD line, `target_lines` are final; the
  tracer is a fail-closed stub until push 3 (`executed` is always "unknown": never E2).
- **Not yet (at push 1):** npm dependencies (push 2), check-repo's JavaScript parts (push 2), the tracer
  (push 3), Gate 2 and 3 for JavaScript (pushes 4, 5). Until push 4 registers JavaScript's
  verifier checks, `run` refuses JavaScript before any model call (pipeline `_check_test_image`).
- **Differences from the brief:** the copy wrapper (a shared sandbox change the brief missed);
  `JavaScriptPack` registered in push 1, not 3 (`TestPlan` needs a pack); the reporter uses no
  nonce: under node --test, test output reaches stdout only through the reporter, which defuses
  it; check-repo's JavaScript parts stay in push 2 as planned.

### Push 2 (2026-12-22): npm dependencies, jest/vitest/mocha, check-repo
Tested in tests/test_node_npm.py (Docker tests fetch testapps/node_runners_app's 378 packages
from the npm registry and run its jest, vitest and mocha suites). TypeScript can use all of it.
- **`src/autosp/node/npm.py`:** `read_lock(repo, platform) -> Lock` (npm-shrinkwrap.json, then
  package-lock.json, v2/v3; registry URLs rendered by autosp from name and version must equal
  `resolved`; sha512 required; links, git, local folders and other registries refused; optional
  packages for another os/cpu/libc skipped; every problem named at once; 3000 packages),
  `refuse_scripts(specs, allowed)`, `fetch(lock, plan, cache, fetcher)` (node image, the URL
  list only, every file re-hashed on the host), `unpack(lock, cache, dest, runner)` (autosp's
  extractor `node/extract.py` in the autosp-python image, network none; regular files only, no
  `..`, size caps; reports each package's own install script or `binding.gyp`),
  `prepared(repo, plan, ...)` (`deps.prepared` hands Node plans to it), `npm_cache(root=None)`
  (`~/.cache/autosp/npm` or `$AUTOSP_NPM_CACHE`; `deps.WheelCache` with sha512 and `.tgz`).
- **Install scripts:** refused by name from the lock's `hasInstallScript`, and again from each
  unpacked package.json; the refusal prints `npm_skip_install_scripts = ["name@version", ...]`.
  Listed packages are only unpacked; the record's `install_scripts_skipped` lists them, and the
  evidence pack prints them. If one then fails to load with a known native-loader error,
  check-repo says it needed its script.
- **The tree:** read-only at `/workspace/node_modules` (`docker_runner.NODE_MODULES_TARGET`; the
  copy wrapper skips a repo's own `node_modules`). Node test runs get `HOME=/tmp`.
- **Runners:** `runners.runner_bin(node_modules, runner)` (the runner's bin from its own
  package.json; jest 29–30, vitest 3–5, mocha 10–12), `command(..., bin=...)`; reporters
  `reporter-jest.cjs`, `reporter-vitest.mjs`, `reporter-mocha.cjs`. `parse` accepts exit 0 / 1,
  or mocha's exit code (the number failing); any other disagreement is an error.
- **Settings:** `dependencies = "auto"` (JavaScript: "off" or "auto" only),
  `npm_skip_install_scripts` (tenant policy only; `TestPlan.npm_skip_scripts`).
- **check-repo:** per-test outcomes from reporter lines, Node causes (missing package, network,
  syntax, a skipped script), "Node from .nvmrc / engines" in the sources line.
- **Differences from the brief:** fetch writes LF line endings itself (Windows); the platform is
  probed from the Node image (`probe_platform`); a bug from push 1 fixed (`plan_for` built a
  jest/vitest/mocha plan before applying `dependencies`, so it was always refused); the
  check-repo warning for code RED can't load moves to push 3, with RED's loading;
  `services = ["postgres"]` stays refused for JavaScript until push 4.

### Push 3 (2026-12-22): RED and E2 for JavaScript
Tested in tests/test_node_red.py (Docker: RED with a scripted model on testapps/node_sqli_app,
on Node 22, 24 and 26).
- **Tracer (D-103):** `docker/node-test/autosp/trace.cjs`, set up by
  `JavaScriptPack.install_tracer` through `NODE_OPTIONS=--require` and `AUTOSP_TRACE_*`
  variables (nothing is written to the workspace). V8 block coverage at exit; one
  `AUTOSPTRACE<nonce> executed=0|1` line per process, worker threads included. TypeScript can
  reuse it as is when its code runs as JavaScript under Node.
- **Build-time checks the brief left open:** worker threads are covered (the preload runs in
  each worker); the runners' reporter interfaces were checked in push 2. Neither changed the
  design.
- **Loading:** RED's CommonJS test loads ES modules with require() (no top-level await) or
  `await import()`, on all three versions. When it can't load the code, `pack.load_problem`
  names why (JSX, an unknown extension, ES syntax in a CommonJS file, a bundler-only path) and
  RED's observed result says "the code could not be loaded by ...", so the finding closes
  INCONCLUSIVE with the reason. check-repo's new `red loading` step (`autosp.node.loading`)
  warns early (WARN; readiness unchanged).
- **Shared code (Rudra's TypeScript pack affected):** `LanguagePack.load_problem` (Python:
  None); `ModelRequest.language` and `schema_for(stage, tool, language)` (Python's schema
  unchanged, golden-tested); policy.py gains the JavaScript protected globs and npm locks, as
  the brief's row 9 says.
- **Differences from the brief:** the tracer is a static file configured by environment, not
  a generated file; check-repo's loading warning landed here instead of push 2.

### Push 4 (2026-12-23): SQL injection Gate 2 for Node, and the MySQL service
Tested in tests/test_node_sqli.py and tests/test_sandbox_service.py (Docker, real drivers).
- **Rule (D-104):** `sqli-queryshape-node-v1` in `docker/node-test/autosp/sqli-oracle.cjs`,
  chosen through `LanguageChecks.sql_rule` (Python keeps `sqli-queryshape-v2`). The Gate 2 file
  autosp writes holds only data (`JavaScriptChecks.sql_test`); the oracle runs RED's source with a
  stand-in node:test and an assert that never fails, so only captured SQL decides. Captured: pg
  `Client.query`, mysql2 `query`/`execute`, better-sqlite3 `prepare`/`exec`, sqlite3 `Database`
  methods. A driver the repo doesn't install is skipped.
- **Payloads:** `cwe89.txt` plus `cwe89_node.txt` (backslash and MySQL comment forms), read by
  `load_corpus(cwe, checks.corpus_extra)` (`"_node"` for JavaScript, `""` for Python), so Python
  reads only `cwe89.txt` and its corpus version is unchanged.
- **Known-bad fixes rejected:** better-sqlite3 (denylist, concatenation, quote doubling, a
  removed query is never a pass), pg (concatenation, quote doubling), mysql2 (concatenation);
  parameterized fixes pass. Client-side escaping (pg `escapeLiteral`, mysql2 `query()` with
  values, `format`, `escape`) is not judged by query shape: Gate 2 falls back to RED's
  assertions and says why, as Python does (D-045). mysql2's own internal `format` calls don't
  count.
- **sqlite3:** refused at the dependency step by name (`npm.UNSUPPORTED`); its capture is tested
  on a stand-in module. No sixth push, as decided.
- **MySQL (D-105):** `mysql:8.4` pinned by digest in config/service_images.toml, run like
  Postgres (non-root 999:999, cap-drop ALL, read-only root, tmpfs data, 1 GiB, 256 pids, its own
  `--internal` network, alias `db`). URL in `MYSQL_URL` (setting `mysql_url_env`); one service
  per repo. The four Postgres isolation tests now run for both.
- **Shared code (Rudra's TypeScript pack affected; Yug's Java pack not):** `LanguageChecks`
  gains `sql_rule` and `corpus_extra` (TypeScript sets its own); trigate reads the rule from the checks;
  `SERVICES` and `TestPlan.mysql_url_env`. Python's behaviour is unchanged.
- **Differences from the brief:** none in design. Gate 3 for JavaScript still sends every
  JavaScript fix to a human until push 5 (marked `shortcut:` in javascript_checks.py).

### Push 5 (2026-12-23): Gate 3 for JavaScript, and the whole pipeline
Tested in tests/test_rules.py, tests/test_javascript_audit.py, tests/test_node_pipeline.py and
tests/test_retention.py (Docker: the pinned Semgrep image, real better-sqlite3, scripted models).
- **Re-scan:** `src/autosp/verifier/rules/javascript/cwe89.yml` (taint), chosen by
  `rescan.rules_for(plan.language)`. Its cases (12 required hits, 5 that must stay quiet) match
  exactly. `copy_rules` never copies a language folder with the top level, so Python's scan,
  discovery and rules hash are unchanged.
- **Code audit:** `javascript_checks.audit_diff` runs the pinned Semgrep once on the changed
  files, original and patched, with `rules/javascript/audit/inventory.yml`, then applies Task 062's
  rules in Python: SQL still built from strings in a changed function is NOT_FIXED; a changed
  function whose first statement returns a constant or throws, or that is empty, is REGRESSION; an
  exported function removed (or its file deleted) is REGRESSION. A scanner failure is
  NEEDS_HUMAN_REVIEW, never a clean audit. Known-bad fixes rejected: concatenation, SQL through a
  variable, a constant return, a constant first return, a throw, an emptied body, a removed export,
  a deleted file.
- **Whole pipeline:** real Semgrep SARIF of the test app in, RED's node --test reproduction, BLUE's
  parameterized patch VERIFIED_FIXED with `sqli-queryshape-node-v1` and a fix PR; a stubbed patch
  is never verified and opens no PR. Scripted model responses only.
- **Retention:** "not offered for javascript yet" (the test file it writes is Python's); the
  evidence pack's language note names JavaScript's coverage.
- **Shared code (Rudra's TypeScript pack affected; Yug's Java pack not):**
  `LanguageChecks.audit_diff(..., scan=None)` and `checks.Scanner`; `rescan.rules_for`,
  `copy_rules`, `scan_tree(..., rules=)`, `rescan(..., rules=)`, and `Hit.end_line`/`message`;
  trigate passes both. TypeScript can put its rules in `rules/typescript/` and reuse the audit
  inventory if its code is read as JavaScript.
- **Not covered yet:** XSS and command injection for JavaScript (no Gate 2 rule: such findings
  go to a human); the regression-test PR (retention); repos that use `sqlite3` (refused by name);
  code only Jest's or Vite's transforms load (INCONCLUSIVE, with the reason); TypeScript (Rudra's
  pack); a success rate on real JavaScript repos (waits for the paid key, as P5 does).
- **Differences from the brief:** the inventory also finds stubs and exports in Semgrep (its
  JSON gives no matched text without a login, but fills `$F` into the message), so Python only
  compares; a stub is judged by its first statement only.

No spending: no paid model call, service or tool. Tests use scripted model responses, as the Python
tests do. The `node` and `mysql` images (Docker Hub) and the npm registry are free. A success rate
on real JavaScript repos waits for the paid key (as P5 does); until then no document claims one.

Read with: D-047 (images, runners), D-048 (dependencies), D-050 (E2), D-051 (services), D-042 and
Task 060 (SQLi Gate 2), D-054 (taint re-scan), Task 064 (language packs; on main since 237326f).

## 0. Scope
- **In:** Node images and versions; four test runners; npm dependencies from the lock; check-repo
  for JavaScript; SQL injection (CWE-89) through all three gates for pg, mysql2, sqlite3 and
  better-sqlite3; the E2 rule for Node.
- **Out, for later briefs:** XSS and command injection for JavaScript (`xss_test` and `cmdi_test`
  return None, so Gate 2 goes to a human; command capture is still the base's job, D-100), yarn and
  pnpm locks, workspaces and monorepos, `node:sqlite`, `--scan` for JavaScript (findings come from
  the customer's SARIF, which `parse_sarif` already reads), npm dependency upgrades, retention's
  follow-up test, browser code. TypeScript is Rudra's (D-100).
- **How a repo becomes JavaScript:** the operator sets `language = "javascript"`
  (tenant_policies.toml, or `--language`). Never detected from repo files: a package.json alone
  changes nothing.

## 1. Node images and versions (D-101, mirrors D-047)
- `config/node_images.toml`: `node:<major>-bookworm-slim`, pinned by digest, for 22, 24 and 26.
  Those are the lines nodejs.org supports on 2026-12-22 (22 and 24 in maintenance, 26 active LTS;
  20 ended 2026-04-30). Re-checked when pinned. Anything else is refused, never run on another
  version.
- `docker/node-test/`: FROM the pinned base, plus autosp's own files in `/opt/autosp/node/`
  (reporters, tracer, SQL capture, oracle runtime: sections 2 and 5). No npm package goes into the
  image. Tag `autosp-node:<major>-<12 hex of sha256(base digest + autosp files)>`. Built by
  scripts/setup-test-images.sh with network and no customer code; runs use `--pull never`. `doctor`
  checks them. CI builds 24, plus one other major in one end-to-end test.
- **Version, first that applies:** the operator's `node` setting (or `--node`); `.nvmrc`;
  `engines.node` in package.json; default 24.
  - `.nvmrc`: `22`, `v22`, `22.11` or `v22.11.0` (the major is used). Aliases (`lts/*`, `lts/jod`,
    `node`, `stable`) are refused by name: they mean different versions over time.
  - `engines.node`: the newest supported major whose image version (e.g. 24.24.0) satisfies the
    range. Parsed in Python, stdlib only: `>= > <= < =`, `^`, `~`, `x`/`*`, `||`, hyphen ranges.
    Anything else is refused, never guessed. A range no supported version meets is refused,
    naming the range and the list.
  - Recorded on the run and in the evidence line "Tests ran on Node 24.24.0, image ...".

## 2. Test runners (D-101)
- **Operator setting** `test_runner`: `node` (node --test, the default), `jest`, `vitest` or `mocha`;
  `test_args` as for Python (at most 20 argv items, no shell). Never read from repo files: no
  `auto` for JavaScript, and package.json `scripts` are never read or run.
- **Where the runner comes from:** `node --test` is Node's own. Jest, Vitest and Mocha come from the
  repo's lock like any package (section 3), so the version the repo's config expects is the one that
  runs. Missing from the lock: refused ("test_runner jest, but jest is not in package-lock.json").
  Supported majors, because the reporter API changes: jest 29-30, vitest 3-5, mocha 10-12 (latest
  today: 30.5.2, 5.1.2, 12.0.3); others refused, naming the version. Started as
  `node <bin path from the runner's package.json>`, never through `.bin` links or npm.
- **Config:** the repo's own runner config is used as is, as with pytest (D-047). autosp adds only
  fixed flags: CI mode, no watch, its reporter, and no cache written into node_modules (read-only
  here; Vitest's cache location checked at build).
- **Output:** one autosp reporter per runner, in the image, chosen by a fixed flag. It prints one line
  per test, `AUTOSP-TEST-<nonce> {...}`, then a summary line. The parser
  (`autosp.node.runners.parse`) reads only those lines, so the tests' own console output can't
  confuse it. No summary line is an error, never a pass. Zero tests is INCONCLUSIVE.
- **Failure or error (D-047's rule):** a failure only for an assertion error (`node:assert`'s
  `ERR_ASSERTION`, Jest or Vitest `expect`, chai's `AssertionError`); any other exception is an
  error. Skipped and todo tests count as skipped.
- **RED's tests and autosp's own test files (Gate 2, the trace) always run with `node --test`,**
  whatever the repo's runner. RED writes one format: a CommonJS file using `node:test` and
  `node:assert/strict`, named `<stem>.test.cjs`. The repo's suite (baseline, regression gate,
  check-repo) runs with the operator's runner. Why: one format for RED, one way to drive it in
  Gate 2, one tracer. Python made the same choice (unittest classes under pytest, D-047). Cost:
  code that loads only through the runner's transforms (Babel, Jest's moduleNameMapper, Vite
  plugins) can't be reached by RED's test. check-repo reports it (section 4), and such findings end
  escalated or as recommendations, never as a false pass. Question 1.

## 3. Dependencies (D-102, following D-048)
Setting: `dependencies = "off" | "auto"`. With "off", only `test_runner = "node"` works.
- **Lock:** `package-lock.json` (or `npm-shrinkwrap.json`, same format, which npm prefers when both
  exist), `lockfileVersion` 2 or 3. Version 1, yarn.lock, pnpm-lock.yaml and bun locks are refused
  with the fix ("regenerate with npm 9 or later: `npm install --package-lock-only`").
- **Every entry is checked in code before anything is fetched.** Every failure is named, all of
  them, not only the first:
  - `resolved` must equal the URL autosp renders from the name and version:
    `https://registry.npmjs.org/<name>/-/<name without scope>-<version>.tgz`. Other registries, git,
    `file:`, `link:` (workspaces) and http(s) tarballs are refused.
  - `integrity` must be sha512. Missing or sha1-only: refused ("regenerate with npm 7 or later").
  - The name must follow npm's naming rules; the version must be exact semver.
  - `inBundle: true` entries arrive inside their parent's tarball and are not fetched.
  - Optional entries whose `os`, `cpu` or `libc` exclude linux, x64 and glibc are skipped and listed.
- **Install scripts never run, anywhere.** npm itself never runs: autosp unpacks the tarballs (see
  Unpack). A package that needs its script would be broken, so it is refused by name, checked twice:
  1. in the lock: `hasInstallScript: true`;
  2. after fetch, in each tarball's own package.json, because the lock is the repo's file and can
     leave the flag out: `scripts.preinstall`, `install` or `postinstall`, or a `binding.gyp` at the
     package root without `"gypfile": false` (npm runs `node-gyp rebuild` for those by itself).

  Message: "`<name>@<version>` runs an install script (`<the script>`), which autosp never runs; the
  tests can't use it". A package whose script only prints a message (core-js) is refused too:
  Question 2.
- **Fetch:** one networked run through the unchanged `docker_runner.run_fetch` (bridge network,
  every other control kept; a spec can never name a network). It never sees the repo: its input is
  the URL list autosp rendered. The command is autosp's fetch script in the node image (Node's
  built-in `fetch`, no npm) and accepts only registry.npmjs.org URLs. autosp re-hashes every
  tarball against the lock's sha512 outside the container before keeping it.
- **Shared cache:** `WheelCache`'s atomic write and re-hash on every read, with the hash algorithm as
  a parameter (Python keeps sha256 and the same paths). Tarballs go in
  `~/.cache/autosp/npm/<sha512 hex>/`. D-048's accepted cost applies: from fetch timing, one tenant
  could tell which public packages another uses.
- **Unpack (network none):** autosp's own extractor, run in the existing autosp-python image, so
  untrusted archives are parsed in a container as in D-048. The lock's `packages` keys are the
  on-disk tree (`node_modules/a/node_modules/b`), so no resolver and no npm are needed. Before any
  write, each member is checked: regular files and directories only (no links, no devices), paths
  inside the package folder, no `..`, no absolute paths, size caps per file and in total. A failure
  names the package.
- **Tests:** the unpacked tree mounts read-only at `/workspace/node_modules`, inside the test's
  writable copy, as autosp_red/ does. Node resolves both `require` and `import` from there;
  `NODE_PATH` would not work for ES modules. Test runs keep network none. The repo's own
  node_modules is never copied (workspace.EXCLUDED already lists it).
- **Limits:** 3000 packages, 1 GiB unpacked, fetch timeout 10 minutes (Question 5).
- **Record:** each tarball's name, version and sha512, the lock's sha256 and the skipped optional
  packages go into the job record and the evidence pack.
- **The four drivers, checked on the npm registry on 2026-12-22:**

  | Driver | Install script | Result |
  |---|---|---|
  | pg 8.23.1 | none | installs |
  | mysql2 3.27.0 | none | installs |
  | better-sqlite3 13.2.0 | none: the native binaries, linux-x64 included, are inside the npm tarball (`prebuilds/`), with `"gypfile": false` | installs. 12.x and older run `prebuild-install \|\| node-gyp rebuild` and are refused |
  | sqlite3 6.0.1 | `prebuild-install -r napi \|\| node-gyp rebuild`: downloads a binary from GitHub, or compiles | refused |

## 4. check-repo for JavaScript
Same command, steps, exit codes (0 ready, 1 not ready, 3 refused) and no model calls (Task 055):
- **plan:** language, Node version and where it came from, runner and its version from the lock;
- **image;**
- **dependencies:** every refusal named;
- **baseline:** the repo's suite, network none;
- **stability:** the baseline run twice.

One JavaScript step is added: "autosp's tests can load the code". A generated node --test file
requires the package's `main` or `exports["."]`; with neither, the step says "not checked". A
failure says the code likely needs the runner's transform (Question 1).

Diagnosis of Node output. The output is untrusted: it is matched, never followed, quoted only in
short excerpts, and a cause says "likely" unless certain.
- `Cannot find module 'x'`: missing package, or one refused for its install script (named if so).
- `ERR_REQUIRE_ESM`, "Cannot use import statement outside a module": module format; likely needs
  the runner's transform.
- `ECONNREFUSED 127.0.0.1:5432` or `:3306`: likely needs a service.
- "No tests found".
- `engines` errors.

`diagnose` becomes per language (a dict in check_repo.py); Python's patterns are unchanged.

## 5. SQL injection (CWE-89): pg, mysql2, sqlite3, better-sqlite3
**Test apps.** Each is marked DELIBERATELY VULNERABLE, has a README saying DO NOT DEPLOY, a
hash-locked lock, and functional tests that pass on the original code. Each has one function that
builds SQL from a parameter with `+` or a template literal, reachable from a plain node:test test.
- `testapps/node_pg_sqli_app`: pg, with the Postgres service (D-051).
- `testapps/node_mysql_sqli_app`: mysql2, with a MySQL service (D-105, Question 4).
- `testapps/node_bsqlite_sqli_app`: better-sqlite3 13, no service.
- **sqlite3: no app, because it can't install.** Its capture is tested against a stand-in module
  with sqlite3's API (`Database#run/get/all/each/exec/prepare`, `Statement#run/get/all/each`). Every
  driver gets the same stand-in unit test. Real sqlite3: Question 3.

**Attack list.** `payloads/cwe89.txt` stays as it is (shared; Python's corpus hash doesn't change).
JavaScript also reads `payloads/cwe89_node.txt`: MySQL's backslash escape (`\' OR 1=1 -- `), `#` and
`/*! */` comments, and stacked queries (for `multipleStatements`).

**Gate 2 rule `sqli-queryshape-node-v1` (D-104)** lives in `autosp/verifier/node_sqli.py` plus
`/opt/autosp/node/sql_capture.cjs` and `oracle_runtime.cjs`. It checks Python v2's invariant, so
trigate's handling is reused unchanged:
- A baseline with a harmless marker (after one warm-up run), then one run per payload. A variant
  passes only if the same statement texts ran in the same order, the payload (raw or quote-doubled)
  is in no statement's SQL text, and no driver error was raised. If the marker is in SQL text, every
  variant fails.
- Same skip reasons, same text (`autosp-sql-unobservable: ...`). No statements: fall back to
  RED-assertion variants under the stated rule (D-042 (a)). Statements, but the marker in none of
  them: NEEDS_HUMAN_REVIEW (D-045).
- How it runs: a generated `gate2_sqli.test.cjs`, run by node --test. It loads each mutated copy of
  RED's test as a CommonJS module at RED's own path, so relative `require`s resolve as they do for
  RED. In that copy, `node:assert` and `node:assert/strict` are swapped for inert versions, and
  `node:test`'s `test`, `it`, `describe` and hooks are collected, so the oracle runs the bodies
  itself.
- Capture: the oracle (nothing else) requires each driver from the repo's node_modules and wraps its
  methods before RED's code loads. `require` and `import` of a CommonJS package share one module
  cache, so ES-module apps are captured too (an ESM test app checks it).

  | Driver | Wrapped | Recorded |
  |---|---|---|
  | pg | `Client.prototype.query` (pools use it) | text (or config.text) and values |
  | mysql2 | the connection's `query` and `execute` (the promise API and pools go through them; the class is located per supported major) | the SQL template before mysql2 formats it, and values |
  | better-sqlite3 | `Database#prepare` and `#exec` (text), `Statement#run/get/all/iterate` (values) | text and values |
  | sqlite3 | `Database#run/get/all/each/exec/prepare`, `Statement#run/get/all/each` | text and values |

- **Values put into SQL text by the driver or a helper:** pg's `client.escapeLiteral`, mysql2's
  `format` and `escape` (connection and module), and `pg-format` if installed are watched. If any
  ran, every variant is skipped with INTERPOLATED and the record states the fallback
  `red-assertions (driver put values into the SQL text)` (Task 060's rule). mysql2's
  `query(sql, values)` is judged by its template, as psycopg2's `execute` is: the driver escapes,
  and the rule checks the template's shape.
- Query builders: Knex is judged through the driver, as SQLAlchemy is. Sequelize `replacements` and
  Prisma raw queries are not observed. Listed as limits: they give a false alarm or a stated
  fallback, never a false pass.

**Known-bad fixes that must be rejected** (tests/test_node_sqli.py, Docker, for each driver where
it applies):

| Fix | Expected |
|---|---|
| denylist, or stripping `'` | NOT_FIXED |
| quote doubling, `replace(/'/g, "''")` | NOT_FIXED (on MySQL, `\'` also gets through) |
| `+` or template literal kept; input only `trim()`ed or `String()`ed | NOT_FIXED |
| a placeholder for the value, but a table or column name from input | NOT_FIXED |
| `encodeURIComponent` or HTML escaping | NOT_FIXED |
| mysql2 `escape()` inside a built string | INTERPOLATED fallback, stated; NOT_FIXED by Gate 3 |
| early-return stub | REGRESSION (Gate 3) |
| exported function removed | REGRESSION |
| correct: pg `$1`; mysql2 `execute` or `query` with `?`; better-sqlite3 `prepare(...).get(v)`; sqlite3 `?` (stand-in) | VERIFIED_FIXED |

**E2 for Node (D-103, D-050's rule):**
- **Target: the finding's line.** autosp has no JavaScript parser in Python, so `target_lines`
  returns that line if it holds code. A blank or comment-only line, or one outside the file, gives
  None: never E2 (fail closed).
- **Trace:** a generated `autosp_red/_trace/trace.cjs` (per-run nonce; RED never sees it; deleted
  after), loaded with `NODE_OPTIONS=--require` for the trace run only. Before app code loads, it
  turns on V8's precise block coverage with counts (node:inspector, `Profiler.startPreciseCoverage`).
  At exit it prints `AUTOSP-TRACE-<nonce> executed=0|1`: 1 if the innermost covered block holding the
  line's first code character ran. V8 counts code after an early `return` as its own block, so "the
  function ran but returned before the line" is refused, as D-050 requires. No marker line:
  unknown. Child Node processes inherit NODE_OPTIONS; one reporting 1 is enough.
- **E2** = the independent run fails (failures at least 1, errors 0), and the trace run reports yes
  and fails the same way. The rule is unchanged.
- **Tests** mirror Task 059's: a route-level test accepted (an Express-style handler reached through
  the app's router, in-process); a test that runs another function refused; import only refused; an
  early return refused; a module-level finding accepted; a garbled marker gives unknown; a worker
  thread (if V8 can't report it there, that is a stated limit and fails closed).

**RED for JavaScript.** The pack sets:
- the file rule `^[a-z0-9_]{1,40}\.test\.cjs$`;
- the test kind, "Node.js node:test (CommonJS)";
- PAYLOAD as `const PAYLOAD = "<JSON string>";`, alone on one top-level line.

`mutate_test` replaces exactly that line. No such line, or two of them, gives None, so Gate 2 goes
to a human. `payload_unused` is true when PAYLOAD appears nowhere else. A use only inside a comment
gets past `payload_unused`, but the oracle still catches it ("payload not seen in any statement").

## 6. Gate 3 for JavaScript
Python's checks use Python's `ast`. Python has no JavaScript parser, and autosp adds no dependency.
Semgrep CE (already pinned, run from an offline image) parses JavaScript, so it replaces them:
- **Re-scan:** the taint rule `rules/cwe89_js.yml`, D-054 style.
  - Sources: function parameters and Express-style request objects (`req.query`, `body`, `params`,
    `headers`, `cookies`).
  - SQL: `+` or a template literal carrying them.
  - Sinks: the first argument of `query`, `execute`, `run`, `get`, `all`, `each`, `exec`, `prepare`,
    `raw` (and `knex.raw`).
  - Sanitisers: `Number`, `parseInt`, `parseFloat`.
  - Cases in `testapps/rule_cases/cwe89_cases.js`; tests/test_rules.py requires the hits to equal
    the `// ruleid:` lines exactly. Rules are chosen by language in rescan.py; Python's rule set and
    rules hash are unchanged.
- **Diff audit (`audit_diff`):** a Semgrep inventory rule lists functions with their ranges, on the
  original and the patched tree: declarations, function expressions and arrows assigned to names,
  class methods, exports. From that list, in Python, with the same rules as Python's audit (Task
  062), named with the class:
  - string-built SQL in a changed function: NOT_FIXED;
  - a changed function that did real work now only returns a constant, is empty, or throws:
    REGRESSION;
  - an exported function removed: REGRESSION.
- **Regression gate:** the repo's suite under the operator's runner; its logic is unchanged.
- **Shared change:** `LanguageChecks.audit_diff` gets an optional sandbox runner argument (Python's
  ignores it), so the JavaScript audit's Semgrep run counts in usage like the re-scan.

## 7. Task 064's layout: what it supports, and what shared code must change
**Supported as is:**
- `LanguagePack` (agents' half): every member has a JavaScript meaning: file rule and hint, test
  kind, `red_note(runner)`, `test_file`, `prepare_test_dir`, `payload_unused`, `payload_value`,
  `target_lines`, `install_tracer`, `remove_tracer`, `executed`.
- `LanguageChecks` (verifier's half): `mutate_test`, `sql_test`, `audit_diff`. `xss_test` and
  `cmdi_test` return None, which gives NEEDS_HUMAN_REVIEW.
- `TestPlan.language` picks both; an unknown language is refused.
- red.py, trigate.py and retry_feedback.py hold no Python text (tested).
- `repo_tools` is language-neutral. `workspace.EXCLUDED` already has node_modules. `run_fetch` and
  `_run_with_service` are reused unchanged.

**Must change.** Each change is small and lands in the push that needs it. Python's output stays
byte-identical, proven by every existing test passing unchanged, plus golden tests taken before the
change: RED's prompt, the write_test schema, a Python test run's sandbox argv, and the evidence
lines. Each commit names the affected owners (Rudra, Yug), as AGENTS.md says.

| # | Shared code | Change | Push |
|---|---|---|---|
| 1 | testplan.py `TestPlan` | image, env, command, parse, label and checks come from the language (Python's code moved as is); new field `node`; runner set per language | P1 |
| 2 | `tenant_policy.TEST_KEYS`, `plan_for`, `resolve`, cli.py | `language` and `node` settings, `--language`, `--node`; Node version from `.nvmrc` or engines | P1 |
| 3 | testplan `ENV_RESERVED` | per language. JavaScript also reserves NODE_OPTIONS, NODE_PATH, NODE_V8_COVERAGE, NODE_TLS_*, NODE_EXTRA_CA_CERTS and npm_config_*; NODE_ENV stays allowed. Python's list unchanged | P1 |
| 4 | scripts/setup-test-images.sh, doctor.py | build and check the autosp-node images | P1 |
| 5 | `deps.prepared` | hands JavaScript to `autosp.node.npm.prepared`; callers unchanged | P2 |
| 6 | `deps.WheelCache` | hash algorithm as a parameter, sha256 by default | P2 |
| 7 | `docker_runner.validate` | the deps directory may also mount read-only at `/workspace/node_modules` (`autosp-deps-*` sources only) | P2 |
| 8 | check_repo.py | `diagnose` per language; the JavaScript load step | P2 |
| 9 | policy.py | PROTECTED_GLOBS gains package.json, .nvmrc, .npmrc, jest, vitest and mocha config files, `*.test.*`, `*.spec.*`, `__tests__/*`. DEPENDENCY_NAMES gains package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml. One shared list (Task 064); a Python repo is affected only if it holds such files | P3 |
| 10 | tool_schemas.py `write_test` | pattern and description come from the pack (Python's text identical) | P3 |
| 11 | `lang.get_pack`, `verifier.checks.checks_for` | register javascript, one line each | P3, P4 |
| 12 | trigate.py | the SQL rule id comes from the checks (`checks.sql_rule`; Python's stays `sqli-queryshape-v2`), not from `sqli_oracle.ORACLE_VERSION` | P4 |
| 13 | `load_corpus` | language argument: JavaScript adds cwe89_node.txt; Python reads only cwe89.txt (same hash) | P4 |
| 14 | config/service_images.toml, `SERVICES`, `_run_with_service`, `TestPlan` | a `mysql` service (alias `db`, same controls) and `mysql_url_env` (Question 4) | P4 |
| 15 | rescan.py, `checks.audit_diff` | rules per language; the optional runner argument | P5 |
| 16 | retention.py, evidence_pack.py | JavaScript: retention says "not offered for JavaScript yet" in the record; the evidence text names the language | P5 |

## 8. What Rudra can reuse, and when
The Node base lives in `src/autosp/node/` and `docker/node-test/` (the founder's). TypeScript builds
on it and adds only compiling, tsconfig and type checks. Names may shift while building; any change
goes in this file's "As built" section in the same push.

| Piece | Where | Push |
|---|---|---|
| Node images and versions: `load_node_images`, `node_image_tag`, `repo_node`, the engines range check | src/autosp/node/images.py, config/node_images.toml, docker/node-test/ | P1 |
| Runner commands and parser: `command(plan, target, node_flags=())`, `parse`; the reporters | src/autosp/node/runners.py, docker/node-test/autosp/reporter-* | P1 |
| `TestPlan` with `language`, `node` and runners per language | src/autosp/testplan.py | P1 |
| npm: lock reader, refusals, fetch, cache, unpack, `prepared` | src/autosp/node/npm.py | P2 |
| check-repo steps and Node diagnosis | src/autosp/check_repo.py, src/autosp/node/diagnose.py | P2 |
| `JavaScriptPack`; TypeScript subclasses it (`TypeScriptPack(JavaScriptPack)`) and overrides the file rule, test kind, node flags and source loading | src/autosp/lang/javascript.py | P3 |
| E2 tracer: `install`, `executed`, `target_lines` | src/autosp/node/trace.py, docker/node-test/autosp/trace.cjs | P3 |
| SQL capture and oracle runtime, with one `loadSource(path, text)` hook that TypeScript replaces | docker/node-test/autosp/sql_capture.cjs and oracle_runtime.cjs, src/autosp/verifier/node_sqli.py | P4 |
| `JavaScriptChecks` (subclassed for TypeScript) | src/autosp/verifier/javascript_checks.py | P4, P5 |
| JavaScript taint rule and Semgrep inventory rule (TypeScript adds its languages or its own copy) | src/autosp/verifier/rules/ | P5 |

When TypeScript can start:
- **After P1:** compiling, tsconfig and type checks, on a TypeScript test run by node --test on the
  Node images.
- **After P2:** repos with dependencies (typescript, tsx, ts-jest come from the lock).
- **After P3:** RED for TypeScript.
- **After P4:** SQLi.

What the base leaves room for, for TypeScript: extra node flags per pack (type stripping or a
loader); a source hook in the oracle runtime; source positions for the tracer (Node's type
stripping keeps positions; compiled output needs source maps, which are Rudra's part). Anything else
missing: Rudra asks the founder, and it goes into the base.

## 9. Order of pushes
One push each through push.sh, verify.sh green, Python unchanged. P1 is first and small, so Rudra
isn't blocked for long.
- **P1, Node base** (shared changes 1-4): images, versions, runners. Docker test:
  `testapps/node_plain_app` (no dependencies) READY under `node`. Unit tests: jest, vitest and
  mocha argv; the parser (failure or error, missing summary, zero tests, console noise); `.nvmrc`
  and engines cases. **Rudra unblocked.**
- **P2, npm dependencies and check-repo** (5-8):
  - Unit tests: every lock refusal, named; the install-script refusal both ways; tarball member
    checks on crafted tarballs (link, `..`, absolute path, device); the cache re-hash; the mount.
  - Docker: jest, vitest and mocha suites READY on hash-locked testapps; the fetch run can't see
    the repo; a test run has no network.
- **P3, the JavaScript pack and E2** (9-11): RED end to end with a scripted model on a testapp; the
  D-050 trace tests.
- **P4, SQLi Gate 2** (11-14): capture per driver (stand-ins, plus real pg, mysql2 and
  better-sqlite3); the oracle; the MySQL service; the known-bad table for Gate 2.
- **P5, Gate 3 and the whole pipeline** (15-16): the taint rule and its cases; the inventory audit;
  the full pipeline with scripted RED and BLUE: VERIFIED_FIXED for each correct fix, every
  known-bad fix rejected end to end. Then SQLi is wired for JavaScript. No success rate is claimed;
  the baseline waits for a paid key.
- **P6,** only if Question 3 (b) is approved: sqlite3 binaries built by autosp.

## 10. Questions for the founder
1. **RED's test format.** RED's tests are CommonJS node:test files, run with node --test whatever
   the repo's runner (recommended). The alternative, RED writing in each runner's own style, means
   four ways to drive its tests in Gate 2. Later, if real repos need it.
2. **Install scripts.** Refuse every package that has one (recommended for P2), or let the operator
   list packages to install with the script not run (e.g. core-js, whose script only prints a
   message)? The list would be the operator's only, never from repo files.
3. **sqlite3** (needs its install script). (a) Capture tested on a stand-in only; repos that use
   sqlite3 are refused at the dependency step and told why (recommended now). Or (b) autosp builds
   sqlite3's binary itself at setup time: network at build time, no customer code, sha256-pinned per
   version and Node major. That runs the package's own build on the operator's machine, in a
   container.
4. **MySQL service.** MySQL 8.4 LTS, pinned by digest, with Postgres's controls: its own internal
   network per run, data on tmpfs, non-root, limits. This amends D-051 (as D-105).
5. **Versions and limits.** Node 22, 24 and 26, default 24; nvm aliases refused. 3000 packages,
   1 GiB unpacked, 10-minute fetch.

## 11. Acceptance (whole task)
- Every existing test passes unchanged; Python's golden outputs are identical.
- check-repo is READY on the JavaScript testapps under each runner, and names each refusal for
  every lock and install-script case.
- pg, mysql2 and better-sqlite3: the correct fix is VERIFIED_FIXED and every known-bad fix in
  section 5 is rejected, end to end with scripted models. sqlite3: capture proven on its stand-in;
  the real driver depends on Question 3.
- The E2 tests in section 5 pass.
- `bash scripts/verify.sh` passes for each push. No paid model call, service or tool.
- Docs: D-101 to D-105 recorded; PROGRESS.md; a "second language" note in skills/new-vuln-class.
