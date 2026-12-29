# Decisions

Status: DECIDED or OPEN. OPEN items need the founder; do not assume an answer in code or docs.

Recent (2026-10-14/15): D-038 no paid model key for now; D-039 Gate 3 Semgrep re-scan; D-040 osv
re-scan for dependency upgrades; D-040a one upgrade per package; D-041 XSS Gate 2 rule; D-042 SQLi
Gate 2 rule; D-043 retention loop; D-044 (2026-10-22) find, then fix-with-proof or recommend
(amends D-010, revisits D-015); D-045 Gate 2 must exercise the code under test. Amendment chain for verification: D-012 -> D-012a
(dependencies) -> D-039, D-040,
D-040a, D-041, D-042, D-045.
Since: D-046 (2026-12-02) dashboard access follows GitHub App installation access; D-047
(2026-12-10) test images per Python version with hash-pinned pytest; D-048 (2026-12-10)
customer dependencies through a hash-checked wheel cache, no proxy; D-049 (2026-12-11) free tier
on the P5 clones once 2 repos are ready, "dev-model signal" only; D-050 (2026-12-12) E2 by
traced execution of the finding's statement instead of an import check; D-051 (2026-12-15) a
test run with a service gets its own --internal network and Postgres (amends "no network");
D-052 (2026-12-21) lock upgrades with the project's own tool in a second networked run, builds off,
the new lock checked in code (amends D-048).
D-053 (2026-12-17) CodeQL discovery for autosp's own outreach on public open-source repos
(amends D-031 for that use only); D-054 (2026-12-18) Gate 3 re-scan rules in taint mode (amends
D-039's rules); D-055 (2026-12-22) CWE-78 Gate 2 rule cmdi-argv-v1, opt-in class (amends D-012 for
CWE-78).
From D-100 on, numbers are ranges per owner (AGENTS.md "Language ownership"): D-100 (2026-12-22)
one shared Node base, owned by the JavaScript pack, that the TypeScript pack builds on; D-101 to
D-105 (2026-12-22, with the Task 100 brief) Node images and runners, npm dependencies, E2 for
Node, the SQLi Gate 2 rule for Node drivers, and a MySQL service (amends D-051); D-106
(2026-12-23) command injection for Node (amends D-055); D-107 (2026-12-23) XSS for Node server
responses (amends D-041); D-108 (2026-12-24) npm lock upgrades with npm in a networked run (amends
D-102 as D-052 amended D-048); D-109 (2026-12-24) regression-test PRs for JavaScript (amends D-043);
D-110 (2026-12-25) pnpm and yarn 1 lock files for tests and upgrades (amends D-102 and D-108);
D-111 (2026-12-26) narrowed runs are READY (narrowed), and the runner follows `npm test`;
D-112 (2026-12-27) native modules from autosp's own binary list (extends D-104);
D-113 (2026-12-27) lock-refresh pull requests: old hashes upgraded in place (extends D-102);
D-114 (2026-12-27, OPEN) known dependency advisories with no safe fix;
D-115 (2026-12-27) Node images on Debian trixie, glibc 2.41 (amends D-101 and D-112);
D-116 (2026-12-27) a suite's own database address, setup commands and memory (amends D-051, D-105);
D-117 (2026-12-28) a model answer without a usable tool call is never a finish;
D-118 (2026-12-28) JavaScript's re-scan compares the exact finding (amends D-039 for JavaScript);
D-119 (2026-12-29) `--scan` for JavaScript, and what it leaves out is counted (amends D-044);
D-300 to D-305 (2026-12-24, with the Task 300 brief) the Java pack: images, autosp-run compile and
tests, a hash-pinned dependency lock, E2 by a Java agent, the SQLi Gate 2 rule for JDBC, Gate 3
through Semgrep; D-306 (2026-12-24) push.sh reuses a verify pass for `-u origin <current branch>`
on the exact commit.
D-200 (2026-12-26) the TypeScript pack: Node's own type stripping plus autosp's resolve hook,
RED's test stays CommonJS, the repo's own compiler only for non-erasable syntax, type errors a
fix adds fail it.
D-201 (2026-12-28) every .ts file of a repo goes through its own compiler when it has one (amends
D-200).

## OPEN
- **D-114 Known dependency advisories with no safe fix (recommendations 2026-12-27, for the founder
  to confirm).** Audit of every lock and pinned tool outside testapps/ (npm audit, pip-audit,
  osv-scanner per file, and the OSV database for tools no scanner sees). uv.lock, dashboard/, the
  python-test, pip-tools and uv images, and the Java image's jars: none. What is left:

  | Where | Advisories | Can it affect us or a customer? | What a fix breaks | Recommendation |
  |---|---|---|---|---|
  | filelock 4.1.0, poetry image, Python 3.10 only (4.7.0 elsewhere) | 44: 1 high, 16 moderate, 27 low | Not found to. The high one is in `ReadWriteLock`; poetry's packages use only `FileLock`. The rest need another local user or a writable shared directory; the container has one user and is thrown away | Every fixed release needs Python 3.11, so poetry upgrades for repos on Python 3.10 would stop | Accept; it goes away when Python 3.10 (ended October 2026) is dropped |
  | pnpm 9.15.9, Node images | 25: 12 high, 13 moderate | Not found to. It runs only for an upgrade in a repo locked by pnpm 9, with `--lockfile-only --ignore-scripts`, given two files, in a throwaway sandbox with no secrets. The high ones need an install into node_modules, scripts, a patch command, or an .npmrc or workspace file autosp never passes on. Tried with a traversal in a lock key and in `patchedDependencies`: nothing but the two files was written; a second lock document is refused before pnpm runs | Fixed only in pnpm 10: those repos would be re-locked by another major than their own (amends D-110) | Later, as its own small task: re-lock pnpm 9 repos with pnpm 10 if the lock stays the same shape |
  | glob 10.5.0 and 13.0.7, minimatch 9.0.9 and 10.2.6: testapps/node_runners_app and its copies in tests/fixtures/node_locks/runners | 6 moderate in each of 3 locks | No. Test data only, on fixed patterns we wrote; never shipped or run on a customer's repo | Newest jest and mocha ask for these majors. Forcing newer ones works, but drops the only aliased package (string-width-cjs) that the lock tests check | Accept until jest and mocha move |

  No high-severity advisory was found to affect autosp or a customer in how autosp uses the package.
  "Not found to" is from reading the advisories and the code that calls each tool, plus the pnpm
  runs above; it is not a proof. The vulnerable versions of lodash, minimist and setuptools in
  testapps/ are deliberate (the upgrade tests fix them), so their GitHub alerts are dismissed, not
  fixed. tar in testapps/node_native_app was not deliberate and is fixed by an override.

## DECIDED
- **D-119 `--scan` for JavaScript (DECIDED 2026-12-29, founder, with Task 112; amends D-044 for
  JavaScript).** Every other language is scanned as before.
  - *Rules:* autosp's own rules/javascript/cwe89.yml and cwe79.yml, the ones Gate 3 uses. Picked by
    the operator's language setting, never guessed from the repo. No public Semgrep rule is copied.
  - *Command injection* stays out, as for Python (2026-12-22). The coverage statement names it.
  - *Left out and counted, never silently:* test files, bundled or minified files, browser code,
    files that aren't plain JavaScript, and symbolic links. Mixed evidence means the file is checked.
  - *Semgrep's own skipping is switched off* (.semgrepignore, 1 MB limit, default ignore list,
    `nosemgrep`), and autosp checks Semgrep's list of the files it read.
  - *A scanner error,* never "no findings": a file that could not be read or parsed (findings in the
    others are kept), and a repo with no JavaScript file left to check.
  - *CodeQL* (D-053) is refused for JavaScript: its queries here are for Python only.
- **D-118 JavaScript's re-scan compares the exact finding (DECIDED 2026-12-28, founder, with Task 111;
  amends D-039 for JavaScript, D-107's re-scan rule).** Python, TypeScript and Java keep D-039's
  comparison by rule, file and function.
  - *The finding* is the hit on its own line. Lines are followed through a text diff of the file. A
    hit of the same rule on a changed, moved or new line is NOT_FIXED.
  - *Another hit in the file* is left out of the verdict only if its line was reported before, is
    unchanged, and the fix changed nothing but the finding's own lines plus added code that sets no
    name the file already uses. It is named in the report and the pull request as not checked and
    not fixed. It is never called safe.
  - *Any doubt* goes to a human (status `unclear`), never VERIFIED_FIXED.
  - *Escaped lists:* `list.map(...).join("text")` is clean only when the callback is one escaping call,
    or a template literal whose every `${...}` is one. The function is trusted by name, as elsewhere
    in the rule; Gate 2's attacks catch a broken one.
  - *Not done:* a sort column (Task 110's A2) is still rejected. Recommended: send a recognised
    allowlist to a human, as its own task.
- **D-117 A model answer without a usable tool call is never a finish (DECIDED 2026-12-28, founder,
  approving Task 110 section 7).** Applies to every language and both providers.
  - *Asked, not forced:* Claude requests use tool choice `auto`, at most one call, plus one line in
    the system prompt. Current Claude models reject a forced choice. Gemini still forces it.
  - *Three named answers:* no tool call, cut off at the output limit, refused. A call inside an
    answer that did not stop for a tool call is never run, because it may be incomplete.
  - *No call, or cut off:* the model is told and may go on inside the same step limit. Each one costs
    a step and its tokens. BLUE ending on one offers no patch, even if files changed.
  - *Refused:* never argued with or retried. That finding is INTERRUPTED with the audit entry
    `provider.refused`; it says nothing about the code, and `resume` can run it again. It does not
    count towards the three failures in a row that stop an assessment (Task 048).
  - *Not done:* no paid call was made, so this is tested with fake responses only.
- **D-116 A suite's own database, setup commands and memory (DECIDED 2026-12-27, founder, approving the
  Task 109 brief; amends D-051 and D-105).** Operator settings only, never read from the repo; without
  them nothing changes.
  - *Address:* `service_address = "localhost"` with a port and login. The database has network none
    and the test container shares its loopback, so there is no network at all: stricter than D-051's
    `--internal` network. The login is a test value for a throwaway database, never a real one.
  - *Setup:* `test_setup` commands run in the tests' own container before every test run, with the
    same limits and no network. Argument lists, no shell. 120 s for all of them. A setup that fails
    is an error: never a pass, never a reproduction, and its output is never read as test results.
    It runs without the tracer. A fix that changes what setup uses goes to a human.
  - *Memory:* `test_memory_mb`, 768 (default) to 4096.
  - *Not done:* running docker-compose or any container a repo asks for; guessing these settings.
- **D-115 Node images on Debian trixie (DECIDED 2026-12-27, founder, with Task 108; amends D-101 and
  D-112).** The Node 22, 24 and 26 images are built from digest-pinned `node:<major>-trixie-slim`
  (glibc 2.41) instead of bookworm (2.36), with the same Node versions, so sqlite3 6.0.1's official
  binary (glibc 2.38) loads. The three lines always move together: one glibc to support. Unchanged: a
  binary that needs a newer glibc than the image is refused by name before any download, no install
  script runs and nothing is compiled. Every listed version must have a load test (a unit test checks
  it). The dependency record and evidence pack state the image's glibc, because a module that loads
  here can fail on a customer's older system. Rollback: revert the image change; the old images are
  pinned by digest. The images are shared with TypeScript (D-100).
- **D-113 Lock-refresh pull requests (DECIDED 2026-12-27, founder, with Task 107; extends D-102,
  whose sha512 rule is unchanged).**
  - *What:* `autosp refresh-lock` upgrades the hashes of old entries (sha1 only, no hash, or npm
    entries with no URL) in package-lock.json v2/v3 and yarn.lock v1. It edits them in place: no
    package manager runs and no version changes. D-108 rejected editing a lock because autosp would
    own npm's resolution rules; nothing is resolved here, so that reason doesn't apply.
  - *Trust:* each tarball comes from registry.npmjs.org (URL rendered by autosp), in the fetch
    sandbox, and is never unpacked. It must match every hash the old lock had for it, and the
    sha512 the registry publishes. One mismatch refuses the whole refresh. A package the lock had
    no hash for relies on the registry alone, and the pull request names it.
  - *All or nothing:* a lock with any other problem is refused by name before a download; the new
    lock must pass the unchanged D-102/D-110 checks, and only those fields may differ.
  - *Pull request:* only when an operator asks (`--open-pr`, authorization recorded, audited), from
    the exact commit that was read, one file, its own branch prefix and check name. It says that no
    tests were run and no vulnerability is fixed. A human merges it, never autosp.
- **D-112 Native modules from autosp's own binary list (DECIDED 2026-12-27, founder, with Task
  106; extends D-104, which refused sqlite3 outright).**
  - *Install scripts still never run,* not even in the fetch sandbox, and nothing is compiled. A
    native package (sqlite3, bcrypt) gets its `.node` file from autosp instead.
  - *The list* is `config/node_binaries.toml`, autosp's own, never read from the customer's repo:
    exact `name@version`, platform (`linux-x64-glibc`, `linux-arm64-glibc`), N-API version (or
    Node ABI), the oldest glibc it loads on, the official URL, sha256, the folder in the package
    and exactly the archive's files. A person reviews and commits each entry;
    `autosp node-binary NAME@VERSION` prints it from the package's own manifest (node-pre-gyp or
    prebuild-install), downloading the file without running it.
  - *Fetch and unpack:* the fetch sandbox downloads the listed file (https; GitHub's release
    redirect followed), autosp re-hashes it, and the network-none extractor writes only the listed
    files into the package. The package's install script is then exempt from the refusal; the
    record, check-repo and the evidence pack name the binary with its URL and sha256.
  - *Refused by name:* a version of a listed package that isn't listed (the fix is the command), a
    platform with no entry, an N-API version above the Node line's, a different ABI, and a glibc
    newer than the image's. sqlite3 6.0.1's official binary needs glibc 2.38 and autosp's bookworm
    images have 2.36, so it is refused (moving the Node images to trixie would change the shared
    base; not done). *Amended by D-115: the images are trixie now, and 6.0.1 loads.*
  - *Narrowed runs (Task 105's gap):* a verified fix whose suite the operator narrowed carries
    `tests_left_out` in its verification record (only when set: full runs' records are unchanged),
    and the PR text and evidence pack say "narrowed test run" with what was left out.
- **D-111 Narrowed runs and the runner hint (DECIDED 2026-12-26, founder, approving Task 105).**
  - *Narrowing:* when a repo's default suite includes browser or end-to-end tests, the operator
    may narrow the run to unit and integration tests with `test_args`, and names what is left out
    in `test_left_out`. check-repo then reports READY (narrowed) with that list, never plain
    READY; `test_left_out` without `test_args` is refused.
  - *Runner:* the operator's `test_runner` follows what the repo's `npm test` runs; repo files
    never choose it. check-repo adds a one-line WARN when `npm test` runs another runner.
  - *MongoDB:* not supported; recorded in the gaps doc (L3), no brief.
- **D-209 What the rules call SQL, and commands started elsewhere (2026-12-30, Rudra; JavaScript's and
  Python's rules too, for the founder to review).** From scanning published bugs in four real apps:
  - *exec()* is SQL only when the text reads as SQL; on a shell, shelljs or ssh receiver it is a
    command. It had called nodejs-whisper's command injection SQL injection.
  - *Python:* other clients' method and keyword names (`execute_statement(statement=...)`, `query`,
    `read_sql`), only for text that reads as SQL. Found mem0's bug. Cypher is not SQL.
  - *`js-command-text-from-input`:* a function named ...Command or ...Cmd that returns text built from
    unquoted input, because this scanner can't follow it into the file that starts it. It relies on
    the name; it also reports code whose caller may be safe.
  - *Quoting helpers* are trusted by name (escapeArg, shQuote, safeInteger and the like added).
  - 30 seconds per rule and file, not 5: a 5,000-line file timed out, which sends a fix to a human.
- **D-208 Parameters taken apart in the signature are inputs (2026-12-29, Rudra; JavaScript's rules
  too, for the founder to review).** `({ a, b }: { a: string }) =>`, renamed, defaulted, nested, rest
  and list forms: each name bound there is an input for the CWE-78, 79 and 89 rules and for the audit's
  shell and HTML checks. Each name is matched exactly; treating every undeclared name in such a
  function as an input was tried and dropped, because imported constants became false alarms. On
  code-review-mcp-server 1.5.1: 11 findings before, 16 after, of 17 shell commands (the last one
  cleans its input with escapeShellArg, which the rule trusts by name); on its author's fixed
  version, 0.
- **D-207 The command-injection gate stays strict, and BLUE is told all of it (DECIDED 2026-12-29,
  Rudra).** Found on a real app: a fix without a shell was NOT_FIXED because input that starts with
  `-` could still be read as an option. The rule doesn't change. BLUE gets it before its first attempt,
  and after a failed one the part that failed, in fixed words that hold no attack input; the report
  shows the same words. BLUE can change a small piece of a file (`edit_file`), with every limit
  `write_file` has: rewriting a 390-line file had cut its answer off.
- **D-206 RED's first message (2026-12-29):** the code around the finding, where RED's test is saved,
  a starting test for Node, 12 steps instead of 8, and after 4 steps without a test only write_test or
  finish. On the same real app RED went from no test to E2.
- **D-205 OpenRouter's free models as a development provider (2026-12-29).** Free models only: any
  other name is refused, and every request sets the highest accepted price to zero. Under the same
  repo limits as Gemini's free tier (D-036). TypeScript's re-scan compares the exact finding (D-118).
- **D-203 Gate 3 for TypeScript (2026-12-28, Rudra's pack; the type check is Rudra's answer 3 of
  2026-12-26).**
  - *Audit and re-scan:* JavaScript's rules, copied to rules/typescript/ and read as TypeScript; a test
    keeps the copies equal. One more check: a public method removed from a class is a REGRESSION.
  - *Types:* the repo's own compiler checks the original and the patched tree under tsconfig.json
    (`tsc --noEmit`, no network). Any error only the patched tree has is a REGRESSION, in any file, not
    only a changed one as the brief said: a changed signature breaks its callers. If the check can't
    run on the original, the record says "types not checked" and why; if it can't run only on the
    fix, a human decides.
  - *Not to be talked round:* tsconfig*.json is protected (shared list), and a fix that adds
    @ts-ignore, @ts-nocheck or @ts-expect-error goes to a human. So does a change to a .tsx file.
- **D-202 Gate 2 for TypeScript is JavaScript's (2026-12-28, Rudra's pack, planned in the Task 200
  brief).** The rules `sqli-queryshape-node-v1`, `xss-structure-node-v1` and `cmdi-argv-node-v1`, with
  the same ids and payloads, judge the compiled code: what they watch (driver calls, process starts,
  HTML) is the same at run time. typescript 7's own process is started before the command rule
  replaces child_process, so it is neither blocked nor counted.
  - *Open, for the founder (D-107's rule):* the XSS rule doesn't see HTML that a class method
    returns, only what a required function returns or an HTTP response sends. NestJS code is mostly
    classes. Such a fix goes to a human, never a pass; seeing it means changing the founder's rule.
- **D-201 All of a repo's TypeScript goes through its own compiler (2026-12-28, amends D-200's
  "Loading" and "Non-erasable syntax"; Rudra left the choice to "what fits best" on 2026-12-26 and
  is to confirm it in the Task 201 pull request).**
  - *Why:* D-200 compiled only files with enums, decorators and the like, and left the rest to
    Node's stripping. Tested on Node 24: stripping also breaks a type imported without `type` ("does
    not provide an export named"), `__dirname` and `require` in a file that uses `import`, and
    `import x = require()`. Those are ordinary in backends. Mixing compiled CommonJS files with
    stripped ES modules in one repo also changes what a default import returns.
  - *Rule:* when autosp can call the repo's `typescript`, ts-hooks.cjs compiles every `.ts`, `.mts`
    and `.cts` file of the repo (never node_modules), one at a time, under the repo's tsconfig, as
    ts-node does. Without one, Node's stripping, and a failure names the missing compiler.
  - *Versions:* up to 6.x through `transpileModule`; 7.1 and later through `typescript/sync`. 7.0 has
    neither, so it counts as no compiler. 7.x runs the package's own native program in the sandbox.
  - *Syntax errors:* the compiler repairs broken syntax and still writes a file. autosp refuses that
    file, so a patch that doesn't parse never runs as something else.
  - *E2:* the tracer reads the finding's lines through the file's source map, only at the points the
    map names. No map is "unknown", never "yes".
- **D-200 The TypeScript pack: how TypeScript code runs on the Node base (DECIDED 2026-12-26,
  Rudra, approving the Task 200 brief; builds on D-100 and D-101 to D-110).**
  - *Loading:* Node strips the types itself (on by default on 22.24, 24.24 and 26.15; offsets kept,
    so the D-103 tracer reads `.ts` files unchanged). autosp adds one resolve hook,
    `docker/node-test/autosp/ts-hooks.cjs`, preloaded through `NODE_OPTIONS=--require` in every
    Node process of a TypeScript run: after Node's own resolution fails with "not found", it tries
    the `.ts` twin of a `.js` import, an extensionless import, a folder's `index.ts`, and tsconfig
    `paths`/`baseUrl` (with the `extends` chain), and returns only files inside the repo root. No
    npm package, no new dependency.
  - *RED's test:* a CommonJS `*.test.cjs` that require()s the `.ts` code, as for JavaScript, so
    the PAYLOAD rule, the Gate 2 driver, the write_test schema and retention are reused.
  - *Non-erasable syntax* (enums, parameter properties, decorators, namespaces with values): those
    files only, compiled with the repo's own `typescript` package from its lock, with source maps
    so E2 still names the finding's line (Task 201). Until then, and with no `typescript` in the
    lock, INCONCLUSIVE with the syntax named.
  - *Type check:* a fix that adds a `tsc --noEmit` error in a file it changed is REGRESSION (Task
    203). Errors already on the original don't count; no compiler or tsconfig is "types not
    checked", never a pass of that check.
  - *`.tsx`:* refused by name.
  - *Why:* Node's own stripping keeps every offset and needs no compiler, and most TypeScript
    backends need only it plus import resolution (tested); the repo's own compiler, where needed,
    compiles the code the way the repo does, with nothing new for autosp to trust.
- **D-110 pnpm and yarn 1 lock files (DECIDED 2026-12-25, founder, approving the Task 104 brief;
  amends D-102 and D-108).** A JavaScript repo that locks with pnpm or yarn classic is tested and
  upgraded as an npm one is. Founder's answers:
  - *Layout:* autosp builds a hoisted `node_modules` itself from the lock's dependency graph (with
    D-102's fetch and unpack); no package manager runs for tests. In a pnpm repo, a package that
    BLUE's patch or RED's test newly imports and package.json doesn't declare is never passed: a
    human, with the package named (it loads in autosp's layout and fails under pnpm's).
  - *Versions:* pnpm-lock.yaml `lockfileVersion: '9.0'` and yarn.lock v1 only; everything else
    refused by name. A yarn entry with no sha512 integrity is refused, and the message says how to
    refresh the lock.
  - *Yarn berry (2 and later):* refused by name.
  - *Yarn 1 upgrades:* in run_relock's throwaway networked sandbox, keeping only yarn.lock, with all
    of D-108's conditions. `yarn upgrade NAME` was checked first and leaves an indirect copy where
    it was (yarn 1.22.22, 2026-12-25), so autosp removes the package's entries from the lock copy
    and `yarn install --ignore-scripts` resolves them again. If neither works safely, a human gets
    the target version.
  - *Manager binaries:* pinned tarballs from registry.npmjs.org, checked by sha512 when the Node
    image is built (docker/node-test/managers.json), used only for upgrades. No corepack.
  - *packageManager:* its major, run with autosp's pinned copy; a major autosp doesn't carry is
    refused (carried: pnpm 9, 10, 11, all writing lock 9.0; yarn 1; pnpm 12 is a native binary
    with an install script and is not). No field: the lock's own (9.0: pnpm 9; v1: yarn 1). More
    than one lock and no packageManager: refused, naming the files.
  - *registry.yarnpkg.com:* accepted; the tarball is fetched from registry.npmjs.org and checked
    against the lock's integrity.
  - *As built (Task 104):* the manager never sees package.json's `packageManager` or `devEngines`
    (pnpm 10 and 11 download and run the exact version named, even with their settings off). pnpm's
    lock records no parent ranges, so a copy pnpm leaves affected goes to a human, naming its
    parents; yarn.lock's parent ranges are checked before the run, as npm's are. tasks/104.
- **D-306 push.sh reuses a verify pass for an own-branch push (DECIDED 2026-12-24, approved by Yug
  (CTO); shared code, affects Jaymin's and Rudra's pushes too).** Before this, push.sh reused
  verify.sh's recorded pass (`.git/autosp-verify-pass`) only when run with no arguments, so every
  branch push ran the full suite a second time on a commit that had just passed. Now exactly
  `bash scripts/push.sh -u origin <the branch checked out>` skips local verify when HEAD is the
  very commit that passed. Not when anything differs: other or extra arguments (`--set-upstream`,
  a refspec, a flag), another branch name, a detached HEAD, or a later commit, even a docs-only
  one, all run the full verify. push.sh still refuses an unclean tree before anything else, and
  CI still runs everything. The no-argument rules are unchanged. Tests: tests/test_push.py.
- **D-109 regression-test PRs for JavaScript (DECIDED 2026-12-24, founder, approving the Task 103
  brief; amends D-043).** After a human merges an autosp fix in a JavaScript repo, retention offers
  RED's verified test back as Python's does (hash-checked, re-run on GitHub's merge commit, a
  second PR with only the test, the same human merge gate). Founder's answers:
  - *Location:* one CommonJS `node:test` file per finding in `autosp-tests/`, run with
    `node --test`, never the repo's runner. **Named `<finding>.cjs`, not `<finding>.test.cjs` as
    approved:** run with no paths, jest 30.5 and vitest 5.1 both load any `*.test.cjs` there and
    fail the suite on it ("Your test suite must contain at least one test.", "No test suite found
    in file"; checked 2026-12-24, tests/test_node_npm.py). No default pattern of jest, vitest,
    mocha or a bare `node --test` matches `<finding>.cjs`; `node --test "autosp-tests/*.cjs"`
    runs it. The founder approved the folder because it would be outside the runners' patterns,
    so the name follows that intent; reverting it is one constant (node/retain.py).
  - *Other runners:* the PR is offered whatever the runner, with the exact command and a note that
    the repo's usual test command won't run it. autosp changes neither package.json nor CI config.
  - *Databases:* a test whose own code, or a repo file it loads by relative require()/import,
    loads `pg` (Postgres) or `mysql2` (MySQL) is offered only when the operator set that service
    for the repo; the re-run then starts it (D-051, D-105). Otherwise the finding is left out and
    named with the reason, and the group's other members still get their tests.
  - *Groups:* one file per finding, all in one PR (as Task 046).
  - Python's retention is unchanged; other languages (TypeScript) are still refused by name.
- **D-108 npm lock upgrades (DECIDED 2026-12-24, founder, approving the Task 102 brief; amends
  D-102 as D-052 amended D-048).** An osv finding in a JavaScript repo's package-lock.json is
  upgraded like a PyPI one (D-040, D-040a), with npm's own resolver. Founder's answers:
  - *Network, with conditions:* `run_relock` runs the Node image's own npm with internet, given
    only package.json and package-lock.json (never the source, tokens or the repo's .npmrc; user
    and global npm config point at missing files), against https://registry.npmjs.org/ only, with
    `--package-lock-only --ignore-scripts`: nothing is installed and no install script runs.
  - *Refused by name before any run:* git, URL and local-path dependencies (in package.json or the
    lock), npm workspaces.
  - *The new lock is untrusted, checked in code:* Task 100's lock checks (registry tarball URL,
    sha512 integrity, no links) on every package; same lockfileVersion and settings; the root
    entry unchanged except the target's own spec; no package newly marked `hasInstallScript`
    unless the tenant allows it (D-102); only copies of the target and what their new versions
    need (followed through the lock) may change or be added; nothing else changes or is removed.
  - *package.json* changes only when the target is a direct dependency pinned to an exact version:
    autosp rewrites that one spec to the new exact version. A direct range must already allow the
    fix (else NEEDS_HUMAN_REVIEW, naming package.json). npm must hand package.json back unchanged.
  - *Indirect copies:* upgraded only within their parents' ranges (`npm update NAME`). A parent
    whose range excludes the fix sends the finding to a human, naming that parent. Never
    `overrides`, never a widened range.
  - *Several copies:* every copy the finding's advisories affect is upgraded in one run. Any copy
    still affected afterwards is NOT_FIXED with its path listed (Gate 1).
  - *Major jumps:* D-040a's tenant switch, per copy, before and after the run.
  - *OSV database:* scripts/update-osv-db.sh downloads npm's database too (226 MB on 2026-12-24;
    PyPI's 39 MB). Each re-scan copies only the database for the lock's ecosystem.
  - Ranges are read by the semver copy bundled with npm in the Node image, network none. Versions
    are ordered by semver precedence (pre-releases below their release). Ingest keeps npm findings
    only for `language = "javascript"` (PyPI otherwise; TypeScript later) and, for npm, reads each
    advisory's ranges only from its entry for that package.
- **D-300 to D-305: the Java pack (DECIDED 2026-12-24, founder, approving the Task 300 brief with
  its five recommendations; to be built in tasks 302-306).** Details are in tasks/300 and the
  spike's results in tasks/301. Until Task 305 registers Java's checks, `run` refuses Java before
  any model call. The operator sets `language = "java"`; it is never detected from repo files.
  - **D-300 Images (follows D-047).** Eclipse Temurin JDK 17, 21 and 25, each pinned by digest in
    config/java_images.toml, plus autosp's files in `/opt/autosp/java/`; tag
    `autosp-java:<major>-<hash>`, run with `--pull never`; default 21. A repo asking for another
    version is refused, naming the value and the list. Java 8 and 11 are out.
  - **D-301 autosp compiles and runs the tests itself.** `javac` (in-process for autosp's own
    variant files) and autosp's launcher on the JUnit Platform Launcher API. Maven, Gradle, `mvnw`,
    `gradlew` and their plugins never run on a customer repo. Repos that need generated sources or a
    plugin to compile are refused, and check-repo says so. Tests share the JVM with autosp's
    reporter, so hostile test code could forge a result line through the raw file descriptor; Task
    302 records how this compares with pytest's exposure.
  - **D-302 Dependencies from a hash-pinned lock (follows D-048).** `autosp-java.lock`, one line per
    jar with exact coordinates and sha256; no lock, or a line without sha256, is refused. Fetch (URL
    list only, Maven Central only), copy jars unextracted to a read-only mount, test offline. The
    operator command `java-lock` builds the list with Maven's model-builder and resolver libraries
    (no plugins, no build extensions) in D-052's networked relock sandbox, which this widens to a
    workspace holding only the pom. Hashes are "recorded by autosp on <date>", never claimed as the
    publisher's.
  - **D-303 E2 by autosp's Java agent.** ASM, renamed into autosp's package, inserts a call at the
    first instruction of the finding's line, so a line that throws counts and a return before it
    does not. A line with no line-table entry, or a class never loaded, is "unknown", never E2. Not
    JaCoCo.
  - **D-304 Gate 2 rule `sqli-queryshape-java-v1` (follows D-042 and D-045).** SQL text captured by
    the same agent at the JDBC driver's `Connection` and `Statement` calls, outermost call per
    thread only. Same invariant as Python v2: same statements in the same order as the baseline, no
    payload in any SQL text, no database error. Unobservable cases fall back as D-042 and D-045 say.
  - **D-305 Gate 3 through the pinned Semgrep**, as for JavaScript: a taint re-scan rule and an
    audit inventory. No Java parser is added to Python.
- **D-106 and D-107: command injection and XSS for JavaScript (DECIDED 2026-12-23, founder, the
  Task 101 request; built in Task 101).** Both classes are opt-in (`enabled_cwes`); the default
  stays CWE-89. No success rate is claimed. Details are in tasks/101.
  - **D-106 Command injection for Node (amends D-055 for Node).** Rule `cmdi-argv-node-v1`
    (`docker/node-test/autosp/cmdi-oracle.cjs`) records every child_process start (exec, execSync,
    execFile, execFileSync, spawn, spawnSync, fork, promisified, and through the ES module
    namespace) and runs none. D-055's pass rules, unchanged: refusing the input passes; the same
    processes in the same order, with the same shell use; in a shell command the input may appear
    only as shlex.quote would quote it; in argv it is never the program, stays one whole
    argument, and needs `--` before it to start with `-`. `shell: true` makes the command a shell
    command. No process for the marker: NEEDS_HUMAN_REVIEW, never a pass.
  - **D-107 XSS for Node server responses (amends D-041 for Node).** Rule
    `xss-structure-node-v1` (`docker/node-test/autosp/xss-oracle.cjs`) holds D-041's markup checks
    on the HTML the repo's own code returns for the input (functions in modules RED's test
    requires; strings and Buffers) and on every node:http response body with an HTML content type
    or none. Differences from Python's rule: an attribute value is decoded once, as a browser does
    (Python's decodes twice and rejects correct fixes that leave `java&#x09;script:` as a harmless
    relative link); a call that throws for an attack has rendered nothing and passes for that
    call (Python's makes the run INCONCLUSIVE); no HTML output with the marker goes to a human
    (`NO_OUTPUT`). `payloads/cwe79_node.txt` adds whole `javascript:`/`data:`/`vbscript:` URLs,
    which HTML escaping leaves unchanged. Browser-only rendering (React in the browser, the DOM)
    is out of scope (docs/product-gaps-and-roadmap.md L5).
  - *Gate 3 for both:* taint re-scan rules `rules/javascript/cwe78.yml` and `cwe79.yml`; the code
    audit's `shell-built` and `html-built` inventory (Python's `_shell_from_input` and
    `_unescaped_html`; `html-built` also reads one field of a parameter). The JavaScript audit's
    stub check now also asks Python's question, whether every return is a constant, so a harmless
    line above `return []` no longer hides a stub. The SQL rule no longer reads
    `child_process.exec` as a database call.
- **D-101 to D-105: the JavaScript pack (DECIDED 2026-12-22, founder, approving the Task 100 brief
  with the answers below; built in Task 100's pushes 1-5).** Details are in tasks/100.
  - **D-101 Node images and runners (amends D-047 for Node).** Node 22, 24 and 26, each a
    digest-pinned `node:<major>-bookworm-slim` (trixie since D-115; config/node_images.toml) plus autosp's files, built
    by scripts/setup-test-images.sh, run with `--pull never`; default 24. Version: operator
    setting, `.nvmrc`, `engines.node`; a repo whose `.nvmrc` or engines allows none of these is
    refused, saying so. Runner (`node`, `jest`, `vitest`, `mocha`) and language are operator
    settings, never read from repo files. RED's tests are CommonJS node:test files run with
    `node --test` whatever the repo's runner. If the vulnerable code can't be loaded that way, the
    result is INCONCLUSIVE with the reason stated; check-repo warns early where it can.
  - **D-102 npm dependencies (follows D-048).** package-lock.json (v2/v3), npm registry only,
    sha512 integrity required, a separate fetch step, tests offline. Install scripts never run.
    A package with one is refused by name, and the refusal prints the setting to add. The operator
    may list exact `name@version` entries in tenant policy (never repo files); a listed package is
    only unpacked, its script still never runs. If it then fails to load because it needed its
    script, the report says exactly that. The evidence pack records which packages were installed
    this way. Limits: 3000 packages, 1 GiB unpacked, a 10-minute fetch.
  - **D-103 E2 for Node (applies D-050 to Node).** The target is the finding's line (no JavaScript
    parser in Python); a line with no code is never E2. The trace run uses V8 block coverage; code
    after an early return is its own block, so "returned before the line" is refused. As built
    (push 3): `docker/node-test/autosp/trace.cjs`, preloaded with NODE_OPTIONS in every process
    and worker thread of the run; each prints its own nonce marker at exit. Checked on Node 22,
    24 and 26 for CommonJS, require() of an ES module, import() with top-level await and a
    worker thread.
  - **D-104 SQLi Gate 2 for Node drivers (amends D-042).** Rule `sqli-queryshape-node-v1`: Python
    v2's invariant, with captured pg, mysql2, better-sqlite3 and sqlite3. sqlite3 needs its install
    script, so repos that use it are refused; its capture is tested on a stand-in module only (a
    known gap, in docs/product-gaps-and-roadmap.md L5).
  - **D-105 MySQL service (amends D-051).** MySQL 8.4, pinned by digest, with Postgres's controls
    and the same isolation tests: its own internal network per run, data on tmpfs, non-root,
    limits; operator setting only.
    *As built (push 4):* D-104's capture skips drivers the repo doesn't install, and mysql2's own
    internal `format` calls don't count as client-side escaping. D-105's MySQL needs up to 120 s
    to start on a busy host (`MYSQL_READY_S`); the four isolation tests run for both services.
  - *Gate 3 for JavaScript (the brief's section 6, approved with it; as built in push 5):* the
    re-scan runs `rules/javascript/cwe89.yml`, chosen by language (Python's rules and hash
    unchanged); the code audit applies Task 062's rules to an inventory the pinned Semgrep takes of
    the changed files (`LanguageChecks.audit_diff` gains an optional scanner, which Python's
    ignores). Retention offers no regression-test PR for JavaScript yet.
- **D-100 One shared Node base for JavaScript and TypeScript; language owners and number ranges
  (DECIDED 2026-12-22, founder).**
  - *Node base, owned by the JavaScript pack (founder):* Node sandbox images, npm dependency
    installs, Node test runners, SQL and command capture, and E2 tracing. Specified in Task 100.
  - *TypeScript (Rudra)* builds on that base and adds only TypeScript parts: compiling, tsconfig,
    type checks. It builds no Node parts of its own; a piece missing from the base is asked of the
    founder, who adds it to the base. *Java (Yug)* is a separate pack.
  - *Why one base:* TypeScript runs on Node. Two copies of the image, the npm install path and the
    driver capture would drift, and the npm path is security-critical (D-048 rules), so it is built
    and reviewed once.
  - *Numbers:* founder tasks 100-199 and D-100 to D-199; Rudra 200-299 and D-200 to D-299; Yug
    300-399 and D-300 to D-399. Existing numbers (up to Task 067 and D-055) stay. Checked first: no
    script or test needs consecutive numbers (scripts/docs-only.sh matches `tasks/*.md` by glob;
    tests/test_push.py uses made-up names).
  - *Shared code* (the pipeline, `lang/` interfaces, verifier policy): fetch first, keep changes
    small, and name the affected owners in the commit message. Python's behaviour stays the same.
- **D-055 Command injection (CWE-78) Gate 2 rule, opt-in class (DECIDED 2026-12-22, founder,
  with the Task 067 brief; amends D-012 for CWE-78).** Gate 1 is unchanged (RED's test). Gate 2 is
  the code-owned rule `cmdi-argv-v1` (verifier/cmdi_oracle.py), reached through
  `LanguageChecks.cmdi_test` (Task 064). Every way the language starts a process is replaced by a
  recorder that runs nothing (for Python: subprocess, os.system/popen/exec*/spawn*/posix_spawn,
  asyncio.create_subprocess_exec/shell); each of RED's entry points runs with a harmless marker,
  then with each attack (payloads/cwe78.txt).
  - *Passes:* the attack starts no process (refused); or the same processes start, each with or
    without a shell as before, and the input is one whole argument, never the program, never read
    as an option without a `--` before it; in a shell, only as `shlex.quote(input)`.
  - *Fails (NOT_FIXED):* anything else: unquoted or hand-quoted shell text, a denylist, an
    argument split or changed, an option injected.
  - *No process starts even for the marker:* NEEDS_HUMAN_REVIEW, never a pass. The fix may have
    replaced the command with plain code, which is a good fix, but Gate 2 can't prove it by itself;
    the reason is in the report. Some variants skipped, errors or timeouts: INCONCLUSIVE.
  - *Gate 3:* the diff audit flags a changed function whose shell command still carries an
    unquoted parameter, and the re-scan uses the taint rule rules/cwe78.yml (D-054 style).
  - *Opt-in:* `--cwes CWE-78` or the tenant's classes; the default stays CWE-89. `--scan` does not
    look for CWE-78 (its rule is left out of discovery); findings come from customers' SARIF and
    CodeQL outreach.
  - *Baseline:* the 5-run baseline waits for P5 (no model calls now, not even free tier). Until
    it is published, no document or report claims a success rate for command injection.
- **D-054 Gate 3 re-scan rules in Semgrep taint mode (DECIDED 2026-12-18 with Phase 2 of the brief
  "verifier fix, CodeQL switch, SARIF ingestion"; built in Task 066; amends D-039's rules only).**
  Code findings now come from customers' scanners (SARIF) and, for outreach, CodeQL (D-053). The two
  autosp rules are the re-scan that re-checks a fix.
  - *Why:* Phase 0's `xss-fstring-strip` patch (strip `<script>`, switch `+` to an f-string)
    passed Gate 3 and reached MERGE_REVIEW, because the CWE-79 rule matched only `+`. The same rule
    reported a hard-coded style block on memegen.
  - *What:* the source is a function parameter or a request object, never a module-level constant.
    Both rules catch `+`, f-string, `.format()` and `%`, inline and through variables. CWE-89
    reports only SQL built from that input reaching `execute()`, via taint labels. CWE-79 accepts
    only HTML-escaping, URL quoting or number conversion as a fix.
  - *Unchanged:* rule ids, offline pinned image, location-tolerant comparison, outcomes (a scanner
    error is never a pass).
  - *Known limits:* per-function taint, so one flow through a helper gives two hits. Comprehensions
    are not followed. Allow-lists and hand-written escapes are not recognised; the latter gives a
    false alarm, never a false pass.
- **D-053 CodeQL as a discovery source for public open-source repositories (DECIDED 2026-12-17
  with the Phase 1 brief "verifier fix, CodeQL switch, SARIF ingestion", which records the D-044
  reversal as approved; built in Task 065; amends D-031 for this one use).** Licensing is NOT
  settled: counsel to confirm before outreach relies on it.
  - *What the CodeQL CLI terms allow* (github/codeql-cli-binaries LICENSE.md, read 2026-12-17):
    analysis only of an Open Source Codebase (released under an OSI-approved licence); databases
    for automated analysis only if that codebase is hosted and maintained on GitHub.com; never as a
    hosted solution for others; never distributed.
  - *Enforced in code before CodeQL runs* (`codeql.check_repository`): GitHub's API reports the
    repository public, not archived, under an SPDX licence on the OSI list in config/codeql.toml
    (NOASSERTION and unlisted ids refused); the checkout has no modified or untracked files and its
    HEAD commit exists in that repository. A failed check is a scanner error, never zero findings.
  - *Who can start it:* only an operator's `scan`/`run --scan --codeql OWNER/NAME`. Not the webhook
    service, tenant policy or repo files. Customers stay on SARIF they produce (D-031 unchanged).
  - *How it runs:* the official bundle, sha256-pinned, in a local `autosp-codeql` image (never
    pushed), in the sandbox with network `none`, `--build-mode=none` (no repo code runs), GitHub's
    default `python-code-scanning.qls` suite. Findings enter through the unchanged `parse_sarif`.
  - *For counsel:* whether a commercial company's outreach (findings and fix PRs sent to
    maintainers) counts as "analysis on the Open Source Codebase". Nothing assumes CodeQL or the
    Semgrep community rules can be offered to customers.
- **D-052 Lock upgrades with the project's own tool (DECIDED 2026-12-21, founder; amends D-048's
  "one networked step, which never sees the repo"; Task 061).** Founder's answers:
  - *A second networked sandbox run, for the resolver only:* `docker_runner.run_relock`, built like
    `run_fetch` (bridge network, every other control kept; a spec can never name a network). It
    gets only `pyproject.toml` and the lock (or `requirements.in` and `.txt`), copied by autosp:
    never the source, tokens or any other repo file.
  - *No package code may run.* Source builds are off in each tool (`uv lock --no-build`;
    pip-compile with `--pip-args "--only-binary=:all:"`). A tool that can't guarantee it may only
    work with packages that have wheels; one that can't do even that is left out and reported.
  - *The new lock is untrusted and checked in code:* every package from PyPI only (index and file
    host), every file pinned by sha256, and only the upgraded package and the packages its new
    version needs (directly or not) may change. Any other change refuses the upgrade (a removed
    package and a changed lock setting count as changes). Every change is listed in the
    verification record, the PR body and the evidence pack.
  - *A version outside the project's own range* (pyproject.toml, requirements.in) is
    NEEDS_HUMAN_REVIEW before any network run. autosp never widens a range.
  - *Hashed requirements without requirements.in:* the new version's hashes are every file PyPI
    lists for it, from PyPI's JSON API, and the evidence pack says they were taken from PyPI when
    the update ran.
  - *Y is installed and tested:* with `dependencies` on, the regression run gets the patched lock's
    wheels (fetched and unpacked again from the patched tree under D-048's rules); the baseline
    keeps the original wheels. With dependencies off the regression run is as before.
  - *Order:* uv, then poetry, then pip-tools, three pushes. Built: uv (2026-12-21); poetry
    (2026-12-21); pip-tools (2026-12-22).
  - *pip-tools (as built, the founder's answers of 2026-12-22):* pip-compile runs with
    `--pip-args --only-binary=:all:`, `--no-emit-options` (so that option never lands in the
    file) and the old header kept through `CUSTOM_COMPILE_COMMAND` (pip-compile 7.7 has no
    `--custom-compile-command` flag; the environment variable is the same setting). With
    only-binary, pip-compile hashes wheels only, so: a package whose version didn't change keeps
    its old hashes, after checking pip-compile's are among them; a package that changed gets every
    file PyPI's JSON API lists for it, after checking pip-compile's are among those. The versions
    are compared before any hash is fetched. pip-compile runs on the Python its header names.
  - *Poetry (as built):* poetry has no switch that turns source builds off: when PyPI gives no
    metadata for a package that has no wheel, its resolver builds the sdist to read it
    (`PackageInfo.get_pep517_metadata`). autosp runs poetry only through its own entry point
    (docker/poetry/autosp_poetry.py), which replaces poetry's builder with one that refuses, and
    `--no-plugins`; the old and new poetry.lock must list a wheel for every package. So poetry
    works only with packages that have wheels, as the founder allowed. `poetry update NAME --lock`
    picks the newest version the range allows (it has no `==Y` form): a version below the fix is
    NEEDS_HUMAN_REVIEW, one above it is re-checked against the advisories and the major-jump
    policy. poetry.lock is also a D-048 lock format now (read through `poetry export`, network
    none).
- **D-051 A test run with a service gets its own internal network and database (DECIDED
  2026-12-15, founder; amends the Task 057 rule "a test run's copy has no network"; built in Task
  060 Part A).** Founder's answers:
  - *Postgres 16 for every repo, pinned by digest* (config/service_images.toml). No per-repo
    version for now. Pulled by scripts/setup-test-images.sh; runs use `--pull never`.
  - *One network per test run*, created `--internal` (no route out) and removed afterwards, also on
    a failure or timeout. Only that run's Postgres container is on it (alias `db`, a random password,
    data on a tmpfs; no capabilities, read-only root, its own non-root user, memory and PID limits).
  - *Only one function may create it:* `docker_runner._run_with_service`, the same way as the
    fetch network (D-048). A spec can never name a network for a test run (`validate` still refuses
    it); the operator's `services = ["postgres"]` (or `--service postgres`), never repo files,
    makes `TestPlan.sandbox_spec` ask for the service, and the URL goes in `postgres_url_env`
    (default `DATABASE_URL`).
  - *A test run with no service keeps network none.* A database that isn't ready in 30 s is an
    error result, never a pass.
  - *Tests prove* the test container can't reach the internet, the metadata address or DNS, nor
    another run's database (tests/test_sandbox_service.py).
- **D-050 E2 means the test ran the vulnerable code, traced in the sandbox (DECIDED 2026-12-12,
  founder; amends the E2 definition in agents/red.py; built in Task 059).** Founder's answers,
  which override the proposal below where they differ:
  - *Target: the finding's statement, not the function body.* Reached if any line of the
    statement containing the finding's line runs (multi-line statements and f-strings work; for a
    compound statement, its header lines). Found with `ast`. A line that maps to no statement
    (blank, comment, decorator, a file that doesn't parse) is never E2: fail closed.
  - *Trace in its own sandbox run* (as proposed). If the traced run's result differs from the
    independent run's (one fails, the other doesn't), it isn't E2.
  - *Tests:* all of tasks/059's, plus one where the function runs but returns early before the
    finding's line; it must be refused.
  - *P5 reporting:* "reached E2" and "E2 and Gate 1 passed" are separate columns, so failing tests
    that fail for the wrong reason are visible.
  - *As built (Task 059):* the tracer is a generated `sitecustomize.py` on the trace run's
    PYTHONPATH (agents/red_trace.py), not a wrapper test, so RED's tests run under the same runner
    and conftest as the independent run and the two results compare directly. It prints one line
    with a per-run nonce at exit; it exists only during the trace run, so RED never sees it.

  Original proposal (2026-12-12). Before this, E2 needed
  RED's test to import the finding's module (a static check of the test source, `_imports_module`).
  That is wrong both ways for web apps:
  - *Refuses correct tests.* The natural test of a Flask or FastAPI bug goes through a route
    (`create_app()`, a test client, `POST /auth/login`) and never imports the view module. Task 058's
    pilot hit this on flaskr.
  - *Accepts tests that prove nothing.* A test that imports the module and then fails without
    ever calling the vulnerable function passes the import check today.

  **Proposal.** Replace "imports the module" with "**while the test runs, the finding's code
  actually executes**", observed inside the sandbox:
  - *What must execute.* If the finding's line is inside a function, at least one line of that
    function's body (the `def` line and decorators don't count: they run at import). If the line is
    at module level, that line itself.
  - *How it is seen.* autosp generates a trace wrapper for RED's test, the way Gate 2 already wraps
    it (trigate.py `build_oracle_test`), in RED's read-only `autosp_red/` directory. The wrapper runs
    RED's test under `sys.settrace` (stdlib, every image 3.10 to 3.14), traces only frames from the
    finding's file, and reports "executed / not executed" through a separate test result that
    autosp parses. RED's own test runs unchanged in the independent run, so pass/fail still means
    what it means today.
  - *E2 then needs* both: the independent run fails as now (failures >= 1, errors == 0) **and** the
    trace run reports the target executed. Anything else (not executed, no trace result,
    unparseable, the wrapper erroring) is not E2. It fails closed.
  - *RED is told once* at finish when its test fails without executing the target, inside the same
    step budget (like D-045's unused-PAYLOAD hint). RED's prompt stops saying "must import the
    vulnerable module" and says the test must run it.
  - *Trust.* The trace result comes from the same process as the test result, which code under test
    already controls (it can fake a failure today). So the tracer adds no new trust and removes
    none. Gate 1 (the test passes after the fix), Gate 2 and Gate 3 still have to hold before
    anything is VERIFIED_FIXED. E2 is RED's tier, not a verification outcome.
  - *Known effect:* E2 says "fails and runs the vulnerable code", not "fails because of the bug".
    Task 058's pilot test would become E2 (it runs `auth.login` and fails on the password check);
    Gate 1 stops it, since it keeps failing after the fix. Expect more E2-then-Gate-1 failures and
    fewer E0s.
  - *Not changed:* E1 and E0, Gates 1 to 3, the human merge gate, SCA and dependency upgrades
    (they use `exercising_tests`, a separate rule).

  **Why now:** the 14 remaining P5 runs (Task 058) wait for this, so quota isn't spent measuring a
  rule that is about to change (founder, 2026-12-12).
- **D-001 ICP phase (DECIDED 2026-10-14).** Phase 1: 20-150 engineer Series A-C companies with no
  AppSec headcount and a near-term compliance trigger. Revisit Phase 2 (75-500 employees, VP Eng +
  CISO) after 100+ measured assessments and SOC 2 readiness.
- **D-003 Model pricing basis (DECIDED 2026-10-14).** (A) now: Anthropic direct list price in
  config/model_prices.toml, recording cache tokens. (C) once paid runs exist: measured effective price
  (after cache/batch discounts). (B) when hosting starts: compare AWS Bedrock price and model
  availability. (D) per-stage model tiering only after false-closure tracking (Task 024) exists, so
  quality loss is visible. Prices re-checked before any customer price (D-014).
- **D-038 No paid model key for now (DECIDED 2026-10-14).** Until the founder says otherwise: all
  real model runs use the Gemini free tier on testapps/ and JA7M1N/autosp-test only; the Anthropic
  transport stays mocked-test only; no benchmark output is used for pricing. Free-tier runs may
  measure pipeline reliability (verification rate, false closures, failure modes) and are labelled
  dev model. Paid-model work is "deferred: no paid key", not blocked.
- **D-002 Hosting (DECIDED 2026-10-12).** Fully hosted on AWS; encryption in transit/at rest and audit
  logs from day one; SOC 2 readiness after launch. Never send whole repos to a model provider when
  targeted context suffices.
- **D-026 Vulnerability scope (2026-10-12).** Plan SQLi, XSS, dependency upgrades and IDOR (stretch);
  build SQLi end to end through human-approved merge before any other class. See docs/ROADMAP.md.
- **D-027 Timeline (2026-10-12).** Blueprint Days 1-30 / 31-60 / 61-90 compressed into weeks 1-3 / 4-6 /
  7-8 for 3 developers. Design-partner target reduced from 4 to 1 signed + 2-3 in pipeline.
- **D-010 Wedge.** Remediate and verify findings from existing scanners; no ground-up scanner. Reason:
  the discovery market is crowded and well funded; both source blueprints agreed.
- **D-011 Human merge gate.** Verification alone never merges in v1; not configurable. Reason: legal and
  safety exposure from autonomous patches.
- **D-012 Independent verifier.** BLUE cannot self-certify; verifier outcomes include INCONCLUSIVE.
- **D-013 Suppression accountability.** Every triage-discarded finding keeps a stored reason.
- **D-014 Pricing is provisional.** No final price before 100+ measured assessments; set at about 3-5x
  measured cost-per-verified-fix.
- **D-015 Own scanner.** Build only if a measured detection gap justifies it; decided later with data.
- **D-020 Language/tooling.** Python 3.11+, uv, pytest, ruff, mypy. Reason: matches blueprint backend
  recommendation and security-tooling ecosystem.
- **D-021 Stdlib dataclasses, no pydantic for now.** Reason: zero runtime dependencies while the model is
  small; revisit when API validation arrives.
- **D-022 Frontend deferred.** Next.js excluded from verify.sh until it exists. A static, script-free
  HTML file generated by Python is not the deferred frontend (founder, 2026-11-02).
- **D-023 No MCP / gh / pnpm installed.** Listed as proposals only in docs/tools.md.
- **D-024 verify.sh requires uv** and runs under Git Bash and Ubuntu CI.
- **D-025 Terminal states.** CLOSED_INCONCLUSIVE and ESCALATED are terminal in the state machine for now.
  Revisit when human escalation handling is designed.
- **D-028 REMEDIATION -> ESCALATED (2026-10-12).** BLUE tamper attempts (editing tests, CI/lint/scanner
  config, adding suppression markers, writing outside the workspace) discard the patch and escalate the
  job to a human instead of retrying. Added to the state machine and its exhaustive test.
- **D-029 No test additions by BLUE in v1 (2026-10-12).** BLUE may not touch test paths at all; the
  security regression test is RED's reproduction test, committed later via the retention loop
  (built 2026-10-15: D-043).
- **D-030 TESTING -> ESCALATED (2026-10-12).** When regression fails and the remediation attempt
  budget is exhausted, the job escalates to a human instead of failing silently or retrying.
- **D-031 CodeQL (2026-10-12).** autosp ingests CodeQL SARIF the customer produced; it never runs the
  CodeQL CLI on customer code (CodeQL CLI license restricts use on non-open-source code without GHAS).
- **D-032 Persistence (2026-10-12).** PostgreSQL + psycopg 3 (approved dependency), plain SQL
  migrations, no ORM until schema churn justifies one. Tenant isolation by RLS from day one.
- **D-033 GitHub delivery (2026-10-12).** Private GitHub App with contents/pull_requests/checks write
  and metadata read only (config/github_app.json; admin refused in code). autosp opens a bot-branch PR
  and check run but never merges. COMPLETED requires: verified webhook, non-bot approval on the exact
  commit autosp created, merge reported by GitHub with that same head sha.
- **D-034 Model provider wiring (2026-10-12).** The pipeline and CLI take any `ModelClient` factory
  (`--model-factory module:function`); no provider is hard-coded. CI runs the full pipeline with
  scripted fake models. *Update 2026-10-14:* real transports exist (D-036); Gemini free tier is used
  for development, Anthropic stays mocked until a paid key (D-038).
- **D-012a Dependency-upgrade verification profile (2026-10-13, amends D-012).** For dependency
  upgrades only, Gate 2 (mutation re-probe) is recorded "n/a" (never "pass"), and VERIFIED_FIXED
  requires Gate 1 (vulnerable version no longer pinned, an advisory-listed fixed version pinned) and
  Gate 3 (regression passed AND at least one test imports the package). If no test exercises the
  package, the outcome is NEEDS_HUMAN_REVIEW: report + escalation, no PR. The PR body states that the
  mutation check does not apply and lists which checks passed. D-012 is otherwise unchanged.
- **D-035 Webhook routing (2026-10-13).** GitHub installation id -> tenant via github_installations
  (ids only, operator-written, app read-only). Replay protection persisted in webhook_deliveries.
  Events map to a job only through the stored pull_requests record. Service is stdlib http.server.
- **D-036 Provider layer (2026-10-13).** MODEL_PROVIDER selects gemini (development, free tier) or
  anthropic (before any client work). Free-tier usage is recorded unpriced ('dev model, not for
  pricing'), never $0, and excluded from pricing data; the free tier may only run on testapps/ or
  AUTOSP_DEV_REPO_ALLOWLIST. Transports are thin and swappable; CI uses mocks only.
- **D-037 Installable package (2026-10-13).** `[tool.uv] package = true` with hatchling as build
  backend so `python -m autosp` works outside pytest; no runtime dependency added.
- **D-039 Gate 3 scanner re-scan (2026-10-14, amends D-012 for code classes).** Gate 3 also runs a
  Semgrep CE re-scan of the original and patched trees: pinned image (by digest) and pinned,
  committed rules, inside the sandbox with no network. Original finding still reported -> NOT_FIXED;
  new ERROR-severity finding introduced -> REGRESSION; scanner cannot run -> NEEDS_HUMAN_REVIEW,
  never a pass. If autosp's rules do not detect the finding on the original tree, the re-scan is
  recorded "n/a: not re-checked" (the new-issue check still applies), and reports and PR bodies say
  explicitly that the scanner did not re-check that finding. Dependency upgrades are unchanged
  (D-012a; see Task 026). No CWE-639 rule: a missing ownership check is not a syntactic pattern.
- **D-040 Dependency-upgrade osv re-scan (2026-10-14, amends D-012a).** Gate 1 for dependency
  upgrades also runs osv-scanner (pinned image) on the original and upgraded manifest, offline in the
  sandbox against a local OSV database copy (refreshed by scripts/update-osv-db.sh; older than 7 days
  is an error, never a pass). Advisories compare as alias groups. Finding's advisory still reported
  -> NOT_FIXED; the upgraded version has an advisory the original did not -> NEEDS_HUMAN_REVIEW (no
  PR; a retry cannot fix it, a human picks the version); scanner or database problem ->
  NEEDS_HUMAN_REVIEW; advisory not reported by osv-scanner at all -> "n/a: not re-checked", stated in
  report and PR body, with the manifest check deciding. Gate 2 stays n/a, Gate 3 unchanged.
- **D-040a One upgrade per package (2026-10-14, amends D-040).** osv input becomes one dependency
  finding per (manifest, package, pinned version) carrying every advisory with its affected ranges;
  triage no longer collapses dependency findings by location. The planner picks the smallest listed
  fixed version that no advisory's ranges include; if none exists, or a major-version jump needs
  review under the tenant's policy (config/tenant_policies.toml, default "allow"), the job escalates
  with NEEDS_HUMAN_REVIEW and no PR. Gate 1 and the osv re-scan require every grouped advisory to be
  cleared. Major-version jumps are allowed by default and stated at the top of the PR and report.
- **D-041 XSS Gate 2 rule (2026-10-15, amends D-012 for CWE-79).** Gate 1 is unchanged (RED's test,
  RED's assertions, RED's payload). Gate 2 for CWE-79 no longer uses RED's assertions: a code-owned
  rule (verifier/xss_oracle.py, version recorded per verification) takes the calls in RED's test
  that receive PAYLOAD, renders each with a marker and with every corpus payload inside the sandbox,
  and requires the payload to leave the parsed HTML structure unchanged: no new markup in the body,
  the same attributes (no breaking out of a value), no javascript:/data:/vbscript: in a
  payload-controlled URL attribute, and no payload inside an on* handler or <script>/<style> text.
  No usable entry point -> n/a, NEEDS_HUMAN_REVIEW. SQLi and IDOR keep RED-assertion variants.
- **D-042 SQLi Gate 2 rule (DECIDED 2026-10-15 with the Task 033 brief, amends D-012 for CWE-89).**
  Gate 1 is unchanged. Gate 2 for CWE-89 judges query shape, not RED's assertions: a generated test
  (verifier/sqli_oracle.py, `sqli-queryshape-v1`, version recorded per verification) re-runs RED's
  test body in the sandbox with `sqlite3.connect` wrapped to record every statement and with RED's
  assertions made inert, once with a harmless marker (after a warm-up run) and once per corpus
  payload. A variant passes only if the same statement texts ran in the same order, no statement
  raised a sqlite3 error, and the payload (raw or quote-doubled) is in no statement's SQL text; the
  marker in the baseline's SQL text fails every variant. **No observable SQL** (no statement
  captured, or the marker in no statement's parameters): founder chose option (a), fall back to
  RED-assertion variants with `gate2_rule = "red-assertions (no observable SQL)"`, stated in the
  verification record, the Gate 2 details, the PR body and the report. Only `sqlite3` is captured;
  psycopg/SQLAlchemy capture is backlog.
  - *Amended 2026-12-15 (Task 060 Part B, founder): `sqli-queryshape-v2`.* Also captured: psycopg 3
    (`psycopg.Cursor` execute/executemany) and psycopg2 (a connection factory that gives every cursor
    factory an observing subclass); SQLAlchemy over either driver needs nothing of its own. Driver
    errors count like sqlite3 errors. The rule itself is unchanged; v1 records stay readable.
    *Values put into the SQL text by the driver* (psycopg2 `mogrify`, so `execute_values` /
    `execute_batch`; psycopg 3 `ClientCursor.mogrify`; either driver's `sql.Literal`): the rule
    can't tell a correct fix from string-built SQL, so Gate 2 falls back to RED-assertion variants
    under `gate2_rule = "red-assertions (driver put values into the SQL text)"`, with the reason in
    the Gate 2 details and a bold line in the PR body, the report and the evidence pack saying
    Gate 2 did not run its strong check.
- **D-043 Retention loop (DECIDED 2026-10-15 with the Task 032 brief; builds D-029's "later").**
  After a fix job reaches COMPLETED, and if the tenant's `retention` policy is `follow_up_pr`
  (default; `off` per tenant in config/tenant_policies.toml), autosp offers RED's test, loaded by
  its content hash, as a regression test in a **separate follow-up PR**
  (`autosp/regression-test/{assessment}/{finding}`, only `tests/autosp/test_<finding>.py` plus
  `__init__.py`), after re-running it in the sandbox on GitHub's merge commit; it must pass there.
  The fix PR, its approval binding (merge_approvals, exact patch hash) and the state machine are
  unchanged; the job stays COMPLETED whatever happens. The follow-up PR gets a check run and the
  same human gate: approvals and merges are recorded as audit entries (`retention.*`), autosp never
  merges. RED's tests ship as written (founder decision 3); the header and PR body say the test
  checks RED's original payload only. No PR -> an audited reason (policy off, hash mismatch, no
  merge commit, re-run failed, no App credentials, error). No model calls.
- **D-044 Product scope: find, then fix-with-proof or recommend (DECIDED 2026-10-22; amends D-010,
  revisits D-015).**
  - **Change.** autosp expands from "fixes findings that other scanners reported" to "finds
    vulnerabilities itself, then fixes each with proof or recommends exactly what to change", via
    Phase D0 of docs/BLUEPRINT_V2.md. Findings from the customer's own scanners stay a supported input.
  - **What does not change.** The verified-fix core and its promises: the independent verifier and
    its gates (D-012 and amendments), the human merge gate bound to the exact patch hash (D-011),
    honest INCONCLUSIVE/ESCALATED outcomes, the hash-chained audit log, and no customer code on a
    free-tier or training-enabled model (D-038). A recommendation is advice: it is never labelled,
    counted or reported as a verified fix.
  - **D-010 amended.** Its reason (the discovery market is crowded and well funded) still holds, so
    autosp does not compete on discovery breadth. Discovery exists to feed the verified-fix-or-
    recommend loop, which stays the differentiator.
  - **D-015 revisited.** Running existing open-source scanners ourselves (Semgrep CE, osv-scanner;
    D0.1) is not building a scanner and needs no detection-gap evidence. D-015 still applies to any
    proprietary detection engine: build one only if a measured gap justifies it.
  - **Staging.** D0.1 (built-in Semgrep + osv-scanner, offline sandbox) and D0.2 (recommendation
    mode) may start after this decision, one brief at a time; they are static, offline and need no
    new GitHub App permission (D0.2's GitHub-issue output is OFF by default; Issues: write becomes a
    prerequisite only for a tenant that turns it on). **D0.3 (DAST) and D0.4 (AI pentesting agent)
    stay frozen.** D0.3 additionally needs, each as its own decision and STOP: a sandbox egress mode
    (today the sandbox refuses any egress allowlist) and a signed authorization-record table naming
    exact targets (a migration); plus a counsel-reviewed authorization template and a named staging
    target (BLUEPRINT_V2 section 2a). D0.4 also needs its own limits decision and a design separate
    from RED (whose tools have no network access).
  - **Honesty rules for discovery.** A scan with no findings is reported as "no findings from these
    scanners and rules", never as "clean" or "secure", and states what was not covered. Coverage is
    thin today (the pinned Semgrep CE packs detect only the SQLi test app, Task 025); outputs say so.
    A recommendation carries a confidence level, and a low-confidence one says so plainly rather
    than implying certainty: D0.2 is held to the same honesty as the verifier holds fixes.
  - **Still out of scope.** Runtime response (BLUEPRINT_V2 section 2): no isolating machines,
    blocking IPs, ending logins, changing cloud resources, or real-time detection claims.
- **D-045 Gate 2 must exercise the code under test (DECIDED 2026-10-22, amends D-042 and D-012;
  Task 039).** A gate that tested nothing can never support VERIFIED_FIXED.
  - If RED's test assigns `PAYLOAD` but never reads it, Gate 2 is n/a, NEEDS_HUMAN_REVIEW
    ("payload not used by RED's test"), for every class, before any variant runs.
  - SQLi query-shape rule: statements captured but the marker in none of them -> NEEDS_HUMAN_REVIEW
    (variants cannot reach the code under test). Only "no sqlite3 statement captured" keeps the D-042
    (a) fallback, labelled `red-assertions (no observable SQL)` (since v2 the reason reads "no SQL
    statement captured"; v2 adds the driver-interpolation fallback, see D-042).
  - RED is told once at finish when its test defines PAYLOAD without using it (same step budget,
    like the Task 037 deferral).
  - Found in the Task 038 baseline (SQLi run 1: 18/18 "passed" with an unused PAYLOAD).
- **D-046 Dashboard access follows GitHub App installation access (DECIDED 2026-12-02, founder;
  Task 052).** Sign-in uses the GitHub App's own web flow. A user may read a tenant's dashboard when
  their user token lists an installation mapped to that tenant.
  - Chosen over an allow-list of usernames: a client's people get access without autosp keeping a
    user table, and it follows GitHub's permissions.
  - Cost, accepted for now: access to one repository in the installation shows all of the tenant's
    findings, and access removed on GitHub lasts until the session ends (at most one hour).
  - No token is stored, no new dependency, no migration.
- **D-047 Test images: autosp builds one per Python version, with pytest pinned by hash (DECIDED
  2026-12-10, founder; Task 053).** Each image is a `python:3.X-slim-bookworm` base pinned by digest
  (config/python_images.toml) plus pytest and its dependencies from a committed requirements file,
  installed with `--require-hashes --only-binary=:all: --no-deps` (docker/python-test/). Built by
  scripts/setup-test-images.sh with network and no customer code; the sandbox runs `autosp-*`
  images with `--pull never`, so a same-named registry image can never run.
  - Chosen over mounting a pytest wheel directory at run time (that is P2's mechanism, which needs
    its own decision) and over unittest-only (leaves the main L2 gap open).
  - Python 3.10-3.14. A repo asking for anything else is refused, never run on 3.11. Order: operator
    setting, `.python-version`, `requires-python` (newest supported version that satisfies it), 3.11.
  - The runner (unittest, pytest, auto) and its arguments are operator settings
    (config/tenant_policies.toml, per tenant and per repo, or `run` flags), never read from repo files.
  - RED still writes unittest.TestCase classes under pytest: both code-owned Gate 2 rules (D-041,
    D-042) drive those. Fixture-based RED tests wait for the P5 measurement. Under pytest only an
    assertion failure counts as a failure; any other exception in a test is an error.
  - CI builds the 3.11 image and one other version (3.13, in the pytest end-to-end test).
  - No customer dependency is installed (P2). The test sandbox keeps network `none`.
- **D-048 Customer dependencies through a hash-checked wheel cache (DECIDED 2026-12-10, founder;
  Phase P2, Task 054; amends the sandbox no-egress policy for one new step only).**
  - **Three steps, three containers.** (1) *Fetch*: downloads wheels and never sees the repo.
    (2) *Unpack*: installs those wheels into a per-job directory, network `none`. (3) *Test*: today's
    sandbox, network `none`, with that directory mounted read-only and on PYTHONPATH. Installing a
    wheel only unpacks files; no package code runs until step 3, where customer code already runs.
  - **What the fetch step gets.** Only a requirements list autosp builds from the repo's lock and
    checks first: every line `name==version`, optional marker, at least one `--hash=sha256:`. Pip
    options (`--index-url`, `--extra-index-url`, `--trusted-host`, `-e`, `-r`, `-c`), URLs, git and
    local paths are refused, never passed through.
  - **Unhashed pins are refused.** A `name==version` line without `--hash` stops the run; the message
    names every such line and says how to fix it (`pip-compile --generate-hashes` or `uv pip compile
    --generate-hashes`). Taking whatever hashes PyPI returns at first fetch ("hash at first fetch")
    is a possible later option, not part of P2.
  - **Fetch command.** `pip download --isolated --no-cache-dir --index-url https://pypi.org/simple
    --only-binary=:all: --require-hashes --no-deps`, inside the repo's own autosp-python image
    (D-047) so wheel tags match the tests' Python and platform. An sdist-only package is refused and
    named; there is no build step. autosp re-hashes every downloaded file against the lock outside
    the container before keeping it.
  - **Network for the fetch step only, and no proxy.** The fetch container uses Docker's default
    bridge network with every other sandbox control (non-root, cap-drop ALL, read-only root, limits).
    Its argv is built by one function in docker_runner.py; a SandboxSpec with any network but `none`
    or an `autosp-int-*` network stays a SandboxPolicyError, so the test sandbox can never get it.
    Why no proxy (founder's rule, 2026-12-10: drop it if it is only defence in depth; analysis in
    Task 054, which the founder may still overturn): with no repo files, sanitized
    input, wheels only and every hash checked, no package code runs in the fetch container and it
    holds nothing secret. A proxy would only limit the damage of a remote-code bug in pip itself
    triggered by a PyPI response over TLS, or of a bug in our own sanitizer (an index option slipping
    through, which the sanitizer's tests cover instead): defence in depth, not worth owning
    security-critical proxy code. Cloud-metadata egress is blocked at the host (Task 036 hosting
    requirement, IMDSv2 with hop limit 1), as the AGENTS.md rule requires.
  - **Lock formats:** see Task 054 (P2 scope).
  - **Shared wheel cache.** One host cache for all tenants, keyed by wheel sha256. Files are written
    atomically (temp file in the same directory, then rename), so a half-written wheel is never
    used, and re-hashed every time they are read from the cache, not only when written. Accepted
    cost: from fetch timing, one tenant could tell which public packages another tenant uses.
  - **Limits:** at most 400 wheels and 1 GiB per job; fetch timeout 10 minutes.
  - **Record:** every wheel's file name and sha256 and the lock file's sha256 go into the job record
    and the evidence pack.
  - **Unchanged:** D-047 images, the human merge gate. Dependency *upgrades* (D-040, D-040a) keep
    their current path until step 33 reuses this fetch.
  - **Amended by D-052 (2026-12-21):** a lock upgrade's resolver is a second networked run that
    sees the lock inputs (never the source); the upgraded lock's wheels go through this fetch.
- **D-049 Free tier on the P5 clones, later (DECIDED 2026-12-11, founder; amends D-036, D-038 and
  Task 056 section 5).** Not before at least 2 P5 repos are READY in check-repo (Task 057). Then
  the free-tier model may run on the local P5 clones only, through `AUTOSP_DEV_REPO_ALLOWLIST`
  listing exactly those clones and nothing else. Results are labelled "dev-model signal" and never
  count toward the Task 056 pass bar, which still needs the paid model; usage stays unpriced
  (D-036). Not part of Task 057.
