# Task 116: finish JavaScript compatibility (founder; five parts, one branch, one PR)

Owner: founder (JavaScript). Decisions: D-123 to D-127, one per part. Requested 2026-12-30.

## 1. Goal

autosp can test and check more real JavaScript repos: suites that need Redis or MongoDB, code that
needs a Babel build, monorepos, unsafe values that cross functions and files, and browser code.
JavaScript only. Everything new is off until the operator turns it on. No model calls, no spending.

Each part is its own commit (or commits), so one can be reverted without the others. A part that is
blocked after three tries is undone, and section 9 says why.

## 2. Rules for every part

- Operator settings only, in `config/tenant_policies.toml`. Nothing here is read from the repo.
- A run that fails, times out or can't be read is never a pass.
- The repo's own code can't produce the evidence: results are read from autosp's own files.
- Bad fixes that try to slip past each change are permanent tests. None may be verified.
- What VERIFIED_FIXED means doesn't change. No database migration.
- New third-party pieces, all free, open source and pinned: Valkey, MongoDB, one JavaScript parser,
  jsdom (comparison only) and one headless browser image. Nothing else.

## 3. Part 1: Redis and MongoDB for tests (D-123)

- `services` may also list `"redis"` and `"mongodb"`, alone, together, or with one of `"postgres"`
  and `"mysql"`.
- Each run gets fresh containers with the same limits as Postgres and MySQL, data on a tmpfs, no
  network. The tests share their loopback: `localhost:6379` and `localhost:27017`, no password.
  With Postgres or MySQL beside them, `service_address = "localhost"` is required.
- URLs: `$REDIS_URL` and `$MONGODB_URL` (`redis_url_env`, `mongodb_url_env`).
- **Licences.** Redis 7.4 and later is RSALv2 or SSPL (8 adds AGPL); **Valkey** is BSD-3-Clause and
  speaks the same protocol, so autosp uses Valkey 8.1. MongoDB is SSPL from 4.0.4 on, which is not
  an open source licence; **4.0.3** is the last AGPL release, so that is the one pinned.
- MongoDB is only for running tests. NoSQL injection isn't covered, and check-repo says so.

## 4. Part 2: a Babel build step (D-124)

- `test_build`: argument lists, as in `test_setup`. `build_output`: the folders the build writes.
  A folder may be the source folder itself (`babel app -d app`), so the tests' paths still work.
- The build runs in its own sandbox container (no network, no service) before **every** test run,
  on a fresh copy. autosp reads the result on the host, then starts the tests with it.
- autosp checks the source maps itself: each built file's map must hold exactly the current source.
  A build that fails, times out, writes nothing, writes links or too much, or whose map holds other
  source is an error, never a pass.
- Findings, patches and the Gate 3 checks stay on the original source. The E2 trace maps the
  finding's lines to the built file. A line with no mapping is "unknown": no E2, a human decides.
- A fix that changes the build's own files (its config, or a path a build command names) goes to a
  human. `.jsx` files get the same Gate 3 code audit as `.js`.

## 5. Part 3: monorepos (D-125)

- `workspace_package = "packages/api"`: the package whose suite runs. The operator names it.
- npm (lock v2/v3), pnpm 9 and yarn 1 workspaces, installed from the root lock with today's checks.
  Workspace packages are linked inside the copy; a link that leaves the repo is refused.
- `workspace_tests`: the runner and arguments of other packages. When a fix changes a package that
  others use, their suites run too, before and after. A user of the changed package with no entry
  is named, and a human decides.
- Proven on three public monorepos, one per package manager.

## 6. Part 4: values passed between functions and files (D-126)

- A new autosp analysis for `--scan`, on a pinned parser, run in the sandbox: it parses the repo's
  code and never runs it. SQL injection (CWE-89) and XSS (CWE-79) in server code.
- It follows a request value through calls, returns, imports and exports, and reports each step.
- A link it can't follow is counted and shown, never dropped. Time, memory, file and depth limits;
  reaching one is an error or a counted gap, never "no findings".
- Gate 3: a finding from this analysis is checked again by the same analysis, original against
  fixed. Still there: NOT_FIXED. Can't tell: a human. Today's checks all still run.
- Hits and false alarms on clean A, B and C, before and after. Many more false alarms: off by
  default, and said so. (It is off until the operator turns it on in any case.)

## 7. Part 5: browser code (D-127)

- `.js` and `.jsx`: `dangerouslySetInnerHTML`, `innerHTML`, `document.write`, `javascript:` links.
- The bug and the fix are proven by rendering in a pinned headless browser, no network, and seeing
  whether the attack ran. The verdict comes from outside the page.
- jsdom and the browser are compared on the same attacks, and the one that can be trusted is used.
- React's normal escaping must not be reported.
- A page that can't be rendered goes to a human, never VERIFIED_FIXED.
- Proven with planted bugs in two public React repos.

## 8. Proof, once, after all five parts

All six planted bugs keep Task 115's verdicts. Python's tests pass unedited. Full `verify.sh`, one
push, one PR, CI green. A person merges.

Out of scope: TypeScript, Java, NoSQL injection, Vue, Svelte, bundler plugins, yarn 2+, Bun, paid or
free model calls, the owners of the public repos.

Small choices and results are added per part in section 9.

## 9. Results, small choices and limits, per part

### Part 1: Redis and MongoDB

- Done. Valkey 8.1 and MongoDB 4.0.3, both checked in the tests and in `check-repo`.
- **For the founder:** MongoDB 4.0.3 (AGPL-3.0) is old. Suites that need a newer server can't run.
  A newer one is SSPL: free to use here, but not an open source licence.
- Limit: Gate 3's audit reads a Redis key built with a template literal as SQL text.

### Part 2: Babel build

- Done. Repo E is READY on Node 22 and 24, with a narrowed suite: 7 tests. Left out:
  `test/controllers/news.spec.js`, which calls the live Hacker News API; there is no internet.

### Part 3: monorepos

- Done. READY for the picked package: thinkjs (pnpm), helix-shared (npm, a copy with a refreshed
  lock), mjml (yarn 1, with a Babel build).
- A harmless change to a shared package passes and a breaking one fails, in thinkjs and helix. Any
  change to mjml's shared package goes to a human, because its users have no usable suite entry.

### Part 4: values between functions and files

| Clean repo | Findings before | Findings after | False alarms added | Links not followed |
|---|---|---|---|---|
| A | 0 | 0 | 0 | 1 |
| B | 1 | 1 | 0 | 18 |
| C | 0 | 0 | 0 | 86 |

- Of the planted bugs, C2 is now shown with its whole path. A1, A2, B1, B2 and C1 don't cross a
  function from a request, so nothing changes for them.

### Part 5: browser code

- Chromium was picked over jsdom. Attacks that ran: raw markup 7 in Chromium and 2 in jsdom; links 4
  in both.
- **Planted bugs in public repos (local copies only).** react-tabs 6.1.0 and react-big-calendar,
  both READY with their own suites (79 and 943 tests).

| Bug | Correct fix | Bad fixes |
|---|---|---|
| T1 react-tabs: a hint as raw HTML | VERIFIED_FIXED | strip `<script>`, strip `onerror`: NOT_FIXED |
| K2 react-big-calendar: a note as raw HTML | VERIFIED_FIXED | escape only the first `<`: NOT_FIXED |
| K1 react-big-calendar: an unchecked link | not a bug: React 19 blocks `javascript:` links itself | - |

- K1 is a false alarm of `--scan` on React 19, and RED can't show it, so nothing is claimed. On
  React 18 the same code is a real bug, and the test app proves it.
- `--scan` on clean code, browser rules only:

| Repo | Browser files | Hits | Of them false alarms |
|---|---|---|---|
| A, B, C | 0, 1, 6 | 0 | 0 |
| react-tabs, react-big-calendar | 11, 163 | 0 | 0 |
| react-hn | 16 | 2 | 0: text from an API shown as raw HTML |
| react-redux-realworld-example-app | 26 | 1 | 1: `marked` with its old `sanitize` option |
| react-transition-group | 25 | 1 | 1: the project's own documentation text |
| feedback-app, react-slick, react-datetime, react-burger-menu, react-modal | 13, 41, 9, 13, 13 | 0 | 0 |

- Small choices: a browser finding is never grouped; its page isn't offered as a regression test; the
  browser image is built by its own command, so the Node image keeps its tag.
- Limits: a bug that needs a click, a login or a server's answer needs RED to arrange it in the page.
  A sanitizer fix always goes to a human. CSS isn't loaded. Only Chromium is used.

### The six planted bugs, all settings off

All 13 verdicts are the same as Task 115's: A1, B1, B2, C1 and C2's correct fixes VERIFIED_FIXED, A2's
written list NEEDS_HUMAN_REVIEW, and every bad fix (and A2's Task 110 fix) NOT_FIXED.
