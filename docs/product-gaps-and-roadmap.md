# Product gaps and a roadmap to widen the ICP

Status: ANALYSIS ONLY, 2026-10-30, updated 2026-12-01 (section 1a, ease-of-use bottlenecks U1-U9,
and the full ordered to-do list in section 7). Nothing here is approved, and it does not lift the
freeze. Phase A (A1, A4, A3, A2, A5) is complete. Where this conflicts with a decision, the decision
wins until the founder records an amendment.

Written by Claude Code from the code, PROGRESS.md, docs/decisions.md, docs/reliability/,
docs/BLUEPRINT_V2.md, docs/stack-estimate.md and the onboarding dry run. **Every recommendation is
mine and marked "Recommendation (mine)".** Effort figures are rough engineering estimates for one
developer who knows the codebase. They are UNVERIFIED, not measured. S = up to 3 days, M = 1-2
weeks, L = 3 weeks or more.

## 1. The short version

- **Today autosp cannot be used on any customer's code at all.** That isn't about features. Four
  founder items block it: a paid model key (D-038), a counsel-reviewed authorization template, a
  production GitHub App, and hosting (Task 036, not deployed). None of them needs much code.
- **Once those exist, the biggest engineering limit is not language or vulnerability classes. It's
  the test runner.** autosp only runs `python -m unittest discover -s tests` in a stdlib-only
  `python:3.11.9-slim-bookworm` image with no network and no dependency install
  (src/autosp/testing.py:27-28). If the customer's unpatched suite doesn't pass there, every job
  ends INCONCLUSIVE ("baseline (unpatched) suite does not pass", testing.py:131-133). Most real
  Python web repos use pytest and third-party packages (Flask, Django, FastAPI, SQLAlchemy), so
  most of them fail before any fix is attempted. **My estimate is that this rules out most of the
  Phase 1 ICP's Python repos, but it hasn't been measured.**
- **The second biggest unknown is reproducibility on real code.** Every reliability number we have
  is from four tiny stdlib test apps (testapps/), on the free model, 5 runs per class. Nobody knows
  yet how often RED can write a failing unit test against a real Flask view or Django ORM call.
- **So my recommendation is to fix the test runner and measure on real open-source Python apps
  before adding languages or classes.** JS/TS is a big bet (about 26-29 days, stack-estimate.md),
  and it would inherit the same test-runner problem in a harder form (npm installs).
- **The other bottleneck is how much manual operator work each run needs** (section 2, U1-U9): a
  long CLI command with tenant UUIDs and a local checkout, runs from a laptop with a 30-minute
  pre-demo checklist, and nothing a customer can log into. That limits how many partners the
  founder can serve, and how comfortable a security-minded buyer is.

## 1a. What changed since 2026-10-30

Re-checked against the code on 2026-12-01. Still true: the unittest-only runner
(src/autosp/testing.py:27-28), exact-pin-only dependency upgrades (remediate_deps.py:20), 2 built-in
Semgrep rules (discovery.py:40), Python 3.11 only, GitHub only, no hosting, no paid key.
Done since:
- A1 speed metrics (Task 044), A4 rollback after merge (045), A3 root-cause grouping (046, on for the
  dev tenant only), A2 Slack notifications (047, dev tenant only), A5 evidence pack summary and static
  HTML page (050). Phase A complete (founder, 2026-11-05).
- Provider failures stop one finding, not the assessment, with `autosp resume` (048); per-job
  records that later assessments can't change (049).
- So L14's grouping half is done (backlog mode B2 is not) and L18's notifications item is done.

## 2. Current limitations

Each entry gives where it comes from, who it rules out, effort, the risk it adds, and whether I
think it's worth doing. Section 3 ranks them.

### L1. No path to customer code yet (founder items)
- **Where:** D-038 (free tier on testapps and autosp-test only; enforced by the free-tier guard in
  src/autosp/agents/providers.py:178-196); PROGRESS "Pre-pilot checklist, Mine"; Task 036 (hosting
  brief, nothing deployed); config/github_app.json is the dev App.
- **Rules out:** everyone. No design partner can be onboarded until this is done.
- **Effort:** founder time (counsel, accounts, key). Code: deploy is 1-2 days (036 option A), then
  re-running the baselines on the paid model.
- **Risk added:** low. Hosting adds an attack surface (one host with the DB, secrets and the
  sandbox; 036 "main weakness").
- **Worth it:** yes, it's the precondition for everything else.

### L2. Test runner: unittest only, fixed path, no third-party packages
- **Where:** src/autosp/testing.py:27-28 (`TEST_IMAGE`, `DEFAULT_TEST_COMMAND`), the same command in
  agents/red.py:165, verifier/trigate.py:133, retention.py:174; parsing in unittest_output.py;
  the RED prompt asks for "ONE Python unittest file" (agents/red.py:44); the runbook asks partners
  for "a test suite that runs offline" (docs/onboarding-runbook.md:40-47).
- **What it means:** no pytest-style tests (plain `def test_x()` functions and fixtures aren't found
  by unittest discovery), tests must live under `tests/`, and nothing outside the standard library
  can be imported, because the image has no packages and the sandbox has no network.
- **Rules out:** most Python SaaS repos, by my estimate: anything that imports Flask, Django,
  FastAPI, SQLAlchemy, requests, pydantic, and anything whose suite is pytest. That's the core of
  the Phase 1 ICP (D-001).
- **Effort:** M. Three parts: (a) a configurable test command, and pytest as a runner with a result
  parser (S); (b) installing the repo's dependencies without giving the test sandbox network
  (M, see the safety note); (c) the baseline guard and RED prompt for pytest (S).
- **Risk added:** real. Installing packages is where the no-egress sandbox would be weakened if done
  carelessly. A source distribution (sdist) runs arbitrary code at install time. Section 5 gives the
  shape I'd accept.
- **Worth it:** yes. Highest customer impact per day of work in this document, in my view.

### L3. Tests that need services (Postgres, Redis) are unsupported
- **Where:** sandbox network is `none` or an internal `autosp-int-*` network
  (src/autosp/sandbox/docker_runner.py; architecture.md "Implemented today"); stack-estimate.md
  "Risks": "unsupported today in every language, Python included".
- **Rules out:** SaaS repos whose test suites need a real database (common with Postgres-backed
  apps, which is most of the ICP).
- **Effort:** M. The sandbox already supports internal-only networks, so a pinned Postgres sidecar
  on an internal network needs no egress.
- **Risk added:** moderate: more containers per job, more cost, and a sidecar must get the same
  controls (non-root where possible, limits, no host mounts, removed after the job).
- **Worth it:** yes, after L2. It also unlocks L9.
- **Update (Task 105, 2026-12-26):** Postgres (D-051) and MySQL (D-105) are offered. MongoDB is
  not supported, in any language: a repo whose tests need it is NOT READY. No brief planned
  (founder, 2026-12-26).
- **Update (Task 109, D-116):** the database can also be at `localhost` with the port and login the
  suite hard-codes, and migrations can run first (`test_setup`). Redis is still not offered.

### L4. Reproducibility on real code is unmeasured
- **Where:** all reliability notes (docs/reliability/) use testapps/ only: functions like
  `find_user(conn, name)` that a unit test can call directly. Gate 1 needs RED's test to fail on the
  original and pass on the patch (architecture.md, Tri-Gate).
- **What it means:** real vulnerabilities sit inside route handlers, ORMs, templates, middleware and
  app factories. RED must build an app context or test client inside a unit test, within 8 steps
  (agents/red.py:184). Free-tier RED already stops at E1 about 1 run in 5 on toy apps.
- **Rules out:** unknown. That is the problem: we can't say who it rules out.
- **Effort:** S to measure (a run set on 3-5 public, deliberately vulnerable or real OSS Python apps,
  after L1's paid key and L2's runner); M-L to improve, depending on what the measurement shows.
- **Risk added:** none from measuring. Running public repos is fine under D-038 only with a paid
  model or with the repos added to the dev allowlist as our own test copies.
- **Worth it:** yes, and before any big bet. It's the number that says whether the product works
  outside our test apps.
- **Update (Task 105, 2026-12-26, readiness only, no model):** of 5 real JavaScript repos, 1 is
  READY and 1 READY (narrowed) after this task's fixes; 3 are refused on their own old locks, and
  behind those sit native modules (sqlite3, bcrypt) and a suite that starts its own Postgres.
- **Update (Task 107, 2026-12-27, D-113):** old locks can now be refreshed by a pull request
  (`autosp refresh-lock`). With their locks refreshed (on copies), none of the 3 is READY: A's Jest
  global setup starts Postgres through docker-compose; D needs a newer glibc for sqlite3 6.0.1, then
  `npm_skip_install_scripts` for unrs-resolver and its own Postgres settings, and 29 of its tests
  fail even in a plain Node container; E needs Node 22 or 24, a Babel build step, then Redis.
- **Update (Task 108, 2026-12-27, D-115):** the Node images have glibc 2.41, so sqlite3 6.0.1 loads.
  D is still NOT READY: the script setting, then its own Postgres settings and those failing tests.
- **Update (Task 109, 2026-12-27, D-116):** a suite can have its database at a fixed localhost address
  and login, setup commands and up to 4 GB. A is READY on a copy with its lock refreshed: 3 of the 5
  (B narrowed). D reaches its database, then 56 of its own tests fail, the same 56 without
  autosp (tasks/109 section 17); E needs a Babel build step.

### L5. Python only
- **Where:** evidence_pack.py:29 (`LANGUAGE_NOTE`); docs/stack-estimate.md lists the 8
  Python-specific parts (sandbox image, runner, RED/BLUE rules, Gate 2 substitution via `ast`, Gate 3
  diff audit via `ast`, dependency planner, test apps).
- **Rules out:** every team whose app isn't Python. For web SaaS that's most of the market; JS/TS
  alone is the largest web codebase population (stack-estimate.md).
- **Effort:** L. About 5 days for a language-pack interface, then about 26-29 days for JS/TS or
  21-23 for Go, including a 30% unknowns margin (stack-estimate.md). Its biggest item is offline
  npm installs, the same problem as L2, only harder.
- **Risk added:** moderate. A second language doubles the verifier surface where a weak rule could
  pass a bad fix. Each language's Gate 2 rules need known-bad fix tables, as 031/033 have.
- **Worth it:** yes, eventually, but only after L2 and L4. Building JS/TS before we know Python
  works on real repos risks doing the expensive thing twice.
- **Update 2026-12-22 (Task 100, D-100 to D-105):** JavaScript is being built (founder), on a Node
  base TypeScript reuses. Known gap, by decision: **the npm `sqlite3` package is not supported.**
  It needs its install script (`prebuild-install -r napi || node-gyp rebuild`: a binary download
  from GitHub, or a compile), and autosp never runs install scripts. Repos whose lock holds it are
  refused at the dependency step, by name. Its SQL capture is tested on a stand-in module only.
  better-sqlite3 13 and later ships its binaries in the npm tarball and is supported.
  *Update 2026-12-27 (Task 106, D-112):* sqlite3 and bcrypt are supported through autosp's own
  list of prebuilt binaries (config/node_binaries.toml), still with no install script run and
  nothing compiled. Listed: sqlite3 6.0.1, 5.1.7, 5.1.6 and bcrypt 5.1.0, 5.1.1, 5.0.1 (5.0.1 x64
  only). Still not covered: **sqlite3 6.0.1's official binary needs glibc 2.38 and autosp's Node
  images (Debian bookworm) have 2.36,** so it is refused by name; it would load on Debian trixie
  images (a change to the shared Node base, not made; *made in Task 108, D-115: the images have
  glibc 2.41 and 6.0.1 loads*). Also not covered: musl and Windows, binaries
  built per Node ABI (none listed yet), and native packages autosp has no entry for (each needs
  `autosp node-binary NAME@VERSION` and a person's review).
- **Update 2026-12-23 (Task 101, D-106, D-107):** command injection and XSS for JavaScript, both
  opt-in. Known gap, by decision: **XSS in browser-only code is out of scope.** Gate 2 judges the
  HTML the server side produces (what the repo's functions return, node:http response bodies).
  React or other code that renders in the browser, and DOM writes such as `innerHTML`, are never
  run in a browser by autosp, so a fix there can't be verified; such findings go to a human.
  - **Update (Task 116, 2026-12-30, D-127):** with `browser_pages = true`, plain JavaScript and JSX
    are opened in a headless browser and a fix there can be verified. Still not covered: TypeScript,
    Vue, Svelte, Angular, jQuery's own calls, a bug that needs a click or a login, and a browser
    other than Chromium.
  Also not covered: HTML a function returns inside an object rather than as a string (no HTML
  output is seen, so it goes to a human), and taint from one function or module into another in
  Gate 3's re-scan (Semgrep CE follows a value within one function).
- **Update 2026-12-28 (Task 111, D-118):** two correct-fix shapes the JavaScript re-scan rejected are
  accepted: escaping inside `list.map(...).join("")`, and a fix beside another reported line in the
  same file. Still rejected although correct: an allowlisted sort column
  (since Task 115 one strict shape goes to a human, never to a pass), `join()` with no text,
  `reduce`, and a list built on one line and joined on another.
- **Update 2026-12-29 (Task 112, D-119):** `--scan` finds SQL injection and XSS in server-side
  JavaScript. On 6 bugs planted in copies of 3 public repos it found the 5 it covers; the sixth is
  command injection. On the clean copies it gave 3 hits, all false alarms: two web requests
  (`axios.get(url)`) taken for database calls, and a message containing `<body>`. Not found: anything
  in browser code, TypeScript or templates, command injection, and a value passed from one function
  or file to another. JavaScript with a value built in one place and used in another is common, so
  expect misses.
- **Update 2026-12-29 (Task 113, D-120):** the two `axios.get` false alarms are gone, along with cache
  and map lookups, by looking at what the text can be, not at library names. 1 hit is left on the
  clean copies (the `<body>` message, a false alarm). Server code in folders named `vendor`, `test`
  and similar is now checked. Still reported although harmless: a key in a `let`, a key that starts
  with an SQL word (`set:`), and a web request whose address has a space, a quote or a bracket.

### L6. Python version pinned to 3.11.9
- **Where:** testing.py:27 and the same image elsewhere.
- **Rules out:** repos using 3.12+ only syntax or behaviour; some older repos with 3.11
  incompatibilities.
- **Effort:** S: pick a pinned image (by digest) per minor version from `requires-python` or
  `.python-version`, refuse unknown versions.
- **Risk added:** low, if every image is pinned by digest.
- **Worth it:** yes, as part of L2.

### L7. Four fixable classes; everything else is "unsupported class", advice only
- **Where:** triage rule 3 `unsupported_class` (src/autosp/triage.py:13, 78-79);
  `enabled_cwes` defaults to CWE-89 only (pipeline.py:97, triage.py:32; CLI `_cwes`, cli.py:348);
  with `--scan` the default is CWE-89, CWE-79, SCA (discovery.py:40). IDOR is opt-in. Other findings
  are recommended, never fixed (pipeline.py:410, recommend.py:34, D0.2).
- **What it means:** command injection, path traversal, SSRF, unsafe deserialization, secrets, auth
  misconfiguration, crypto misuse, and so on can only get a recommendation, never a verified fix.
  A customer's Semgrep or Snyk backlog will be mostly in these classes.
- **Rules out:** no one outright, but it lowers the value for anyone with a real backlog: most of
  their findings become advice.
- **Effort:** M per class (C1 in BLUEPRINT_V2: test app, corpus, code-owned Gate 2 rule, known-bad
  fixes, baseline). Command injection and path traversal look like the cheapest, because their
  Gate 2 can be structural (argv shape unchanged; resolved path stays inside the root).
- **Risk added:** each class is a new place where a weak Gate 2 could pass a bad fix. The hollow
  Gate 2 incident (D-045, 6 records) shows how that happens.
- **Worth it:** yes, 2 classes after L2/L4; more only when partner backlogs show which ones matter.
- **Update 2026-12-22 (Task 067, D-055):** command injection (CWE-78) is now fixable, opt-in
  (`--cwes CWE-78` or the tenant's classes; the default stays CWE-89), with the code-owned Gate 2
  rule `cmdi-argv-v1`. Its success rate is not measured: the 5-run baseline waits for P5 (Task
  058), and nothing may claim a rate until then.

### L8. Built-in detection is narrow
- **Where (Python; JavaScript: the 2026-12-29 update under L5):** discovery.py coverage statement ("Semgrep runs 2 autosp rules for Python
  only"); src/autosp/verifier/rules/cwe89.yml and cwe79.yml; no CWE-639 rule on purpose
  (rules/README.md); registry packs not shipped until counsel reviews the Semgrep Rules License
  (ROADMAP backlog, founder 2026-10-22).
- **What it means:** a customer without their own scanner gets SQLi via string-built `execute`,
  XSS via HTML string concatenation, and PyPI dependency advisories. Template XSS (`|safe`,
  `Markup`, autoescape off), ORM `.raw()`/`extra()` patterns not matching the rule, and every other
  class are not found. IDOR is not detectable by autosp at all, so in practice IDOR fixes need a
  finding the customer brings, and most scanners don't report IDOR either.
- **Rules out:** teams with no scanner, which is a large part of the Phase 1 ICP ("no AppSec
  headcount").
- **Effort:** S for the counsel question (founder); M to write and test 10-20 more autosp-owned rules
  feeding recommendation mode.
- **Risk added:** noise. More rules mean more false positives, which costs trust. Every rule needs
  a test app hit and a known-safe miss.
- **Worth it:** yes. Detection that only feeds recommendations doesn't touch the verifier, so it's
  low risk for the trust promise.
- **Seen on real code (P5, Task 056, 2026-12-11):** two misses, both out of scope for Task 057.
  Template XSS: a seeded `|safe` in a Jinja template (microblog) was not found; the XSS rule only
  covers HTML built in Python. SQLAlchemy `text(f"...")`, here inside an ORM filter
  (fastapi-auth-multi-db), was not found; the SQLi rule matches `execute()` calls only. For P5,
  RED gets those bugs through a hand-written SARIF file, and the result says "scanner missed it".
- **`--scan` does not look for command injection (founder, 2026-12-22, Task 067).** autosp has a
  CWE-78 Semgrep rule (rules/cwe78.yml), but only Gate 3's re-scan uses it; discovery leaves it out
  (discovery.RESCAN_ONLY_RULES) and CWE-78 is not in `DEFAULT_SCAN_CWES`. CWE-78 findings come only
  from a customer's own SARIF or from CodeQL outreach (D-053). A team with no scanner gets no
  command-injection findings from autosp. Turning it on is a founder decision.
- **Related (P5): Django repos can't be measured at all yet.** autosp runs unittest or pytest, and
  neither sets Django up unless pytest-django is in the repo's own lock (pygoat: it isn't), so a
  Django repo's suite never runs and check-repo can't call it ready. P5 therefore has no Django repo,
  and its results say nothing about Django, which is a large part of the target market. Needs a
  runner decision (founder, 2026-12-11) before any Django measurement.

### L9. SQLi Gate 2 observes `sqlite3` only
- **Where:** D-042; verifier/sqli_oracle.py; ROADMAP backlog "psycopg/SQLAlchemy SQL observation".
- **What it means:** for Postgres or MySQL apps, Gate 2 falls back to RED's own assertions, labelled
  `red-assertions (no observable SQL)`, or under D-045 goes to NEEDS_HUMAN_REVIEW when SQL is seen
  but the marker isn't in it. Either way the strongest SQLi check doesn't apply to most production
  SaaS stacks.
- **Rules out:** no one, but it weakens the SQLi promise for most of the ICP (labelled honestly).
- **Effort:** M: psycopg 3 and SQLAlchemy `before_cursor_execute` capture. Needs L3 (a database to
  run against) for psycopg.
- **Update 2026-12-23 (Task 100 push 4, D-104):** for JavaScript, Gate 2 observes pg, mysql2 and
  better-sqlite3 in real runs against their databases. The Python gap above is unchanged.
- **Risk added:** low, it strengthens a gate. The known-bad tables must pass for each driver.
- **Worth it:** yes, together with L3.

### L10. IDOR's check is weaker than the others
- **Where:** D-041 ("SQLi and IDOR keep RED-assertion variants", SQLi since moved to D-042); 
  reliability 2026-10-22-hollow-gate2-recheck.md "Limit"; no CWE-639 Semgrep rule (rules/README.md).
- **What it means:** IDOR Gate 2 swaps ids through `PAYLOAD` and judges them with RED's assertions.
  D-045 makes sure the variants reach the code; it can't make RED's assertion strong. There's no
  scanner re-scan either. An IDOR "verified fix" is weaker evidence than an SQLi or XSS one.
- **Rules out:** nobody, but IDOR is where a false closure is most likely.
- **Effort:** L for a real code-owned rule (it needs a model of who owns what, which is app-specific).
  S for the honest version: keep stating the limit (already on the PROGRESS checklist) and, my
  suggestion, sample IDOR fixes at a higher false-closure audit rate than other classes.
- **Risk added:** none from the honest version.
- **Worth it:** the labelling and extra audit sampling, yes. A full IDOR oracle, not now.

### L11. Dependency upgrades: exact pins in requirements files, PyPI only
- **Where:** remediate_deps.py:3-8 and the `_PIN` regex (line 20): `name==X` only, refuses ranges
  and markers; scripts/update-osv-db.sh downloads the PyPI database only; D-012a needs a test that
  imports the package, else NEEDS_HUMAN_REVIEW and no PR.
- **What it means:** projects using uv.lock, poetry.lock, Pipfile.lock or ranges in pyproject.toml
  get no upgrade PRs. Packages used only indirectly (no test imports them) escalate. No
  reachability (C2).
- **Rules out:** many modern Python repos for the dependency class, by my estimate.
- **Effort:** M. Regenerating a lockfile needs the package registry, so it meets the same egress
  question as L2.
- **Risk added:** moderate (egress, supply-chain); see section 5.
- **Worth it:** yes, after L2's dependency-fetch design exists, since it can reuse it.
- **Update 2026-12-24 (Task 102, D-108):** JavaScript repos' package-lock.json findings are
  upgraded too (npm in a networked run, the new lock checked in code; indirect copies within their
  parents' ranges only). Not covered: yarn, pnpm, TypeScript, npm aliases; tasks/102.
- **Update 2026-12-25 (Task 104, D-110):** pnpm-lock.yaml 9.0 and yarn.lock v1 too, for tests and
  upgrades (autosp's pinned pnpm 9-11 or yarn 1 re-locks; the same checks). Not covered: yarn berry,
  pnpm workspaces and catalogs, bun; tasks/104.
- **Update 2026-12-27 (Task 107, D-113):** old sha1-only or bare entries in package-lock.json and
  yarn.lock can be offered as a lock-refresh pull request, with no version change. Not covered:
  pnpm, lockfileVersion 1, npm-shrinkwrap.json, locks with other problems too; tasks/107.

### L12. GitHub only; a local git checkout is required
- **Where:** src/autosp/github/ (App, webhooks, PR flow), D-033, D-035; `run --github-repo` needs
  `--repo` to be a local git checkout at the remote head (cli.py:191-206); `AUTOSP_GITHUB_API` can
  point elsewhere (cli.py:213), but GitHub Enterprise Server has never been tried.
- **Rules out:** GitLab and Bitbucket shops, and probably GHES until tested.
- **Effort:** L for GitLab (code-host abstraction plus MR approval binding with the same exact-sha
  rules, D2 in BLUEPRINT_V2); S to try GHES.
- **Risk added:** the merge gate binding (D-033: non-bot approval on the exact commit, merge with
  the same head sha) must be re-proven on each host. GitLab approval rules differ.
- **Worth it:** not yet. GitHub covers most of the Series A-C ICP, by my estimate (UNVERIFIED).
  Do it when a real prospect needs it.

### L13. Operator-run from a laptop: CLI, local checkout, no queue, no UI
- **Where:** `autosp run --repo <local checkout>` (cli.py:93); 036 "Pipeline runs ... today they
  run on a laptop"; runbook B2/B3 (smee relay before hosting); no dashboard (D-022).
- **What it means:** every assessment needs the founder to clone the customer's repo, run the CLI
  and keep the relay up. It doesn't scale past a few partners, and **customer code would sit on a
  laptop**, which a security-minded customer will ask about.
- **Rules out:** self-serve customers; anyone whose vendor review asks where code is processed.
- **Effort:** M: a hosted worker that fetches the repo with the installation token into a disposable
  workspace (the tarball path from retention.py already exists), plus a simple job queue.
- **Risk added:** it lowers risk (no customer code on a laptop), as long as the worker keeps the
  sandbox controls.
- **Worth it:** yes. **Recommendation (mine): no customer code on a laptop at all; the first partner
  run happens on the hosted worker.**

### L14. One finding per job; no grouping, no backlog mode
- **Where:** job id `job-{assessment}-{finding}` (Task 023); A3 root-cause grouping (Phase A, in the
  approved order) and B2 backlog burn-down (not approved).
- **What it means:** 30 SQLi findings from one helper become 30 PRs. That's noise for exactly the
  customer with a real backlog.
- **Effort:** M (A3), M (B2).
- **Worth it:** A3 is done (Task 046, 2026-10-31; dev tenant only, not yet on by default). B2 after
  a partner has a backlog. JavaScript groups too since Task 114 (D-121), with the same default.

### L15. autosp's own vendor trust
- **Where:** product.md (no SOC 2 for autosp yet; "SOC 2 readiness after launch", D-002);
  offboarding data deletion waits on counsel (PROGRESS); no DPA template.
- **What it means:** the ICP's buying trigger is a SOC 2 audit or a questionnaire. Their own vendor
  review will ask autosp the same questions about a tool that reads their source code.
- **Rules out:** by my estimate, many buyers past a first friendly design partner.
- **Effort:** L for SOC 2 (time and money, founder). S for an honest one-page security overview of
  the controls that already exist (RLS, hash-chained audit log, sandbox controls, no customer code
  on free-tier models, never merges).
- **Worth it:** the overview now; SOC 2 when revenue justifies it.

### L16. Model: no paid model, free-tier numbers only, one provider path
- **Where:** D-038, D-036, D-003; every reliability note is labelled "dev model".
- **What it means:** we don't know paid-model quality or cost per fix. Customers who forbid
  sending code to any third-party model can't use autosp at all; AWS Bedrock (D-003 option B) would
  keep calls inside AWS, which some will accept.
- **Effort:** S once a key exists (the transport is built and contract-tested). S-M for Bedrock.
- **Worth it:** the paid key, yes (L1). Bedrock when a prospect asks.

### L17. Authorization is free text
- **Where:** `--authorization` is a required free-text argument (cli.py:97, 142); the runbook says it
  references a signed document kept outside autosp; backlog: link to a stored, signed record.
- **What it means:** the code checks that an authorization is named, not that it covers this repo.
- **Effort:** S-M (a migration, so its own STOP).
- **Risk added:** none; it's a safety gain.
- **Worth it:** yes, before the first partner run. It's also the table D0.3 needs later.

### L18. Smaller operational gaps
- One installation per tenant and no audited unmap or re-route (dry run gap 3; backlog). S.
- No `tenant show` for effective policies (dry run gap 9; backlog). S.
- ~~No notifications~~ Done: Slack notifications (Task 047, A2), dev tenant only. Still missing:
  other channels, and GitHub Enterprise PR links are left out of messages.
- Repo size, monorepos and custom build scripts: untested; the workspace copies the whole tree
  (workspace.py) and RED reads files through its tools. Unknown.
- No re-run of retained regression tests on later assessments (backlog). M.
- JavaScript retention (Task 103, D-109): the retained `autosp-tests/<finding>.cjs` runs only
  where the customer adds `node --test "autosp-tests/*.cjs"` to CI; autosp can't add it (no
  package.json or CI edits in a test PR). A database driver loaded only inside another package
  (knex, sequelize) isn't seen: that test fails its re-run without the service and no PR opens.
- Retention's `tests/autosp` is not mounted read-only inside the writable test copy (Task 057),
  unlike RED's and the verifier's files. Accepted (founder, 2026-12-11): retention runs merged
  code with no BLUE patch. Revisit if retention ever runs on unmerged code.

### L19. Python's XSS rule rejects two correct fixes (decodes attributes twice)
- **Where:** `src/autosp/verifier/xss_oracle.py` `_scheme` (rule `xss-structure-v1`, D-041) calls
  `html.unescape` on a URL attribute that `html.parser` has already decoded once.
- **What it means:** a browser decodes an attribute once. In `<a href="{}">`, a correct fix that
  HTML-escapes the input fully (`html.escape(s, quote=True)`) leaves these two attacks as harmless
  relative links, but Python's rule decodes them a second time into `javascript:` and fails the
  fix as NOT_FIXED:
  1. `java&#x09;script:alert(1)`, rendered `href="java&amp;#x09;script:alert(1)"`;
  2. `javascript&colon;alert(1)`, rendered `href="javascript&amp;colon;alert(1)"`.
  The error is on the safe side (a good fix rejected, never a bad one passed), and only for fixes
  that escape without also checking the URL's scheme. Node's rule (D-107) decodes once; Task 101
  checked both rules on 432 cases and these two are the only difference
  (tests/test_node_xss.py `test_structure_answers_match_pythons_rule`).
- **Effort:** S (decode once, as Node's rule does). **Not changed** (founder, 2026-12-24): changing
  Python's Gate 2 changes Python's verdicts, so it waits for its own decision.

### Ease-of-use bottlenecks (added 2026-12-01)

These don't rule a customer out on technical grounds. They make autosp slow to start, slow to run
and hard to trust, and they cap how many partners one operator can serve.

#### U1. Every run is a long CLI command
- **Where:** `run` needs a source flag plus `--repo`, `--tenant` (a UUID), `--project`,
  `--assessment` and `--authorization` (src/autosp/cli.py:88-102); `--repo` must be a local git
  checkout at the remote head.
- **Fix:** tenant by name, per-repo defaults (project, authorization record) stored server side, so a
  run needs a repo and an assessment id; the hosted worker (L13) removes the local checkout. S, then M.

#### U2. It runs on the founder's laptop
- **Where:** docs/demo-runbook.md section 2: 8 steps, about 30 minutes (keep the laptop awake, Docker
  Desktop which stops by itself, the smee relay in its own window, doctor, a hand-written relay
  check, a hand-written model check, the target's state).
- **Fix:** hosting (L1) and the hosted worker (L13). Same item as L13, listed here because it is also
  the biggest operator-time cost.

#### U3. Partners can't tell in advance whether their repo will work
- **Where:** the runbook asks for "a test suite that runs offline" (docs/onboarding-runbook.md);
  if it doesn't, every job ends INCONCLUSIVE after model calls have been spent.
- **Fix:** a repo readiness check (for example `autosp check-repo`): runs the unpatched suite in the
  sandbox with no model calls and says pass, or exactly why not (missing package, pytest-only tests,
  needs a database, Python version). S. Most useful after L2. **Built 2026-12-11 (Task 055).**

#### U4. Authorization is free text
- Same as L17. A stored record also removes a flag from every run (U1).

#### U5. Nothing a customer can log into
- **Where:** results are Markdown/JSON files and a static HTML page written by the CLI
  (evidence_pack.py, evidence_html.py); PRs and Slack are the only live surfaces; no dashboard (D-022).
- **Fix:** a read-only hosted page per tenant (open findings, verified fixes, recommendations,
  evidence pack download). M. Needs a founder decision, since D-022 says no dashboard.
- **Update 2026-12-04:** the team built it: Task 051 read-only dashboard (`dashboard/`,
  `python -m autosp dashboard`) and Task 052 GitHub sign-in (D-046). Not yet verified with Docker;
  CI doesn't build the frontend; local only until hosting (P6). What's left is "Finish the
  dashboard" in docs/V2_PHASED_PROMPTS.md.

#### U6. Small operator gaps
- Same as L18: no `tenant show`, one installation per tenant, no audited unmap or re-route.

#### U7. Pre-run checks are hand-written scripts
- **Where:** the relay check and model check in docs/demo-runbook.md section 2 are pasted Python.
- **Fix:** `autosp doctor --live`: a signed relay ping and one small model call, no secrets printed. S.

#### U8. Grouping and notifications are on for the dev tenant only
- **Where:** config/tenant_policies.toml; A3 and A2.
- **Fix:** decide the defaults for a new tenant (and put them in `tenant add`). S, founder decision.

#### U9. Reports are written for engineers
- **Where:** demo runbook note on softening for a non-technical buyer; the evidence pack has an
  executive summary (Task 050) but the rest is technical.
- **Fix:** a one-page buyer summary per assessment (what was found, fixed, recommended, what wasn't
  checked), same honesty rules. S.

### Not limitations to remove
- **Human merge gate** (D-011, state_machine.py): intentional, non-configurable in v1.
- **No DAST or AI pentesting** (D-044 freeze): widens the product, but carries legal risk and
  needs its own decisions. Treated as a big bet below, not a gap.
- **No runtime response** (BLUEPRINT_V2 section 2): out of scope by design.

## 3. Ranking: customer impact against effort

Impact is my judgement of how many Phase 1 ICP customers it unlocks or keeps. Effort as above.
**This ranking is mine.**

| Rank | Item | Impact | Effort | Risk added | Worth it now? |
|---|---|---|---|---|---|
| 1 | L1 founder items + deploy | Total (blocks everyone) | Founder + S | Low | Yes |
| 2 | L2 + L6 pytest, dependencies, Python version | Very high | M | Real (egress), manageable | Yes |
| 3 | L4 measure on real OSS Python apps | Very high (unknown) | S | None | Yes, right after 1-2 |
| 4 | L13 hosted worker, no laptop | High (trust, scale) | M | Lowers risk | Yes |
| 5 | L17 stored authorization record | Medium (safety) | S-M | None | Yes |
| 6 | L8 more detection rules (advice only) / Semgrep license | High for no-scanner teams | S-M | Noise | Yes |
| 7 | L15 security overview (SOC 2 later) | High past first partner | S (L) | None | Overview yes |
| 8 | L3 + L9 Postgres sidecar, psycopg/SQLAlchemy capture | High for Postgres shops | M | Moderate | Yes, phase 2 |
| 9 | L11 lockfile upgrades | Medium-high | M | Moderate | Phase 2 |
| 10 | L14 grouping (A3, done), backlog mode | Medium-high | M | Low | A3 done; B2 phase 2 |
| 11 | L7 two more classes (CWE-78, CWE-22) | Medium | M each | Moderate | Phase 2 |
| 12 | L10 IDOR labelling + higher audit rate | Low-medium (trust) | S | None | Yes |
| 13 | L5 JS/TS | Very high reach | L | Moderate | After 2-3 prove out |
| 14 | L12 GitLab | Medium | L | Merge-gate re-proof | When a prospect needs it |
| 15 | DAST (D0.3) | Medium-high | L | High (legal) | Not until a partner asks and counsel signs off |

## 4. Phased plan (Recommendation, mine)

This sits alongside the approved Phase A order and doesn't replace it. Each item would still go
through a brief, approval, and its own STOP for migrations or decisions.

### Phase 0: unblock (founder, almost no code)
- Paid model key with a spend limit; counsel template; production GitHub App; AWS account.
- Deploy per Task 036 (Lightsail + RDS, about $26/month at the 2026-10-29 prices).
- Re-run all baselines on the paid model.
- **Unlocks:** the first design partner, in principle. In practice only one whose repo already
  passes a stdlib-only unittest suite, which is rare.

### Phase 1: cheap wins (about 3-5 weeks of engineering, UNVERIFIED)
1. **Test runner widening (L2, L6).** Configurable test command per tenant/repo; pytest runner and
   result parser; Python version picked from the repo; dependencies installed from a hash-checked
   wheelhouse (section 5). Needs a decision record, since it touches the sandbox egress policy.
2. **Real-repo measurement (L4).** 3-5 public Python apps (Flask, Django, FastAPI) with seeded or
   known findings, paid model, 5 runs each. Publish the numbers the same way as the testapp notes,
   including the failures. **This decides whether Phase 2 or a rethink comes next.**
3. **Hosted worker (L13).** Fetch by installation token, no local checkout, no laptop runs.
4. **Stored authorization record (L17).** A run refuses unless a record covers that repo.
5. **Detection rules for recommendations (L8).** 10-20 autosp-owned Semgrep rules for common
   Python issues, each with a hit and a safe miss in a test app; or the counsel answer on registry
   packs. Coverage statement updated honestly.
6. **Partner-facing limits sheet and security overview (L15, PROGRESS checklist item).**
7. **IDOR: higher false-closure sampling and clear labelling (L10).**
- **Unlocks, if step 2 goes well:** Python teams on GitHub with a pytest or unittest suite that runs
  without services, with or without their own scanner. That's a real slice of the Phase 1 ICP.

### Phase 2: medium bets (about 6-10 weeks, UNVERIFIED)
- Postgres sidecar on an internal network, plus psycopg and SQLAlchemy SQL capture (L3, L9).
- Lockfile upgrades for uv, poetry and pip-tools, reusing the wheelhouse fetch path (L11).
- Backlog mode (B2) (L14); root-cause grouping (A3) is already done.
- Two more classes, command injection and path traversal, each with a code-owned Gate 2 rule (L7).
- **Unlocks:** Postgres-backed Python SaaS (most of the Python ICP) and teams with real backlogs.

### Phase 3: big bets (each a founder decision)
- **JS/TS** (L5): language-pack refactor, then JS/TS for SQLi and XSS first. Biggest reach.
  Start only when Python works on real repos and a JS/TS partner is likely.
- **GitLab** (L12): only for a named prospect.
- **DAST on an authorized staging copy** (D0.3): needs the egress-mode decision, the signed
  authorization table, counsel, and a named staging target (D-044). Highest legal risk here.
- **autosp's own SOC 2** (L15): when revenue supports it.
- **Not recommended at all for now:** see section 5.

## 5. Safety, security and privacy

### Non-negotiables (must hold through every change)
1. **Human merge gate** bound to the exact patch hash and head sha (D-011, D-033;
   state_machine.py; merge_approvals append-only). autosp never merges.
2. **No customer code on a free-tier or training-enabled model** (D-038, D-044; the free-tier guard
   in providers.py).
3. **Authorization before any action on a target**, and before any active testing a signed record
   naming exact targets (AGENTS.md hard rules; BLUEPRINT_V2 section 2a).
4. **Tamper-evident audit:** per-tenant hash chain, append-only, verified in every export (db/audit.py).
5. **Isolation:** sandbox controls (non-root, cap-drop ALL, read-only, no Docker socket, no host
   credentials, no metadata egress; docker_runner.py) and tenant RLS (D-032).
6. **Independent verifier and honest outcomes:** BLUE can't certify itself; INCONCLUSIVE and
   NEEDS_HUMAN_REVIEW are never forced into a pass; a recommendation is never a fix.

### Per change
| Change | Safety / security / privacy effect | What must hold |
|---|---|---|
| L1 hosting | One host holds the DB, secrets and sandbox. TLS, encrypted RDS, firewall, secrets outside the repo (036). | Docker probes from verify.sh re-run on the host; metadata egress blocked there too. |
| L2 dependency install | **The biggest risk in this plan.** Installing packages needs a registry, and sdists run code at install time. | Fetch only in a separate step that runs no customer code: wheels only (`--only-binary :all:`), hash-checked against the repo's lock or a pinned resolution, through an allowlisted proxy to PyPI only. The test sandbox then gets the wheelhouse read-only and keeps network `none`. No sdists, or build them inside a no-network sandbox. Needs its own decision record amending the sandbox policy, and a STOP. **Never give the test sandbox internet access.** |
| L2 pytest | pytest plugins and conftest.py are customer code that runs in the sandbox. That's already true of unittest test files, so no new class of risk. | Same sandbox. BLUE still can't touch tests or conftest.py (already protected in policy.py, D-028/D-029); add `pytest.ini` to the protected list (pyproject.toml, setup.cfg and tox.ini already are). |
| L3 service sidecar | More containers per job. | Internal network only, removed with the job, limits applied, no host mounts. |
| L4 real-repo runs | Public repos only; no customer code. | Paid model, or our own copies added to the dev allowlist. Results labelled with model and sample size. |
| L8 more rules | No effect on the verifier; more false positives. | Advice only; coverage statement stays honest; no "clean" or "secure". |
| L9 SQL capture | Strengthens a gate. | Known-bad fix tables per driver; version recorded per verification. |
| L11 lockfile upgrades | Supply-chain exposure, same as L2. | Same fetch path as L2; one upgrade per package (D-040a); osv re-scan unchanged. |
| L13 hosted worker | Removes customer code from laptops: a privacy gain. | Installation token per repo, short-lived; disposable workspace deleted after the job; no code in logs. |
| L17 authorization record | A safety gain. | Signed record, append-only, checked in code before any run. |
| L7 new classes | Each new Gate 2 can be hollow or weak (D-045 history). | Code-owned rule, known-bad fixes rejected, D-045 "must exercise the code" applies. |
| L5 JS/TS | Doubles the verifier surface; npm install scripts are a known attack vector. | `--ignore-scripts`, offline cache, same gate structure, Python behaviour unchanged. |
| L12 GitLab | The merge gate must be re-proven on a new host. | Non-bot approval on the exact commit; merge with the same head sha; tests like 012's. |
| DAST (D0.3) | Active attack on a running system: legal exposure (IT Act ss. 43/66, CFAA). | Signed record naming exact targets, staging by default, rate limits, hard stop, every request audited, counsel-reviewed template. |

### Things I recommend NOT doing
- **Auto-merge (E1), even opt-in, for now.** It removes the one promise every other control
  depends on, and there's no paid-model false-closure data to set a threshold from. Revisit only
  with 50+ audited fixes per tenant and class, as BLUEPRINT_V2 already says.
- **Opening the test sandbox to the internet** to make dependency installs easy. The wheelhouse
  approach gets the same customers with much less exposure.
- **Running customer code through the free tier** to "try a partner's repo quickly". D-038 exists for
  this.
- **Counting IDOR (or any class without a code-owned Gate 2) as equal to SQLi/XSS** in marketing or
  headline numbers. Keep the limit stated.
- **Shipping registry Semgrep rules before the license answer**, or adding rules without a hit and a
  safe-miss test.
- **Running pipeline jobs on a laptop for a real partner** once hosting exists.
- **Starting D0.4 (AI pentesting agent)** before D0.3 is solid and has its own limits decision.
- **Quoting free-tier or testapp numbers as product quality** in partner material.

## 6. What I'd decide first (Recommendation, mine)

1. Finish the Phase 0 founder items; they cost the least and unblock everything.
2. Approve a brief for the test-runner widening (L2/L6), with the wheelhouse design as its own
   decision, after Phase A's current item.
3. Run the real-repo measurement (L4) straight after. If RED can't reproduce on real Flask/Django
   code at a useful rate, that's the problem to solve next, ahead of languages, classes or DAST.
4. Hold JS/TS, GitLab and DAST until those numbers exist.

## 7. Full ordered to-do list (2026-12-01, Recommendation, mine)

Everything in this document in one order. It covers every L and U item, both halves of the
ranking in section 3 and the phases in section 4. Each code item still needs a brief and approval,
and a STOP for any migration or decision record. Efforts are UNVERIFIED estimates (S up to 3 days,
M 1-2 weeks, L 3+ weeks). "Gate" marks a point where the result decides what comes next.

### Stage 0: unblock (founder; almost no code)
1. Paid model key (Anthropic) with a spend limit. (L1, L16)
2. Counsel-reviewed scope/authorization template. (L1, L17)
3. Counsel answer on offboarding: what autosp may keep after a partner leaves. (L1, L15)
4. Production GitHub App owned by autosp, installable by other accounts. (L1)
5. AWS account and region, plus approval to spend after re-checking prices. (L1, Task 036)
6. Contacts for runbook A9 (operational questions, incident reporting). (L1)
7. A design partner: signed agreement, repos in scope, named PR reviewers. (L1)
8. Optional: counsel on the Semgrep public rule-pack license. (L8)

### Stage 1: run without a laptop, and make each run easy (code)
9. Deploy per Task 036: VM + RDS, TLS, secrets outside the repo, backups with a test restore,
   firewall, metadata egress blocked, `doctor` all PASS on the host. S (needs 5). (L1, U2)
10. Re-run every reliability baseline on the paid model (SQLi, XSS, IDOR x5, dependency, recommendation
    review). S (needs 1). (L16)
11. `autosp doctor --live`: relay ping and one model call, replacing the hand-written checks. S. (U7)
12. Stored, signed authorization record; a run refuses unless one covers that repo. S-M, migration
    STOP. (L17, U4)
13. Hosted worker and a simple job queue: fetch by installation token into a disposable workspace,
    no local checkout, no customer code on a laptop. M. (L13, U2)
14. Shorter run command: tenant by name, per-repo defaults stored server side. S. (U1)
15. Operator gaps: `tenant show`, more than one installation per tenant, audited unmap and re-route.
    S. (L18, U6)
16. Decide new-tenant defaults for grouping and Slack. S, founder. (U8)
17. Put the production install link, A9 contacts and hosting URL into the runbook. S. (L1)

### Stage 2: widen the Python ICP (the biggest unlock)
18. Decision record for the dependency wheelhouse: wheels only, hash-checked, fetched through a
    PyPI-only proxy in a step that runs no customer code; the test sandbox stays network `none`.
    STOP. (L2, section 5) **DONE 2026-12-10 (D-048):** no proxy; pip is locked to PyPI by fixed
    flags instead, and one hash-keyed cache is shared across tenants.
19. Configurable test command, pytest runner and result parser, RED prompt and baseline guard for
    pytest, `pytest.ini` added to protected paths. S-M. (L2) **DONE 2026-12-10 (Task 053, D-047):**
    RED still writes TestCase classes; fixture-based RED tests wait for step 23.
20. Python version from `requires-python` / `.python-version`, one digest-pinned image per minor
    version, unknown versions refused. S. (L6) **DONE 2026-12-10 (Task 053, D-047):** 3.10-3.14.
21. Dependency wheelhouse as decided in 18. M. (L2) **DONE 2026-12-10 (Task 054):** hashed
    requirements files and uv.lock, off by default, turned on per repo; poetry.lock waits for step
    33; sdists and private indexes are refused.
22. Repo readiness check (`autosp check-repo`): no model calls, says whether the suite runs and why
    not. S. (U3) **BUILT 2026-12-11 (Task 055), not yet pushed:** two fixed runs (flaky is not
    ready), requires `--authorization`, no audit record.
23. **Gate:** real-repo measurement on 3-5 public Flask/Django/FastAPI apps, paid model, 5 runs per
    class, published with failures. S. (L4)
24. Fix what 23 shows (for example RED building an app context or test client, step budget). M-L.
    If reproduction on real code is poor, this comes before everything below. (L4)

### Stage 3: trust and sellability (can run alongside Stage 2)
25. Partner-facing limits sheet: Python only, 2 built-in rules, IDOR's weaker check,
    recommendations are advice. S. (PROGRESS checklist)
26. One-page security overview of existing controls (RLS, hash-chained audit, sandbox, never
    merges, no free-tier models on customer code). S. (L15)
27. IDOR: clear labelling and a higher false-closure audit sampling rate. S. (L10)
28. 10-20 more autosp-owned Semgrep rules feeding recommendation mode, each with a hit and a safe
    miss; or registry packs if 8 says yes. Coverage statement updated. S-M. (L8)
29. One-page buyer summary per assessment. S. (U9)
30. Read-only page per tenant: built by the team (Tasks 051, 052). Left: verify with Docker, build
    it in CI, decide public vs private GitHub App, host it behind TLS with step 13. (U5)

### Stage 4: Postgres-backed SaaS and real backlogs
31. Postgres sidecar on an internal-only network, removed with the job. M. (L3)
32. psycopg 3 and SQLAlchemy SQL capture for the SQLi Gate 2, with known-bad tables per driver.
    M (needs 31). (L9)
33. Lockfile upgrades for uv, poetry and pip-tools, reusing the wheelhouse fetch. M (needs 21). (L11)
34. Backlog burn-down mode (B2). M. (L14)
35. Re-run retained regression tests on later assessments. M. (L18, backlog)
36. Test large repos and monorepos; fix what breaks in workspace copying and RED's file reads.
    S to test, unknown to fix. (L18)
37. Two more fixable classes, command injection (CWE-78) then path traversal (CWE-22), each with a
    code-owned Gate 2 and known-bad fixes. M each. (L7)

### Stage 5: big bets (each a founder decision, only when a prospect or the numbers justify it)
38. Try GitHub Enterprise Server, and add GHES PR links to notifications. S. (L12, L18)
39. AWS Bedrock as a model route for customers who won't send code to a model vendor. S-M. (L16)
40. Language-pack interface, then JS/TS for SQLi and XSS. About 5 days, then about 26-29. (L5)
41. GitLab support, with the merge gate re-proven. L. (L12)
42. More notification channels (WhatsApp interface is ready, not built). S-M. (L18)
43. DAST on an authorized staging copy (D0.3), after the egress decision, the authorization table and
    counsel. L. (D-044)
44. autosp's own SOC 2. L, founder. (L15)

### Never do (section 5)
Auto-merge; internet access for the test sandbox; customer code on the free tier; IDOR counted
as equal to SQLi/XSS; registry rules before the license answer, or rules without hit and safe-miss
tests; partner jobs on a laptop once hosting exists; D0.4 before D0.3; free-tier or testapp numbers
quoted as product quality.
