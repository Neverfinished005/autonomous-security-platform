# Design-partner onboarding runbook

Task 035. Two parts:
- **Part A** is for the partner and can be sent as is. It contains no internal commands or secrets.
- **Part B** is for the autosp operator.

Every command in Part B was checked against the CLI's `--help` output on 2026-10-15.

Status of pieces this runbook depends on:
- **Hosting** (Task 036): approved as the plan (one small AWS VM plus RDS), but **not deployed**.
  It gets deployed when a first partner is close to signing. Until then the webhook URL below is a
  placeholder.
- **Data deletion at offboarding**: with counsel. Part A 8 says what is known today.
- **The autosp GitHub App**: one App owned by autosp, which partners install (founder decision,
  2026-10-15). Partners never handle its private key.

---

## Part A: for the partner

### A1. What autosp does, and what it never does
autosp takes the findings your scanners already produce and, for each one it supports, works
through these steps:
1. It reproduces the finding with an executable test.
2. It writes a fix in an isolated copy of your code.
3. It verifies the fix independently:
   - the reproduction test now passes;
   - a set of attack variants is also blocked;
   - your test suite still passes;
   - the scanner no longer reports the finding.
4. It opens a pull request.

**autosp never:**
- merges anything. Your reviewers and branch protection decide.
- changes tests in a fix pull request.
- acts on repositories outside the scope you sign off.
- treats code, comments or scanner text as instructions.

Supported today:
- **Languages:** Python 3.10-3.14 repositories with a `unittest` or `pytest` test suite. We set the
  runner per repository; the Python version comes from `.python-version` or `requires-python`.
- **PHP 8.3-8.5** with a PHPUnit or Pest suite, only where we turn it on. We send you the exact list of
  what is and isn't covered for PHP before the pilot starts (operator: B1c).
- **Dependencies:** off unless we turn them on for a repository. When on, we install the packages
  pinned with hashes in your `requirements*.txt` (as `pip-compile --generate-hashes` or
  `uv pip compile --generate-hashes` write them), your `uv.lock` or your `poetry.lock`, as wheels
  from PyPI only. Pins without hashes, private indexes, Git or URL requirements, and packages that
  only ship source (no wheel for Linux) are refused, and the message names them.
- **Dependency upgrades in a lock:** `uv.lock`, `poetry.lock` and pip-compile's hashed
  `requirements.txt` (with its `requirements.in`) are re-resolved with your own tool, with
  source builds off; the new lock may change only the upgraded package and what its new version
  needs, and the pull request lists every change. A version outside your own range goes to you.
- **Classes:** SQL injection, cross-site scripting, insecure direct object references, and
  dependency upgrades. Command injection (CWE-78) only if we turn it on for you, and only for
  findings your own scanner reports (we don't scan for it ourselves). Its success rate on real
  code has not been measured yet.

### A2. Before we start
- A signed scope and authorization document that names the repositories in scope.
- The names of the people who will review autosp's pull requests.
- A test suite that runs offline: no network and no external services during tests. If it needs
  third-party packages, a hash-pinned requirements file or `uv.lock` (see A1).

### A3. Install the autosp GitHub App
1. Open the installation link we send you and choose **Only select repositories**. Pick the
   repositories in scope only, not the whole organization.
2. The App asks for exactly these repository permissions:

   | Permission | Level | Why |
   |---|---|---|
   | Contents | Read & write | create the bot branch and commit the verified change |
   | Pull requests | Read & write | open the pull request and read reviews |
   | Checks | Read & write | report the verification result as a check run |
   | Metadata | Read | required by GitHub for every App |

   It never asks for **Administration**: an admin-level App could bypass branch protection.
3. After installing, the page address ends in `/installations/<number>`. Send us that number. It
   isn't a secret.
4. On each repository's default branch, require **at least one approving review** before merging.

### A4. Send findings (optional)
autosp can run its own scanners on the repositories in scope (built-in Semgrep rules and
osv-scanner). Coverage is narrow today: two rules for Python (SQL injection, cross-site scripting)
and known-vulnerable dependencies. If you already run scanners, sending their output adds to that.
autosp reads:

| Scanner | What to send |
|---|---|
| Semgrep | SARIF: `semgrep scan --sarif --output results.sarif` |
| CodeQL | the SARIF file from code scanning (or `codeql database analyze ... --format=sarif-latest`) |
| Snyk Code | SARIF: `snyk code test --sarif-file-output=results.sarif` |
| osv-scanner (dependencies) | JSON: `osv-scanner --format json -r . > osv.json` |

Other SARIF producers are accepted with a warning. Findings that autosp doesn't support are never
silently dropped: each one is listed with a reason.

### A5. What you will see
For each fix:
- **A pull request** from a branch named `autosp/fix/<assessment>/<finding>`. Its body shows:
  - the finding;
  - the patch hash;
  - each verification check and whether it passed or didn't apply;
  - which rule judged the attack variants;
  - the limitations.
- **A check run** named `autosp verification`.
- **After you merge a fix, a second small pull request** from `autosp/regression-test/...`. It adds
  only one file, `tests/autosp/test_<finding>.py`: the reproduction test, which autosp re-ran on
  your merged code before offering it. In a JavaScript repo the file is
  `autosp-tests/<finding>.cjs`, a Node `node:test` file: run it with
  `node --test "autosp-tests/*.cjs"` (Node 22 or later). Your usual test command (jest, vitest,
  mocha, `npm test`) won't run it, so add that command to CI to keep it running. A test that needs
  Postgres or MySQL is offered only if `services` is set for the repo.
  - It checks the original attack input only. The variants were checked during verification.
  - Merging it means a change that brings the vulnerability back fails your CI.
  - It's optional, like any pull request.

### A6. Reviewing and merging
- Review the change like any other contribution. Only an approval by a person (not a bot) of the
  **exact commit autosp created** counts as approval of the fix.
- If you push your own commits to the branch, autosp can no longer vouch for the result: the merge
  is recorded, but not as an autosp-verified fix.
- Closing a pull request without merging is recorded as a rejection. Nothing else happens.

### A7. The pilot review
At the end of the pilot you get an **evidence pack**: one document across all your assessments
with:
- the fixes verified and merged, with how each was checked;
- every finding that wasn't fixed, and the recorded reason;
- findings that were suppressed, and why;
- the status of our **false-closure audit**, where a person re-checks a sample of verified fixes to
  catch any fix that was marked verified but doesn't actually close the issue. With fewer than 10
  audited fixes, the pack gives counts only and doesn't state a rate;
- the cost, and the limitations.

It's evidence that can support a security review. It is not a compliance attestation.

### A8. Data handling
- **What reaches autosp:**
  - the scanner reports you send;
  - a disposable copy of each repository per job, which is deleted after the job. Git history is
    never copied into the agents' workspaces.
- **What reaches the AI model provider:** the finding text and the specific files the agents read,
  not the whole repository.
- **What goes back to GitHub:** the bot branch, the pull request and the check run.
- **Offboarding:** uninstall the App, and we stop immediately. What we keep afterwards is being
  confirmed with counsel. Our proposal is to keep only the tamper-evident audit trail (ids, hashes
  and outcomes, no code). We'll confirm this before you sign.

### A9. Contacts
- Operational questions and incidents: *(to be filled in before the first partner)*
- To report a suspected wrong fix, open an issue or email us with the PR link. It goes straight
  into the false-closure audit.

---

## Part B: for the operator

### B0. Environment (once per host)
- Set these in the environment or in `.env`, which is git-ignored. Real environment variables win.
  Never commit or log their values.
  - `AUTOSP_DATABASE_URL`: an **operator role that bypasses RLS**, for `autosp tenant ...`. The
    pipeline and the webhook service drop to the app role themselves.
  - `AUTOSP_GITHUB_APP_ID`, `AUTOSP_GITHUB_PRIVATE_KEY_PATH`, `AUTOSP_GITHUB_WEBHOOK_SECRET` and
    `AUTOSP_GITHUB_BOT_LOGIN`, all for autosp's own App.
  - `MODEL_PROVIDER` and that provider's settings. **For a partner, this must be the paid model**
    (D-038). The free-tier provider (development only) refuses any repository outside testapps/
    and the allowlisted test repo, autosp-test.
- The App must be installable by other accounts ("Any account"). It can stay unlisted.
- Run `python -m autosp doctor` before onboarding anyone. **Every line must be PASS except
  "model provider", which is always SKIP:** doctor never makes a live model call. It reports
  set/missing only and never prints values.
- `doctor` also checks four local prerequisites, and tells you the fix for each:
  - **docker:** the daemon must be running. Docker Desktop has stopped on its own in development,
    so check before each run;
  - **osv database:** must be refreshed within 7 days with `bash scripts/update-osv-db.sh`;
  - **semgrep image:** the pinned image must be present; get it with
    `bash scripts/setup-scanners.sh`;
  - **test images:** one per supported Python version; build them with
    `bash scripts/setup-test-images.sh` (network, no customer code).
- Set the partner repo's test runner (and, if needed, test arguments or Python version) in
  config/tenant_policies.toml under `[tenant."<id>".repo."owner/name"]`; the default is `unittest`.

### B1. Tenant setup
```
python -m autosp tenant add --name "<partner name>"            # prints the new tenant id
python -m autosp tenant map-installation --tenant <tenant id> --installation <number from A3>
python -m autosp tenant list                                    # check: one installation per tenant
```
- Duplicates are refused (exit 6) and nothing changes: the same tenant name in any letter case, the
  same id, or an installation already mapped. A mapping is never re-routed.
- **One installation per partner, and map it once.**
  - There is no command to move or unmap an installation, and a tenant can't be deleted, because
    its audit history is append-only.
  - If you map the wrong installation, stop and tell the founder. Don't edit the database by hand.
  - Before mapping, check `tenant list` and that the installation number is the partner's.
- **Dry runs:** use the existing dev tenant (its installation is already mapped), or a separate
  test installation. Don't create a new tenant for an installation that's already mapped: it will
  be refused, and the empty tenant stays behind.
- Both steps are written to the tenant's audit log.
- `tenant list` doesn't show policies. A tenant's effective policies are the `[default]` values in
  `config/tenant_policies.toml`, plus its own `[tenant."<id>"]` section if it has one.
- Per-tenant policies go in `config/tenant_policies.toml` under `[tenant."<tenant id>"]`:
  - `major_version_jumps = "allow"` (default) or `"review"`;
  - `retention = "follow_up_pr"` (default) or `"off"`.
  Unknown values are refused.

### B1a. Check the repo before the first run (Task 055)
```
python -m autosp check-repo --repo <checkout> --authorization <scope document id> \
    --tenant <tenant id> --github-repo owner/name          # add --json for scripts
```
- Runs the repo's own suite, unchanged, in the test sandbox: the test plan, the test image, the
  dependencies (if on), then the suite twice. No model calls, no database, no GitHub. It needs the
  same `--authorization` as `run`, because it fetches the repo's dependencies and runs its code.
- Exit 0 ready; 1 not ready (failing, flaky or not runnable: it says the likely cause and the fix,
  for example a missing package, a suite that needs a database, a pytest suite set to unittest);
  3 refused before running (unsupported Python, image not built, a lock autosp won't install).
- Fix what it reports (usually in `config/tenant_policies.toml`) and run it again until it says
  READY. A run on a repo that isn't ready spends model calls and ends INCONCLUSIVE.

**A suite with its own database (Task 109).** If its tests connect to a fixed `localhost` address, or
need migrations first, set this on the repo's entry (the login is in the repo's test config; it is a
test value for a throwaway database, never a real password):
```
services = ["postgres"]              # or ["mysql"]
service_address = "localhost"
service_port = 5432
service_user = "postgres"
service_password = "secret"
service_database = "app_test"
test_setup = [["node", "node_modules/sequelize-cli/lib/sequelize", "db:migrate"]]
test_memory_mb = 2048                # only if it runs out of memory; 768 to 4096
```
- Read each setup command before adding it: it runs the customer's code, in the sandbox, before every
  test run. Each is a list of strings, with no shell; `node_modules/.bin` isn't there.
- A fix that changes a migration or another file the setup names goes to a human.

**Redis and MongoDB (Task 116, JavaScript only).** Add them to `services`, for example
`services = ["postgres", "redis", "mongodb"]` with `service_address = "localhost"` (needed only beside
Postgres or MySQL).
- They are at `localhost:6379` and `localhost:27017`, with no password. Their URLs are in `$REDIS_URL`
  and `$MONGODB_URL`; change the names with `redis_url_env` and `mongodb_url_env`.
- Redis is Valkey 8.1. MongoDB is 4.0.3, the last open source release (D-123): a suite that needs a
  newer server, a replica set or transactions won't pass.
- MongoDB only runs the tests. Tell the customer that NoSQL injection isn't covered.

**A build step (Task 116, D-124, JavaScript only).** For code Node can't run as written (Babel, JSX):

```toml
test_build = [
  ["node", "node_modules/@babel/cli/bin/babel.js", "app", "-d", "app", "--source-maps", "inline"],
  ["node", "node_modules/@babel/cli/bin/babel.js", "test", "-d", "test", "--source-maps", "inline"],
]
build_in_place = ["app", "test"]   # or build_output = ["dist"] for a separate folder
```

- Build the test folder too if the tests are written in the same syntax.
- The build must write source maps that hold the source (`--source-maps inline`). Without one the run
  is an error, because autosp couldn't tell which source it was built from.
- It runs before every test run, with no internet, for at most 180 seconds.
- `node_modules/.bin` isn't there: name the tool's own file, as above.

**A monorepo (Task 116, D-125, JavaScript only).** For npm, pnpm and yarn 1 workspaces, pick one
package per repo entry:

```toml
workspace_package = "packages/db"
test_runner = "mocha"              # packages/db's own suite, run in its folder
[tenant."<uuid>".repo."owner/name".workspace_tests]
"packages/api" = ["jest", "--runInBand"]   # uses packages/db
"packages/docs" = ["none"]                 # uses it too, and has no tests
```

- `check-repo` names the packages that use the picked one and have no entry. A fix to a package they
  use goes to a human.

**Bugs that cross functions or files (Task 116, D-126, JavaScript only).** `follow_calls = true` in
the repo's entry makes `--scan` also follow request values through calls, returns, imports and
exports, and shows the whole path. Read the count of links it could not follow: a high number means
much of the code was not read. Gate 3 then checks each fix with the same analysis.

**Bugs in browser code (Task 116, D-127, JavaScript and JSX only).** `browser_pages = true` in the
repo's entry, after `bash scripts/setup-test-images.sh browser` on each machine. `--scan` then also
reports markup built from a value and unchecked links in React and DOM code, and each one is shown
by opening a page in a headless browser.

- "the input's markup is still in the page; it did not run" usually means the fix uses a sanitizer
  such as DOMPurify. That can be a good fix: check that it runs on every value and that its settings
  add no tag or attribute, then decide.
- "link(s) not reported: the lock file shows React 19 or later" (Task 117, D-128) is not a gap: React
  blocks `javascript:` addresses there. A repo that also ships to React 18 users is checked by hand.
- "the page did not render" means autosp has no proof either way. Never merge on that verdict alone.

### B1b. Offer a JavaScript repo its refreshed lock file (Task 107)
When check-repo refuses a package-lock.json or yarn.lock for "sha1 integrity only", "no integrity"
or "no resolved URL":
```
python -m autosp refresh-lock --repo <checkout> --authorization <scope document id>
python -m autosp refresh-lock --repo <checkout> --authorization <scope document id> \
    --open-pr --tenant <tenant id> --github-repo owner/name     # --base-branch if not main
```
- The first form only prints what would change (`--out FILE` saves the new lock); the repo is never
  written. The second opens one pull request with only the lock file. No model calls.
- No package version changes. Look at the packages marked NO EARLIER HASH: the old lock had nothing
  to compare their files with. Check they are the public npm packages, not private ones of the same
  name. The pull request says so too.
- "doesn't match the lock's sha1" means the registry's file isn't the one the repo locked: stop, and
  have a person look at that package. Nothing is refreshed.
- The checkout must be clean and at the base branch's head. On Windows, clone with
  `git -c core.autocrlf=false clone`, or the lock's converted line endings are refused.
- The customer reviews and merges. Pull, then run check-repo again: another blocker can follow.

### B1c. A PHP repo (Tasks 118 to 120)
PHP is off until the repo's entry in `config/tenant_policies.toml` turns it on.

1. **Once per machine:** `bash scripts/setup-test-images.sh php` (builds PHP 8.3, 8.4 and 8.5), then
   `bash scripts/update-osv-db.sh`, which now also downloads Composer's part of the database. Without
   it, a PHP `--scan` ends as an error.
2. **The repo's entry:**
   ```toml
   [tenant."<uuid>".repo."owner/name"]
   language = "php"
   test_runner = "phpunit"            # or "pest"
   # php = "8.4"                      # only if composer.json's own version is wrong for the tests
   # test_folder = "tst"              # only if the suite is started from a folder
   # test_args = ["-c", "tests/units.xml"]
   # services = ["mysql"]             # postgres, mysql, redis; add service_address = "localhost"
   test_setup = [["cp", ".env.example", ".env"], ["php", "artisan", "key:generate"]]
   ```
   Laravel usually needs the two setup commands shown. Read each command first: it runs the
   customer's code in the sandbox before every test run.
3. **Run check-repo** (B1a) until it says READY or READY (narrowed). The usual reasons for NOT READY:

   | It says | What to do |
   |---|---|
   | "the suite needs the repo's front-end build" | Build it yourself with the customer's own commands, then set `built_files` (their folder) and `built_files_sha256` (with a wrong value, the refusal names the real one) |
   | tests fail because they need the internet | List their exact names in `test_exclude`. The verdict becomes READY (narrowed), and every pull request names them |
   | "packages autosp can't check: not on github.com" | Not supported. Composer's lock has no hash for a package's files, so autosp takes packages only from github.com, by commit |
   | "need PHP extensions autosp's image doesn't have" | Not supported. The image has a fixed list |
   | the suite fails without autosp too | The customer fixes it first. Never leave a test out only to get READY; ask the customer about each one |

4. **Scan:** `python -m autosp scan --repo <checkout> --tenant <tenant id> --authorization <doc id>
   --repo-policy owner/name --out findings.json`.
   - **Likely bugs:** a request value was followed all the way to the query or the page. The path is
     printed. Only these go on to fixing.
   - **Worth checking:** unescaped or escaped wrongly, but autosp can't show where the value comes
     from. Show the customer both groups. Real bugs are in the second one too, above all text a user
     stored in the database earlier. `--fix-worth-checking` sends them to fixing as well.
   - Read out the counts under them: links that could not be followed, and files left out with the
     reason. Never say that a scan with no findings means the code is secure.
5. **Read the verdict.** Several correct PHP fixes end as NEEDS_HUMAN_REVIEW, on purpose:
   - the repo's own code uses reflection or changes how classes load, and the proof ran that code
     (every fix whose test starts a Symfony kernel like the demo's);
   - the fix is an allowlist for a sort column;
   - the fix sits next to another place autosp still reports.

   A correct fix can also end as NOT_FIXED: when it still joins a harmless text into the SQL (a
   parameter's name made from an array key), or when the number of conditions depends on the input (one
   for each word searched). Nothing is merged in that case; a person writes or approves that fix.

   Then read the fix yourself: does every value reach the query as a parameter, or the page through
   the right escaping for its place? Never merge on that verdict alone.
6. **Vulnerable Composer packages:** add `SCA` to `--cwes`, or use `--scan`. autosp moves
   `composer.lock` to the smallest safe version and runs the suite on it. It never edits
   `composer.json`, runs no package script or plugin, and leaves these to a person: a range that
   excludes the safe version, a change to a package the upgrade doesn't need, and a package that no
   test uses.
7. **Off by default:** command injection (`CWE-78` in `--cwes`, and only for findings the customer's
   own scanner reports) and grouping of one bug's findings into one pull request.

**What PHP supports, and what it doesn't.** This list can be sent to a customer.

| | Supported | Not supported |
|---|---|---|
| PHP | 8.3, 8.4, 8.5 | older versions; extensions outside the image's list |
| Tests | PHPUnit, Pest | Codeception, Behat, browser tests; a repo with no test suite |
| Databases for the tests | Postgres, MySQL, SQLite, Redis | MongoDB, Elasticsearch, message queues |
| Packages | Composer, from github.com by commit | private packages, other hosts, `repositories` in composer.json |
| SQL injection | PDO, mysqli, Laravel's query builder, Doctrine | table names from input; a sort column needs a person |
| Cross-site scripting | plain PHP, Blade and Twig, judged on the page that is printed | JavaScript in the browser (React, Vue, Livewire's client side); JSON answers |
| Command injection | exec, shell_exec, system, passthru, popen, proc_open, backticks, when turned on | finding it with autosp's own scan |
| Following values | through functions, objects, files, and controllers into templates | through a database, a session, a queue, an event, or an installed package |
| After a fix | one pull request for each finding, and a regression test in the repo's own style after the merge | merging: a person always does that |
| Other bug types | none | access control, file uploads, unserialize, SSRF, path traversal, login and session bugs |

Not measured yet: how often a real model writes a correct PHP fix. All PHP results so far use fixes
written by hand, so they show that autosp judges a fix correctly, not that it finds one.

### B2. Running an assessment
- **Pull first.** `--repo` is a local clone, and it must be at the remote default branch's head,
  with no local changes:
  ```
  git -C <checkout> checkout main && git -C <checkout> pull
  ```
  With `--github-repo`, `run` refuses otherwise (exit 3, with the command to run). A stale clone
  would be patched against old code and the PR opened against the new branch.
- **Assessment id:** 1-64 characters (letters, digits, `.`, `_`, `-`), unique per run, e.g.
  `acme-2026-10-20-1`. It names the jobs and branches.
- **`--authorization`:** a free-text reference to the signed scope/authorization document for this
  partner, e.g. `acme-scope-2026-10-20-signed`. The founder keeps the signed document itself
  **outside autosp**; autosp only records the reference in the assessment and the audit log.
  (Follow-up: link this to a stored authorization record, the D0.3 table, once that exists.)
- **`--project`:** free text naming the partner's repository, e.g. `acme-shop`. It groups
  assessments.
- **autosp's own scanners** (Task 038): replace `--sarif results.sarif` below with `--scan`.
  Default classes become CWE-89,CWE-79,SCA. Scanner errors exit 7. `python -m autosp scan --repo
  <checkout> --tenant <id> --authorization <doc id> [--out f.json]` lists findings without
  remediating; both print the coverage statement. Refresh the OSV database first (B0). For a
  JavaScript repo the rules follow the language setting (Task 112): `--language javascript`, or
  `language` in config/tenant_policies.toml (for `scan`, name its entry with `--repo-policy`).
- **Code scanners** (SARIF):
  ```
  python -m autosp run --sarif results.sarif --repo <local checkout> --tenant <tenant id> \
      --project <project> --assessment <id> --authorization <signed scope doc id> \
      --cwes CWE-89,CWE-79,CWE-639 --github-repo <owner/repo>
  ```
- **Dependencies:** replace `--sarif results.sarif` with `--osv osv.json` and add `SCA` to
  `--cwes`.
- **GitHub access:** `run` mints a token scoped to that one repository from the App credentials
  and the tenant's mapped installation. It refuses unless exactly one installation is mapped.
  `AUTOSP_GITHUB_TOKEN`, if set, is used instead.
- **Without `--github-repo`**, verified patches wait for manual review and no PR is opened.
- **Defaults:** `--paths *` (authorized path globs) and `--max-cost-usd 25.0`.

### B3. The webhook service
- **Before hosting exists (dry runs, development):** run
  `powershell -ExecutionPolicy Bypass -File scripts\dev-webhook.ps1 -Port 8080`.
  - It runs `serve` and forwards the App's webhooks through a smee channel; `SMEE_URL` goes in
    `.env`, and setup is in docs/GITHUB_APP_DEV_SETUP.md.
  - **It must be running when the PR is merged,** or the merge is not processed. If it was down,
    redeliver the webhook from the App's settings, under Advanced.
- **Hosted:** run `python -m autosp serve` behind TLS (Task 036). It binds to 127.0.0.1:8080 by
  default.
- The App's webhook URL is `https://<autosp host>/github/webhook`, with the events
  `pull_request`, `pull_request_review` and `check_run`.
- After a merge, the service completes the job and writes the report. In the background it then
  runs the retention loop: re-running the test on the merge commit and opening the regression-test
  PR, or recording why not.
- It logs delivery id, event and outcome only.

### B4. After merges
```
python -m autosp audit pending --tenant <tenant id>
python -m autosp audit record --tenant <tenant id> --job <job id> --verdict confirmed --auditor <name>
python -m autosp audit record --tenant <tenant id> --job <job id> --verdict false_closure \
    --auditor <name> --notes "<what was found>" [--evidence <link or hash>]
```
- Verdicts can't be edited. To correct one, record a new verdict with
  `--corrects <id> --notes "<reason>"`.
- What the auditor checks is in docs/false-closure-audit.md.

### B5. Pilot review
```
python -m autosp evidence-pack --tenant <tenant id> [--since YYYY-MM-DD] [--until YYYY-MM-DD]
python -m autosp export --tenant <tenant id> --assessment <id> --out <dir>    # one assessment, full trail
python -m autosp compliance-export --tenant <tenant id> [--since ...] [--until ...]   # SOC 2 / ISO 27001 support
```
- The compliance bundle is supporting evidence only, never a certification or audit opinion. Its
  mappings stay "pending compliance-advisor review" until the founder confirms an advisor review
  (config/compliance_controls.toml). Don't present it as reviewed before then.
- The pack goes to `artifacts/evidence/<tenant>-<date>.md`, `.json` and `.html`. Add
  `--assessment <id>` (repeatable) to limit it; the file name and the page both say so. The
  `.html` is a static page with no scripts: open it by double-clicking. It holds tenant data, so
  sharing it is a decision each time.
- Exit 4 means the audit chain is broken: stop, and don't send anything.

### B6. Secret rotation
- **Webhook secret:**
  1. Generate a new one.
  2. Set it in the App settings and in `AUTOSP_GITHUB_WEBHOOK_SECRET`.
  3. Restart `serve`.

  Deliveries signed with the old secret during the switch are rejected with 401 and recorded by
  GitHub. Redeliver them from the App's "Advanced" page after the restart.
- **App private key:**
  1. Generate a new key in the App settings.
  2. Replace the file at `AUTOSP_GITHUB_PRIVATE_KEY_PATH`, readable by the service user only.
  3. Restart `serve`.
  4. Run `doctor`.
  5. Delete the old key in GitHub.

  Installation tokens are short-lived, so nothing else needs revoking.

### B7. Troubleshooting
| Symptom | Likely cause | Check |
|---|---|---|
| Webhook 401 in GitHub's delivery log | secret mismatch | B6; `doctor` |
| `webhook.unknown_pr` / "unknown installation" | installation not mapped | `autosp tenant list`; B1 |
| `run` exits 3: "checkout is not at ... head" or "uncommitted changes" | stale or modified clone | pull the default branch (B2) |
| `run` "rejected: ... free-tier" (DevRepoRefused) | the free-tier model on a partner repo | configure the paid model (B0) |
| A dry run finds nothing | the test repo's vulnerability was already fixed by an earlier run | restore its baseline (B8a) |
| `run` exits 2 on `--github-repo` | no App credentials, or not exactly one installation mapped | B0, B1 |
| Sandbox errors or every gate inconclusive | Docker stopped | start Docker; `doctor` |
| Dependency job NEEDS_HUMAN_REVIEW, osv re-scan "database missing or stale" | OSV DB not refreshed | `bash scripts/update-osv-db.sh` |
| Model rate-limit errors | free-tier quota (development only) | wait, or use a paid key (D-038) |
| CLOSED_INCONCLUSIVE, RED tier E1 | RED never produced a failing test | the RED tool log in the report or `red.completed` audit entry |
| No regression-test PR after a merge | policy off, re-run failed on the merged code, or no App credentials | the report's "Regression test" section; `retention.*` audit entries |

### B8a. Dry-run target
- **The target:** JA7M1N/autosp-test, a deliberately vulnerable test app (SQLi in
  `app/db.py:find_user`). It is a **public** repository.
- **Restoring it:** each successful run fixes it on main. Before the next dry run, open a PR that
  restores the vulnerable `app/db.py` (as PRs #2 and #4 did) and have a human merge it.

### B8. Offboarding
1. Ask the partner to uninstall the App. autosp stops receiving events immediately.
2. Generate a final evidence pack and an export per assessment, and send them.
3. Data deletion: **pending counsel**. Don't delete or promise anything beyond A8 until confirmed.
