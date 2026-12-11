# Task 057: P5 readiness fixes (step 24, before any model run)

Status: APPROVED 2026-12-11 with answers (end of file); BUILT 2026-12-11, results at the end.
Section 8's formula was changed by the founder. Window: Phase P, P5 (gaps doc
section 7 step 24). Depends on: 056's setup results (tasks/056, "Setup results" and "Findings for
step 24"). No paid model call, service or tool anywhere in this task. No migration (section 8).

## 1. Goal
056 found no ready repo: the read-only workspace, the uv.lock export, missing test settings and
sdist-only pins stopped every candidate before RED ran. This task removes those blockers without
weakening the sandbox or D-048, fixes two misleading check-repo messages and the finding-ID
collision, refreshes the OSV database, and settles which repos P5 runs on. It ends when check-repo
says READY on at least 2 repos, or with a written reason why not. Still no model run.

## 2. Writable workspace for test runs

**Today.** Every test run already gets its own host copy of the repo (`job_workspace` +
`copytree`, testing.py:102, red.py, blue.py, trigate.py), and the original checkout is never
mounted. The copy is bind-mounted at /workspace with `readonly` (docker_runner.py:136), so an app
that writes next to its code at start-up (flaskr's `os.makedirs(instance_path)`) fails its own
suite.

**Change.** For test-suite runs only, the container gets a writable copy that lives and dies with
it:
- The host copy is mounted read-only at `/src`. `/workspace` becomes a tmpfs inside the container
  (`nosuid,nodev`, size-capped, owned by the sandbox user). The command is wrapped like the unpack
  step's umask wrapper: `cp -a /src/. /workspace/ && exec "$@"`. When the container exits (`--rm`)
  the tmpfs and everything written to it are gone; nothing written by the code under test ever
  reaches the host.
- autosp's own files inside the tree (RED's `autosp_red/`, the verifier's `autosp_verify/`, the
  Gate 2 oracle test) are no longer copied in: they are bind-mounted read-only at their paths
  under /workspace. Code under test can write to the app, never to the tests that judge it.
- Size: the tmpfs cap is a SandboxSpec field (default 256 MiB). tmpfs pages count against the
  container's memory limit, so the test run's memory limit rises by the same amount (512 MiB +
  256 MiB). A repo copy bigger than the cap is refused before the run, with the size in the message.
- Which runs: baseline and regression (testing.py), check-repo (through the baseline), RED, BLUE's
  own test call, Gate 1/2 (trigate.py), retention. Scanner runs (Semgrep, osv) keep today's
  read-only mount: they don't need to write. Fetch and unpack (D-048) are unchanged.
- `validate()` gains two rules: `/src` and every autosp-owned mount are always read-only, and the
  writable copy is never combined with any network but `none` for a test run. The existing
  `workspace_writable` flag (used by fetch/unpack only) is unchanged.

**Why this doesn't weaken isolation.**
1. *Nothing new can leave or come back.* The writable area is container memory that is destroyed
   with the container. The host reads back only what it already reads today: stdout/stderr (which
   code under test could always write) and files autosp wrote itself before the run, from a host
   copy the container sees read-only. No host file is ever read after being writable to the code.
2. *The judge's files stay out of reach.* Today the whole mount being read-only is what stops
   patched code from rewriting RED's test or the oracle before they are collected. The read-only
   bind mounts over those paths keep exactly that guarantee. (Without them, BLUE's patch could
   rewrite `autosp_red/test_*.py` at import time: this is the one real risk of a plain writable
   mount, and why the brief doesn't just flip `workspace_writable`.)
3. *No new capability.* Code under test already runs as the same non-root user, with `--cap-drop
   ALL`, `no-new-privileges`, a read-only root filesystem, a writable /tmp tmpfs, and full control
   of its own process (it can already monkeypatch anything in memory). A second writable tmpfs
   adds a place to put files that vanish, nothing else.
4. *Network stays `none`*, enforced in `validate()` as today; the D-048 fetch container remains the
   only one with a network, and it never sees the repo.
5. *Bounded.* Disk use is capped by the tmpfs size inside the memory limit, so the host disk can't
   be filled (a plain writable bind mount would have no cap). Every run starts from a fresh copy,
   so one run can't leave state for the next (RED's steps included).
6. *The original stays untouched*, as now: it is never mounted; `snapshot()` keeps proving it.

Tests: argv shows `/src` readonly, tmpfs at /workspace with the size, autosp dirs readonly;
`validate()` refuses a writable `/src` and a network on a test run; a fixture app that writes an
instance folder at import passes its suite; a test that tries to rewrite `autosp_red/` at import
fails with a read-only error and RED's recorded test source is unchanged; a too-big repo is refused.

## 3. uv.lock extras and groups, chosen by the operator
Today `uv export ... --all-groups` (deps.py:54): the repo's own pyproject decides what is exported,
and extras are never exported (E's test dependencies live in the `test` extra).

Change: two per-repo keys in config/tenant_policies.toml, next to `dependencies`:
`dependency_extras = ["test"]` and `dependency_groups = ["dev"]`. The export becomes
`--no-default-groups` plus `--group <g>` / `--extra <e>` for each name, as separate argv elements.
`--all-groups` goes. Nothing is read from the repo to choose them (`--no-default-groups` also stops
a repo's `[tool.uv] default-groups` from choosing). Names must match the PEP 508 name pattern
already in deps.py; anything else is refused. A name the lock doesn't define makes `uv export`
fail, and that is a refusal naming the group or extra. Both keys apply to uv.lock only; set with a
requirements-file list they are refused ("dependency_extras applies to uv.lock only").
Default: both empty, so only the main dependencies are exported. That is a change from today's
"all groups"; no tenant has `dependencies` set outside P5, so nothing configured changes behaviour.
When check-repo reports "missing package X" on a uv.lock repo, the fix line says to name the group
or extra that holds X. The keys and the export argv go into the job record.

## 4. Test environment variables, set by the operator
A per-repo key: `test_env = { FAPI_JWT_SECRET_KEY = "p5-test-only" }`. Passed as `--env` to
test-suite runs only (never to fetch, unpack or scanners), after autosp's own variables.
- Never read from the repo (`.env`, `.secrets.toml`, pytest.ini `env =` are not consulted).
- Names: `[A-Za-z_][A-Za-z0-9_]*`, at most 32. Refused: `PATH`, `HOME`, any `PYTHON*`, `LD_*`,
  `AUTOSP_*`, so the operator can't break autosp's own settings (PYTHONPATH carries /deps).
  Values: strings, no NUL, at most 4 KiB each.
- The file is committed, so values are test-only placeholders, never real secrets; the comment in
  tenant_policies.toml says so. Names (not values) go into the job record and evidence pack.
- Correction to the example: E (fastapi-auth-multi-db) reads settings through Dynaconf with
  `envvar_prefix="FAPI"` (app/core/config.py), so its variable is `FAPI_JWT_SECRET_KEY`, not
  `JWT_SECRET_KEY` (its own tests/core/test_config.py says the same). Its default `database_type`
  is `mongodb`; whether the suite needs `FAPI_DATABASE_TYPE=sqlite` is checked on the clone.

## 5. check-repo messages
- **Import errors.** A suite that dies while importing (pytest "ImportError while loading
  conftest", "errors during collection"; unittest "Failed to import test module") is reported as
  `cause: import error while loading the tests: <last exception line>` with
  `fix: the suite fails before any test runs: if it needs an environment variable, set test_env
  for this repo; if a package is missing, see dependencies`. Checked after "missing package" and
  before "no tests found", which is kept for a suite that really collects nothing. Regression
  test: E's failure output (kept from 056) gives "import error", not "no tests found".
- **No-wheel refusals.** The fix line, empty today, becomes: `pin <pkg> to a version that publishes
  a wheel for Python <3.X> on Linux x86_64 (https://pypi.org/project/<pkg>/#files) and regenerate
  the lock with hashes; autosp does not build sdists (D-048)`. TestSetupError gains an optional
  `fix`, which check() copies into the report; the unhashed-pin refusal moves its existing
  FIX_HINT there too. No network call from check-repo.

## 6. sdist-only pins on the seed branches (D-048 unchanged)
Checked on PyPI (JSON API, free) for CPython 3.11, Linux x86_64 (3.14 for D):

| Repo | Package | Nearest version with a wheel | Proposal |
|---|---|---|---|
| A flaskr | none | n/a | keep; blocked only by section 2 |
| B microblog | flask-mail 0.9.1 | 0.10.0 | bump possible; moot, B is dropped |
| B microblog | langdetect 1.0.9 | none: no release has a py3 wheel | **drop B** (imported by the app) |
| C pygoat | PyYAML 5.1 | 6.0 (cp311 manylinux wheel) | bump |
| C pygoat | django-allauth 0.52.0 | 65.13.0 (Python >= 3.11) | **drop C** (see below) |
| D fastapi template | dkimpy 1.1.8 (via `emails`) | none: sdist only | **drop D** |
| E fastapi-auth-multi-db | none | n/a | keep; needs sections 3 and 4 |

- **C:** 0.52 to 65.13 is a major jump. From memory (UNVERIFIED, checked when built): allauth from
  0.56 requires `allauth.account.middleware.AccountMiddleware` in MIDDLEWARE, which pygoat's
  settings don't have, so the bump alone would likely stop the app at start-up, and adding the
  line is an edit beyond the lock. Separately, pygoat's tests are Django `tests.py`, and neither
  runner can set Django up without pytest-django, which isn't in its pins. If the bump alone runs
  the suite, C stays; otherwise it is dropped. Proposal: no Django replacement in P5. A Django repo
  needs a Django-aware runner decision first (recorded as a gap, section 9).
- **B replacement: miguelgrinberg/microblog-api** (e250d71, 2024-07-07; shallow clone in ../p5):
  same author and layout family as microblog, Flask 3 + SQLAlchemy 2 (alchemical), unittest suite
  in tests/ using in-memory SQLite (`ALCHEMICAL_DATABASE_URL = 'sqlite://'`), exact pins without
  hashes. All 35 pins have a CPython 3.11 Linux x86_64 wheel at the pinned version (checked). It is
  a JSON API with no templates, so the class is a **seeded SQLi** (a string-built query in an
  existing filter path), not XSS; the hashed lock is compiled from its own pins. The seed is
  written and committed before any run, per the founder's 056 rule.
- **D replacement: none proposed.** D's purpose was to measure uv.lock export on a real repo, which
  E now covers, and its Postgres tests wait for item 5. Founder to confirm.
- Result: P5 candidates are A (flaskr, SQLi), B' (microblog-api, SQLi), E (fastapi-auth-multi-db,
  SQLi seed already committed in app/db/sqlalchemy_repository.py). Three repos for a bar of two. If C's bump works it is a
  fourth.
- Bumps and new locks are commits on `autosp-p5-seed` (one per change, message names the package
  and both versions), as in 056.

## 7. OSV database refresh
`bash scripts/update-osv-db.sh` (osv-scanner downloads the public PyPI database; free, never sees
customer code). Then `autosp doctor` shows the new date, and the scans of the P5 repos are re-run
so the osv part is no longer an error. No code change, unless the scan still exits 7 after a fresh
database; then the cause is a finding for this task.

## 8. Finding IDs from path, line and rule
**Today.** `finding_id = "f-" + sha256(tool, rule_id, fp)[:20]` (ingest/sarif.py:150), where `fp`
prefers a SARIF fingerprint. Semgrep OSS writes the placeholder `matchBasedId/v1: "requires
login"` for every result, so every finding of one rule gets the same ID.

**Change (as approved by the founder, replacing the proposal).** `finding_id = "f-" +
sha256(tool \0 rule_id \0 path \0 X)[:20]`, where X is the tool's fingerprint if the result has
one (profile key selection unchanged), else the line, else the normalized snippet. No list of
placeholder strings. Semgrep's "requires login" no longer merges findings across files or rules;
CodeQL keeps its fingerprints, so its IDs still survive lines moving within a file. SCA IDs
(ingest/sca.py) are unchanged. Costs: without a fingerprint, a finding whose line moves gets a new
ID (the old one stays open until a person closes it). Residual: two results of one Semgrep rule in
the SAME file still share an ID, because the placeholder is the same and the line is not used when
a fingerprint exists; triage reports the second as a duplicate, and the upsert keeps one row.

**What stored data changes.**
- Collided rows today: `save_finding` upserts on `(tenant_id, finding_id)` and updates only
  status, suppression_reason, cost_to_close, data and updated_at. So a collided row holds the FIRST
  finding's `location`/`category` columns and the LAST finding's `data` JSON: internally
  inconsistent, and the other findings were lost. In-run, triage also marked them "duplicate of".
  These rows exist only where built-in scans ran with a database (dev tenant). The task lists
  them with one read-only query (`location <> data->>'location'`) and records the count; it does
  not change them.
- New findings get new IDs. Old rows keep theirs: they are referenced by the audit chain (hashed,
  never rewritten), jobs, evidence packs, `finding_assessments`, and regression-test file names in
  customer repos (retention.py:93). A re-scan of a repo scanned before the change stores its
  findings again under new IDs; the old rows stay as they are.
- **Migration: none.** No schema change (`finding_id` is text). No data rewrite, because rewriting
  IDs would break the audit chain and the evidence that cites them. No customer tenant has
  findings (D-038), so a one-off "old scheme" marker isn't worth building.
- Not affected: Gate 3 matches the original finding by path, line window and rule
  (verifier/rescan.py), not by ID.

Tests: two results of one rule with the placeholder fingerprint get two IDs; the same result
scanned twice gets the same ID; the fixtures in tests/fixtures/sarif get their new IDs.

## 9. Gaps doc additions (out of scope here)
Added to docs/product-gaps-and-roadmap.md L8 in this commit: template XSS (`|safe`, `Markup`,
autoescape off) is not scanned, which 056 hit on microblog; and SQLAlchemy `text(f"...")`
(including inside ORM filters) is not matched, which 056 hit on E. Also the Django runner gap
(section 6). For P5, RED gets each seeded bug through a hand-written SARIF file pointing at the
seeded line; the result records "scanner missed it".

## 10. Order of work
1. Sections 5 and 8 (small, offline, own tests). 2. Section 2 with its tests. 3. Sections 3 and 4.
4. `bash scripts/verify.sh`. 5. On the clones: bumps and microblog-api seed + hashed lock
(`uv pip compile --generate-hashes`, network, approved in 056), OSV refresh. 6. check-repo twice per
repo (cold, warm), config-only changes recorded; results appended here. 7. Stop for the founder.

## 11. Acceptance
- check-repo READY on at least 2 of A, B', E, or a written cause per repo that isn't.
- Every section's tests pass in verify.sh; the isolation tests in section 2 exist and pass.
- check-repo on E's 056 failure says "import error"; a no-wheel refusal prints a fix line.
- OSV database dated within a day of the run; scans show no osv error.
- No model run, paid or free, in this task.

## 12. Later, not in this task: free tier on P5 clones (recorded as D-049)
Once at least 2 repos are READY, the free-tier model may run on the P5 clones only, through
`AUTOSP_DEV_REPO_ALLOWLIST` listing exactly those clone paths (the existing guard,
agents/providers.py:211). Results are labelled "dev-model signal" and don't count toward the
056 pass bar, which still needs the paid model.

## Answers (founder, 2026-12-11)
1. Drop B, C and D; microblog-api is B'. No Django repo in P5 for now; the gaps doc must say
   Django repos can't be measured at all yet (done, L8).
2. SQLi for B': yes. P5 results must say all three repos are SQLi, so P5 says nothing about XSS on
   real code.
3. 256 MiB, fixed, no setting. Too large must say "workspace over 256 MiB" in check-repo and in a
   run (tested); report the copied size of A, B' and E.
4. Finding IDs: tool, rule, path, then the fingerprint if there is one, else the line (section 8).

## Build results (2026-12-11)
Changes from the brief while building:
- Retention's `tests/autosp` is not mounted read-only inside the copy: it runs on merged code with
  no BLUE patch, and a nested mount would leave a root-owned `tests/` the copy can't write into.
  Protected: `autosp_red/`, `autosp_verify/`.
- Bug found and fixed in the build: the protected-dir loop in `build_run_args` reused the variable
  `name`, renaming every test container `autosp_verify`; parallel runs collided (54 test failures
  under `-n 8`). Test added (`--name` stays the job's).
- Pre-existing Windows bug found and fixed: `_execute` read container output with `text=True`, so
  it decoded with cp1252 and lost the whole stdout on ordinary UTF-8 (0x9d). On P5 it hid 42 osv
  findings on B' and 30 on E behind "no findings". Now `encoding="utf-8", errors="replace"`; test
  added. 056's "no findings" lines on Windows may have been affected the same way.
- C (pygoat): dropped without trying the PyYAML/allauth bumps (answer 1).

check-repo, dev tenant settings in config/tenant_policies.toml (`p5/...` repos), cold wheel cache:

| Repo | Verdict | Plan | Workspace copy | Wheels | Baseline | Secs |
|---|---|---|---|---|---|---|
| A flaskr (`flask/examples/tutorial`) | READY | pytest, 3.11, requirements-autosp.txt | 42,252 B (41 KiB, 0.02%) | 12 | 24 passed, stable | 33 |
| B' microblog-api | READY | unittest, 3.11, requirements-autosp.txt | 157,027 B (153 KiB, 0.06%) | 35 | 44 passed, stable | 93 |
| E fastapi-auth-multi-db | READY | pytest, 3.13, uv.lock + extra `test`, test_env `FAPI_JWT_SECRET_KEY` | 1,134,429 B (1.1 MiB, 0.42%) | 47 | 40 passed, stable | 140 |

- B' seed: `api/users.py` `get_by_username` builds `SELECT id FROM users WHERE username = '...'`
  with `+` and runs it through `db.session.scalar(sa.text(...))`; commit 1937c74, hashed lock
  b82988e, both on `autosp-p5-seed` in ../p5/microblog-api, written before anything ran on it.
- Scans (OSV database 2026-12-11; no osv error on any repo): A, Semgrep finds the seed
  (`flaskr/auth.py:92`, now `f-533b139ca7f43f8a9b78`, was the collided `f-d842f0e9dabbf9ea7bd3`).
  B' and E, Semgrep misses the seed (neither goes through `execute()`; gaps doc L8), so RED gets
  those through a hand-written SARIF file when runs start; osv finds 42 (B') and 30 (E) dependency
  findings.
- Collided rows in the dev database: 0 (`location <> data->>'location'` over 15 findings). P5 scans
  were never stored there. Storing flaskr's 056 scan would have overwritten the testapp finding
  that already holds `f-d842f0e9dabbf9ea7bd3` (`app/db.py:15`).
- **P5 covers SQLi only.** A, B' and E are all seeded SQLi, so P5 says nothing about XSS (or any
  other class) on real code, and nothing about Django (gaps doc L8).
- Not done: a warm second check-repo run per repo (056 measured cold vs warm already). Done in the
  follow-up below.

## Follow-up (founder, 2026-12-11)
- **Retention's `tests/autosp` is writable inside the copy: accepted.** Retention runs the merged
  code with no BLUE patch, so nothing autosp didn't already accept can rewrite those tests.
  Recorded in the gaps doc (L18).
- **056's "no findings" results on Windows are not reliable.** The cp1252 bug above dropped the
  whole container stdout on any byte cp1252 can't decode, which a scanner reports as "no
  findings". Every negative scan result in 056's table (B, C's main app, D, E: "no" or "no
  findings") was recorded on Windows before the fix, so none of them can be trusted. B' and E were
  re-scanned after the fix (above); B, C and D were dropped and were not.
- **Same-file ID collision fixed (ingest/sarif.py).** Results with the same tool, rule, path and
  identity (fingerprint, else line, else snippet) are numbered 0, 1, 2… in SARIF order, and the
  number is added to the hash only when it is above 0. So every existing ID is unchanged (A's seed
  is still `f-533b139ca7f43f8a9b78`), a CodeQL result with its own fingerprint stays 0 and keeps
  its ID when lines move, and two Semgrep results of one rule in one file now get two IDs. Cost: a
  same-file pair's IDs follow SARIF order, so if the first one is fixed, the second takes its ID
  on the next scan. No list of placeholder strings. Tests in tests/test_ingest_sarif.py.
- **check-repo warm, same settings, cache `p5/cache057` (93 wheels, none added by the warm run):**

  | Repo | Cold s | Warm s | Warm verdict |
  |---|---|---|---|
  | A flaskr | 33 | 27 | READY, 24 passed, stable |
  | B' microblog-api | 93 | 88 | READY, 44 passed, stable |
  | E fastapi-auth-multi-db | 140 | 86 | READY, 40 passed, stable |

  Wall time for the whole check-repo. The cache saves little on A and B' (their time is mostly the
  baseline, which runs twice for "stable") and about a minute on E (47 wheels). Reports:
  `p5/out057/{A,B2,E}-warm.json`.
- **Hand-written SARIF for the seeds Semgrep misses:** `p5/out057/seed-B2.sarif`
  (`api/users.py:52`, `f-5ad3af1f33d2a0414379`) and `p5/out057/seed-E.sarif`
  (`app/db/sqlalchemy_repository.py:18`, `f-98724f78fae66d84c70d`). Tool name "autosp P5
  hand-written (scanner missed it)", rule tagged CWE-89; both parse as CWE-89, high. A's seed is
  still found by `--scan`.
- Next: Task 058 (run plan for the free-tier runs, D-049), proposed.
