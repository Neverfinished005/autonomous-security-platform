# Task 056: real-repo measurement (Phase P5, gate)

Status: APPROVED 2026-12-11 (answers at the end). Nothing in it has been run; it starts on a
normal network. Window: Phase P, P5 (gaps
doc section 7 steps 23-24; L4). Depends on: 053, 054, 055, the paid model key (founder confirms),
and a normal network (the hotspot blocks containers, and github.com was unreachable from the host
when this was written, so no candidate could be cloned: every repo fact below is UNVERIFIED, from
memory, with the check to make first). No migration. One small code change (section 6).

## 1. Goal
Find out whether autosp works on real application code, not only on testapps/: does RED reproduce,
do fixes reach VERIFIED_FIXED, and what does it cost. The answer gates items 5-8: if RED does not
work on real code, step 24 (fix what this shows) comes first.

## 2. Candidate repos (pick 3-5 after the checks in section 3)
All are run from our own forks, never upstream; a seeded bug lives only on a fork branch
(`autosp-p5-seed`, one commit per bug, diff recorded in the results), marked "deliberately
vulnerable, do not deploy" in the fork README. Hashed locks: real repos rarely have them, so where a
repo has exact pins without hashes, our fork adds `requirements-autosp.txt`, generated with
`uv pip compile --generate-hashes` from the repo's own pins, the fix our refusal message asks of a
partner. Generating them needs a normal network and the founder's go-ahead (auto mode refused a
`uv pip compile` on 2026-12-10).

| # | Repo | Framework | Tests | Lock | Bug class | Why this one |
|---|---|---|---|---|---|---|
| A | pallets/flask `examples/tutorial` (flaskr) | Flask, app factory, `sqlite3` directly | pytest with conftest fixtures (`app`, `client`) | add hashed (Flask, Werkzeug, Jinja2, ...) | SQLi, seeded (string-built query in a blog view) | Real, maintained code; pytest fixtures and an app factory are exactly what L4 says RED struggles with; plain `sqlite3`, so Gate 2's strongest rule (query shape) applies |
| B | miguelgrinberg/microblog | Flask, SQLAlchemy, Jinja templates | unittest (`tests.py` at the root, in-memory SQLite) | exact pins, no hashes: add hashed | XSS, seeded (`\|safe` on a post body in a template) | The most-copied Flask app layout (blueprints, ORM, login); offline unittest suite; template XSS is a realistic mistake |
| C | adeyosemanputra/pygoat | Django, SQLite | unknown; may have few or none | pins without hashes: add hashed | SQLi and XSS, known (OWASP lab views) | Known, not seeded, bugs in Django code; also tests whether a Django suite runs at all under pytest (pytest-django from the lock) |
| D | fastapi/full-stack-fastapi-template `backend/` | FastAPI, SQLModel, Postgres | pytest, needs Postgres | uv.lock, native | none runnable now | The one candidate with a native uv.lock: measures uv export and cold/warm fetch on a real lock. Expected check-repo result: "needs a service"; full runs wait for item 5 (Postgres sidecar) |
| E | alternate, to find | FastAPI with SQLite tests and a uv.lock | pytest | uv.lock | SQLi or IDOR, seeded | Without it FastAPI gets no full run. Search when GitHub is reachable: `filename:uv.lock fastapi sqlite pytest`, small, maintained, tests offline |

First checks per repo, on a host clone, before anything runs: the suite's location and runner;
whether tests need a service, the network or secrets; whether every pin has a wheel for Linux
(microblog's pins may include sdist-only packages, langdetect for one: that would be a refusal,
recorded as a finding, and the repo replaced or the package removed in our fork with a note);
Python version; for B and C, whether Gate 2 can see SQL (see Risks).

## 3. Order of work
1. Forks, seed commits, hashed locks (network; no autosp).
2. `autosp check-repo` on each fork, twice, with an empty `AUTOSP_WHEEL_CACHE` for the first run
   (cold fetch) and the same cache for the second (warm). `--json` output kept.
3. Fix configuration only (tenant_policies.toml: runner, args, Python, dependencies) and re-check.
   A repo is never edited to make it pass beyond the seed and the lock, and every config change is
   recorded.
4. Findings: `autosp scan` (built-in Semgrep) on each ready fork. Did it find the seeded or known
   bug? If not, a hand-written SARIF pointing at the line, and "scanner missed it" recorded.
5. Full runs only on repos check-repo calls READY: 5 runs per (repo, class), paid model, without
   `--github-repo` (no PRs; the pipeline stops at MERGE_REVIEW), one at a time on this machine.
6. Results written up with every failure (docs/reliability/2026-12-xx-real-repos.md), then STOP for
   the founder before step 24 or item 5.

## 4. What is measured, per repo and per run
- check-repo: verdict, cause, plan; fetch and unpack seconds, cold and warm; wheel count.
- Scanner: found the bug or not.
- RED: evidence tier reached (E2 or not); if not, why (from the RED notes: app context, import,
  fixture, step budget, crash); steps used. Every E2 test is read by a person: does it fail because
  of the bug, not because of setup?
- Outcome: VERIFIED_FIXED or not; the final state (MERGE_REVIEW, ESCALATED, CLOSED_INCONCLUSIVE).
- Gates: for each of Gate 1, 2, 3 pass / fail / inconclusive and the reason; for Gate 2, which rule
  ran (query-shape, xss-structure, or the red-assertions fallback).
- Cost: model USD (cost ledger, `autosp costs`) and sandbox time; wall time per run (`autosp speed`).

## 5. Budget
- Per run: `--max-cost-usd 5` (default 25 is too loose for 20+ runs). Reaching it escalates that
  job ("cost budget exceeded", existing behavior); it counts as a failed run, with that reason.
- Whole P5: cap $100 (founder to confirm the number). Before starting each run, the operator adds
  up spend so far (`autosp costs`); if spend + the per-run cap would pass the total, P5 stops.
  Runs not started are reported as "not run (budget)", never dropped silently.
- Checks before the first paid run: the paid model is in config/model_prices.toml (otherwise every
  run escalates with "cost budget cannot be enforced"); `doctor` all PASS. After the first 2 runs,
  re-estimate the total and tell the founder if it is projected to pass the cap.
- The free tier stays on testapps and autosp-test only; P5 never runs on it.

## 6. Code change in this task (small)
`dependencies.prepared` records seconds for the probe, fetch and unpack, and whether the fetch came
from the cache (`cache: hit | miss`), so cold and warm times come from the audit record and the
check-repo JSON rather than a stopwatch. Tests: the fields are present and non-negative.

## 7. Pass bar (proposal; the founder sets it)
- **"RED works on real code"**: on at least 2 of the ready repos, RED reaches E2 in at least 3 of 5
  runs per class, and every E2 test a person reads fails because of the bug.
- Also reported, not part of the bar: VERIFIED_FIXED rate where RED reached E2 (target: at least 2
  of 5).
- **Hard stop, any repo**: one VERIFIED_FIXED that a person judges wrong (the fix doesn't fix it,
  or breaks behavior). That is a trust failure, investigated before anything else.
- **If the bar fails**: step 24 before items 5-8. Group the RED failures by cause, write a brief per
  cause (for example RED building an app or test client, fixture use, the step budget), fix, and
  re-run the same run set at the same budget. The results are published with the failures either
  way.

## 8. Risks
- Gate 2 for SQLAlchemy on SQLite: the SQLi oracle patches `sqlite3.connect`; SQLAlchemy's SQLite
  dialect may connect through `sqlite3.dbapi2` and not be seen, which would mean the
  `red-assertions` fallback for B, C and E. UNVERIFIED; check on the clone (it also affects the
  pass bar's meaning for those repos) before choosing SQLi for them.
- Django suites: autosp runs unittest or pytest, not `manage.py test`. C needs pytest-django and
  `DJANGO_SETTINGS_MODULE` from the repo's config; check-repo will say if that fails.
- RED still writes unittest TestCase classes (053), so in pytest repos it can't use their fixtures.
  This is a real test of that choice.
- Seeded bugs are ours: a seed that's too easy flatters RED. Each seed is written as a plausible
  mistake in an existing code path, not a new toy function.

## 9. Not in this task
Running anything before approval; PRs; Postgres repos beyond check-repo (item 5); poetry.lock
(item 6); any change to RED or the gates (that is step 24).

## Answers (founder, 2026-12-11)
1. Caps: $100 total, $5 per run. Approved.
2. Pass bar (section 7): approved, with two additions:
   - Seeded bugs must look like the repo's own code, and are written and committed before anyone
     looks at what RED does with them, so RED is not graded on bugs written to suit it.
   - If cloning shows any repo fact in this brief was wrong, the brief is updated and the changes
     shown to the founder before any full run.
3. Forks: private.
4. No PRs during P5 (no `--github-repo`).
5. Hashed locks: go ahead with `uv pip compile --generate-hashes` once on a normal network.
6. Before P5: close the SQLi Gate 2 hook gap (`sqlite3.dbapi2.connect`, used by Django's and
   SQLAlchemy's SQLite backends), offline. See the Result of that fix in PROGRESS.

## Repo facts checked on clones (2026-12-11), changes to sections 2 and 8
Clones at upstream HEAD: flask 49943b5a (2026-10-30), microblog a975ef6 (2025-04-06), pygoat
2aa4cc1 (2026-11-01), full-stack-fastapi-template a79cf1c (2026-12-05).
- A flaskr: no pins at all (pyproject lists `flask`; tests extra `pytest`). Lock is compiled from
  those two names, not "from the repo's pins". Otherwise as stated.
- B microblog: confirmed exact pins, no hashes, unittest `tests.py`, in-memory SQLite. No Python
  version (Dockerfile `python:slim`), so 3.11 (default). Two pins have no usable wheel:
  `flask-mail==0.9.1` (sdist only) and `langdetect==1.0.9` (only a py2 wheel). Both are imported by
  the app, so removing them in our copy would break it; the brief's "remove the package" option
  does not work here.
- C pygoat: Python 3.11 (Dockerfile). Pins are incomplete (31 in requirements.txt, 45 after
  resolving). Two have no usable wheel: `django-allauth==0.52.0`, `PyYAML==5.1`. Tests are Django
  `tests.py` in three apps (challenge, introduction, scoring); no pytest-django in the pins.
- D full-stack-fastapi-template: `uv.lock` is at the repo ROOT (uv workspace), not in `backend/`.
  `requires-python >=3.14` (`.python-version` 3.14). Pulls `dkimpy==1.1.8` (sdist only) through
  `emails`, so it is refused before the Postgres question comes up.
- E (found): nim444/fastapi-auth-multi-db e31f5d0 (2025-05-06): FastAPI, SQLAlchemy with SQLite
  and MongoDB repositories, pytest, `uv.lock`, Python 3.13. Small and not recently maintained.
  Test dependencies (pymongo, motor, aiosqlite) are in `[project.optional-dependencies] test`,
  which autosp's `uv export --all-groups` does not include; default `database_type` is mongodb;
  the app reads `JWT_SECRET_KEY` from a gitignored `.secrets.toml` at import.
- Section 8 risk "SQLAlchemy may connect through sqlite3.dbapi2": confirmed for Django and
  SQLAlchemy and fixed before P5 (313e52f).

## Setup results (2026-12-11), before any model run
Private copies: not made. Auto mode denies every `git push`, so mirror pushes to new private
repos are blocked here; the work below is on local clones in ../p5. Seeds and locks are commits on
a local `autosp-p5-seed` branch per repo.

| Repo | check-repo | Cause | Cold s | Warm s | Scan found the bug |
|---|---|---|---|---|---|
| A flaskr | NOT READY (1) | app factory runs `os.makedirs(instance_path)`; /workspace is read-only: 24 errors | 54 | 49 | yes, auth.py:92 |
| B microblog | REFUSED (3) | no wheel: flask-mail 0.9.1 (also langdetect 1.0.9) | 73 | 19 | no (template `\|safe`; built-in XSS rule covers Python-built HTML only) |
| C pygoat | REFUSED (3) | no wheel: django-allauth 0.52.0 (also PyYAML 5.1) | 26 | 20 | partly: 1 SQLi in dockerized_labs/sql_injection_lab/app.py:57; nothing in the main Django app |
| D fastapi template | REFUSED (3) | no wheel: dkimpy 1.1.8 (Python 3.14) | 22 | 21 | n/a (no bug), no findings |
| E fastapi-auth-multi-db | NOT READY (1) | with uv.lock: missing pymongo (extras not exported); with the test extra: `JWT_SECRET_KEY` missing at import | 122 | 94 | no (`text(f"...")` in an ORM filter; the rule matches execute() only) |

Seconds are wall time for the whole check-repo (fetch, unpack, suites); section 6's timing fields
are not built yet. Cold minus warm approximates fetch time.

Findings for step 24 (not fixed; founder decides):
1. The sandbox mounts /workspace read-only, so apps that write next to their code at start-up
   (Flask's instance folder) cannot run their own suite.
2. No ready repo, so the pass bar (2 ready repos) cannot be met as briefed. Not changed.
3. check-repo misdiagnoses a conftest import error as "no tests found; set test_args" (E), and a
   no-wheel refusal prints an empty `fix`.
4. uv.lock export ignores optional-dependency extras, where test dependencies often live.
5. Built-in scan finding ids collide: Semgrep OSS emits the placeholder fingerprint
   `matchBasedId/v1: "requires login"`, which `_fingerprint` prefers, so every finding of one rule
   gets the same id (A's and C's findings are both f-d842f0e9dabbf9ea7bd3).
6. The offline OSV database is 43 days old; every scan reported osv-scanner as an error (exit 7).

## Repo set after Task 057 (2026-12-11)
B (microblog), C (pygoat) and D (fastapi template) are dropped (founder, 057 answers): no wheel for
langdetect, a major allauth jump plus no Django runner, and no wheel for dkimpy. B' is
miguelgrinberg/microblog-api with a seeded SQLi. A, B' and E are READY in check-repo (tasks/057,
"Build results"). **All three are SQLi: P5 says nothing about XSS on real code, and nothing about
Django.** Results from these runs must say so.
