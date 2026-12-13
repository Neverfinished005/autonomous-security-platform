# Task 060: Postgres for test runs, and SQL capture for psycopg and SQLAlchemy (item 5)

Status: PROPOSED 2026-12-13, waiting for the founder. No code yet. Window: Phase P, item 5 of the
ordered sequence (docs/ROADMAP.md: "Postgres sidecar and psycopg/SQLAlchemy capture"). P5 is on
hold until a paid key (Task 058), so this does not wait for P5. No model call, no paid service,
no new autosp dependency.

## 1. Why
- **Suites that need a database can't run.** check-repo says "the suite needs a service or the
  network (for example a database)" and stops (Task 055). Test runs have network `none`, so repo D
  (full-stack-fastapi-template, Postgres) and any app tested against a real Postgres are out.
- **Gate 2's SQLi rule only sees `sqlite3`** (D-042, `sqli-queryshape-v1`). On psycopg it captures
  nothing and falls back to RED-assertion variants (`red-assertions (no observable SQL)`), the
  weaker check. SQLAlchemy over SQLite is already captured (through `sqlite3.dbapi2.connect`);
  SQLAlchemy over psycopg is not.

## 2. Part A: a Postgres sidecar for test runs
1. **Operator setting, never from repo files:** `services = ["postgres"]` and
   `postgres_url_env = "DATABASE_URL"` on a repo entry in config/tenant_policies.toml (and the same
   two as `run` / `check-repo` flags). autosp sets that variable for the tests; nothing in the repo
   chooses the image, the network or the credentials.
2. **Per sandbox run, a fresh database:** for every test run that has the service (baseline, RED,
   the trace run, BLUE, Gates 1 to 3, regression), autosp creates an `--internal` network
   (`internal_network`, which exists today), starts `postgres:<pinned version>@sha256:...` on it with
   alias `db`, a random per-run password, data on a tmpfs, and the sandbox's limits (cap-drop ALL
   except what the image needs to drop to its user, no-new-privileges, memory, pids). It waits for
   `pg_isready` (timeout 30 s, then the run is an error, never a pass), runs the tests, and removes
   the container and the network, also on failure. Nothing is kept between runs, so one run's data
   can't change another's result.
3. **Sandbox policy change (amends the Task 057 rule "a test run's copy has no network"):** a test
   run may join an `autosp-int-*` network **only** when its plan has a service. That network is
   `--internal` (no route out, `_assert_internal` checks it) and holds only that run's Postgres. The
   fetch network (D-048) stays the only one with internet access.
4. **check-repo** runs the suite with the sidecar when the repo entry has the service, and names
   the setting in its fix line when it detects "needs a database".
5. **Image:** pinned by digest in config like the test images (D-047), pulled by
   `scripts/setup-test-images.sh`, `--pull never` at run time.

## 3. Part B: SQL capture for psycopg (3), psycopg2 and SQLAlchemy (amends D-042)
1. **Capture at the DB-API layer, as today for sqlite3:** wrap `psycopg.connect` (and
   `psycopg.Connection.connect`), and `psycopg2.connect`, so every cursor records
   `execute` / `executemany` statement text and parameters, and driver errors (`psycopg.Error`,
   `psycopg2.Error`) count like `sqlite3.Error`. psycopg2's cursor is a C type, so this goes through
   `cursor_factory`, not by patching the class. Only when the driver is importable; otherwise
   unchanged.
2. **SQLAlchemy needs nothing of its own:** it calls the DB-API driver, which is captured. This
   avoids recording each statement twice (once by SQLAlchemy events, once by the driver).
3. **The rule is unchanged:** same statement texts in the same order, no driver error, and the payload
   (raw or quote-doubled) in no statement's SQL text. Rule version `sqli-queryshape-v2`, recorded per
   verification; v1 records stay readable.
4. **Client-side interpolation is a known false-NOT_FIXED risk:** psycopg2's `execute_values` /
   `execute_batch` and psycopg 3's `ClientCursor` put the values into the SQL text before sending
   it, so a correct parameterized fix would look like "payload in SQL text". These are detected
   (`mogrify`-built text, `ClientCursor`) and that run falls back to `red-assertions` with the
   reason stated. It is never counted as a pass.

## 4. Tests (real Docker, the existing fixtures)
- Part A: a testapp `pg_app` whose suite needs `DATABASE_URL`: check-repo READY with the service and
  "needs a database" without it. The test container reaches `db:5432` but not the internet (an
  outbound connect fails). The Postgres container and network are gone after a passing run, a failing
  run and a timeout. Two runs never see each other's rows.
- Part B: `pg_sqli_app` (psycopg 3, f-string query) and `sqla_pg_sqli_app` (SQLAlchemy `text()` over
  psycopg2). For each, the known-bad-fix table from Task 033 is re-run: denylist, f-string,
  quote-doubling -> NOT_FIXED; early-return stub, removed function -> REGRESSION; correct
  parameterized query -> VERIFIED_FIXED. Plus `execute_values` with a correct fix -> `red-assertions`
  fallback, stated, not VERIFIED_FIXED by the v2 rule.
- Unchanged: every sqlite3 test still passes under v2.
- The testapps' psycopg / SQLAlchemy wheels come from hash-pinned requirements through the D-048
  fetch (it already uses the network in tests). No new autosp dependency.

## 5. Cost and risk
- Each test run with a service starts a Postgres container: about 2-5 s per run (UNVERIFIED until
  measured) plus memory for a second container. Runs without a service don't change.
- The policy change in 2.3 is the security-relevant part: one more container per run, on a network
  with no route out, holding only throwaway data.
- CI runs the Postgres tests (it already runs Postgres for autosp's own database).

## 6. Questions for the founder
1. **Postgres version:** one pinned major for every repo (proposed: 16, the version autosp's own
   test database already uses), or an operator setting per repo (`postgres = "15"`)?
2. **Test runs on an internal network when a service is set** (2.3): approve the amendment to the
   "no network" rule for this case?
3. **psycopg2 as well as psycopg 3** (proposed: both; psycopg2 is still the most common), or only
   psycopg 3?
4. **Client-side interpolation** (3.4): fall back to `red-assertions` with the reason stated
   (proposed), or NEEDS_HUMAN_REVIEW?
5. **Order:** Part A then Part B as two pushes (proposed), or one task?

## 7. Acceptance
- The tests in section 4 pass in verify.sh, and the sandbox policy tests cover the new network rule.
- D-042 amended (v2) and the sandbox amendment recorded as a decision with the founder's answers;
  PROGRESS.md updated.
- Not in scope: MySQL and other databases, Redis or other services, ORM-level query building beyond
  what reaches the driver, stored procedures.
