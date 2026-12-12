# Task 058: P5 free-tier runs (dev-model signal), run plan

Status: APPROVED 2026-12-12 (founder) with one change: one pilot run on A first, then stop and
report; the other 14 wait for the founder. Before approval: PROPOSED 2026-12-11. No model run has happened, apart from the single
tool-calling check below. Window: Phase P, P5. Depends on: Task 057 (A, B' and E READY), D-049.
Nothing here is paid: the Gemma 4 models are "Free of charge" on the Gemini API free tier and
"Not available" on the paid tier (aistudio.google.com/docs/pricing, read 2026-12-11; the Gemma 4
section came back as a summary of the page, so re-check it before the runs start).

## 1. Label
Every result is **"dev-model signal"**: it does not count toward the Task 056 pass bar, which
still needs the paid model (D-049). Usage stays unpriced (D-036); the cost ledger already tags it
"dev model, not for pricing" and skips the price-table refusal for it.

## 2. Model
`gemma-4-31b-it` (Gemini API). The API hosts two Gemma 4 models, 31B (dense) and 26B A4B (MoE);
31B is the stronger one, and the run plan does not need speed. Model names stay in `.env`
(`GEMINI_MODEL`), never in code.

Tool-calling check (2026-12-11, the one allowed call): autosp's own `GeminiTransport`, stage
`red`, tools `read_file` and `finish`, forced function calling (mode ANY). Result: a real function
call, `read_file {"path": "app/db.py"}`, 146 input / 20 output tokens, 37.7 s. Not checked: a
second turn that sends a function response back (the multi-turn path RED and BLUE use); the first
run is the test of that.

## 3. Runs
5 runs per repo, 15 in all, one at a time on this machine, without `--github-repo` (no PRs: the
pipeline stops at MERGE_REVIEW), without `--advise`.

| Repo | Clone (allowlisted path) | Finding source | Class |
|---|---|---|---|
| A flaskr | `p5/flask/examples/tutorial` | `--scan --cwes CWE-89` (Semgrep finds the seed, `flaskr/auth.py:92`, `f-533b139ca7f43f8a9b78`) | SQLi |
| B' microblog-api | `p5/microblog-api` | `--sarif p5/out057/seed-B2.sarif` (hand-written, `api/users.py:52`, `f-5ad3af1f33d2a0414379`) | SQLi |
| E fastapi-auth-multi-db | `p5/fastapi-auth-multi-db` | `--sarif p5/out057/seed-E.sarif` (hand-written, `app/db/sqlalchemy_repository.py:18`, `f-98724f78fae66d84c70d`) | SQLi |

The hand-written SARIF files name their tool "autosp P5 hand-written (scanner missed it)", so
ingest warns "unknown tool" and uses the generic profile; category CWE-89 comes from the rule tag.
Gate 3 will report "n/a" for B' and E, since autosp's rules don't detect those seeds on the original.
All three are SQLi: the results say nothing about XSS or any other class, or about Django.

## 4. API calls per run
From the code's step caps: RED at most 8 model calls (red.py `max_steps=8`), BLUE at most 10
(blue.py `max_steps=10`), the advisor not run (no `--advise`). One call per step.
- Ceiling: 18 calls per run, 270 for all 15 runs.
- Expected (UNVERIFIED, estimate): RED about 3-6 (read the file, write the test, run it,
  finish), BLUE about 3-6, so about 6-12 per run and 90-180 in all. Provider retries come on top
  and are audited (`provider.retry`).
- Time: the check call took 37.7 s for 166 tokens. If real calls take 30-60 s, model time is about
  5-15 min per run, plus sandbox time (baselines took 27-88 s warm in 057). That's about 15-25 min
  per run and 4-6 h for all 15, inside the 3600 s wall-clock budget per run. UNVERIFIED until run 1.

## 5. Rate limits
Google publishes no Gemma 4 RPM/TPM/RPD figures; the rate-limits page says limits "can be viewed
in Google AI Studio" and "are not guaranteed". So the plan does not depend on a number:
- **Per call (built in, Task 048):** the dev provider's client retries 429 and 5xx up to 8 attempts,
  exponential backoff with jitter capped at 60 s per wait, honours Retry-After, and gives up after
  120 s of total waiting. A retry is audited with the real status. If it gives up, the run ends with
  ProviderUnavailable; it is recorded as that, never retried by hand and never counted as a fail.
- **Between runs:** strictly one run at a time; a 60 s pause after each run, so the per-minute
  window has cleared before the next run starts.
- **Per day:** before run 1, the founder reads the RPD for gemma-4-31b-it in AI Studio. If the
  ceiling (18 calls per run) times the remaining runs would pass it, the batch is split across days.
  RPD resets at midnight Pacific (13:30 IST). If a run hits a daily 429 anyway, the batch stops,
  the run is recorded as cut off by the rate limit, and it is re-run whole the next day (not
  resumed).

## 6. Setup at run time
**`.env` before the change (saved 2026-12-12, restored when P5 runs finish or stop):**
`GEMINI_MODEL=gemini-3.5-flash-lite`,
`AUTOSP_DEV_REPO_ALLOWLIST=C:\Users\jaymi\NexArise\autosp-test`. The founder confirmed the Gemini
project has no billing attached. AI Studio's RPM/RPD for gemma-4-31b-it: not given yet (the
founder's message left them blank); not needed for the pilot (at most 18 calls).

**Per-repo settings without GitHub (found 2026-12-12).** `run` reads the tenant's per-repo table
(`repo."p5/..."` in tenant_policies.toml) only with `--github-repo`, which also turns on the GitHub
client and the remote checkout check. A and B' need only runner and dependencies, which `run`
takes as flags (`--test-runner`, `--dependencies`), so their plan matches check-repo's. E also needs
`dependency_extras` and `test_env`, which have no flags: E cannot run as configured until that is
solved (before E's runs, not before the pilot).
**Solved (2026-12-12, founder's choice):** `--repo-policy <name>` on `run`, `resume` and
`check-repo` loads that tenant_policies.toml entry without the GitHub client (default: the
`--github-repo` name, as before). Test: tests/test_testplan.py, the GitHub client is never built.
The runs use `--repo-policy p5/flaskr`, `p5/microblog-api`, `p5/fastapi-auth-multi-db` instead of
the test flags, so every repo's settings come from the committed file. Checked on E with
check-repo `--repo-policy p5/fastapi-auth-multi-db` and no `--github-repo`: READY, 83 s, plan
"dependencies auto (extra test), test_env FAPI_JWT_SECRET_KEY" (`p5/out058/E-repo-policy.json`).

**Founder's answers after the pilot (2026-12-12):**
- *Rate limits:* go without AI Studio's numbers. The plan already stops at a daily 429 and re-runs
  that run whole the next day; the limit is recorded here when it is hit.
- *Seed:* kept. Input in the username still changes the SQL even though `' OR '1'='1` doesn't
  get past the password check; a correct RED test shows it another way (a UNION, say). That is
  RED's job, not a seed problem.
- *E2 import rule:* written up as D-050 (OPEN) and Task 059; the 14 runs wait for that decision.
- *Slack:* off for the dev tenant during P5 runs, back on afterwards. Procedure: before run 1,
  `notifications = "off"` in `[tenant."19914b7f-..."]` of config/tenant_policies.toml (committed
  through push.sh, recorded here with the commit); after the last run or a stop, back to
  `notifications = "slack"` (same, recorded). Not switched yet: no run is going (the pilot ran
  with Slack on).


- `.env`: `GEMINI_MODEL=gemma-4-31b-it`; `AUTOSP_DEV_REPO_ALLOWLIST` set to exactly the three clone
  paths in section 3, separated by `;`, replacing today's `autosp-test` entry (D-049: "exactly
  those clones and nothing else").
- Clones stay on `autosp-p5-seed`, clean (checked before each run); wheel cache `p5/cache057`.

## 7. Results
Per run: final state, RED tier, Gate 1/2/3 outcomes, model calls, provider retries, wall time.
Appended here, each table headed "dev-model signal (gemma-4-31b-it), not toward the pass bar".

### Pilot, A flaskr (2026-12-12): dev-model signal (gemma-4-31b-it), not toward the pass bar
Command: `autosp run --scan --cwes CWE-89 --repo p5/flask/examples/tutorial --tenant <dev>
--project p5 --assessment p5-058-a-pilot --test-runner pytest --dependencies
requirements-autosp.txt` (no `--github-repo`, no `--advise`), wheel cache `p5/cache057`. Log and
artifacts: `p5/out058/`.

| Final state | RED tier | Gates | API requests | Retries | Wall time |
|---|---|---|---|---|---|
| CLOSED_INCONCLUSIVE | E0 | not reached (BLUE not run) | 9 (8 RED steps + 1 retry) | 1 (HTTP 503, 0.6 s wait) | 223 s (scan, baseline, RED) |

- **Tool-result turn works.** Eight sequential RED turns: four `read_file` results came back and
  were used (the test calls `init_db`/`get_db`, which it had just read), one `read_file` was
  refused by code (`schema.sql`, wrong relative path; it's `flaskr/schema.sql`), then
  `write_test`, `run_tests` (ran=1 failures=1), `read_file`, then the step limit (8) without
  `finish`.
- **Why E0, not E2 or E1.** (1) The test reaches the bug through the route (`create_app`, POST
  `/auth/login`) and never imports `flaskr.auth`; RED's prompt requires importing the vulnerable
  module, and the E2 check enforces it (red.py `_imports_module`). (2) The test is wrong anyway:
  the seed keeps `check_password_hash`, so `' OR '1'='1` returns admin's row and the login still
  fails on the password; the test would fail on fixed code too. (3) No `finish`, so no hypothesis
  and not even E1. The tiering worked as designed: no autosp bug found.
- **Worth deciding before the batch (founder):** real Flask/FastAPI bugs are naturally tested
  through the app's routes, which never import the view module; the E2 import rule will refuse
  such tests even when they are correct. Not changed here: it is a verifier-policy decision.
- `.env` was restored to the saved values after the pilot (the batch is paused).

### Batch, first part (2026-12-12, 21:17-22:05 IST): dev-model signal (gemma-4-31b-it), not toward the pass bar
Under the Task 059 E2 rule (D-050; the pilot ran under the old rule and doesn't count). Setup:
dev tenant `notifications = "off"` (866ed7b, CI GREEN); `.env` set to gemma-4-31b-it and exactly
the three clone paths. Order a1 b1 e1 a2 b2, one at a time, 60 s pauses, `--repo-policy`, no
`--github-repo`, no `--advise`. Logs and reports: `p5/out058/batch/`.

| Run | Final state | Reached E2 | E2 and Gate 1 passed | Model calls (RED/BLUE) | Retries | Wall time |
|---|---|---|---|---|---|---|
| a1 | CLOSED_INCONCLUSIVE | no (E0) | no | 8 (8/0) | 26 (21x 503, 5x 429, all recovered) | 589 s |
| b1 | INTERRUPTED (ProviderUnavailable, in RED) | no | no | 1 (1/0) | 13 (503) | 304 s |
| e1 | INTERRUPTED (ProviderUnavailable, in RED) | no | no | 6 (6/0) | 22 (503) | 425 s |
| a2 | INTERRUPTED (ProviderUnavailable, in BLUE) | **yes** | not reached | 9 (8/1) | 28 (503) | 751 s |
| b2 | INTERRUPTED (ProviderUnavailable, in RED) | no | no | 3 (3/0) | 15 (503) | 381 s |

- **Stopped by the founder after b2** (2026-12-12 22:05 IST), not by the daily limit: no give-up
  came from a 429. Google's free Gemma endpoint answered most calls with HTTP 503 (overloaded);
  4 of 5 runs gave up after 120 s of waiting (058 section 5: recorded as ProviderUnavailable, not
  retried by hand, not a fail). The remaining 10 runs (e2, a3 b3 e3, a4 b4 e4, a5 b5 e5) wait for
  the founder; A's 5 fresh runs so far are a1 and a2.
- An earlier a1 attempt (21:17) crashed before any model call: Docker Desktop was not running (no
  DB, no scanner). Restarted Docker, re-ran a1 whole (`a1-docker-down.log` kept).
- **a1:** RED read 5 files (`schema.sql` path refused again), wrote a test that PASSED on the
  vulnerable code, hit the step limit. E0, the trace was not run (it runs only after a failing run).
- **a2:** RED's test failed and the trace saw the finding's statement run (`executed target: yes`):
  E2 under D-050, with no `finish` (step limit), so the route-based test D-050 was built for got
  through. BLUE's first call then gave up on 503s, so Gate 1 never ran: whether this test fails
  for the right reason is unknown.
- After the stop: `.env` restored to the saved values; notifications back to "slack" (commit below).
