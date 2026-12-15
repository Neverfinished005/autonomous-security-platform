# Task 058: P5 free-tier runs (dev-model signal), run plan

Status: **ON HOLD 2026-12-13 (founder) until a paid model key.** Free-tier conclusion: RED on
Gemma ends at E0 (step limit, no `finish`), and 503 overload makes runs slow; free runs can't give
a P5 signal. 5 valid runs of 15 (a1, a2n, b1n, b2n, e1n), results in section 7. Before: APPROVED
2026-12-12 (founder) with one change: one pilot run on A first, then stop and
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

### Founder's rules after the first part (2026-12-13)
- Runs that end on a provider error don't count: b1, e1, a2 and b2 are re-run in full under new
  assessment IDs (`b1n`, `e1n`, `a2n`, `b2n`). The valid count was 1 of 15 (a1).
- **Kept as a note, not a result:** a2 (2026-12-12) was the first time the D-050 rule accepted a
  route-level test: RED's test went through flaskr's route, failed, and the trace saw the finding's
  statement run (`executed target: yes`, E2). BLUE then gave up on 503s, so Gate 1 never ran.
- Provider errors made survivable for free: new operator setting `AUTOSP_DEV_RETRY_BUDGET_S`
  (free dev provider only, default 120 s, attempts scale with it; the paid path is unchanged;
  tests in tests/test_providers.py; 3bd0866). Set to 600 for these runs only, in the run script's
  environment, not in `.env`.
- Runs at US off-peak only: started 19:53 IST (06:23 US Pacific), no new run after 22:00 IST.
- A 3-run trial, one per repo: if 2 or more still end on provider errors, stop and propose
  gemini-3.5-flash-lite for all 15. Otherwise continue to 15 valid runs.

### Trial and batch, second part (2026-12-13, 19:53-20:31 IST): dev-model signal (gemma-4-31b-it), not toward the pass bar
Setup as before: dev tenant notifications off (08efb72, CI GREEN), `.env` with gemma-4-31b-it and
exactly the three clone paths, `AUTOSP_DEV_RETRY_BUDGET_S=600`. Logs and reports:
`p5/out058/batch2/`. Trial (b1n, e1n, a2n): 0 of 3 ended on a provider error, so the batch went
on; the founder stopped it after b2n (20:31 IST). Provider-error rate = retried errors (+1 for a
give-up) / (successful model calls + those errors).

| Run | E-tier reached | E2 and Gate 1 passed | Final status | Model calls (RED/BLUE) | Provider errors | Error rate | Wall time |
|---|---|---|---|---|---|---|---|
| a1 (12-12) | E0 | no | CLOSED_INCONCLUSIVE | 8 (8/0) | 26 (21x 503, 5x 429) | 76% | 589 s |
| b1n | E0 | no | CLOSED_INCONCLUSIVE | 8 (8/0) | 20 (503) | 71% | 679 s |
| e1n | E0 | no | CLOSED_INCONCLUSIVE | 8 (8/0) | 16 (503) | 67% | 457 s |
| a2n | E0 | no | CLOSED_INCONCLUSIVE | 8 (8/0) | 5 (503) | 38% | 299 s |
| b2n | E0 | no | CLOSED_INCONCLUSIVE | 8 (8/0) | 22 (503) | 73% | 638 s |

Not counted (ended on a provider error, 12-12, 120 s budget): b1 93% (1 call, 13 errors + give-up),
e1 79%, a2 76% (E2, see the note above), b2 84%.

Per repo (valid runs): A 2 (a1, a2n), 0 E2; B' 2 (b1n, b2n), 0 E2; E 1 (e1n), 0 E2. Remaining 10
(a3-a5, b3-b5, e2-e5) not run: P5 on hold.

- **Why every valid run is E0:** RED used all 8 steps without calling `finish` in every run. b1n and
  b2n read 8 files and never wrote a test. e1n's test errored, then passed (3 tests, 0 failures).
  a2n's two tests errored. a1's test passed on the vulnerable code. Nothing failed, so the trace never
  ran (`executed target: not checked`). In a1 and a2n RED again asked for `schema.sql` by the wrong
  path.
- **503 overload:** with the 600 s budget no run gave up, but 38-76% of calls needed a retry, and
  runs took 5-11 min for 8 model calls.
- **No autosp bug found.** Docker Desktop was found stopped on 12-12 before a1; restarted, a1 re-run.
- After the stop: dev tenant `notifications = "slack"` and `.env` restored to the saved values
  (commit below).

## 8. What the paid-model gate would cost (estimate; nothing spent)
For the founder's later decision. UNVERIFIED estimate: Gemma token counts, not Claude's (Claude's
tokenizer can count about 1x-1.35x as many for the same text), and BLUE has never been measured past
one call.

**Measured (Gemma, 6 full RED runs of 8 calls: pilot, a1, a2n, b1n, b2n, e1n):** input including
cached tokens 17k-46k per RED run (mean about 28k; largest single call 9.8k), output 0.2k-1.6k per
run. BLUE: one call (0.4k in), so BLUE is assumed below.

**Prices** (claude.com list, per million tokens; the same as config/model_prices.toml, as_of
2026-10-12; re-check before spending): Claude Opus 5.5 `claude-opus-5-5` $4 in / $20 out; Claude
Sonnet 5.5 `claude-sonnet-5-5` $2 / $10. Thinking tokens are billed as output (Opus 5.5 always
thinks; Sonnet 5.5 thinks adaptively). Cache reads ($0.20 / $0.10) are ignored: priced as full input,
the conservative side.

**Assumptions per run:**
- RED: 8 calls, 28k in (46k high), output 1k plus about 1.5k thinking per call: about 13k out.
- BLUE: per attempt 10 calls, about 60k in and 15k out (unmeasured).
- Expected: RED plus one BLUE attempt. High: RED high plus all 3 BLUE attempts (100k in each).

| Per run | Input | Output | Opus 5.5 | Sonnet 5.5 |
|---|---|---|---|---|
| Expected | ~90k | ~28k | ~$0.92 | ~$0.46 |
| High | ~350k | ~58k | ~$2.56 | ~$1.28 |
| **15 runs, expected** | | | **~$14** | **~$7** |
| **15 runs, high** | | | **~$38** | **~$19** |

**Worst case under the $5 per run cap** (056: `--max-cost-usd 5`, $100 for all of P5):
- The cap is checked before each BLUE attempt (pipeline.py `_fix`, `_over_budget`), not before each
  model call. A run just under $5 can still start one more BLUE attempt: up to 10 calls, each with
  at most 8,192 output tokens (`MAX_OUTPUT_TOKENS`) and input growing with the history (assumed up to
  ~650k across the attempt).
- One attempt's overshoot is then about $4.24 on Opus 5.5 or $2.12 on Sonnet 5.5: about $9.2 per run
  (Opus) or $7.1 (Sonnet) worst case, not $5.
- 15 runs: $75 if the cap held exactly; up to ~$139 (Opus) or ~$107 (Sonnet) with the overshoot.
  Both are above the $100 P5 total. That total is an operator check before each run, not enforced in
  code, so the operator must stop at the run that would cross it.

**Fixed 2026-12-15:** the cap is now checked before every model call (RED, BLUE, group BLUE and
ADVISOR). Each call is priced at its worst case first (input at 2 characters per token, plus the full
8,192 output tokens at that model's price); if it could take the run past the cap, it is not made.
RED stopped this way closes INCONCLUSIVE, BLUE ESCALATED. Worst case is now $5 per run, $75 for 15.
A paid model missing from the price table is refused before its first call.

**Which model:** the paid pass bar (056) names no model. Opus 5.5 is the current default Claude
model; Sonnet 5.5 is half the price per token. The model goes in `ANTHROPIC_MODEL` in `.env`, never
in code. D-003: no per-stage tiering until false-closure tracking exists. Founder's decision.
