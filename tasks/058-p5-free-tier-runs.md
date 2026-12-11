# Task 058: P5 free-tier runs (dev-model signal), run plan

Status: PROPOSED 2026-12-11, not approved. No model run has happened, apart from the single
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

## 6. Setup at run time (not done yet)
- `.env`: `GEMINI_MODEL=gemma-4-31b-it`; `AUTOSP_DEV_REPO_ALLOWLIST` set to exactly the three clone
  paths in section 3, separated by `;`, replacing today's `autosp-test` entry (D-049: "exactly
  those clones and nothing else").
- Clones stay on `autosp-p5-seed`, clean (checked before each run); wheel cache `p5/cache057`.

## 7. Results
Per run: final state, RED tier, Gate 1/2/3 outcomes, model calls, provider retries, wall time.
Appended here, each table headed "dev-model signal (gemma-4-31b-it), not toward the pass bar".
