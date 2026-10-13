# Task 022: provider-agnostic model layer (Gemini for development, Anthropic before client work)

Status: DONE (2026-10-13); transports implemented 2026-10-14 (live smoke run pending).
Window: pre-live-run. Depends on: 005, 006, 007, 013, 018, envfile loading.

## Goal
Select the model provider from the environment and wrap any provider adapter with the controls the
platform needs (backoff, auth-error handling, usage recording, data restriction, dev-model labeling),
so RED and BLUE run on Gemini's free tier during development and on Claude before client work,
with no change to agent or pipeline code.

## Split of work (read first)
In this session a safety classifier stopped my response while I was writing a provider adapter,
and I was told not to produce that content again. So:
- **I build:** everything in "Files to touch" below, including the selection, the safety wrapper,
  the free-tier data guard, the dev-model labeling and the mocked tests. Adapters plug in through a
  small, documented `ProviderTransport` interface.
- **Your team writes (or I do in a later session):** the two thin transport classes,
  `GeminiTransport` and `AnthropicTransport`. Each one turns one `ModelRequest` into one HTTP call
  and returns text/tool-call + token counts. The interface, the expected behavior and the tests they
  must pass ship with this task, so either side can fill them in.

## Files to touch
- src/autosp/agents/providers.py (new): `ProviderTransport` protocol, `ProviderError` hierarchy
  (`RateLimited(retry_after)`, `AuthError`, `TransientError`), `ResilientModelClient` wrapper,
  `from_env()` factory reading MODEL_PROVIDER / MODEL_NAME and the matching key variable.
- src/autosp/agents/provider_guard.py (new): free-tier data restriction.
- src/autosp/cost.py, src/autosp/cost_report.py, scripts/benchmark.sh: dev-model labeling.
- config/model_prices.toml: Gemini free-tier entry priced 0 and flagged `dev_only = true`.
- README (Model provider interface section), .env.example, docs/decisions.md (D-036).
- tests/test_providers.py (new, mocked transports only).

## Acceptance criteria
- `MODEL_PROVIDER=gemini|anthropic` and `MODEL_NAME` select the transport; the key comes only from
  `GEMINI_API_KEY` / `ANTHROPIC_API_KEY`. Unknown provider, missing name or missing key -> a clear
  startup error naming the variable, never the value.
- Backoff: `RateLimited` / `TransientError` retried with exponential backoff and jitter, honoring
  `retry_after`, capped attempts and total wait; `AuthError` (401/403) is never retried and stops
  the run with a clear message.
- Every call records an `LlmUsage` event (provider, model, input/output/cached tokens), including
  calls that later fail on a stop reason; retries are not double-counted.
- Free-tier guard: when MODEL_PROVIDER=gemini, a run is refused unless the repository path resolves
  inside `testapps/` or an allowlist of our own test repos (`AUTOSP_DEV_REPO_ALLOWLIST`); checked in
  code before any model call, tested with a path outside the allowlist.
- Dev labeling: usage from a `dev_only` model marks the cost summary, the per-finding report, the
  cost report and benchmark output with "dev model, not for pricing"; cost-per-verified-fix is not
  computed from dev-model spend.
- CI uses mocked transports only; no network, no keys in CI.

## Proof
`bash scripts/verify.sh` exits 0; pushed via scripts/push.sh with CI green. Then, once a
`GeminiTransport` exists, one smoke run on testapps/sqli_app with the result (state reached, gates,
cost labeled "dev model, not for pricing") pasted in PROGRESS.md.

## Out of scope
The transport classes themselves (see split above), streaming, prompt caching, model-specific
prompt tuning.
