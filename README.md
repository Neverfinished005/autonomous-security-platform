# Autonomous Security Platform (autosp)

A verified-remediation layer on top of the security scanners a team already runs: reproduce a finding,
patch it in an isolated workspace, verify independently, and require human approval before merge.

Agents and contributors: start at [AGENTS.md](AGENTS.md).

## Getting started

Requires [uv](https://docs.astral.sh/uv/) and Python 3.11+.

```
bash scripts/verify.sh      # lint + format check + typecheck + tests + build check
uv run pytest -q            # tests only
```

## Model provider interface

RED and BLUE call models only through `ModelClient` (`src/autosp/agents/model_client.py`).
Provider selection, retries and guards live in `src/autosp/agents/providers.py` (Task 022):

- `MODEL_PROVIDER=gemini|anthropic`; model from `GEMINI_MODEL` / `ANTHROPIC_MODEL` (falls back to
  `MODEL_NAME`); key from `GEMINI_API_KEY` / `ANTHROPIC_API_KEY`. `run --model-factory env` (the
  default) builds the client from these; missing values fail at startup naming the variable.
- Gemini is development-only (free tier): it refuses any repo outside `testapps/` or
  `AUTOSP_DEV_REPO_ALLOWLIST`, and its usage is recorded unpriced as "dev model, not for pricing".
- `ResilientModelClient` retries rate limits / transient errors with backoff and jitter, never
  retries auth errors, and returns one response (one usage record) per agent step.

**Transports:** `GeminiTransport` (`google-genai`) and `AnthropicTransport` (`anthropic`) in
`src/autosp/agents/transports.py` send one SDK call per step and return one `ToolCall`, or a
`NoCall` that says why there is none (no tool call, cut off, refused: D-117), with real token counts (Gemini output includes thinking tokens).
SDK retries are off; errors map through `classify_http_status` to `RateLimited` / `TransientError` /
`AuthError`, with the SDK exception dropped so response bodies never reach messages. Each run's tool
calls are kept so `tool` messages go back as proper tool results. Tests inject `http` into the SDK's
httpx layer (`tests/test_transport_contract.py`, `tests/test_transports.py`); no network in CI.
`provider_stub.py` remains for tests.

## Project structure

```
src/autosp/  Source code
tests/       Tests
docs/        Product, architecture, decisions, tools
skills/      Repeatable procedures
tasks/       Task briefs
scripts/     verify.sh
```
