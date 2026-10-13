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

**Still to implement:** `GeminiTransport` and `AnthropicTransport` in
`src/autosp/agents/transports.py` are stubs. Each implements `send(request) -> TransportResult`
(one provider call, one `ToolCall`, real token counts, errors via `classify_http_status`, key never
in logs/exceptions/repr), sets `IMPLEMENTED = True`, and adds
`tests/fixtures/providers/<provider>_success.json`; `tests/test_transport_contract.py` then runs
against it. `provider_stub.py` remains for tests.

## Project structure

```
src/autosp/  Source code
tests/       Tests
docs/        Product, architecture, decisions, tools
skills/      Repeatable procedures
tasks/       Task briefs
scripts/     verify.sh
```
