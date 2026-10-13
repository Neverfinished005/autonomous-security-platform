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

## Model provider interface (to implement)

RED and BLUE talk to a model only through `ModelClient` in
`src/autosp/agents/model_client.py`. A placeholder lives in `src/autosp/agents/provider_stub.py`;
replace its `complete()` or pass your own factory with `--model-factory module:function`.

Contract for `complete(request: ModelRequest) -> ModelResponse`:
- **Input:** `request.stage` (`"red"` or `"blue"`), `request.system` (fixed prompt),
  `request.messages` (first is the task, then one `role="tool"` message per earlier call, in order),
  `request.tools` (allowed tool names for this stage).
- **Output:** exactly one `ToolCall(name, args)` per call. Return `ToolCall("finish", {})` when the
  model gives no tool call or declines. Code decides what to run; the model only proposes.
- **State:** the factory creates one instance per agent run, so the instance may keep that run's
  transcript (needed if the provider requires earlier assistant turns to be sent back).
- **Usage:** fill `input_tokens`, `output_tokens`, `cached_tokens`, and `provider` / `model` exactly
  as listed in `config/model_prices.toml`, or cost is reported as unpriced.
- **Do not:** move text out of the `<untrusted_data>` blocks, add tools, or make policy decisions.

## Project structure

```
src/autosp/  Source code
tests/       Tests
docs/        Product, architecture, decisions, tools
skills/      Repeatable procedures
tasks/       Task briefs
scripts/     verify.sh
```
