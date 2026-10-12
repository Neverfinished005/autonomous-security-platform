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

## Project structure

```
src/autosp/  Source code
tests/       Tests
docs/        Product, architecture, decisions, tools
skills/      Repeatable procedures
tasks/       Task briefs
scripts/     verify.sh
```
