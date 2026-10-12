#!/usr/bin/env bash
# One command: lint + typecheck + tests (+ build check). Non-zero exit on any failure.
# Works on Git Bash (Windows) and Ubuntu CI. Requires uv (https://docs.astral.sh/uv/).
set -euo pipefail
cd "$(dirname "$0")/.."

if ! command -v uv >/dev/null 2>&1; then
  echo "verify: uv not found; install from https://docs.astral.sh/uv/" >&2
  exit 127
fi

step() { printf '\n==> %s\n' "$1"; }

step "lint (ruff check)";   uv run ruff check .
step "format (ruff format --check)"; uv run ruff format --check .
step "typecheck (mypy)";    uv run mypy
step "tests (pytest)";      uv run pytest -q
step "build check (byte-compile src)"; uv run python -m compileall -q src

printf '\nverify: ALL CHECKS PASSED\n'
