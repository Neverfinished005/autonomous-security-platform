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
# Docker-dependent tests skip when run by hand with Docker down. Here they must run: a stopped
# daemon fails this script instead of passing with those tests skipped.
step "docker daemon"
if ! docker info >/dev/null 2>&1; then
  echo "verify: Docker is not running; start it and retry (sandbox and database tests need it)" >&2
  exit 1
fi
# Parallel locally, where the suite is slowest. Serial in CI, so a bug that only shows in one test
# order is still caught, and with AUTOSP_TEST_DATABASE_URL, which all workers would share.
workers=8
if [ "${CI:-}" = "true" ] || [ -n "${AUTOSP_TEST_DATABASE_URL:-}" ]; then
  workers=0
fi
step "tests (pytest, workers: $workers)"; AUTOSP_REQUIRE_DOCKER=1 uv run pytest -q -n "$workers"
step "build check (byte-compile src)"; uv run python -m compileall -q src

printf '\nverify: ALL CHECKS PASSED\n'
