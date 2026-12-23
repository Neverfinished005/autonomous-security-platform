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

# A pass is recorded only for a commit that was clean when checks started and still is at the end,
# so push.sh can skip re-running them for exactly that code. Any earlier pass is cleared first.
pass_file=""
if git_dir="$(git rev-parse --git-dir 2>/dev/null)"; then
  pass_file="$git_dir/autosp-verify-pass"
  rm -f "$pass_file"
fi
start_sha="$(bash scripts/clean-sha.sh)"
[ -n "$start_sha" ] || echo "verify: WARNING - uncommitted changes: this pass will not count for push.sh. Commit first to verify once." >&2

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
# AUTOSP_VERIFY_WORKERS lowers the local count on a slow machine (Windows Docker reads Windows
# folders slowly: at 8 workers the npm unpack in tests/test_node_npm.py passes its 600 s limit).
workers=${AUTOSP_VERIFY_WORKERS:-8}
case "$workers" in
  '' | *[!0-9]*) echo "verify: AUTOSP_VERIFY_WORKERS must be a whole number, got '$workers'" >&2; exit 1 ;;
esac
if [ "${CI:-}" = "true" ] || [ -n "${AUTOSP_TEST_DATABASE_URL:-}" ]; then
  workers=0
fi
# Fail fast (founder, 2026-12-23): stop at the first failing test and name it with a short reason,
# instead of finishing a 20-minute run first. Running workers finish their current test only.
step "tests (pytest, workers: $workers, stops at the first failure)"
AUTOSP_REQUIRE_DOCKER=1 uv run pytest -q -n "$workers" -x -rf --tb=short
step "build check (byte-compile src)"; uv run python -m compileall -q src

if [ -n "$pass_file" ] && [ -n "$start_sha" ] && [ "$(bash scripts/clean-sha.sh)" = "$start_sha" ]; then
  echo "$start_sha" > "$pass_file"
  printf '\nverify: ALL CHECKS PASSED (recorded for %s; push.sh will not re-run them)\n' "${start_sha:0:7}"
else
  printf '\nverify: ALL CHECKS PASSED (not recorded: uncommitted changes, so push.sh will verify again)\n'
fi
