#!/usr/bin/env bash
# Exit 0 only if every file changed between two commits is PROGRESS.md or a .md file in docs/ or tasks/. Nothing in
# src/, tests/ or scripts/ reads those files, so such a change can't alter a test result. Anything
# else exits 1, which means run full verify: no changes, an unreadable diff, any other path. skills/
# and AGENTS.md are left out on purpose, they steer behaviour. Called by push.sh.
# Usage: bash scripts/docs-only.sh <base> <head>
set -euo pipefail

# --no-renames lists both sides of a move, so src/a.py -> docs/a.md counts as a code change.
files="$(git diff --name-only --no-renames "${1:?usage: docs-only.sh <base> <head>}" "${2:?usage: docs-only.sh <base> <head>}" 2>/dev/null)" || exit 1
[ -n "$files" ] || exit 1

while IFS= read -r file; do
  case "$file" in
    docs/*.md | tasks/*.md | PROGRESS.md) ;;
    *) exit 1 ;;
  esac
done <<< "$files"
