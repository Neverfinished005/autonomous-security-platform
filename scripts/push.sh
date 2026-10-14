#!/usr/bin/env bash
# The only supported way to push: verify, push, then wait for GitHub CI on the pushed commit.
# Fails fast: a red local check never reaches the remote, and a red CI run exits non-zero.
# Usage: bash scripts/push.sh [git push args, default: origin main]
set -euo pipefail
cd "$(dirname "$0")/.."

# Verify must test exactly what is pushed: refuse uncommitted or untracked (non-ignored) changes.
if [ -n "$(git status --porcelain)" ]; then
  echo "push: REFUSED - uncommitted or untracked changes; commit (or stash) them first:" >&2
  git status --short >&2
  exit 1
fi
sha="$(git rev-parse HEAD)"
marker="$(git rev-parse --git-dir)/autosp-verified"
rm -f "$marker"
bash scripts/verify.sh
# Verify passed on a clean tree at $sha: the pre-push hook trusts this marker for that exact commit
# and skips a second run. A plain `git push` is still refused (no AUTOSP_PUSH_VIA_SCRIPT).
echo "$sha" > "$marker"
if [ $# -eq 0 ]; then set -- origin main; fi
push_status=0
AUTOSP_PUSH_VIA_SCRIPT=1 git push "$@" || push_status=$?
rm -f "$marker"
if [ "$push_status" -ne 0 ]; then
  exit "$push_status"
fi

gh_bin="${GH:-$(command -v gh || true)}"
if [ -z "$gh_bin" ] && [ -x "/c/Program Files/GitHub CLI/gh.exe" ]; then
  gh_bin="/c/Program Files/GitHub CLI/gh.exe"
fi
if [ -z "$gh_bin" ]; then
  echo "push: gh not found; check CI manually for $(git rev-parse --short HEAD)" >&2
  exit 1
fi

run_id=""
for _ in $(seq 1 30); do   # the run can take a few seconds to appear
  run_id="$("$gh_bin" run list --commit "$sha" --limit 1 --json databaseId --jq '.[0].databaseId' 2>/dev/null || true)"
  [ -n "$run_id" ] && break
  sleep 4
done
if [ -z "$run_id" ]; then
  echo "push: no CI run found for ${sha:0:7} after 2 minutes; check GitHub Actions" >&2
  exit 1
fi
echo "push: watching CI run $run_id for ${sha:0:7}" >&2
if "$gh_bin" run watch "$run_id" --exit-status --interval 15 > /dev/null; then
  echo "push: CI GREEN for ${sha:0:7}" >&2
else
  echo "push: CI RED for ${sha:0:7} - fix before anything else: gh run view $run_id --log-failed" >&2
  exit 1
fi
