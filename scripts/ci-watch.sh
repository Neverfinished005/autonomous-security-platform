#!/usr/bin/env bash
# Wait for the GitHub Actions run on one commit and report its real result. Called by push.sh.
# GREEN only when GitHub reports the run "completed success". A failed `gh run watch` (e.g. an API
# timeout, HTTP 504) is never read as a result: the run's status is re-read, with retries, and the
# watch resumes while the run is still going. If the result can't be read, exit 1 as UNKNOWN.
# Usage: bash scripts/ci-watch.sh <commit sha>
# Env: GH (gh binary), CI_WATCH_SLEEP (seconds between retries), CI_WATCH_ATTEMPTS (watch restarts)
set -euo pipefail

sha="${1:?usage: ci-watch.sh <commit sha>}"
short="${sha:0:7}"
pause="${CI_WATCH_SLEEP:-10}"
attempts="${CI_WATCH_ATTEMPTS:-20}"
gh_bin="${GH:-$(command -v gh || true)}"
if [ -z "$gh_bin" ] && [ -x "/c/Program Files/GitHub CLI/gh.exe" ]; then
  gh_bin="/c/Program Files/GitHub CLI/gh.exe"
fi
if [ -z "$gh_bin" ]; then
  echo "push: gh not found; check CI manually for $short" >&2
  exit 1
fi

run_id=""
for _ in $(seq 1 30); do   # the run can take a few seconds to appear
  run_id="$("$gh_bin" run list --commit "$sha" --limit 1 --json databaseId --jq '.[0].databaseId' 2>/dev/null || true)"
  [ -n "$run_id" ] && break
  sleep "$pause"
done
if [ -z "$run_id" ]; then
  echo "push: no CI run found for $short; check GitHub Actions" >&2
  exit 1
fi

run_state() {   # prints "<status> <conclusion>", or nothing if GitHub could not be read
  local out=""
  for _ in 1 2 3 4 5; do
    out="$("$gh_bin" run view "$run_id" --json status,conclusion --jq '"\(.status) \(.conclusion)"' 2>/dev/null || true)"
    [ -n "$out" ] && break
    sleep "$pause"
  done
  printf '%s' "$out"
}

echo "push: watching CI run $run_id for $short" >&2
for attempt in $(seq 1 "$attempts"); do
  "$gh_bin" run watch "$run_id" --interval 15 > /dev/null 2>&1 || true   # result read below
  state="$(run_state)"
  case "$state" in
    "completed success")
      echo "push: CI GREEN for $short" >&2
      exit 0 ;;
    completed*)
      echo "push: CI RED for $short ($state) - fix before anything else: gh run view $run_id --log-failed" >&2
      # The reason, from the failed step's log: failing tests, errors and the step's last lines.
      reason="$("$gh_bin" run view "$run_id" --log-failed 2>/dev/null | cut -f3- \
        | sed -E 's/^[0-9T:.-]+Z //' | grep -E '^(FAILED|ERROR|E  )|error:|Error:|verify:' \
        | head -n 40 || true)"
      if [ -n "$reason" ]; then
        printf 'push: why CI failed:\n%s\n' "$reason" >&2
      fi
      exit 1 ;;
    "")
      echo "push: CI result for $short could not be read from GitHub (attempt $attempt); retrying" >&2 ;;
    *)
      echo "push: watch interrupted while run $run_id is '$state' (attempt $attempt); resuming" >&2 ;;
  esac
  sleep "$pause"
done
echo "push: CI result UNKNOWN for $short after retries (not green) - check: gh run view $run_id" >&2
exit 1
