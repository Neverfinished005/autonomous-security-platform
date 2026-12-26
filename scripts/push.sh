#!/usr/bin/env bash
# The only supported way to push: verify, push, then wait for GitHub CI on the pushed commit.
# Fails fast: a red local check never reaches the remote, and a red CI run exits non-zero.
# A default push that changes only docs skips local verify (scripts/docs-only.sh); so does one whose
# code verify.sh already passed on a clean tree (docs may follow). CI still runs it in full.
# `-u origin <current branch>` reuses a pass only when HEAD is exactly the commit that passed (D-306);
# any other arguments run the full verify.
# main takes changes only through a pull request (GitHub ruleset "Protect main"), so the default is
# the current branch, and on main it stops here, before a full verify that GitHub would reject.
# Usage: bash scripts/push.sh [git push args, default: origin <current branch>]
set -euo pipefail
cd "$(dirname "$0")/.."
branch="$(git symbolic-ref --quiet --short HEAD || true)"
if [ $# -eq 0 ] && { [ -z "$branch" ] || [ "$branch" = "main" ]; }; then
  echo "push: REFUSED - ${branch:-a detached HEAD} can't be pushed; main changes through a pull request:" >&2
  echo "push: git switch -c <branch>, then bash scripts/push.sh, then gh pr create" >&2
  exit 1
fi

# Verify must test exactly what is pushed: refuse uncommitted or untracked (non-ignored) changes.
if [ -n "$(git status --porcelain)" ]; then
  echo "push: REFUSED - uncommitted or untracked changes; commit (or stash) them first:" >&2
  git status --short >&2
  exit 1
fi
sha="$(git rev-parse HEAD)"
marker="$(git rev-parse --git-dir)/autosp-verified"
rm -f "$marker"
# verify.sh records the commit it last passed on a clean tree (scripts/clean-sha.sh).
passed="$(cat "$(git rev-parse --git-dir)/autosp-verify-pass" 2>/dev/null || true)"
# Exactly `-u origin <the branch checked out>`; a detached HEAD has no branch and never matches.
own_branch=0
if [ $# -eq 3 ] && [ "$1" = "-u" ] && [ "$2" = "origin" ] && [ -n "$branch" ] && [ "$3" = "$branch" ]; then
  own_branch=1
fi
if [ $# -eq 0 ] && bash scripts/docs-only.sh origin/main "$sha"; then
  echo "push: local verify SKIPPED for ${sha:0:7}: only PROGRESS.md and docs/ or tasks/ .md files changed; CI still runs everything" >&2
elif [ $# -eq 0 ] && [ -n "$passed" ] && { [ "$passed" = "$sha" ] || bash scripts/docs-only.sh "$passed" "$sha"; }; then
  echo "push: local verify SKIPPED for ${sha:0:7}: verify.sh already passed on ${passed:0:7} and nothing but PROGRESS.md and docs/ or tasks/ .md changed since; CI still runs everything" >&2
elif [ "$own_branch" -eq 1 ] && [ -n "$passed" ] && [ "$passed" = "$sha" ]; then
  echo "push: local verify SKIPPED for ${sha:0:7}: verify.sh already passed on this exact commit; pushing it to origin $branch; CI still runs everything" >&2
else
  bash scripts/verify.sh
fi
# $sha is cleared to push from a clean tree: the pre-push hook trusts this marker for that exact
# commit and skips a second run. A plain `git push` is still refused (no AUTOSP_PUSH_VIA_SCRIPT).
echo "$sha" > "$marker"
if [ $# -eq 0 ]; then set -- origin "$branch"; fi
push_status=0
AUTOSP_PUSH_VIA_SCRIPT=1 git push "$@" || push_status=$?
rm -f "$marker"
if [ "$push_status" -ne 0 ]; then
  exit "$push_status"
fi

# Waits for this commit's CI run; GREEN only if GitHub reports it passed (API errors are retried).
bash scripts/ci-watch.sh "$sha"
