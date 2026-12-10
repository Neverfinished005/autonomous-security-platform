#!/usr/bin/env bash
# Print HEAD's commit if the working tree is clean (no uncommitted or untracked, non-ignored files);
# print nothing otherwise, or outside a git repo. verify.sh uses it to record which commit it passed.
set -euo pipefail
git rev-parse --git-dir >/dev/null 2>&1 || exit 0
if [ -z "$(git status --porcelain)" ]; then
  git rev-parse HEAD
fi
