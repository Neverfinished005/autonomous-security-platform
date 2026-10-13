#!/usr/bin/env bash
# The only supported way to push: verify, then push. Fails fast; a red check never reaches the remote.
# Usage: bash scripts/push.sh [git push args, default: origin main]
set -euo pipefail
cd "$(dirname "$0")/.."
bash scripts/verify.sh
if [ $# -eq 0 ]; then set -- origin main; fi
git push "$@"   # the pre-push hook runs verify again if core.hooksPath is set; that is intentional
