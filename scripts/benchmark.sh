#!/usr/bin/env bash
# Produce N assessments over the bundled test apps so cost data accumulates (Task 018).
# Spends real money when the model factory calls a paid provider, so both a model factory and a
# per-finding spend ceiling are required; there are no defaults for either.
#
# Usage: bash scripts/benchmark.sh --model-factory pkg.mod:factory --max-cost-usd 2.50 \
#          --tenant <uuid> --runs 10
# Needs AUTOSP_DATABASE_URL. Reports land in artifacts/benchmark/<run>/.
set -euo pipefail
cd "$(dirname "$0")/.."

factory="" ceiling="" tenant="" runs=""
while [ $# -gt 0 ]; do
  case "$1" in
    --model-factory) factory="$2"; shift 2 ;;
    --max-cost-usd)  ceiling="$2"; shift 2 ;;
    --tenant)        tenant="$2"; shift 2 ;;
    --runs)          runs="$2"; shift 2 ;;
    *) echo "benchmark: unknown argument $1" >&2; exit 2 ;;
  esac
done

if [ -z "$factory" ] || [ -z "$ceiling" ] || [ -z "$tenant" ] || [ -z "$runs" ]; then
  echo "benchmark: --model-factory, --max-cost-usd, --tenant and --runs are all required" >&2
  exit 2
fi
if [ -z "${AUTOSP_DATABASE_URL:-}" ]; then
  echo "benchmark: AUTOSP_DATABASE_URL is not set" >&2
  exit 2
fi

if [ "${MODEL_PROVIDER:-}" = "gemini" ]; then
  echo "benchmark: MODEL_PROVIDER=gemini -> dev model, not for pricing (costs are unpriced)" >&2
fi

apps=("sqli_app:tests/fixtures/sarif/semgrep_sqli.sarif:CWE-89"
      "xss_app:tests/fixtures/sarif/semgrep_xss.sarif:CWE-79")
for i in $(seq 1 "$runs"); do
  for entry in "${apps[@]}"; do
    IFS=: read -r app sarif cwe <<< "$entry"
    id="bench-${app}-$(date +%Y%m%d%H%M%S)-$i"
    echo "==> $id ($cwe)"
    uv run python -m autosp run \
      --sarif "$sarif" --repo "testapps/$app" --tenant "$tenant" \
      --project "benchmark-$app" --assessment "$id" --authorization "internal-benchmark" \
      --paths "app/*" --cwes "$cwe" --model-factory "$factory" --max-cost-usd "$ceiling" \
      --artifacts "artifacts/benchmark/$id" || echo "run $id failed; continuing" >&2
  done
done
echo "Done. Summarize with: uv run python -m autosp costs --tenant $tenant --out artifacts/costs"
