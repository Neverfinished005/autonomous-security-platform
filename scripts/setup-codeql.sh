#!/usr/bin/env bash
# Build the local autosp CodeQL image (Task 062, D-052): downloads the CodeQL bundle named in
# config/codeql.toml (network; no customer code), checks its sha256, and builds the image with
# --network none. The image stays local: never push it (the CodeQL terms forbid distribution).
# For autosp's open-source outreach only: see `--codeql` on `scan` and `run`.
set -euo pipefail
cd "$(dirname "$0")/.."
uv run python -c '
from autosp.codeql import build_image
print("setup-codeql: ready as", build_image(), flush=True)
'
