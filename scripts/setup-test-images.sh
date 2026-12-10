#!/usr/bin/env bash
# Build the autosp test images (Task 053, D-047) and the uv image (Task 054): each digest-pinned python base from
# config/python_images.toml plus hash-pinned pytest. Needs network; no customer code is involved.
# Usage: bash scripts/setup-test-images.sh [3.10 3.11 ...]   (no arguments: every version)
set -euo pipefail
cd "$(dirname "$0")/.."
uv run python -c '
import sys
from autosp.testplan import build_image, build_uv_image, load_images
for minor in sys.argv[1:] or list(load_images()):
    print("setup-test-images:", minor, "ready as", build_image(minor), flush=True)
print("setup-test-images: uv (Task 054) ready as", build_uv_image(), flush=True)
' "$@"
