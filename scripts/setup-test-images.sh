#!/usr/bin/env bash
# Build the autosp test images (Task 053, D-047) and the uv images (Task 054, 061): each digest-pinned python
# base from config/python_images.toml plus hash-pinned pytest, or plus hash-pinned uv. A uv lock
# re-lock (Task 061) runs on the Python the repo's tests use, so each version gets a uv image.
# Needs network; no customer code is involved.
# Usage: bash scripts/setup-test-images.sh [3.10 3.11 ...]   (no arguments: every version)
set -euo pipefail
cd "$(dirname "$0")/.."
uv run python -c '
import sys
from autosp.testplan import DEFAULT_PYTHON, build_image, build_uv_image, load_images
for minor in sys.argv[1:] or list(load_images()):
    print("setup-test-images:", minor, "ready as", build_image(minor), flush=True)
    print("setup-test-images: uv", minor, "ready as", build_uv_image(minor), flush=True)
if sys.argv[1:] and DEFAULT_PYTHON not in sys.argv[1:]:  # uv export always uses the default
    print("setup-test-images: uv", DEFAULT_PYTHON, "ready as", build_uv_image(), flush=True)
import subprocess
from autosp.sandbox.docker_runner import service_image
pg = service_image("postgres")  # D-051: pulled here only; test runs use --pull never
subprocess.run(["docker", "pull", pg], check=True, capture_output=True)
print("setup-test-images: postgres service ready as", pg, flush=True)
' "$@"
