#!/usr/bin/env bash
# Build the autosp test images (Task 053, D-047) and the tool images (uv, Task 054; poetry, Task
# 061): each a digest-pinned python base from config/python_images.toml plus hash-pinned packages.
# A re-lock (Task 061) runs on the Python the repo's tests use, so each version gets each tool.
# Needs network; no customer code is involved.
# Node (Task 100, D-101): one autosp-node image per line in config/node_images.toml.
# Java (Task 302, D-300): one autosp-java image per line in config/java_images.toml.
# Usage: bash scripts/setup-test-images.sh [3.10 3.11 ...]   (no arguments: every version, Node too)
#        bash scripts/setup-test-images.sh node [22 24 ...]  (Node images only)
#        bash scripts/setup-test-images.sh browser           (the headless browser, D-127)
#        bash scripts/setup-test-images.sh java [17 21 25]   (Java images only)
#        bash scripts/setup-test-images.sh php [8.3 8.4 8.5]  (PHP images only, D-129)
set -euo pipefail
cd "$(dirname "$0")/.."
if [ "${1:-}" = "java" ]; then
  shift
  uv run python -c '
import sys
from autosp.java.images import build_java_image, load_java_images
for major in sys.argv[1:] or list(load_java_images()):
    print("setup-test-images: java", major, "ready as", build_java_image(major), flush=True)
' "$@"
  exit 0
fi
if [ "${1:-}" = "php" ]; then
  shift
  uv run python -c '
import sys
from autosp.php.images import build_php_image, load_php_images
for minor in sys.argv[1:] or list(load_php_images()):
    print("setup-test-images: php", minor, "ready as", build_php_image(minor), flush=True)
' "$@"
  exit 0
fi
if [ "${1:-}" = "browser" ]; then
  uv run python -c '
from autosp.node.page import build_browser_image
print("setup-test-images: browser ready as", build_browser_image(), flush=True)
'
  exit 0
fi
if [ "${1:-}" = "node" ]; then
  shift
  uv run python -c '
import sys
from autosp.node.images import build_node_image, load_node_images
for major in sys.argv[1:] or list(load_node_images()):
    print("setup-test-images: node", major, "ready as", build_node_image(major), flush=True)
' "$@"
  exit 0
fi
uv run python -c '
import sys
from autosp.testplan import DEFAULT_PYTHON, TOOLS, build_image, build_tool_image, load_images
for minor in sys.argv[1:] or list(load_images()):
    print("setup-test-images:", minor, "ready as", build_image(minor), flush=True)
    for tool in TOOLS:  # uv (Task 054), poetry (Task 061)
        print("setup-test-images:", tool, minor, "ready as", build_tool_image(tool, minor), flush=True)
if sys.argv[1:] and DEFAULT_PYTHON not in sys.argv[1:]:  # exports always use the default
    for tool in TOOLS:
        print("setup-test-images:", tool, DEFAULT_PYTHON, "ready as", build_tool_image(tool), flush=True)
import subprocess
from autosp.sandbox.docker_runner import service_image
for svc in ("postgres", "mysql", "redis", "mongodb"):  # D-051, D-105, D-123: pulled here only; test runs use --pull never
    ref = service_image(svc)
    subprocess.run(["docker", "pull", ref], check=True, capture_output=True)
    print("setup-test-images:", svc, "service ready as", ref, flush=True)
' "$@"
if [ $# -eq 0 ]; then
  bash scripts/setup-test-images.sh node
  bash scripts/setup-test-images.sh browser
  bash scripts/setup-test-images.sh java
  bash scripts/setup-test-images.sh php
fi
