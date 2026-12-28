#!/usr/bin/env bash
# Pull the pinned Semgrep CE image used by the Gate 3 re-scan (Task 025) and check its version.
# Installs nothing on the host; the scanner only ever runs inside the autosp sandbox.
set -euo pipefail
cd "$(dirname "$0")/.."
image=$(sed -n '/^\[semgrep\]/,/^\[/{s/^image = "\(.*\)"$/\1/p;}' config/scanners.toml)
version=$(sed -n '/^\[semgrep\]/,/^\[/{s/^version = "\(.*\)"$/\1/p;}' config/scanners.toml)
docker pull "$image"
got=$(MSYS_NO_PATHCONV=1 docker run --rm --network none "$image" semgrep --version)
if [ "$got" != "$version" ]; then
  echo "setup-scanners: expected Semgrep $version, image reports $got" >&2
  exit 1
fi
echo "setup-scanners: Semgrep $got ready ($image)"
