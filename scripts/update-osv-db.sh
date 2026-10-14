#!/usr/bin/env bash
# Refresh the local OSV PyPI database used by the dependency-upgrade re-scan (Task 026, D-040).
# This is the only step with network access, and it never sees customer code: it scans a one-line
# dummy manifest so osv-scanner downloads the database. The re-scan itself runs offline.
set -euo pipefail
cd "$(dirname "$0")/.."
image=$(sed -n '/^\[osv\]/,/^\[/{s/^image = "\(.*\)"$/\1/p}' config/scanners.toml)
db_dir="${AUTOSP_OSV_DB_DIR:-$HOME/.cache/autosp/osv-db}"
mkdir -p "$db_dir"
dummy=$(mktemp -d)
trap 'rm -rf "$dummy"' EXIT
echo "setuptools==65.5.0" > "$dummy/requirements.txt"  # any real pin; only triggers the download
db_host=$db_dir dummy_host=$dummy
if command -v cygpath >/dev/null; then db_host=$(cygpath -w "$db_dir"); dummy_host=$(cygpath -w "$dummy"); fi
status=0
MSYS_NO_PATHCONV=1 docker run --rm -e OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/db \
  -v "$db_host:/db" -v "$dummy_host:/src:ro" "$image" \
  scan source --offline-vulnerabilities --download-offline-databases --format json \
  -L /src/requirements.txt > /dev/null || status=$?
if [ "$status" -gt 1 ] || [ ! -f "$db_dir/osv-scalibr/PyPI/all.zip" ]; then
  echo "update-osv-db: download failed (osv-scanner exit $status)" >&2
  exit 1
fi
printf '{"downloaded_at": "%s"}\n' "$(date -u +%Y-%m-%dT%H:%M:%S+00:00)" > "$db_dir/autosp-db.json"
echo "update-osv-db: PyPI database ready in $db_dir"
