"""Shared osv re-scan test setup (Task 026): the small fixture database and a no-network runner."""

import json
from pathlib import Path

from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.verifier.osv_rescan import load_osv

FIXTURE_DB = Path(__file__).parent / "fixtures" / "osv" / "db"
_real = load_osv()
# The fixture database is fixed in time, so freshness is relaxed here; test_osv_rescan.py tests
# the freshness rule itself with an injected clock.
TEST_OSV = type(_real)(
    _real.image, _real.version, _real.timeout_s, _real.memory, FIXTURE_DB, 36_500.0
)


def no_advisories(spec: SandboxSpec) -> SandboxResult:
    """osv-scanner finding nothing (exit 0): the re-scan is 'n/a' and the manifest check decides."""
    return SandboxResult(0, json.dumps({"results": []}), "", False, 0.1, "fake-osv")
