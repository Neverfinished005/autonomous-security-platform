import hashlib
import json
from pathlib import Path

import pytest

from autosp.ingest import parse_sarif
from autosp.ingest.profiles import CODEQL, GENERIC, SEMGREP, SNYK_CODE, select_profile
from autosp.triage import TriagePolicy, triage

FIXTURES = Path(__file__).parent / "fixtures" / "sarif"


def load(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


@pytest.mark.parametrize(
    ("driver", "profile"),
    [
        ("Semgrep OSS", SEMGREP),
        ("CodeQL", CODEQL),
        ("SnykCode", SNYK_CODE),
        ("opengrep", SEMGREP),
    ],
)
def test_profile_selection(driver: str, profile: object) -> None:
    assert select_profile(driver) == (profile, True)


def test_unknown_tool_uses_generic_and_warns() -> None:
    assert select_profile("AcmeScan") == (GENERIC, False)
    raw = json.dumps(
        {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "AcmeScan"}}, "results": []}]}
    ).encode()
    result = parse_sarif(raw, "a")
    assert result.warnings and "AcmeScan" in result.warnings[0]


def test_codeql_mapping() -> None:
    result = parse_sarif(load("codeql_sqli.sarif"), "a1")
    (f,) = result.findings
    assert f.source_tool == "CodeQL"
    assert f.category == "CWE-89"  # normalized from external/cwe/cwe-089
    assert f.severity == "high"  # security-severity 8.8
    assert f.location == "app/db.py:15"
    assert result.warnings == []


def test_snyk_code_mapping() -> None:
    result = parse_sarif(load("snyk_code_sqli.sarif"), "a1")
    (f,) = result.findings
    assert f.source_tool == "SnykCode"
    assert f.category == "CWE-89"  # from rule.properties.cwe
    assert f.severity == "high"  # level error
    assert f.location == "app/db.py:15"


def test_snyk_fingerprint_prefers_profile_key() -> None:
    doc = json.loads(load("snyk_code_sqli.sarif"))
    doc["runs"][0]["results"][0]["fingerprints"] = {"1": "same", "0": "same0"}
    a = parse_sarif(json.dumps(doc).encode(), "a").findings[0].finding_id
    doc["runs"][0]["results"][0]["fingerprints"] = {"0": "same0", "1": "different"}
    b = parse_sarif(json.dumps(doc).encode(), "a").findings[0].finding_id
    assert a == b  # keyed on fingerprint "0", the profile's preferred key


@pytest.mark.parametrize("name", ["codeql_sqli.sarif", "snyk_code_sqli.sarif"])
def test_provenance_and_determinism_hold(name: str) -> None:
    raw = load(name)
    one = parse_sarif(raw, "a").findings[0]
    two = parse_sarif(raw, "b").findings[0]
    assert one.finding_id == two.finding_id
    assert one.evidence_refs[0].startswith("raw:sha256:")


def test_semgrep_ids_unchanged_by_profiles() -> None:
    # Locks Task 002 behaviour: Semgrep IDs must not shift when profiles were introduced.
    f = parse_sarif(load("semgrep_sqli.sarif"), "a").findings[0]
    assert f.category == "CWE-89"
    rule = "python.lang.security.audit.formatted-sql-query.formatted-sql-query"
    fp = "fingerprints:matchBasedId/v1:3f1c9a0d5e7b2a6c"  # Task 002 key selection (sorted first)
    expected = "f-" + hashlib.sha256(f"Semgrep OSS\0{rule}\0{fp}".encode()).hexdigest()[:20]
    assert f.finding_id == expected


def test_same_sqli_from_three_tools_dedups_to_one() -> None:
    findings = [
        f
        for name in ("semgrep_sqli.sarif", "codeql_sqli.sarif", "snyk_code_sqli.sarif")
        for f in parse_sarif(load(name), "a1").findings
        if f.category == "CWE-89"
    ]
    assert {f.source_tool for f in findings} == {"Semgrep OSS", "CodeQL", "SnykCode"}
    assert len({f.finding_id for f in findings}) == 3

    result = triage(findings, TriagePolicy(allow_globs=("app/*",)))
    assert [f.source_tool for f in result.proceed] == ["Semgrep OSS"]
    keep = result.proceed[0].finding_id
    assert len(result.suppressed) == 2
    assert all(f.suppression_reason == f"duplicate: duplicate of {keep}" for f in result.suppressed)
