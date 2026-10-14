"""Task 026 / D-040: osv-scanner re-scan of dependency upgrades (offline, pinned, sandboxed)."""

import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from autosp.ingest.sca import ScaFinding, parse_osv
from autosp.models import VerificationOutcome
from autosp.report import rescan_lines
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.sandbox.docker_runner import build_run_args
from autosp.usage import UsageLog
from autosp.verifier.osv_rescan import (
    NOT_RECHECKED,
    OsvScan,
    compare,
    db_status,
    label,
    load_osv,
    osv_rescan,
    parse_osv_output,
)
from tests.osv_support import FIXTURE_DB, TEST_OSV
from tests.test_testing import patch_with

VO = VerificationOutcome
ROOT = Path(__file__).resolve().parents[1]
SCA_APP = ROOT / "testapps" / "sca_app"
REAL = ROOT / "tests" / "fixtures" / "osv" / "osv_sca_real.json"
CVE_2022 = frozenset({"PYSEC-2022-43012", "GHSA-r9hx-vwmv-q579", "CVE-2022-40897"})
CVE_2024 = frozenset({"PYSEC-2026-1918", "GHSA-cx63-2mw6-8hw5", "CVE-2024-6345"})
SYNTH = frozenset({"AUTOSP-TEST-0001"})
FIXTURE_DATE = datetime(2026, 10, 14, 11, tzinfo=UTC)


def sca(advisories: tuple[str, ...] = ("GHSA-r9hx-vwmv-q579",)) -> ScaFinding:
    return ScaFinding("f-1", "setuptools", "65.5.0", ("65.5.1",), advisories, "requirements.txt",
                      ("setuptools",))  # fmt: skip


def scan(*groups: frozenset[str], pkg: str = "setuptools") -> OsvScan:
    return OsvScan(True, {pkg: list(groups)} if groups else {})


# ---------- compare (no Docker) ----------


@pytest.mark.parametrize(
    ("before", "after", "status", "outcome"),
    [
        (
            scan(CVE_2022, CVE_2024),
            scan(CVE_2024),
            "pass",
            VO.VERIFIED_FIXED,
        ),  # gone, old one stays
        (scan(CVE_2022), scan(CVE_2022), "fail", VO.NOT_FIXED),  # still there
        (scan(CVE_2022), scan(SYNTH), "fail", VO.NEEDS_HUMAN_REVIEW),  # new advisory on upgrade
        (scan(CVE_2024), scan(), "n/a", VO.VERIFIED_FIXED),  # finding's advisory never reported
        (scan(CVE_2024), scan(SYNTH), "fail", VO.NEEDS_HUMAN_REVIEW),  # n/a, but a new advisory
    ],
    ids=["gone", "still", "new-advisory", "not-reported", "na-but-new"],
)
def test_compare(before: OsvScan, after: OsvScan, status: str, outcome: VO) -> None:
    result = compare(sca(), before, after, TEST_OSV, "2026-10-14")
    assert (result.status, result.outcome) == (status, outcome)
    assert result.record["kind"] == "osv" and result.record["image"] == TEST_OSV.image


def test_aliases_count_as_the_same_advisory() -> None:
    # the finding names the CVE; the scan reports PYSEC/GHSA ids that alias it
    result = compare(sca(("CVE-2022-40897",)), scan(CVE_2022), scan(CVE_2022), TEST_OSV, None)
    assert (result.status, result.outcome) == ("fail", VO.NOT_FIXED)
    assert result.record["finding_still_reported"] == ["CVE-2022-40897"]
    assert label(CVE_2022) == "CVE-2022-40897"


def test_alias_groups_are_merged_from_output() -> None:
    out = {"results": [{"packages": [{"package": {"name": "setuptools"}, "vulnerabilities": [
        {"id": "PYSEC-2022-43012", "aliases": ["CVE-2022-40897"]},
        {"id": "GHSA-r9hx-vwmv-q579", "aliases": ["CVE-2022-40897", "PYSEC-2022-43012"]},
    ]}]}]}  # fmt: skip
    parsed = parse_osv_output(SandboxResult(1, json.dumps(out), "", False, 0.1, "c"))
    assert parsed.ok and parsed.groups == {"setuptools": [CVE_2022]}


@pytest.mark.parametrize(
    ("result", "error"),
    [
        (SandboxResult(None, "", "", True, 0.1, "c"), "timed out"),
        (SandboxResult(127, "", "boom", False, 0.1, "c"), "exited with code 127: boom"),
        (SandboxResult(1, "not json", "", False, 0.1, "c"), "not JSON"),
    ],
)
def test_parse_failures_are_errors(result: SandboxResult, error: str) -> None:
    parsed = parse_osv_output(result)
    assert not parsed.ok and error in parsed.error


def test_errors_and_na_are_stated_explicitly() -> None:
    err = compare(sca(), OsvScan(False, {}, "x"), OsvScan(False, {}, "x"), TEST_OSV, None)
    assert (err.status, err.outcome) == ("error", VO.NEEDS_HUMAN_REVIEW)
    assert "not a pass" in "\n".join(rescan_lines(err.record, "dependency-upgrade"))
    na = compare(sca(), scan(CVE_2024), scan(CVE_2024), TEST_OSV, None)
    assert f"osv re-scan: {NOT_RECHECKED}" in na.details
    assert "was NOT re-checked" in "\n".join(rescan_lines(na.record, "dependency-upgrade"))


# ---------- database freshness ----------


def test_fresh_stale_and_missing_database(tmp_path: Path) -> None:
    assert db_status(TEST_OSV, FIXTURE_DATE + timedelta(days=1)) == (FIXTURE_DATE.isoformat(), "")
    strict = replace(TEST_OSV, max_db_age_days=7)
    date, error = db_status(strict, FIXTURE_DATE + timedelta(days=8))
    assert date == FIXTURE_DATE.isoformat() and "8.0 days old" in error
    _, error = db_status(replace(TEST_OSV, db_dir=tmp_path / "none"))
    assert "missing" in error


def test_stale_database_never_passes() -> None:
    strict = replace(TEST_OSV, max_db_age_days=7)
    patch = patch_with({"requirements.txt": "setuptools==65.5.1\n"})

    def must_not_run(spec: SandboxSpec) -> SandboxResult:
        raise AssertionError("scanner must not run on a stale database")

    result = osv_rescan(
        sca(),
        SCA_APP,
        patch,
        runner=must_not_run,
        usage=UsageLog(),
        job_id="j",
        finding_id="f",
        cfg=strict,
        now=FIXTURE_DATE + timedelta(days=30),
    )
    assert (result.status, result.outcome) == ("error", VO.NEEDS_HUMAN_REVIEW)


def test_config_is_pinned_and_overridable(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    cfg = load_osv()
    assert "@sha256:" in cfg.image and cfg.max_db_age_days == 7
    monkeypatch.setenv("AUTOSP_OSV_DB_DIR", str(tmp_path))
    assert load_osv().db_dir == tmp_path


def test_scan_runs_offline_in_the_locked_down_sandbox() -> None:
    specs: list[SandboxSpec] = []

    def runner(spec: SandboxSpec) -> SandboxResult:
        specs.append(spec)
        assert (spec.workspace / "db" / "osv-scalibr" / "PyPI" / "all.zip").is_file()
        return SandboxResult(0, json.dumps({"results": []}), "", False, 0.1, "c")

    osv_rescan(
        sca(),
        SCA_APP,
        patch_with({"requirements.txt": "setuptools==65.5.1\n"}),
        runner=runner,
        usage=UsageLog(),
        job_id="j",
        finding_id="f",
        cfg=TEST_OSV,
    )
    assert len(specs) == 2
    for spec in specs:
        assert spec.network == "none" and not spec.workspace_writable and not spec.extra_mounts
        assert "--offline" in spec.command and "--offline-vulnerabilities" in spec.command
        assert ("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY", "/workspace/db") in spec.env
        args = build_run_args(spec, "x")
        assert "--read-only" in args and "--cap-drop" in args and "--user" in args


# ---------- real osv-scanner output (adapter) ----------


def test_real_output_parses_into_one_finding_per_advisory() -> None:
    pairs = parse_osv(REAL.read_bytes(), "a1", SCA_APP)
    assert len(pairs) == 4  # 8 vulnerability entries, aliased in pairs
    for finding, s in pairs:
        assert s.manifest == "requirements.txt" == finding.location  # absolute path mapped to repo
        assert all(v[0].isdigit() and "." in v for v in s.fixed_versions)  # no GIT commit hashes
    by_cve = {next(i for i in s.advisory_ids if i.startswith("CVE-")): s for _, s in pairs}
    assert by_cve["CVE-2022-40897"].fixed_versions == ("65.5.1",)
    assert set(by_cve) == {"CVE-2022-40897", "CVE-2024-6345", "CVE-2025-47273", "CVE-2026-59890"}


def test_absolute_path_without_repo_falls_back_to_file_name() -> None:
    (finding, s), *_ = parse_osv(REAL.read_bytes(), "a1")
    assert s.manifest == "requirements.txt"


# ---------- real Docker: pinned image, fixture database ----------


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize(
    ("version", "status", "outcome"),
    [
        ("65.5.1", "pass", VO.VERIFIED_FIXED),  # CVE-2022-40897 fixed; older advisories remain
        ("65.4.0", "fail", VO.NOT_FIXED),  # still in the vulnerable range
        ("79.0.0", "fail", VO.NEEDS_HUMAN_REVIEW),  # brings the synthetic advisory
    ],
)
def test_real_osv_rescan(version: str, status: str, outcome: VO) -> None:
    from autosp.sandbox import run

    patch = patch_with({"requirements.txt": f"setuptools=={version}\n"})
    result = osv_rescan(sca(), SCA_APP, patch, runner=run, usage=UsageLog(), job_id="j",
                        finding_id="f", cfg=TEST_OSV)  # fmt: skip
    assert (result.status, result.outcome) == (status, outcome), result.details
    assert result.record["db_downloaded_at"] == FIXTURE_DATE.isoformat()


@pytest.mark.usefixtures("docker")
def test_missing_image_needs_human_review() -> None:
    from autosp.sandbox import run

    missing = replace(TEST_OSV, image="autosp-missing/osv@sha256:" + "0" * 64)
    result = osv_rescan(
        sca(),
        SCA_APP,
        patch_with({"requirements.txt": "setuptools==65.5.1\n"}),
        runner=run,
        usage=UsageLog(),
        job_id="j",
        finding_id="f",
        cfg=missing,
    )
    assert (result.status, result.outcome) == ("error", VO.NEEDS_HUMAN_REVIEW)


def test_fixture_database_is_small_and_documented() -> None:
    assert (FIXTURE_DB / "osv-scalibr" / "PyPI" / "all.zip").stat().st_size < 100_000
    assert (FIXTURE_DB.parent / "README.md").is_file()
