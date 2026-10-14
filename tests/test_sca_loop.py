"""Dependency upgrades with the D-012a verification profile (Task 017)."""

import json
import shutil
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import pytest

from autosp.agents.blue import BluePatch
from autosp.github.pr_flow import pr_body
from autosp.ingest.sarif import IngestError
from autosp.ingest.sca import ScaFinding, parse_osv
from autosp.models import Finding, VerificationOutcome
from autosp.remediate_deps import UpgradeRefused, plan_upgrade
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.state_machine import Job, State
from autosp.testing import Baseline, RegressionOutcome, RegressionReport, run_regression
from autosp.unittest_output import UnitTestRun
from autosp.usage import UsageLog
from autosp.verifier.dependency import NOT_APPLICABLE, exercising_tests
from autosp.verifier.dependency import verify_dependency_upgrade as _verify
from autosp.verifier.trigate import VerificationResult
from tests.osv_support import TEST_OSV, no_advisories
from tests.test_testing import patch_with

SCA_APP = Path(__file__).resolve().parents[1] / "testapps" / "sca_app"


def verify_dependency_upgrade(
    finding: Finding,
    sca: ScaFinding,
    job: Job,
    repo: Path,
    patch: BluePatch,
    report: RegressionReport,
    runner: Callable[[SandboxSpec], SandboxResult] = no_advisories,
) -> VerificationResult:
    """The unit tests here run without Docker: osv-scanner is faked as finding nothing."""
    return _verify(finding, sca, job, repo, patch, report, runner=runner, osv=TEST_OSV)


FIXTURE = Path(__file__).parent / "fixtures" / "osv" / "osv_sca.json"
VO = VerificationOutcome


def finding_and_sca() -> tuple[Finding, ScaFinding]:
    ((finding, sca),) = parse_osv(FIXTURE.read_bytes(), "a1")
    return finding, sca


def regression(outcome: RegressionOutcome) -> RegressionReport:
    ok = UnitTestRun(1, 0, 0, 0, 0, False, "")
    return RegressionReport(outcome, ok, Baseline(ok))


def retest() -> Job:
    return Job("j", state=State.RETEST, remediation_attempts=1)


# ---------- ingest ----------


def test_osv_parsing_keeps_only_pypi() -> None:
    finding, sca = finding_and_sca()
    assert finding.category == "SCA" and finding.source_tool == "osv-scanner"
    assert sca.package == "setuptools" and sca.current_version == "65.5.0"
    assert sca.fixed_versions == ("70.0.0", "71.2.1")
    assert sca.advisory_ids == ("TEST-ADVISORY-0001",)
    assert sca.import_names == ("setuptools",)
    assert finding.reproduction and finding.reproduction.startswith("static:")


def test_osv_malformed_rejected() -> None:
    with pytest.raises(IngestError):
        parse_osv(b"{}", "a")


# ---------- upgrade plan ----------


def test_upgrade_to_smallest_fixed_version_keeps_comment() -> None:
    _, sca = finding_and_sca()
    plan = plan_upgrade(sca, SCA_APP)
    assert (plan.from_version, plan.to_version) == ("65.5.0", "70.0.0")
    text = plan.patch.patched_files["requirements.txt"]
    assert text is not None and "setuptools==70.0.0  # build tooling" in text
    assert "65.5.0" not in text


def test_downgrade_refused() -> None:
    _, sca = finding_and_sca()
    with pytest.raises(UpgradeRefused, match="no listed fixed version above the current pin"):
        plan_upgrade(replace(sca, fixed_versions=("60.0.0",)), SCA_APP)


def test_range_requirement_refused(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("setuptools>=65.5.0\n")
    _, sca = finding_and_sca()
    with pytest.raises(UpgradeRefused, match="not an exact"):
        plan_upgrade(sca, tmp_path)


def test_pin_mismatch_and_non_numeric_refused(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("setuptools==64.0.0\n")
    _, sca = finding_and_sca()
    with pytest.raises(UpgradeRefused, match="manifest pins"):
        plan_upgrade(sca, tmp_path)
    with pytest.raises(UpgradeRefused, match="non-numeric"):
        plan_upgrade(replace(sca, fixed_versions=("70.0.0rc1",)), SCA_APP)


# ---------- D-012a verification profile ----------


def test_tests_exercising_detects_imports(tmp_path: Path) -> None:
    assert exercising_tests(SCA_APP, ("setuptools",)) == ["tests/test_app.py"]
    assert exercising_tests(SCA_APP, ("requests",)) == []


def test_verified_when_regression_passes_and_tests_import_package() -> None:
    finding, sca = finding_and_sca()
    job = retest()
    result = verify_dependency_upgrade(
        finding,
        sca,
        job,
        SCA_APP,
        plan_upgrade(sca, SCA_APP).patch,
        regression(RegressionOutcome.PASS),
    )
    gates = {g.gate: g for g in result.gates}
    assert result.outcome is VO.VERIFIED_FIXED and result.profile == "dependency-upgrade"
    assert gates["gate2"].status == "n/a" and gates["gate2"].details == [NOT_APPLICABLE]
    assert job.state is State.MERGE_REVIEW


def test_no_exercising_test_falls_back_to_escalation(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    shutil.copytree(SCA_APP, repo)
    (repo / "tests" / "test_app.py").write_text(
        "import unittest\n\n\nclass T(unittest.TestCase):\n    def test_x(self):\n        pass\n"
    )
    finding, sca = finding_and_sca()
    job = retest()
    result = verify_dependency_upgrade(
        finding, sca, job, repo, plan_upgrade(sca, repo).patch, regression(RegressionOutcome.PASS)
    )
    assert result.outcome is VO.NEEDS_HUMAN_REVIEW
    assert job.state is State.ESCALATED  # report + escalation, no PR


@pytest.mark.parametrize(
    ("outcome", "expected"),
    [(RegressionOutcome.FAIL, VO.REGRESSION), (RegressionOutcome.INCONCLUSIVE, VO.INCONCLUSIVE)],
)
def test_regression_problems_block_verification(
    outcome: RegressionOutcome, expected: VerificationOutcome
) -> None:
    finding, sca = finding_and_sca()
    result = verify_dependency_upgrade(
        finding, sca, retest(), SCA_APP, plan_upgrade(sca, SCA_APP).patch, regression(outcome)
    )
    assert result.outcome is expected


def test_wrong_target_version_is_not_fixed() -> None:
    finding, sca = finding_and_sca()
    bad = patch_with({"requirements.txt": "setuptools==69.0.0\n"})
    result = verify_dependency_upgrade(
        finding, sca, retest(), SCA_APP, bad, regression(RegressionOutcome.PASS)
    )
    assert result.outcome is VO.NOT_FIXED


def test_pr_body_states_mutation_check_not_applicable() -> None:
    finding, sca = finding_and_sca()
    plan = plan_upgrade(sca, SCA_APP)
    verify_dependency_upgrade(
        finding, sca, retest(), SCA_APP, plan.patch, regression(RegressionOutcome.PASS)
    )
    body = pr_body(finding, plan.patch, finding.verification_record or "{}", 0.0)
    assert "does not apply to dependency upgrades and was not run" in body
    assert "Checks passed: gate1, gate3" in body
    assert "Checks not applicable: gate2" in body
    assert json.loads(finding.verification_record or "{}")["profile"] == "dependency-upgrade"


# ---------- real Docker ----------


@pytest.mark.usefixtures("docker")
def test_real_regression_then_verified() -> None:
    finding, sca = finding_and_sca()
    plan = plan_upgrade(sca, SCA_APP)
    job = Job("j", state=State.TESTING, remediation_attempts=1)
    report = run_regression(
        SCA_APP, plan.patch, job, finding_id=finding.finding_id, usage=UsageLog()
    )
    assert report.outcome is RegressionOutcome.PASS, report.reasons
    from autosp.sandbox import run

    result = verify_dependency_upgrade(finding, sca, job, SCA_APP, plan.patch, report, runner=run)
    assert result.outcome is VO.VERIFIED_FIXED
    assert job.state is State.MERGE_REVIEW
