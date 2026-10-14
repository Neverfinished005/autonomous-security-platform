"""Task 030: one dependency finding per package; one upgrade that clears every advisory."""

import json
import uuid
from dataclasses import replace
from pathlib import Path

import pytest

from autosp.github.client import GitHubClient
from autosp.github.pr_flow import pr_body
from autosp.ingest.sca import Advisory, ScaFinding, VersionRange, parse_osv
from autosp.models import Finding, FindingStatus, VerificationOutcome
from autosp.pipeline import PipelineDeps, run_pipeline_osv
from autosp.remediate_deps import NeedsHumanChoice, choose_version, is_affected, plan_upgrade
from autosp.report import render_markdown, upgrade_warning
from autosp.state_machine import Job, State
from autosp.tenant_policy import TenantPolicy, load_tenant_policy
from autosp.testing import RegressionOutcome
from autosp.triage import TriagePolicy, triage
from autosp.verifier.dependency import verify_dependency_upgrade
from autosp.verifier.trigate import VerificationResult
from tests import test_pipeline_sca as sca_e2e
from tests.fake_github import fake_github
from tests.osv_support import TEST_OSV, no_advisories
from tests.test_sca_loop import regression
from tests.test_testing import patch_with

VO = VerificationOutcome
ROOT = Path(__file__).resolve().parents[1]
SCA_APP = ROOT / "testapps" / "sca_app"
REAL = ROOT / "tests" / "fixtures" / "osv" / "osv_sca_real.json"


def real_finding() -> tuple[Finding, ScaFinding]:
    ((finding, sca),) = parse_osv(REAL.read_bytes(), "a1", SCA_APP)
    return finding, sca


def adv(label: str, *spans: tuple[str, str | None]) -> Advisory:
    return Advisory((label,), tuple(VersionRange(i, fixed=f) for i, f in spans))


def sca_with(current: str, *advisories: Advisory) -> ScaFinding:
    fixed = tuple(sorted({v for a in advisories for v in a.fixed_versions}))
    ids = tuple(i for a in advisories for i in a.ids)
    return ScaFinding("f-x", "pkg", current, fixed, ids, "requirements.txt", ("pkg",), advisories)


# ---------- adapter and triage ----------


def test_real_output_is_one_finding_with_every_advisory() -> None:
    finding, sca = real_finding()
    assert {a.label for a in sca.advisories} == {
        "CVE-2022-40897", "CVE-2024-6345", "CVE-2025-47273", "CVE-2026-59890"
    }  # fmt: skip
    assert "4 advisories" in finding.title and sca.fixed_versions[-1] == "83.0.0"
    assert all(a.ranges for a in sca.advisories)


def test_no_advisory_or_package_is_hidden_as_a_duplicate() -> None:
    doc = json.loads(REAL.read_text("utf-8"))
    other = json.loads(json.dumps(doc["results"][0]["packages"][0]))
    other["package"]["name"] = "otherpkg"
    doc["results"][0]["packages"].append(other)  # a second package in the same manifest
    pairs = parse_osv(json.dumps(doc).encode(), "a1", SCA_APP)
    result = triage([f for f, _ in pairs], TriagePolicy(frozenset({"SCA"}), ("requirements.txt",)))
    assert len(result.proceed) == 2 and result.suppressed == []


# ---------- planner ----------


def test_planner_picks_one_version_clearing_all_four() -> None:
    _, sca = real_finding()
    plan = plan_upgrade(sca, SCA_APP)
    assert (plan.to_version, plan.major_jump) == ("83.0.0", 18)
    assert "requirements.txt" in plan.patch.patched_files
    assert "setuptools==83.0.0" in (plan.patch.patched_files["requirements.txt"] or "")


def test_multi_branch_advisories_pick_correctly() -> None:
    a = adv("A", ("0", "1.2.5"), ("2.0.0", "2.0.3"))  # fixed on two branches
    assert choose_version(sca_with("1.2.0", a)) == "1.2.5"
    assert choose_version(sca_with("2.0.0", a)) == "2.0.3"
    b = adv("B", ("1.2.5", "2.0.0"))  # 1.2.5 is affected by B, 2.0.0 by A
    assert choose_version(sca_with("1.2.0", a, b)) == "2.0.3"
    assert is_affected("2.0.1", a) and not is_affected("1.9.0", a)


@pytest.mark.parametrize(
    "advisories",
    [
        (adv("NOFIX", ("0", None)),),  # affected with no fix at all
        (adv("A", ("0", "2.0.0")), adv("B", ("2.0.0", None))),  # each fix lands in another's range
    ],
    ids=["no-fix", "conflicting"],
)
def test_no_single_version_needs_a_human(advisories: tuple[Advisory, ...]) -> None:
    with pytest.raises(NeedsHumanChoice, match="no "):
        choose_version(sca_with("1.0.0", *advisories))


def test_major_jump_policy(tmp_path: Path) -> None:
    _, sca = real_finding()
    with pytest.raises(NeedsHumanChoice, match="major version jump 65.5.0 -> 83.0.0"):
        plan_upgrade(sca, SCA_APP, major_jumps="review")
    tenant = uuid.uuid4()
    cfg = tmp_path / "tenant_policies.toml"
    cfg.write_text(f'[default]\nmajor_version_jumps = "allow"\n[tenant."{tenant}"]\n'
                   'major_version_jumps = "review"\n')  # fmt: skip
    assert load_tenant_policy(uuid.uuid4(), cfg) == TenantPolicy("allow")
    assert load_tenant_policy(tenant, cfg) == TenantPolicy("review")
    assert load_tenant_policy(tenant) == TenantPolicy("allow")  # shipped default
    cfg.write_text('[default]\nmajor_version_jumps = "maybe"\n')
    with pytest.raises(ValueError, match="major_version_jumps"):
        load_tenant_policy(tenant, cfg)


# ---------- verification ----------


def verify(sca: ScaFinding, pin: str) -> VerificationResult:
    finding, _ = real_finding()
    job = Job("j", state=State.RETEST, remediation_attempts=1)
    patch = patch_with({"requirements.txt": f"setuptools=={pin}\n"})
    report = regression(RegressionOutcome.PASS)
    return verify_dependency_upgrade(
        finding, sca, job, SCA_APP, patch, report, runner=no_advisories, osv=TEST_OSV
    )


def test_clearing_three_of_four_is_not_fixed() -> None:
    _, sca = real_finding()
    result = verify(sca, "78.1.1")
    assert result.outcome is VO.NOT_FIXED
    assert any("still affected by: CVE-2026-59890" in d for d in result.gates[0].details)
    assert verify(sca, "83.0.0").outcome is VO.VERIFIED_FIXED


def test_warning_is_at_the_top_of_pr_body_and_report() -> None:
    finding, sca = real_finding()
    verify(sca, "83.0.0")
    result = verify(sca, "83.0.0")
    record = json.loads(json.dumps({"upgrade": result.upgrade, "profile": result.profile}))
    warning = upgrade_warning(record["upgrade"])
    assert warning and "65.5.0 -> 83.0.0 (18 majors)" in warning
    body = pr_body(finding, patch_with({"requirements.txt": "x\n"}), json.dumps(record), None)
    assert body.startswith("> **Major version jump")
    report = render_markdown({"job_id": "j", "finding_id": "f", "category": "SCA",
                              "location": "requirements.txt", "source_tool": "osv-scanner",
                              "final_state": "MERGE_REVIEW", "finding_status": "x",
                              "generated_at": "now", "upgrade": record["upgrade"]})  # fmt: skip
    assert report.splitlines()[2].startswith("> **Major version jump")
    assert upgrade_warning({**record["upgrade"], "major_jump": 0}) is None


# ---------- end to end (real Docker + Postgres, fixture osv database) ----------


@pytest.fixture
def tenant(postgres_dsn: str) -> uuid.UUID:
    from autosp.db import create_tenant, tenant_session

    tid = uuid.uuid4()
    with tenant_session(postgres_dsn, tid) as conn:
        create_tenant(conn, tid, "one-upgrade")
    return tid


@pytest.mark.usefixtures("docker")
def test_real_advisories_end_to_end(postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path) -> None:
    with fake_github() as gh:
        cfg = sca_e2e.config(tenant, tmp_path)
        deps = PipelineDeps(postgres_dsn, sca_e2e.no_models, github=GitHubClient(gh.base_url, "t"))
        result = run_pipeline_osv(REAL.read_bytes(), cfg, deps)
        body = gh.body_of("POST", "/pulls")["body"]
    (run,) = result.runs
    assert result.findings_total == 1 and result.suppressed == 0
    assert run.job.state is State.MERGE_REVIEW and run.verification is not None
    assert run.verification.outcome is VO.VERIFIED_FIXED
    labels = [a.label for a in real_finding()[1].advisories]
    assert run.verification.upgrade == {
        "package": "setuptools",
        "from": "65.5.0",
        "to": "83.0.0",
        "major_jump": 18,
        "advisories": labels,
    }
    rescan = run.verification.rescan or {}
    assert rescan["status"] == "pass" and rescan["finding_still_reported"] == []
    assert body.startswith("> **Major version jump: setuptools 65.5.0 -> 83.0.0 (18 majors)")


@pytest.mark.usefixtures("docker")
def test_no_single_version_escalates_without_pr(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path
) -> None:
    doc = json.loads(REAL.read_text("utf-8"))
    vulns = doc["results"][0]["packages"][0]["vulnerabilities"]
    vulns.append({"id": "AUTOSP-TEST-NOFIX", "affected": [{"ranges": [
        {"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]})  # fmt: skip
    with fake_github() as gh:
        cfg = sca_e2e.config(tenant, tmp_path)
        deps = PipelineDeps(postgres_dsn, sca_e2e.no_models, github=GitHubClient(gh.base_url, "t"))
        (run,) = run_pipeline_osv(json.dumps(doc).encode(), cfg, deps).runs
        assert not any(p.endswith("/pulls") for p in gh.paths("POST"))
    assert run.job.state is State.ESCALATED
    assert run.job.verification is VO.NEEDS_HUMAN_REVIEW
    assert run.finding.status is FindingStatus.UNRESOLVED
    assert any("AUTOSP-TEST-NOFIX" in n for n in run.notes)


def test_tenant_review_policy_escalates_major_jump(tmp_path: Path) -> None:
    _, sca = real_finding()
    with pytest.raises(NeedsHumanChoice):
        plan_upgrade(replace(sca), SCA_APP, major_jumps="review")
