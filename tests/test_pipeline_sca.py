"""Task 021: dependency upgrades end to end through run_pipeline_osv and the webhook service."""

import hashlib
import hmac
import json
import shutil
import uuid
from pathlib import Path

import psycopg
import pytest

from autosp.agents.model_client import ModelClient
from autosp.cli import build_parser
from autosp.cost import ModelPrice, PriceTable
from autosp.db import create_tenant, tenant_session, verify_chain
from autosp.github.client import GitHubClient
from autosp.github.service import ServiceConfig, WebhookService
from autosp.models import FindingStatus, VerificationOutcome
from autosp.pipeline import PipelineConfig, PipelineDeps, run_pipeline_osv
from autosp.state_machine import State
from autosp.testplan import TestPlan, build_image, build_tool_image, build_uv_image, uv_image
from tests.fake_github import fake_github
from tests.osv_support import TEST_OSV

ROOT = Path(__file__).resolve().parents[1]
SCA_APP = ROOT / "testapps" / "sca_app"
UV_APP = ROOT / "testapps" / "uv_upgrade_app"
UV313_APP = ROOT / "testapps" / "uv_upgrade_py313_app"
POETRY_APP = ROOT / "testapps" / "poetry_upgrade_app"
PIP_TOOLS_APP = ROOT / "testapps" / "pip_tools_upgrade_app"
OSV = ROOT / "tests" / "fixtures" / "osv" / "osv_sca.json"
SECRET = "whsec-sca"
PRICES = PriceTable("t", {("fake", "fake-model"): ModelPrice(2.0, 10.0, 0.1)}, 0.04, 60.0)


def no_models(stage: str) -> ModelClient:
    raise AssertionError(f"a model was requested for stage {stage!r}; dependency path must not")


@pytest.fixture
def tenant(postgres_dsn: str) -> uuid.UUID:
    tid = uuid.uuid4()
    with tenant_session(postgres_dsn, tid) as conn:
        create_tenant(conn, tid, "sca")
    return tid


def config(tenant: uuid.UUID, tmp_path: Path, repo: Path = SCA_APP, **kw: object) -> PipelineConfig:
    base: dict[str, object] = dict(
        tenant_id=tenant,
        project_id="sca-app",
        assessment_id=f"a-{uuid.uuid4().hex[:6]}",
        repo=repo,
        authorization_basis="design-partner-scope-001",
        artifact_dir=tmp_path / "artifacts",
        prices=PRICES,
        authorized_paths=("requirements.txt", "app/*"),
        enabled_cwes=("SCA",),
        github_repo="o/r",
        osv=TEST_OSV,
    )
    base.update(kw)
    return PipelineConfig(**base)  # type: ignore[arg-type]


def signed(body: bytes) -> str:
    return "sha256=" + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()


def test_cli_accepts_osv_and_requires_one_input() -> None:
    common = [
        "--repo",
        ".",
        "--tenant",
        str(uuid.uuid4()),
        "--project",
        "p",
        "--assessment",
        "a",
        "--authorization",
        "s",
        "--model-factory",
        "m:f",
    ]
    args = build_parser().parse_args(["run", "--osv", "x.json", *common])
    assert args.osv == Path("x.json") and args.sarif is None
    with pytest.raises(SystemExit):
        build_parser().parse_args(["run", "--osv", "x.json", "--sarif", "y.sarif", *common])
    with pytest.raises(SystemExit):
        build_parser().parse_args(["run", *common])


def test_sca_not_enabled_is_suppressed(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path
) -> None:
    cfg = config(tenant, tmp_path, enabled_cwes=("CWE-89",))
    result = run_pipeline_osv(OSV.read_bytes(), cfg, PipelineDeps(postgres_dsn, no_models))
    assert result.findings_total == 1 and result.suppressed == 1 and result.runs == []


@pytest.mark.usefixtures("docker")
def test_end_to_end_upgrade_to_human_approved_merge(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path
) -> None:
    with fake_github() as gh:
        cfg = config(tenant, tmp_path)
        deps = PipelineDeps(postgres_dsn, no_models, github=GitHubClient(gh.base_url, "tok"))
        (run,) = run_pipeline_osv(OSV.read_bytes(), cfg, deps).runs
        body = gh.body_of("POST", "/pulls")["body"]
        tree = gh.body_of("POST", "/git/trees")["tree"]
    assert run.job.state is State.MERGE_REVIEW
    assert run.verification is not None
    assert run.verification.outcome is VerificationOutcome.VERIFIED_FIXED
    assert run.verification.profile == "dependency-upgrade"
    assert run.finding.status is FindingStatus.REMEDIATION_READY
    assert "does not apply to dependency upgrades and was not run" in body
    assert "Checks passed: gate1, gate3" in body
    assert tree[0]["path"] == "requirements.txt" and "setuptools==70.0.0" in tree[0]["content"]

    installation = int(uuid.uuid4().int % 10**9)
    with psycopg.connect(postgres_dsn) as conn:
        conn.execute(
            "INSERT INTO github_installations (installation_id, tenant_id) VALUES (%s, %s)",
            (installation, str(tenant)),
        )
    service = WebhookService(
        ServiceConfig(postgres_dsn, SECRET, "autosp[bot]", PRICES, cfg.artifact_dir)
    )
    common = {"installation": {"id": installation}, "repository": {"full_name": "o/r"}}
    events = [
        (
            "pull_request_review",
            {
                **common,
                "action": "submitted",
                "pull_request": {"number": 7},
                "review": {
                    "id": 5,
                    "state": "approved",
                    "commit_id": "commit111",
                    "user": {"login": "alice", "type": "User"},
                },
            },
        ),
        (
            "pull_request",
            {
                **common,
                "action": "closed",
                "pull_request": {"number": 7, "merged": True, "head": {"sha": "commit111"}},
            },
        ),
    ]
    outcomes = []
    for i, (event, payload) in enumerate(events):
        raw = json.dumps(payload).encode()
        headers = {
            "X-GitHub-Event": event,
            "X-GitHub-Delivery": f"sca-{uuid.uuid4().hex}-{i}",
            "X-Hub-Signature-256": signed(raw),
        }
        outcomes.append(service.handle(headers, raw))
    assert outcomes == [(200, "approval_recorded"), (200, "completed")]

    fid = run.finding.finding_id
    with tenant_session(postgres_dsn, tenant) as conn:
        states = [
            r[0]
            for r in conn.execute(
                "SELECT to_state FROM job_transitions WHERE job_id = %s ORDER BY id",
                (run.job.job_id,),
            )
        ]
        assert states == [
            "SCOPE_VALIDATION",
            "INGESTION",
            "TRIAGE",
            "INVESTIGATION",
            "REMEDIATION",
            "TESTING",
            "RETEST",
            "VERIFICATION",
            "MERGE_REVIEW",
            "COMPLETED",
        ]
        row = conn.execute(
            "SELECT status, cost_to_close FROM findings WHERE finding_id = %s", (fid,)
        ).fetchone()
        assert row is not None and row[0] == "verified" and row[1] is not None
        kinds = {r[0] for r in conn.execute("SELECT DISTINCT kind FROM cost_entries")}
        assert kinds == {"sandbox"}  # no model spend on the dependency path
        assert verify_chain(conn, tenant).ok
    assert (cfg.artifact_dir / "reports" / f"{run.job.job_id}.json").is_file()


@pytest.mark.usefixtures("docker")
def test_no_exercising_test_escalates_without_pr(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path
) -> None:
    repo = tmp_path / "repo"
    shutil.copytree(SCA_APP, repo)
    (repo / "tests" / "test_app.py").write_text(
        "import unittest\n\n\nclass T(unittest.TestCase):\n    def test_x(self):\n        pass\n"
    )
    with fake_github() as gh:
        cfg = config(tenant, tmp_path, repo=repo)
        deps = PipelineDeps(postgres_dsn, no_models, github=GitHubClient(gh.base_url, "tok"))
        (run,) = run_pipeline_osv(OSV.read_bytes(), cfg, deps).runs
        assert not any(p.endswith("/pulls") for p in gh.paths("POST"))
    assert run.job.state is State.ESCALATED
    assert run.verification is not None
    assert run.verification.outcome is VerificationOutcome.NEEDS_HUMAN_REVIEW
    assert run.finding.status is FindingStatus.UNRESOLVED and run.report_paths is not None


def test_range_pinned_manifest_closes_inconclusive(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path
) -> None:
    repo = tmp_path / "repo"
    shutil.copytree(SCA_APP, repo)
    (repo / "requirements.txt").write_text("setuptools>=65.5.0\n")
    cfg = config(tenant, tmp_path, repo=repo, github_repo=None)
    (run,) = run_pipeline_osv(OSV.read_bytes(), cfg, PipelineDeps(postgres_dsn, no_models)).runs
    assert run.job.state is State.CLOSED_INCONCLUSIVE
    assert run.finding.status is FindingStatus.INCONCLUSIVE
    assert any("not an exact" in n for n in run.notes)
    assert run.report_paths is not None
    assert "Upgrade refused" in run.report_paths[0].read_text("utf-8")


@pytest.mark.parametrize(
    ("app", "lock", "tool"),
    [
        (UV_APP, "uv.lock", "uv 0.13.17"),
        (POETRY_APP, "poetry.lock", "poetry 2.5.3"),
        (PIP_TOOLS_APP, "requirements.txt", "pip-tools 7.7.0"),
    ],
)
def test_lock_upgrade_installs_and_tests_the_new_version(
    app: Path, lock: str, tool: str, postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path
) -> None:
    """Task 061 (D-052): the tool re-locks, the lock is checked, the regression run imports Y."""
    build_tool_image(tool.split()[0])
    osv = json.loads(OSV.read_text("utf-8"))
    osv["results"][0]["source"]["path"] = lock
    with fake_github() as gh:
        cfg = config(
            tenant,
            tmp_path,
            repo=app,
            authorized_paths=(lock, "app/*"),
            test_plan=TestPlan(dependencies=("auto",)),
        )
        deps = PipelineDeps(postgres_dsn, no_models, github=GitHubClient(gh.base_url, "tok"))
        (run,) = run_pipeline_osv(json.dumps(osv).encode(), cfg, deps).runs
        body = gh.body_of("POST", "/pulls")["body"]
        tree = gh.body_of("POST", "/git/trees")["tree"]
    assert run.verification is not None, run.notes
    assert run.verification.outcome is VerificationOutcome.VERIFIED_FIXED, run.verification.gates
    upgrade = run.verification.upgrade or {}
    assert upgrade["lock"]["changes"] == [
        {"package": "setuptools", "from": "65.5.0", "to": "70.0.0"}
    ]
    wheels = [w["file"] for w in upgrade["installed"]["wheels"]]
    assert "setuptools-70.0.0-py3-none-any.whl" in wheels  # the regression run had Y
    assert tree[0]["path"] == lock and "70.0.0" in tree[0]["content"]
    assert "Regression installed and ran setuptools 70.0.0 from the patched lock" in body
    assert f"rewritten by {tool}" in body and "setuptools: 65.5.0 -> 70.0.0" in body
    if lock == "requirements.txt":  # D-052: changed packages' hashes come from PyPI, said so
        assert "Hashes for setuptools 70.0.0: every file PyPI lists, taken from PyPI's" in body


def test_uv_lock_upgrade_on_a_newer_python_with_the_original_wheels(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path
) -> None:
    """requires-python >=3.13, on a test image without setuptools. Two bugs this would have caught:
    the re-lock ran on the default 3.11 uv image ("No interpreter found"), and the unpatched
    baseline ran without the repo's wheels (ModuleNotFoundError), so nothing could be judged."""
    build_image("3.13")
    build_uv_image("3.13")
    osv = json.loads(OSV.read_text("utf-8"))
    osv["results"][0]["source"]["path"] = "uv.lock"
    osv["results"][0]["packages"][0]["package"]["version"] = "69.5.1"  # 65.5.0 fails on 3.12+
    cfg = config(
        tenant,
        tmp_path,
        repo=UV313_APP,
        authorized_paths=("uv.lock", "app/*"),
        github_repo=None,
        test_plan=TestPlan(dependencies=("auto",), python="3.13"),
    )
    (run,) = run_pipeline_osv(
        json.dumps(osv).encode(), cfg, PipelineDeps(postgres_dsn, no_models)
    ).runs
    assert run.verification is not None, run.notes
    assert run.verification.outcome is VerificationOutcome.VERIFIED_FIXED, run.verification.gates
    upgrade = run.verification.upgrade or {}
    assert upgrade["lock"]["image"] == uv_image("3.13")
    assert upgrade["lock"]["changes"] == [
        {"package": "setuptools", "from": "69.5.1", "to": "70.0.0"}
    ]
    assert [w["file"] for w in upgrade["installed"]["wheels"]] == [
        "setuptools-70.0.0-py3-none-any.whl"
    ]
    assert not any("baseline" in note for note in run.notes), run.notes
