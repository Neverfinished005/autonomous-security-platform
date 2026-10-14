"""Task 023: job identity is (tenant, assessment, finding), not the finding alone."""

import hashlib
import hmac
import json
import uuid
from collections.abc import Callable
from pathlib import Path

import psycopg
import pytest

from autosp.agents.model_client import FakeModelClient, ModelClient, ToolCall
from autosp.cost import ModelPrice, PriceTable
from autosp.db import (
    append_audit,
    create_tenant,
    link_findings,
    record_usage,
    save_finding,
    save_job,
    save_pull_request,
    tenant_session,
    transition_and_persist,
)
from autosp.export import export_assessment
from autosp.github.client import GitHubClient
from autosp.github.service import ServiceConfig, WebhookService
from autosp.models import FindingStatus, VerificationOutcome
from autosp.pipeline import (
    PipelineDeps,
    ScopeError,
    job_id_for,
    run_pipeline,
    run_pipeline_osv,
)
from autosp.state_machine import Job, State
from autosp.usage import LlmUsage, SandboxUsage
from tests import test_pipeline_sca as sca
from tests.fake_github import fake_github
from tests.test_blue import patch_script
from tests.test_pipeline import FIXTURE, config
from tests.test_red import REPRO_TEST, script_for, sqli_finding

pytestmark = pytest.mark.usefixtures("postgres_dsn")
SECRET = "whsec-identity"


def models(reproduce: bool) -> Callable[[str], ModelClient]:
    def make(stage: str) -> ModelClient:
        if stage == "red":
            script = script_for(REPRO_TEST, "string-built SQL") if reproduce else []
            return FakeModelClient(script or [ToolCall("finish", {})])
        return FakeModelClient(patch_script())

    return make


@pytest.fixture
def tenant(postgres_dsn: str) -> uuid.UUID:
    tid = uuid.uuid4()
    with tenant_session(postgres_dsn, tid) as conn:
        create_tenant(conn, tid, "identity")
    return tid


def states(dsn: str, tenant: uuid.UUID, job_id: str) -> list[str]:
    with tenant_session(dsn, tenant) as conn:
        rows = conn.execute(
            "SELECT to_state FROM job_transitions WHERE job_id = %s ORDER BY id", (job_id,)
        )
        return [r[0] for r in rows]


# ---------- no Docker / DB needed ----------


def test_job_id_is_per_assessment_and_stable() -> None:
    assert job_id_for("a1", "f-1") == job_id_for("a1", "f-1") == "job-a1-f-1"
    assert job_id_for("a1", "f-1") != job_id_for("a2", "f-1")


@pytest.mark.parametrize("bad", ["", "../x", "a b", "-a", "a/b", "x" * 65, "a;b", "ü"])
def test_invalid_assessment_ids_are_refused_before_any_work(bad: str, tmp_path: Path) -> None:
    with pytest.raises(ScopeError, match="assessment id"):
        config(uuid.uuid4(), tmp_path, assessment_id=bad)


@pytest.mark.parametrize("good", ["a", "A1", "live-2026-10-14", "smoke_3.b", "x" * 64])
def test_valid_assessment_ids_are_accepted(good: str, tmp_path: Path) -> None:
    assert config(uuid.uuid4(), tmp_path, assessment_id=good).assessment_id == good


def test_cli_rejects_invalid_assessment_id(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from autosp.cli import main

    monkeypatch.setenv("AUTOSP_DATABASE_URL", "postgresql://unused")  # rejected before connecting

    code = main(
        [
            "run",
            "--sarif",
            str(FIXTURE),
            "--repo",
            ".",
            "--tenant",
            str(uuid.uuid4()),
            "--project",
            "p",
            "--assessment",
            "../etc",
            "--authorization",
            "scope-1",
            "--model-factory",
            "tests.test_pipeline:cli_factory",
        ]
    )
    assert code == 3 and "assessment id" in capsys.readouterr().err


# ---------- pipeline (real Docker + Postgres, fake GitHub) ----------


@pytest.mark.usefixtures("docker")
def test_two_assessments_of_one_finding_get_separate_jobs(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path
) -> None:
    with fake_github() as gh:
        github = GitHubClient(gh.base_url, gh.installation_token)
        first_cfg = config(tenant, tmp_path, assessment_id="first")
        (first,) = run_pipeline(
            FIXTURE.read_bytes(),
            first_cfg,
            PipelineDeps(postgres_dsn, models(False), github=github),
        ).runs
        second_cfg = config(tenant, tmp_path, assessment_id="second")
        (second,) = run_pipeline(
            FIXTURE.read_bytes(),
            second_cfg,
            PipelineDeps(postgres_dsn, models(True), github=github),
        ).runs
        third_cfg = config(tenant, tmp_path, assessment_id="third")
        (third,) = run_pipeline(
            FIXTURE.read_bytes(), third_cfg, PipelineDeps(postgres_dsn, models(True), github=github)
        ).runs
        refs = [r.body["ref"] for r in gh.requests if r.path.endswith("/git/refs")]

    fid = first.finding.finding_id
    assert second.finding.finding_id == third.finding.finding_id == fid  # same finding
    assert (first.job.job_id, second.job.job_id) == (f"job-first-{fid}", f"job-second-{fid}")

    # each job keeps only its own history and its own ending
    assert states(postgres_dsn, tenant, first.job.job_id)[-1] == "CLOSED_INCONCLUSIVE"
    assert "MERGE_REVIEW" not in states(postgres_dsn, tenant, first.job.job_id)
    assert states(postgres_dsn, tenant, second.job.job_id)[-1] == "MERGE_REVIEW"
    assert states(postgres_dsn, tenant, second.job.job_id).count("SCOPE_VALIDATION") == 1
    with tenant_session(postgres_dsn, tenant) as conn:
        rows = dict(conn.execute("SELECT job_id, state FROM jobs WHERE finding_id = %s", (fid,)))
    assert rows == {
        first.job.job_id: "CLOSED_INCONCLUSIVE",
        second.job.job_id: "MERGE_REVIEW",
        third.job.job_id: "MERGE_REVIEW",
    }

    # one branch per assessment: the third PR opens although the second branch still exists
    assert refs == [f"refs/heads/autosp/fix/second/{fid}", f"refs/heads/autosp/fix/third/{fid}"]
    assert second.pr is not None and third.pr is not None
    assert second.pr.number != third.pr.number

    # reports are per job, so the closed first run's report is not overwritten later
    assert first.report_paths is not None
    assert first.report_paths[1].name == f"{first.job.job_id}.json"
    assert json.loads(first.report_paths[1].read_text("utf-8"))["evidence_tier"] == "E0"


@pytest.mark.usefixtures("docker")
def test_rerunning_the_same_assessment_reuses_its_job(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path
) -> None:
    cfg = config(tenant, tmp_path, assessment_id="again", github_repo=None)
    for _ in range(2):
        run_pipeline(FIXTURE.read_bytes(), cfg, PipelineDeps(postgres_dsn, models(False)))
    with tenant_session(postgres_dsn, tenant) as conn:
        (count,) = conn.execute("SELECT count(*) FROM jobs").fetchone() or (0,)
    assert count == 1


@pytest.mark.usefixtures("docker")
def test_dependency_path_gets_one_job_per_assessment(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path
) -> None:
    with fake_github() as gh:
        github = GitHubClient(gh.base_url, "tok")
        runs = [
            run_pipeline_osv(
                sca.OSV.read_bytes(),
                sca.config(tenant, tmp_path, assessment_id=a),
                PipelineDeps(postgres_dsn, sca.no_models, github=github),
            ).runs[0]
            for a in ("dep-1", "dep-2")
        ]
    fid = runs[0].finding.finding_id
    assert [r.job.job_id for r in runs] == [f"job-dep-1-{fid}", f"job-dep-2-{fid}"]
    for r in runs:
        assert states(postgres_dsn, tenant, r.job.job_id).count("MERGE_REVIEW") == 1
        assert r.pr is not None and r.pr.branch.startswith("autosp/fix/dep-")


# ---------- finalize + export (real Postgres) ----------


def signed(body: bytes) -> str:
    return "sha256=" + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()


def seed_job(conn: psycopg.Connection, tenant: uuid.UUID, assessment: str, llm_calls: int) -> Job:
    finding = sqli_finding()
    job = Job(job_id_for(assessment, finding.finding_id), state=State.VERIFICATION)
    job.verification = VerificationOutcome.VERIFIED_FIXED
    save_job(conn, tenant, job, finding_id=finding.finding_id)
    transition_and_persist(conn, tenant, job, State.MERGE_REVIEW)
    append_audit(
        conn,
        tenant,
        "red.completed",
        {"finding_id": finding.finding_id, "job_id": job.job_id, "evidence_tier": "E2"},
    )
    usage = [
        LlmUsage(job.job_id, finding.finding_id, "red", "gemini", "gemini-dev", 100, 10)
        for _ in range(llm_calls)
    ]
    record_usage(conn, tenant, [*usage, SandboxUsage(job.job_id, finding.finding_id, "t", 1, 1)])
    return job


def test_finalize_reports_only_the_completed_jobs_usage(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path
) -> None:
    finding = sqli_finding()
    finding.status = FindingStatus.REMEDIATION_READY
    finding.verification_record = json.dumps({"outcome": "VERIFIED_FIXED", "gates": []})
    with tenant_session(postgres_dsn, tenant) as conn:
        save_finding(conn, tenant, finding)
        seed_job(conn, tenant, "earlier", llm_calls=20)  # an older assessment of the same finding
        job = seed_job(conn, tenant, "latest", llm_calls=8)
        save_pull_request(
            conn,
            tenant,
            repo="o/r",
            number=1,
            job_id=job.job_id,
            finding_id=finding.finding_id,
            url="https://github.test/o/r/pull/1",
            branch=f"autosp/fix/latest/{finding.finding_id}",
            head_sha="commit111",
            patch_sha256="p" * 64,
            check_run_id=9,
        )
    installation = int(uuid.uuid4().int % 10**9)
    with psycopg.connect(postgres_dsn) as conn:
        conn.execute(
            "INSERT INTO github_installations (installation_id, tenant_id) VALUES (%s, %s)",
            (installation, str(tenant)),
        )
    prices = PriceTable(
        "t", {("fake", "fake-model"): ModelPrice(1, 1, 1)}, 0.04, 60.0, frozenset({"gemini"})
    )
    service = WebhookService(
        ServiceConfig(postgres_dsn, SECRET, "autosp[bot]", prices, tmp_path / "artifacts")
    )
    common = {"installation": {"id": installation}, "repository": {"full_name": "o/r"}}
    review = {
        "id": 5,
        "state": "approved",
        "commit_id": "commit111",
        "user": {"login": "alice", "type": "User"},
    }
    events = [
        ("pull_request_review", {**common, "action": "submitted", "pull_request": {"number": 1},
                                 "review": review}),
        ("pull_request", {**common, "action": "closed",
                          "pull_request": {"number": 1, "merged": True,
                                           "head": {"sha": "commit111"}}}),
    ]  # fmt: skip
    for i, (event, payload) in enumerate(events):
        raw = json.dumps(payload).encode()
        headers = {
            "X-GitHub-Event": event,
            "X-GitHub-Delivery": f"id-{uuid.uuid4().hex}-{i}",
            "X-Hub-Signature-256": signed(raw),
        }
        service.handle(headers, raw)

    path = tmp_path / "artifacts" / "reports" / f"{job.job_id}.json"
    report = json.loads(path.read_text("utf-8"))
    assert report["final_state"] == "COMPLETED" and report["job_id"] == job.job_id
    assert report["cost"]["unpriced_entries"] == 8  # this job's model calls only, not 28
    assert report["evidence_tier"] == "E2"
    assert report["cost"]["dev_model"] is True
    assert "dev model, not for pricing" in path.with_suffix(".md").read_text("utf-8")


def test_export_contains_only_this_assessments_jobs(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path
) -> None:
    finding = sqli_finding()
    with tenant_session(postgres_dsn, tenant) as conn:
        conn.execute(
            "INSERT INTO projects (tenant_id, project_id, name) VALUES (%s, 'p', 'p')",
            (str(tenant),),
        )
        for a in ("exp-a", "exp-b"):
            conn.execute(
                "INSERT INTO assessments (tenant_id, assessment_id, project_id) "
                "VALUES (%s, %s, 'p')",
                (str(tenant), a),
            )
            finding.assessment_id = a
            save_finding(conn, tenant, finding)
            link_findings(conn, tenant, a, [finding.finding_id])
            seed_job(conn, tenant, a, llm_calls=1)
    for a in ("exp-a", "exp-b"):
        out = export_assessment(postgres_dsn, tenant, a, tmp_path / a).json_path
        data = json.loads(out.read_text("utf-8"))
        assert [j["job_id"] for j in data["jobs"]] == [job_id_for(a, finding.finding_id)]
        assert {t["job_id"] for t in data["transitions"]} == {job_id_for(a, finding.finding_id)}


def test_cost_report_counts_each_cost_entry_once(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path
) -> None:
    from datetime import UTC, datetime

    from autosp.cost import CostEntry
    from autosp.cost_report import build_report
    from autosp.db import record_cost_entries

    finding = sqli_finding()
    now = datetime.now(UTC)
    with tenant_session(postgres_dsn, tenant) as conn:
        save_finding(conn, tenant, finding)
        jobs = [seed_job(conn, tenant, a, llm_calls=0) for a in ("c-1", "c-2")]
        record_cost_entries(
            conn,
            tenant,
            [CostEntry("sandbox", finding.finding_id, jobs[0].job_id, "t", 0.25, "x", now)],
        )
    (row,) = build_report(postgres_dsn, tenant).findings
    assert row.total_usd == pytest.approx(0.25)  # joined per job, not doubled per finding
