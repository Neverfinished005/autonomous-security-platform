"""Task 049: each job owns its result; a later assessment can't change an earlier job's."""

import dataclasses
import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psycopg
import pytest

from autosp import backfill, compliance, evidence_pack, export
from autosp.db import (
    create_tenant,
    latest_job_record,
    link_findings,
    load_finding,
    load_job_finding,
    record_merge_approval,
    save_finding,
    save_job,
    save_job_record,
    save_pull_request,
    tenant_session,
    verify_chain,
)
from autosp.false_closure import SamplingPolicy, decide, record_verdict
from autosp.github.client import GitHubClient
from autosp.github.pr_flow import PullRequestRecord
from autosp.github.service import ServiceConfig, WebhookService
from autosp.models import FindingStatus, VerificationOutcome
from autosp.rollback import RollbackOutcome, handle_rollback_event
from autosp.state_machine import Job, State
from tests.fake_github import FakeGitHub, fake_github
from tests.test_blue import patch_script
from tests.test_github_service import PRICES as SERVICE_PRICES
from tests.test_github_service import SECRET, deliver
from tests.test_grouping import (
    FULL_FIX,
    PASSING,
    REPROS,
    complete,
    gh,  # noqa: F401
    go,
    kinds,
    models,
    prs,
    seeded,  # noqa: F401
    tarball,
)
from tests.test_red import sqli_finding
from tests.test_verifier import store


@pytest.mark.usefixtures("docker")
def test_later_assessment_does_not_touch_a_held_group_pr(postgres_dsn: str, tmp_path: Path) -> None:
    """The 2026-10-31 probe, through the real pipeline: hold a group PR, let a later assessment
    close one member inconclusive, then approve and merge the held PR."""
    tenant = uuid.uuid4()
    installation = int(uuid.uuid4().int % 10**9)
    with tenant_session(postgres_dsn, tenant) as conn:
        create_tenant(conn, tenant, f"records-{tenant.hex[:8]}")
    with psycopg.connect(postgres_dsn) as conn:
        conn.execute(
            "INSERT INTO github_installations (installation_id, tenant_id) VALUES (%s, %s)",
            (installation, str(tenant)),
        )
    with fake_github() as github:
        github.tarball = tarball()
        held = go(
            postgres_dsn, tenant, tmp_path, github, models(REPROS, [patch_script(content=FULL_FIX)])
        )
        pr = held.runs[0].pr
        assert pr is not None and all(r.job.state is State.MERGE_REVIEW for r in held.runs)

        later_make = models([REPROS[0], REPROS[1], PASSING], [patch_script(content=FULL_FIX)])
        later = go(postgres_dsn, tenant, tmp_path, github, later_make)
        assert later.runs[2].job.state is State.CLOSED_INCONCLUSIVE

        cfg = ServiceConfig(
            postgres_dsn,
            SECRET,
            "autosp[bot]",
            SERVICE_PRICES,
            tmp_path / "artifacts",
            github=lambda _i, _r: GitHubClient(github.base_url, "ghs_test"),
        )
        service = WebhookService(cfg)
        base: dict[str, Any] = {
            "installation": {"id": installation},
            "repository": {"full_name": "o/r"},
        }
        review = {
            "id": 31,
            "state": "approved",
            "commit_id": pr.head_sha,
            "user": {"login": "alice", "type": "User"},
        }
        approval = {
            **base,
            "action": "submitted",
            "pull_request": {"number": pr.number},
            "review": review,
        }
        merged = {
            **base,
            "action": "closed",
            "pull_request": {
                "number": pr.number,
                "merged": True,
                "head": {"sha": pr.head_sha},
                "merge_commit_sha": "a" * 40,
                "base": {"ref": "main"},
            },
        }
        assert deliver(service, "pull_request_review", approval) == (200, "approval_recorded")
        assert deliver(service, "pull_request", merged) == (200, "completed")
        regression = [b for b in prs(github) if b["head"].startswith("autosp/regression-test/")]

    with tenant_session(postgres_dsn, tenant) as conn:
        held_ids = [r.job.job_id for r in held.runs]
        states = conn.execute(
            "SELECT state FROM jobs WHERE job_id = ANY(%s)", (held_ids,)
        ).fetchall()
        later_state = conn.execute(
            "SELECT state FROM jobs WHERE job_id = %s", (later.runs[2].job.job_id,)
        ).fetchone()
    assert [s[0] for s in states] == ["COMPLETED"] * 3
    assert later_state == ("CLOSED_INCONCLUSIVE",)

    reports = tmp_path / "artifacts" / "reports"
    for run in held.runs:  # every member reports its own evidence, including the overwritten one
        data = json.loads((reports / f"{run.job.job_id}.json").read_text("utf-8"))
        assert data["final_state"] == "COMPLETED"
        assert data["verification_outcome"] == "VERIFIED_FIXED", run.finding.location
        assert [g["status"] for g in data["gates"]] == ["pass", "pass", "pass"], (
            run.finding.location
        )
        assert data["patch_sha256"] == pr.patch_sha256, run.finding.location
    assert len(regression) == 1, "the follow-up PR must still open"
    for run in held.runs:
        assert run.finding.finding_id.replace("-", "_") in regression[0]["body"]


# ---------- each reader, given another assessment's newer row, returns this job's data ----------


def seed_job(
    conn: Any, tenant: uuid.UUID, assessment: str, status: FindingStatus
) -> tuple[str, Any]:
    f = dataclasses.replace(
        sqli_finding(),
        finding_id=f"f-{tenant.hex[:12]}",
        evidence_refs=[],
        model_provenance=[],
    )
    conn.execute(
        "INSERT INTO projects (tenant_id, project_id, name) VALUES (%s, 'p', 'p') "
        "ON CONFLICT DO NOTHING",
        (str(tenant),),
    )
    conn.execute(
        "INSERT INTO assessments (tenant_id, assessment_id, project_id) VALUES (%s, %s, 'p')",
        (str(tenant), assessment),
    )
    f.status = status
    f.cost_to_close = 1.5
    f.verification_record = json.dumps(
        {
            "outcome": "VERIFIED_FIXED",
            "patch_sha256": "p" * 64,
            "red_test_sha256": "r" * 64,
            "gates": [{"gate": "gate1", "status": "pass"}],
        }
    )
    save_finding(conn, tenant, f)
    link_findings(conn, tenant, assessment, [f.finding_id])
    job = f"job-{assessment}-{f.finding_id}"
    save_job(
        conn,
        tenant,
        Job(job, state=State.COMPLETED, verification=VerificationOutcome.VERIFIED_FIXED),
        finding_id=f.finding_id,
    )
    save_job_record(conn, tenant, job, f)
    return job, f


@pytest.fixture
def overwritten(postgres_dsn: str) -> Iterator[dict[str, Any]]:
    """Job A is a merged, verified fix. A later assessment then blanks the shared row."""
    tenant = uuid.uuid4()
    with tenant_session(postgres_dsn, tenant) as conn:
        create_tenant(conn, tenant, f"own-{tenant.hex[:8]}")
        job, f = seed_job(conn, tenant, "a1", FindingStatus.VERIFIED)
        save_pull_request(
            conn,
            tenant,
            repo="o/r",
            number=1,
            job_id=job,
            finding_id=f.finding_id,
            url="https://github.test/pr/1",
            branch=f"autosp/fix/a1/{f.finding_id}",
            head_sha="h",
            patch_sha256="p" * 64,
            check_run_id=1,
        )
        record_merge_approval(
            conn,
            tenant,
            job_id=job,
            finding_id=f.finding_id,
            approver="alice",
            source="github:pull_request_review:1",
            patch_sha256="p" * 64,
        )
        later = dataclasses.replace(f, verification_record=None, cost_to_close=None)
        later.status = FindingStatus.INCONCLUSIVE
        save_finding(conn, tenant, later)
    yield {"dsn": postgres_dsn, "tenant": tenant, "job": job, "finding": f}


def test_job_finding_reads_the_job_not_the_shared_row(overwritten: dict[str, Any]) -> None:
    with tenant_session(overwritten["dsn"], overwritten["tenant"]) as conn:
        fid = overwritten["finding"].finding_id
        own = load_job_finding(conn, overwritten["job"], fid)
        shared = load_finding(conn, fid)
    assert own is not None and own.status is FindingStatus.VERIFIED
    assert json.loads(own.verification_record or "{}")["patch_sha256"] == "p" * 64
    assert own.cost_to_close == 1.5
    # The shared row stays the latest event anywhere: a later scan is not hidden (decision 2).
    assert shared is not None and shared.status is FindingStatus.INCONCLUSIVE


def test_evidence_pack_uses_the_job_record(overwritten: dict[str, Any]) -> None:
    with tenant_session(overwritten["dsn"], overwritten["tenant"]) as conn:
        pack = evidence_pack.collect(conn, overwritten["tenant"])
    (fix,) = pack["fixes_verified"]
    assert fix["gates"] == {"gate1": "pass"} and fix["record_note"] is None


def test_compliance_export_uses_the_job_record(overwritten: dict[str, Any]) -> None:
    with tenant_session(overwritten["dsn"], overwritten["tenant"]) as conn:
        bundle = compliance.collect(conn, overwritten["tenant"], compliance.load_mapping())
    (fix,) = bundle["fixes"]
    assert fix["verification_record"]["patch_sha256"] == "p" * 64


def test_assessment_export_uses_the_job_record(overwritten: dict[str, Any]) -> None:
    with tenant_session(overwritten["dsn"], overwritten["tenant"]) as conn:
        data = export.collect(conn, overwritten["tenant"], "a1")
    (row,) = data["findings"]
    assert row["status"] == "verified" and row["cost_to_close"] == 1.5


def test_false_closure_audit_uses_the_job_status(overwritten: dict[str, Any]) -> None:
    with tenant_session(overwritten["dsn"], overwritten["tenant"]) as conn:
        decide(
            conn,
            overwritten["tenant"],
            overwritten["job"],
            overwritten["finding"].finding_id,
            SamplingPolicy(),
        )
        record_verdict(conn, overwritten["tenant"], overwritten["job"], "confirmed", "alice", "ok")


def test_rollback_writes_the_job_and_the_latest_view(overwritten: dict[str, Any]) -> None:
    tenant, job = overwritten["tenant"], overwritten["job"]
    fid = overwritten["finding"].finding_id
    pr = PullRequestRecord(
        "o/r", 9, "https://github.test/pr/9", "autosp/rollback/a1/x", "rev", "r" * 64, 1
    )
    payload = {
        "pull_request": {
            "number": 9,
            "merged": True,
            "head": {"sha": "rev"},
            "merged_by": {"login": "alice", "type": "User"},
        },
        "action": "closed",
    }
    with tenant_session(overwritten["dsn"], tenant) as conn:
        out = handle_rollback_event(
            conn, tenant, pr, job, fid, "pull_request", payload, bot_login="autosp[bot]"
        )
        own = latest_job_record(conn, job)
        shared = load_finding(conn, fid)
    assert out is RollbackOutcome.MERGED
    assert own is not None and own.finding_status == "confirmed"
    assert json.loads(own.verification_record or "{}")["patch_sha256"] == "p" * 64  # kept
    assert shared is not None and shared.status is FindingStatus.CONFIRMED


def test_versions_are_kept_and_an_unchanged_save_adds_none(postgres_dsn: str) -> None:
    tenant = uuid.uuid4()
    with tenant_session(postgres_dsn, tenant) as conn:
        create_tenant(conn, tenant, f"ver-{tenant.hex[:8]}")
        job, f = seed_job(conn, tenant, "a1", FindingStatus.REMEDIATION_READY)
        save_job_record(conn, tenant, job, f)  # same content
        f.status = FindingStatus.VERIFIED
        save_job_record(conn, tenant, job, f)
        rows = conn.execute("SELECT finding_status FROM job_records ORDER BY id").fetchall()
        latest = latest_job_record(conn, job)
    assert [r[0] for r in rows] == ["remediation-ready", "verified"]
    assert latest is not None and latest.finding_status == "verified"


def test_job_records_are_append_only_and_tenant_isolated(overwritten: dict[str, Any]) -> None:
    with pytest.raises(psycopg.Error, match="permission denied"):
        with tenant_session(overwritten["dsn"], overwritten["tenant"]) as conn:
            conn.execute("DELETE FROM job_records")
    with pytest.raises(psycopg.Error, match="append-only"):
        with psycopg.connect(overwritten["dsn"]) as conn:
            conn.execute("UPDATE job_records SET note = 'x'")
    with tenant_session(overwritten["dsn"], uuid.uuid4()) as conn:
        assert latest_job_record(conn, overwritten["job"]) is None


def test_no_reader_goes_back_to_the_shared_row() -> None:
    src = Path(__file__).resolve().parents[1] / "src" / "autosp"
    for name in ("evidence_pack.py", "compliance.py", "export.py", "false_closure.py"):
        assert "'verification_record'" not in (src / name).read_text("utf-8"), name
    for name in ("github/service.py", "rollback.py", "retention.py"):
        assert "load_finding(" not in (src / name).read_text("utf-8"), name


# ---------- backfill: proof or a stated gap, never a guess ----------

JOB = {
    "job_id": "job-a-f-1",
    "finding_id": "f-1",
    "state": "MERGE_REVIEW",
    "verification": "VERIFIED_FIXED",
}
GOOD = {
    "job_id": "job-a-f-1",
    "verification_outcome": "VERIFIED_FIXED",
    "patch_sha256": "p" * 64,
    "red_test_sha256": "r" * 64,
    "gates": [{"gate": "gate1", "status": "pass"}],
}
AT = datetime(2026, 10, 31, 12, 0, tzinfo=UTC)


def test_good_report_is_copied() -> None:
    plan = backfill.classify(JOB, [(GOOD, "abc")], {}, {"p" * 64}, None, AT)
    assert plan.source == "report-file" and plan.source_sha256 == "abc"
    assert plan.record is not None and plan.record["red_test_sha256"] == "r" * 64


@pytest.mark.parametrize(
    ("change", "why"),
    [
        ({"gates": []}, "no gates"),
        ({"verification_outcome": "NOT_FIXED"}, "outcome differs"),
        ({"patch_sha256": "z" * 64}, "patch hash differs"),
    ],
)
def test_a_report_that_does_not_check_out_is_refused(change: dict[str, Any], why: str) -> None:
    plan = backfill.classify(JOB, [({**GOOD, **change}, "abc")], {}, {"p" * 64}, None, AT)
    assert plan.source == "not-recoverable" and why in plan.reason and plan.record is None


def test_matching_only_by_time_stays_not_recoverable() -> None:
    shared = {
        "outcome": "VERIFIED_FIXED",
        "patch_sha256": "z" * 64,
        "at": (AT + timedelta(seconds=5)).isoformat(),
    }
    plan = backfill.classify(JOB, [], shared, set(), None, AT)
    assert plan.source == "not-recoverable" and "only by time" in plan.reason


def test_hash_match_on_the_shared_row_is_proof() -> None:
    shared = {"outcome": "VERIFIED_FIXED", "patch_sha256": "p" * 64}
    assert backfill.classify(JOB, [], shared, {"p" * 64}, None, AT).source == "finding-row-hash"


def test_never_verified_needs_no_record_and_status_is_only_stated_when_certain() -> None:
    plan = backfill.classify(
        {**JOB, "state": "INVESTIGATION", "verification": None}, [], {}, set(), None, None
    )
    assert plan.source == "none-needed" and plan.status is None
    rejected = backfill.classify({**JOB, "state": "REJECTED"}, [], {}, set(), None, AT)
    assert rejected.status is None and rejected.source == "not-recoverable"
    assert (
        backfill.classify({**JOB, "state": "COMPLETED"}, [], {}, set(), None, AT).status
        == "verified"
    )


def test_backfill_dry_run_writes_nothing_and_a_rerun_changes_nothing(
    postgres_dsn: str, tmp_path: Path
) -> None:
    tenant = uuid.uuid4()
    with tenant_session(postgres_dsn, tenant) as conn:
        create_tenant(conn, tenant, f"bf-{tenant.hex[:8]}")
        for job, state in (("job-a-f-1", State.MERGE_REVIEW), ("job-a-f-2", State.COMPLETED)):
            verified = VerificationOutcome.VERIFIED_FIXED
            save_job(conn, tenant, Job(job, state=state, verification=verified), finding_id="f-x")
    (tmp_path / "reports").mkdir()
    (tmp_path / "reports" / "job-a-f-1.json").write_text(json.dumps(GOOD))
    assert len(backfill.run(postgres_dsn, tenant, tmp_path, dry_run=True)) == 2
    with tenant_session(postgres_dsn, tenant) as conn:
        assert conn.execute("SELECT count(*) FROM job_records").fetchone() == (0,)
    done = {p.job_id: p.source for p in backfill.run(postgres_dsn, tenant, tmp_path, dry_run=False)}
    assert done == {"job-a-f-1": "report-file", "job-a-f-2": "not-recoverable"}
    assert backfill.run(postgres_dsn, tenant, tmp_path, dry_run=False) == []
    with tenant_session(postgres_dsn, tenant) as conn:
        assert conn.execute("SELECT count(*) FROM job_records").fetchone() == (2,)
        hashes = conn.execute(
            "SELECT entry->>'source_sha256' FROM audit_log WHERE kind = 'job_record.backfilled' "
            "ORDER BY seq"
        ).fetchall()
        assert sum(h[0] is not None for h in hashes) == 1
        chain = verify_chain(conn, tenant)
    assert chain.ok


# ---------- a group member with no RED test ----------


@pytest.mark.usefixtures("docker")
def test_member_with_no_red_test_is_named_and_the_rest_keep_their_tests(
    seeded: dict[str, Any],  # noqa: F811
    gh: FakeGitHub,  # noqa: F811
    tmp_path: Path,
) -> None:
    gh.tarball = tarball()
    gh.next_pr = 8
    artifacts = tmp_path / "artifacts"
    with tenant_session(seeded["dsn"], seeded["tenant"]) as conn:
        for n, ((job, fid), src) in enumerate(zip(seeded["runs"], REPROS, strict=True)):
            f = load_finding(conn, fid)
            assert f is not None
            sha = "" if n == 2 else store(artifacts, src).rsplit(":", 1)[-1]
            f.verification_record = json.dumps({"red_test_sha256": sha, "gates": []})
            save_job_record(conn, seeded["tenant"], job, f)
    cfg = dataclasses.replace(
        seeded["cfg"],
        artifact_dir=artifacts,
        github=lambda _i, _r: GitHubClient(gh.base_url, "ghs_test"),
    )
    seeded["service"] = WebhookService(cfg)
    complete(seeded)
    missing = seeded["runs"][2][1]
    body = next(r.body for r in gh.requests if r.method == "POST" and r.path.endswith("/pulls"))
    assert missing in body["body"] and "RED test was not available" in body["body"]
    tree = next(r.body for r in gh.requests if r.method == "POST" and r.path.endswith("/git/trees"))
    assert len([i for i in tree["tree"] if "test_f_" in i["path"]]) == 2
    opened = kinds(seeded["dsn"], seeded["tenant"], "retention.opened")
    assert opened[-1]["left_out"] == [missing]


# ---------- a run's artifact folder ----------


@pytest.mark.usefixtures("docker")
def test_follow_up_pr_opens_when_the_run_used_another_artifacts_folder(
    postgres_dsn: str, tmp_path: Path
) -> None:
    """`run --artifacts <other dir>`: the webhook service must still find RED's tests."""
    tenant = uuid.uuid4()
    installation = int(uuid.uuid4().int % 10**9)
    with tenant_session(postgres_dsn, tenant) as conn:
        create_tenant(conn, tenant, f"art-{tenant.hex[:8]}")
    with psycopg.connect(postgres_dsn) as conn:
        conn.execute(
            "INSERT INTO github_installations (installation_id, tenant_id) VALUES (%s, %s)",
            (installation, str(tenant)),
        )
    with fake_github() as github:
        github.tarball = tarball()
        make = models(REPROS, [patch_script(content=FULL_FIX)])
        held = go(postgres_dsn, tenant, tmp_path / "run-elsewhere", github, make)
        pr = held.runs[0].pr
        assert pr is not None
        cfg = ServiceConfig(
            postgres_dsn,
            SECRET,
            "autosp[bot]",
            SERVICE_PRICES,
            tmp_path / "service-artifacts",
            github=lambda _i, _r: GitHubClient(github.base_url, "ghs_test"),
        )
        service = WebhookService(cfg)
        base: dict[str, Any] = {
            "installation": {"id": installation},
            "repository": {"full_name": "o/r"},
        }
        review = {
            "id": 31,
            "state": "approved",
            "commit_id": pr.head_sha,
            "user": {"login": "alice", "type": "User"},
        }
        approval = {
            **base,
            "action": "submitted",
            "pull_request": {"number": pr.number},
            "review": review,
        }
        merged = {
            **base,
            "action": "closed",
            "pull_request": {
                "number": pr.number,
                "merged": True,
                "head": {"sha": pr.head_sha},
                "merge_commit_sha": "a" * 40,
                "base": {"ref": "main"},
            },
        }
        assert deliver(service, "pull_request_review", approval) == (200, "approval_recorded")
        assert deliver(service, "pull_request", merged) == (200, "completed")
        regression = [b for b in prs(github) if b["head"].startswith("autosp/regression-test/")]
    assert len(regression) == 1, "the follow-up PR must open"
    for run in held.runs:
        assert run.finding.finding_id.replace("-", "_") in regression[0]["body"]
