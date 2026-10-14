"""Assessment export (Task 015) against a real PostgreSQL."""

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path

import psycopg
import pytest

from autosp.cli import main
from autosp.cost import CostEntry
from autosp.db import (
    append_audit,
    create_tenant,
    link_findings,
    record_cost_entries,
    record_merge_approval,
    record_triage,
    save_finding,
    save_job,
    tenant_session,
    transition_and_persist,
)
from autosp.export import export_assessment
from autosp.ingest import parse_sarif
from autosp.models import VerificationOutcome
from autosp.pipeline import job_id_for
from autosp.state_machine import Job, State
from autosp.triage import TriagePolicy, triage

pytestmark = pytest.mark.usefixtures("postgres_dsn")
FIXTURE = Path(__file__).parent / "fixtures" / "sarif" / "semgrep_sqli.sarif"
BANNED = ("satisf", "compliant with", "soc 2 compliant", "pci compliant", "guarantees security")


@pytest.fixture
def seeded(postgres_dsn: str) -> tuple[uuid.UUID, str, str]:
    """One assessment: one suppressed finding, one finding carried to COMPLETED with costs."""
    tenant = uuid.uuid4()
    assessment = f"a-{uuid.uuid4().hex[:6]}"
    ingest = parse_sarif(FIXTURE.read_bytes(), assessment)
    result = triage(ingest.findings, TriagePolicy(allow_globs=("app/*",)))
    (kept,) = result.proceed
    now = datetime.now(UTC)
    with tenant_session(postgres_dsn, tenant) as conn:
        create_tenant(conn, tenant, "export")
        conn.execute(
            "INSERT INTO projects (tenant_id, project_id, name) VALUES (%s, 'p', 'p')",
            (str(tenant),),
        )
        conn.execute(
            "INSERT INTO assessments (tenant_id, assessment_id, project_id) VALUES (%s, %s, 'p')",
            (str(tenant), assessment),
        )
        append_audit(
            conn,
            tenant,
            "assessment.ingested",
            {"assessment_id": assessment, "raw_sha256": ingest.raw_sha256},
        )
        record_triage(conn, tenant, result.decisions, assessment)
        kept.cost_to_close = 0.75
        for f in ingest.findings:
            save_finding(conn, tenant, f)
        link_findings(conn, tenant, assessment, [f.finding_id for f in ingest.findings])
        job = Job(job_id_for(assessment, kept.finding_id), state=State.CREATED)
        save_job(conn, tenant, job, finding_id=kept.finding_id)
        for s in (State.SCOPE_VALIDATION, State.INGESTION, State.TRIAGE, State.INVESTIGATION,
                  State.REMEDIATION, State.TESTING, State.RETEST, State.VERIFICATION):  # fmt: skip
            transition_and_persist(conn, tenant, job, s)
        job.verification = VerificationOutcome.VERIFIED_FIXED
        transition_and_persist(conn, tenant, job, State.MERGE_REVIEW)
        record_merge_approval(
            conn,
            tenant,
            job_id=job.job_id,
            finding_id=kept.finding_id,
            approver="alice",
            source="github:pull_request_review:1",
            patch_sha256="p" * 64,
        )
        append_audit(
            conn,
            tenant,
            "pr.opened",
            {"finding_id": kept.finding_id, "job_id": job.job_id, "url": "https://x/pull/7"},
        )
        record_cost_entries(
            conn,
            tenant,
            [
                CostEntry("llm", kept.finding_id, job.job_id, "red", 0.5, "x", now),
                CostEntry("sandbox", kept.finding_id, job.job_id, "testing", 0.25, "y", now),
            ],
        )
    return tenant, assessment, kept.finding_id


def test_full_export(postgres_dsn: str, seeded: tuple[uuid.UUID, str, str], tmp_path: Path) -> None:
    tenant, assessment, fid = seeded
    result = export_assessment(postgres_dsn, tenant, assessment, tmp_path)
    assert result.found and result.chain_ok
    data = json.loads(result.json_path.read_text("utf-8"))
    assert len(data["findings"]) == 2
    suppressed = [f for f in data["findings"] if f["status"] == "suppressed"]
    assert len(suppressed) == 1 and suppressed[0]["suppression_reason"]
    assert [t["to_state"] for t in data["transitions"]][-1] == "MERGE_REVIEW"
    assert data["approvals"][0]["approver"] == "alice"
    assert data["pull_requests"][0]["url"] == "https://x/pull/7"
    assert data["cost"]["total_priced_usd"] == pytest.approx(0.75)
    assert len(data["triage_decisions"]) == 2
    assert data["integrity"]["chain_ok"] and data["integrity"]["chain_head_sha256"]
    assert data["raw_report_sha256"]
    md = result.md_path.read_text("utf-8").lower()
    assert "audit chain: verified" in md
    assert not any(b in md for b in BANNED)


def test_unpriced_costs_are_flagged_not_zero(
    postgres_dsn: str, seeded: tuple[uuid.UUID, str, str], tmp_path: Path
) -> None:
    tenant, assessment, fid = seeded
    with tenant_session(postgres_dsn, tenant) as conn:
        record_cost_entries(
            conn,
            tenant,
            [
                CostEntry(
                    "llm", fid, job_id_for(assessment, fid), "blue", None, "x", datetime.now(UTC)
                )
            ],
        )
    data = json.loads(
        export_assessment(postgres_dsn, tenant, assessment, tmp_path).json_path.read_text()
    )
    assert data["cost"]["findings_with_unpriced_entries"] == [fid]
    assert data["cost"]["total_priced_usd"] == 0.0  # the only finding is now incomplete


def test_tampered_chain_reported_and_cli_exits_nonzero(
    postgres_dsn: str,
    seeded: tuple[uuid.UUID, str, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant, assessment, _ = seeded
    with psycopg.connect(postgres_dsn) as conn, conn.transaction():
        conn.execute("ALTER TABLE audit_log DISABLE TRIGGER audit_log_append_only")
        conn.execute(
            "UPDATE audit_log SET entry = jsonb_set(entry, '{approver}', '\"mallory\"') "
            "WHERE tenant_id = %s AND kind = 'merge.approved'",
            (str(tenant),),
        )
        conn.execute("ALTER TABLE audit_log ENABLE TRIGGER audit_log_append_only")
    monkeypatch.setenv("AUTOSP_DATABASE_URL", postgres_dsn)
    code = main(
        ["export", "--tenant", str(tenant), "--assessment", assessment, "--out", str(tmp_path)]
    )
    assert code == 4
    md = (tmp_path / "assessment.md").read_text("utf-8")
    assert "AUDIT CHAIN BROKEN" in md


def test_cli_export_ok_and_cross_tenant_isolation(
    postgres_dsn: str,
    seeded: tuple[uuid.UUID, str, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant, assessment, _ = seeded
    monkeypatch.setenv("AUTOSP_DATABASE_URL", postgres_dsn)
    args = ["export", "--assessment", assessment, "--out"]
    assert main([*args, str(tmp_path / "ok"), "--tenant", str(tenant)]) == 0
    other = uuid.uuid4()
    with tenant_session(postgres_dsn, other) as conn:
        create_tenant(conn, other, "other")
    assert main([*args, str(tmp_path / "other"), "--tenant", str(other)]) == 5
    assert not (tmp_path / "other" / "assessment.json").exists()
