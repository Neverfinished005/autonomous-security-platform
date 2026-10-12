"""Persistence and tenant isolation against a real PostgreSQL (Task 011)."""

import re
import uuid
from pathlib import Path

import psycopg
import pytest

from autosp.cost import CostEntry
from autosp.db import (
    ApprovalError,
    complete_with_approval,
    create_tenant,
    load_finding,
    migrate,
    record_cost_entries,
    record_merge_approval,
    record_triage,
    record_usage,
    save_finding,
    save_job,
    tenant_session,
    transition_and_persist,
    verify_chain,
)
from autosp.models import FindingStatus, ModelProvenance, VerificationOutcome
from autosp.state_machine import Job, State, TransitionError
from autosp.triage import triage
from autosp.usage import LlmUsage, SandboxUsage
from tests.test_red import sqli_finding

pytestmark = pytest.mark.usefixtures("postgres_dsn")
SRC = Path(__file__).resolve().parents[1] / "src" / "autosp"


@pytest.fixture
def tenant(postgres_dsn: str) -> uuid.UUID:
    tid = uuid.uuid4()
    with tenant_session(postgres_dsn, tid) as conn:
        create_tenant(conn, tid, f"tenant-{tid.hex[:6]}")
    return tid


@pytest.fixture
def other_tenant(postgres_dsn: str) -> uuid.UUID:
    tid = uuid.uuid4()
    with tenant_session(postgres_dsn, tid) as conn:
        create_tenant(conn, tid, "other")
    return tid


def test_migrations_are_idempotent(postgres_dsn: str) -> None:
    assert migrate(postgres_dsn) == []


def test_app_role_cannot_bypass_rls(postgres_dsn: str, tenant: uuid.UUID) -> None:
    with tenant_session(postgres_dsn, tenant) as conn:
        assert conn.execute("SELECT current_user").fetchone() == ("autosp_app",)
        row = conn.execute(
            "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'autosp_app'"
        ).fetchone()
        assert row == (False, False)
        forced = conn.execute(
            "SELECT count(*) FROM pg_class WHERE relname = ANY(%s) AND relforcerowsecurity",
            (["findings", "jobs", "audit_log", "merge_approvals", "cost_entries"],),
        ).fetchone()
        assert forced == (5,)


def test_finding_round_trip(postgres_dsn: str, tenant: uuid.UUID) -> None:
    f = sqli_finding()
    f.model_provenance.append(ModelProvenance("red", "anthropic", "m", "v1"))
    f.cost_to_close = 1.5
    with tenant_session(postgres_dsn, tenant) as conn:
        save_finding(conn, tenant, f)
    with tenant_session(postgres_dsn, tenant) as conn:
        loaded = load_finding(conn, f.finding_id)
    assert loaded == f


def test_suppressed_finding_round_trip_keeps_reason(postgres_dsn: str, tenant: uuid.UUID) -> None:
    f = sqli_finding()
    f.suppress("duplicate: duplicate of f-x")
    with tenant_session(postgres_dsn, tenant) as conn:
        save_finding(conn, tenant, f)
        loaded = load_finding(conn, f.finding_id)
    assert loaded is not None
    assert loaded.status is FindingStatus.SUPPRESSED
    assert loaded.suppression_reason == "duplicate: duplicate of f-x"


def test_db_rejects_suppressed_without_reason(postgres_dsn: str, tenant: uuid.UUID) -> None:
    with pytest.raises(psycopg.errors.CheckViolation):
        with tenant_session(postgres_dsn, tenant) as conn:
            conn.execute(
                "INSERT INTO findings (tenant_id, finding_id, assessment_id, source_tool, "
                "category, location, severity, confidence, status, data, created_at, updated_at) "
                "VALUES (%s, 'x', 'a', 't', 'c', 'l', 'high', 0.5, 'suppressed', '{}', "
                "now(), now())",
                (str(tenant),),
            )


def test_cross_tenant_isolation(
    postgres_dsn: str, tenant: uuid.UUID, other_tenant: uuid.UUID
) -> None:
    f = sqli_finding()
    with tenant_session(postgres_dsn, tenant) as conn:
        save_finding(conn, tenant, f)

    with tenant_session(postgres_dsn, other_tenant) as conn:
        assert load_finding(conn, f.finding_id) is None
        assert conn.execute("SELECT count(*) FROM findings").fetchone() == (0,)
        updated = conn.execute(
            "UPDATE findings SET status = 'verified' WHERE finding_id = %s", (f.finding_id,)
        )
        assert updated.rowcount == 0
        assert conn.execute("SELECT count(*) FROM tenants").fetchone() == (1,)

    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with tenant_session(postgres_dsn, other_tenant) as conn:
            save_finding(conn, tenant, sqli_finding())  # writing rows for another tenant


def test_no_tenant_set_sees_nothing(postgres_dsn: str, tenant: uuid.UUID) -> None:
    with tenant_session(postgres_dsn, tenant) as conn:
        save_finding(conn, tenant, sqli_finding())
    with psycopg.connect(postgres_dsn) as conn, conn.transaction():
        conn.execute("SET LOCAL ROLE autosp_app")
        assert conn.execute("SELECT count(*) FROM findings").fetchone() == (0,)


def test_transition_persists_with_audit_atomically(postgres_dsn: str, tenant: uuid.UUID) -> None:
    job = Job("j-atomic", state=State.CREATED)
    with pytest.raises(RuntimeError):
        with tenant_session(postgres_dsn, tenant) as conn:
            transition_and_persist(conn, tenant, job, State.SCOPE_VALIDATION)
            raise RuntimeError("crash after transition")
    with tenant_session(postgres_dsn, tenant) as conn:
        assert conn.execute("SELECT count(*) FROM job_transitions").fetchone() == (0,)
        kinds = [r[0] for r in conn.execute("SELECT kind FROM audit_log ORDER BY seq")]
        assert kinds == ["tenant.created"]  # nothing from the rolled-back transaction


def test_illegal_transition_never_persists(postgres_dsn: str, tenant: uuid.UUID) -> None:
    job = Job("j-illegal", state=State.CREATED)
    with tenant_session(postgres_dsn, tenant) as conn:
        with pytest.raises(TransitionError):
            transition_and_persist(conn, tenant, job, State.COMPLETED)
        assert conn.execute("SELECT count(*) FROM job_transitions").fetchone() == (0,)


def merge_review_job(conn: psycopg.Connection, tenant: uuid.UUID, job_id: str) -> Job:
    job = Job(job_id, state=State.VERIFICATION, verification=VerificationOutcome.VERIFIED_FIXED)
    save_job(conn, tenant, job, finding_id="f1")
    transition_and_persist(conn, tenant, job, State.MERGE_REVIEW)
    return job


def test_completion_requires_approval_for_exact_patch(postgres_dsn: str, tenant: uuid.UUID) -> None:
    with tenant_session(postgres_dsn, tenant) as conn:
        job = merge_review_job(conn, tenant, "j-merge")
        with pytest.raises(ApprovalError):
            complete_with_approval(conn, tenant, job, "patch-A")
        record_merge_approval(
            conn,
            tenant,
            job_id="j-merge",
            finding_id="f1",
            approver="alice@example.com",
            source="github:pull_request_review:1",
            patch_sha256="patch-A",
        )
        with pytest.raises(ApprovalError):
            complete_with_approval(conn, tenant, job, "patch-B")  # different patch
        assert job.state is State.MERGE_REVIEW
        approval = complete_with_approval(conn, tenant, job, "patch-A")
        assert approval.approver == "alice@example.com"
        assert job.state.value == "COMPLETED"  # (mypy narrows the earlier `is` check)
        last = conn.execute(
            "SELECT kind, entry->>'approver' FROM audit_log ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        assert last == ("job.transition", "alice@example.com")
        assert verify_chain(conn, tenant).ok


def test_blank_approver_rejected(postgres_dsn: str, tenant: uuid.UUID) -> None:
    with tenant_session(postgres_dsn, tenant) as conn:
        with pytest.raises(ApprovalError):
            record_merge_approval(
                conn, tenant, job_id="j", finding_id="f", approver=" ", source="s", patch_sha256="p"
            )


def test_approvals_are_immutable(postgres_dsn: str, tenant: uuid.UUID) -> None:
    with tenant_session(postgres_dsn, tenant) as conn:
        record_merge_approval(
            conn, tenant, job_id="j", finding_id="f", approver="a", source="s", patch_sha256="p"
        )
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with tenant_session(postgres_dsn, tenant) as conn:
            conn.execute("UPDATE merge_approvals SET patch_sha256 = 'q'")


def test_triage_usage_and_cost_recorded(postgres_dsn: str, tenant: uuid.UUID) -> None:
    f = sqli_finding()
    result = triage([f, sqli_finding()])
    from datetime import UTC, datetime

    now = datetime.now(UTC)
    with tenant_session(postgres_dsn, tenant) as conn:
        record_triage(conn, tenant, result.decisions)
        record_usage(
            conn,
            tenant,
            [
                LlmUsage("j", f.finding_id, "red", "anthropic", "m", 10, 5),
                SandboxUsage("j", f.finding_id, "red", 1.0, 1.0),
            ],
        )
        record_cost_entries(
            conn,
            tenant,
            [
                CostEntry("llm", f.finding_id, "j", "red", 0.5, "x", now),
                CostEntry("llm", f.finding_id, "j", "blue", None, "unpriced", now),
            ],
        )
        assert conn.execute("SELECT count(*) FROM triage_decisions").fetchone() == (2,)
        assert conn.execute("SELECT count(*) FROM usage_events").fetchone() == (2,)
        assert conn.execute("SELECT count(*) FROM cost_entries WHERE usd IS NULL").fetchone() == (
            1,
        )
        assert verify_chain(conn, tenant).ok


def test_agents_never_touch_the_database_layer() -> None:
    pattern = re.compile(r"^\s*(from|import)\s+autosp\.db", re.M)
    for path in (SRC / "agents").glob("*.py"):
        assert not pattern.search(path.read_text("utf-8")), path
