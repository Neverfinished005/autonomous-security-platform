"""Task 029: triage decisions carry their assessment; 0005 backfills only what is proven."""

import json
import shutil
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psycopg
import pytest

from autosp.db import (
    append_audit,
    create_tenant,
    link_findings,
    migrate,
    record_triage,
    save_finding,
    tenant_session,
    verify_chain,
)
from autosp.db.migrate import MIGRATIONS_DIR, backfill_0005
from autosp.export import export_assessment
from autosp.triage import TriageDecision
from tests.test_red import sqli_finding

pytestmark = pytest.mark.usefixtures("postgres_dsn")


def decision(fid: str, rule: str, reason: str, proceed: bool) -> TriageDecision:
    return TriageDecision(fid, rule, reason, proceed, datetime.now(UTC))


def new_assessment(conn: psycopg.Connection, tenant: uuid.UUID, assessment: str) -> None:
    conn.execute(
        "INSERT INTO projects (tenant_id, project_id, name) VALUES (%s, 'p', 'p') "
        "ON CONFLICT DO NOTHING",
        (str(tenant),),
    )
    conn.execute(
        "INSERT INTO assessments (tenant_id, assessment_id, project_id) VALUES (%s, %s, 'p')",
        (str(tenant), assessment),
    )


def export(dsn: str, tenant: uuid.UUID, assessment: str, out: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(
        export_assessment(dsn, tenant, assessment, out).json_path.read_text("utf-8")
    )
    return data


@pytest.fixture
def tenant(postgres_dsn: str) -> uuid.UUID:
    tid = uuid.uuid4()
    with tenant_session(postgres_dsn, tid) as conn:
        create_tenant(conn, tid, "triage-a")
    return tid


def test_each_export_shows_only_its_own_decisions(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path
) -> None:
    f = sqli_finding()
    with tenant_session(postgres_dsn, tenant) as conn:
        for a, rule in (("first", "accepted"), ("second", "duplicate")):
            new_assessment(conn, tenant, a)
            f.assessment_id = "first"
            save_finding(conn, tenant, f)
            link_findings(conn, tenant, a, [f.finding_id])
            record_triage(conn, tenant, [decision(f.finding_id, rule, f"{a}-reason", True)], a)
    for a, rule in (("first", "accepted"), ("second", "duplicate")):
        data = export(postgres_dsn, tenant, a, tmp_path / a)
        assert [d["rule"] for d in data["triage_decisions"]] == [rule]
        assert data["triage_decisions_unknown_assessment"] == []


# ---------- migration 0005 on a database that already has data ----------


@pytest.fixture
def pre_0005_db(postgres_dsn: str, tmp_path: Path) -> Iterator[str]:
    name = f"autosp_pre0005_{uuid.uuid4().hex[:8]}"
    with psycopg.connect(postgres_dsn, autocommit=True) as conn:
        conn.execute(f'CREATE DATABASE "{name}"')
    dsn = postgres_dsn.rsplit("/", 1)[0] + f"/{name}"
    early = tmp_path / "migrations"
    early.mkdir()
    for path in sorted(MIGRATIONS_DIR.glob("*.sql")):
        if path.stem < "0005":
            shutil.copy(path, early / path.name)
    migrate(dsn, early)
    try:
        yield dsn
    finally:
        with psycopg.connect(postgres_dsn, autocommit=True) as conn:
            conn.execute(f'DROP DATABASE "{name}" WITH (FORCE)')


def old_ingest(
    conn: psycopg.Connection, tenant: uuid.UUID, assessment: str, rows: list[tuple[str, str, bool]]
) -> None:
    """The pre-0005 shape: an ingest audit entry, then rows + audit entries without assessment."""
    new_assessment(conn, tenant, assessment)
    ingested = {"assessment_id": assessment, "raw_sha256": "0" * 64}  # as real ingests write
    append_audit(conn, tenant, "assessment.ingested", ingested)
    for fid, rule, proceed in rows:
        reason = f"{rule} in {assessment}"
        conn.execute(
            "INSERT INTO triage_decisions (tenant_id, finding_id, rule, reason, proceed, "
            "decided_at) VALUES (%s, %s, %s, %s, %s, now())",
            (str(tenant), fid, rule, reason, proceed),
        )
        entry = {"finding_id": fid, "rule": rule, "reason": reason, "proceed": proceed}
        append_audit(conn, tenant, "triage.decision", entry)


def snapshot(dsn: str) -> list[tuple[Any, ...]]:
    with psycopg.connect(dsn) as conn:
        return conn.execute(
            "SELECT id, tenant_id, finding_id, rule, reason, proceed, decided_at "
            "FROM triage_decisions ORDER BY id"
        ).fetchall()


def test_0005_backfills_from_the_audit_log_only(pre_0005_db: str) -> None:
    tenant = uuid.uuid4()
    with tenant_session(pre_0005_db, tenant) as conn:
        create_tenant(conn, tenant, "pre")
        old_ingest(conn, tenant, "A", [("f-1", "accepted", True), ("f-2", "duplicate", False)])
        old_ingest(conn, tenant, "B", [("f-1", "duplicate", False)])
    before = snapshot(pre_0005_db)

    assert migrate(pre_0005_db)[0] == "0005_triage_assessment"  # later migrations may follow

    assert snapshot(pre_0005_db) == before  # no other column or row changed
    with tenant_session(pre_0005_db, tenant) as conn:
        owners = conn.execute(
            "SELECT finding_id, rule, assessment_id FROM triage_decisions ORDER BY id"
        ).fetchall()
        (entry,) = conn.execute(
            "SELECT entry FROM audit_log WHERE kind = 'migration.0005'"
        ).fetchone() or (None,)
        assert verify_chain(conn, tenant).ok
    assert owners == [
        ("f-1", "accepted", "A"),
        ("f-2", "duplicate", "A"),
        ("f-1", "duplicate", "B"),
    ]
    assert entry == {"decisions_backfilled": 3, "decisions_left_null": 0}
    with psycopg.connect(pre_0005_db) as conn:  # idempotent: nothing left to fill
        assert backfill_0005(conn, tenant) == (0, 0)


def test_0005_stops_at_a_mismatch_and_labels_the_rest(pre_0005_db: str, tmp_path: Path) -> None:
    tenant = uuid.uuid4()
    with tenant_session(pre_0005_db, tenant) as conn:
        create_tenant(conn, tenant, "pre")
        old_ingest(conn, tenant, "A", [("f-1", "accepted", True)])
        # a row with no matching audit entry: the log stops lining up here
        conn.execute(
            "INSERT INTO triage_decisions (tenant_id, finding_id, rule, reason, proceed, "
            "decided_at) VALUES (%s, 'f-9', 'accepted', 'unlogged', true, now())",
            (str(tenant),),
        )
        old_ingest(conn, tenant, "B", [("f-1", "duplicate", False)])
    migrate(pre_0005_db)
    with tenant_session(pre_0005_db, tenant) as conn:
        owners = conn.execute(
            "SELECT finding_id, assessment_id FROM triage_decisions ORDER BY id"
        ).fetchall()
        (entry,) = conn.execute(
            "SELECT entry FROM audit_log WHERE kind = 'migration.0005'"
        ).fetchone() or (None,)
    assert owners == [("f-1", "A"), ("f-9", None), ("f-1", None)]  # nothing guessed after it
    assert entry == {"decisions_backfilled": 1, "decisions_left_null": 2}

    f = sqli_finding()
    f.finding_id, f.assessment_id = "f-1", "A"
    with tenant_session(pre_0005_db, tenant) as conn:
        save_finding(conn, tenant, f)
        link_findings(conn, tenant, "B", ["f-1"])
    data = export(pre_0005_db, tenant, "B", tmp_path)
    assert data["triage_decisions"] == []
    assert [d["rule"] for d in data["triage_decisions_unknown_assessment"]] == ["duplicate"]
    md = (tmp_path / "assessment.md").read_text("utf-8")
    assert "recorded before Task 029 (assessment unknown)" in md


def test_0005_refuses_a_role_that_cannot_bypass_rls(pre_0005_db: str) -> None:
    sql = (MIGRATIONS_DIR / "0005_triage_assessment.sql").read_text("utf-8")
    guard = sql[sql.index("DO $$") : sql.index("$$;") + 3]
    with psycopg.connect(pre_0005_db) as conn:
        conn.execute("SET ROLE autosp_app")
        with pytest.raises(psycopg.errors.RaiseException, match="bypasses row-level security"):
            conn.execute(guard)
