"""Task 028: findings linked to every assessment that reported them; migration 0004 backfill."""

import json
import shutil
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import psycopg
import pytest

from autosp.db import (
    create_tenant,
    link_findings,
    migrate,
    save_finding,
    save_job,
    tenant_session,
    verify_chain,
)
from autosp.db.migrate import MIGRATIONS_DIR
from autosp.export import export_assessment
from autosp.ingest import parse_sarif
from autosp.pipeline import job_id_for
from autosp.state_machine import Job, State
from autosp.triage import TriagePolicy, triage
from tests.test_red import sqli_finding

pytestmark = pytest.mark.usefixtures("postgres_dsn")
FIXTURE = Path(__file__).parent / "fixtures" / "sarif" / "semgrep_sqli.sarif"
ROW_TABLES = ("findings", "jobs", "assessments", "job_transitions", "triage_decisions")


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
        create_tenant(conn, tid, "links")
    return tid


def test_every_assessment_exports_the_findings_it_reported(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path
) -> None:
    ingest = parse_sarif(FIXTURE.read_bytes(), "first")
    result = triage(ingest.findings, TriagePolicy(allow_globs=("app/*",)))
    with tenant_session(postgres_dsn, tenant) as conn:
        for a in ("first", "second"):
            new_assessment(conn, tenant, a)
            for f in ingest.findings:
                save_finding(conn, tenant, f)  # second save: same rows, first assessment kept
            link_findings(conn, tenant, a, [f.finding_id for f in ingest.findings])
            kept = result.proceed[0]
            save_job(conn, tenant, Job(job_id_for(a, kept.finding_id), State.CREATED),
                     finding_id=kept.finding_id)  # fmt: skip
    for a in ("first", "second"):
        data = export(postgres_dsn, tenant, a, tmp_path / a)
        assert len(data["findings"]) == 2  # both, including the suppressed one
        assert any(f["status"] == "suppressed" for f in data["findings"])
        assert [j["job_id"] for j in data["jobs"]] == [job_id_for(a, result.proceed[0].finding_id)]
    with tenant_session(postgres_dsn, tenant) as conn:
        first = conn.execute("SELECT DISTINCT assessment_id FROM findings").fetchall()
    assert first == [("first",)]  # findings.assessment_id = first assessment, unchanged


def test_links_are_idempotent_append_only_and_isolated(
    postgres_dsn: str, tenant: uuid.UUID
) -> None:
    f = sqli_finding()
    with tenant_session(postgres_dsn, tenant) as conn:
        new_assessment(conn, tenant, "a1")
        f.assessment_id = "a1"
        save_finding(conn, tenant, f)
        link_findings(conn, tenant, "a1", [f.finding_id])
        link_findings(conn, tenant, "a1", [f.finding_id])  # no-op
        assert conn.execute("SELECT count(*) FROM finding_assessments").fetchone() == (1,)
    for sql in (
        "UPDATE finding_assessments SET assessment_id = 'x'",
        "DELETE FROM finding_assessments",
    ):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with tenant_session(postgres_dsn, tenant) as conn:
                conn.execute(sql)
    other = uuid.uuid4()
    with tenant_session(postgres_dsn, other) as conn:
        create_tenant(conn, other, "other")
        assert conn.execute("SELECT count(*) FROM finding_assessments").fetchone() == (0,)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with tenant_session(postgres_dsn, other) as conn:
            conn.execute(
                "INSERT INTO finding_assessments (tenant_id, finding_id, assessment_id) "
                "VALUES (%s, %s, 'a1')",
                (str(tenant), f.finding_id),
            )


# ---------- migration 0004 on a database that already has data ----------


@pytest.fixture
def pre_0004_db(postgres_dsn: str, tmp_path: Path) -> Iterator[str]:
    """A fresh database on the test server, migrated only up to 0003."""
    name = f"autosp_pre0004_{uuid.uuid4().hex[:8]}"
    with psycopg.connect(postgres_dsn, autocommit=True) as conn:
        conn.execute(f'CREATE DATABASE "{name}"')
    dsn = postgres_dsn.rsplit("/", 1)[0] + f"/{name}"
    early = tmp_path / "migrations"
    early.mkdir()
    for path in sorted(MIGRATIONS_DIR.glob("*.sql")):
        if path.stem < "0004":
            shutil.copy(path, early / path.name)
    assert migrate(dsn, early) == ["0001_init", "0002_github_delivery", "0003_false_closure"]
    try:
        yield dsn
    finally:
        with psycopg.connect(postgres_dsn, autocommit=True) as conn:
            conn.execute(f'DROP DATABASE "{name}" WITH (FORCE)')


def counts(dsn: str) -> dict[str, int]:
    with psycopg.connect(dsn) as conn:  # owner: sees every tenant
        return {t: conn.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in ROW_TABLES}  # type: ignore[index]


def test_0004_backfills_exact_links_only(pre_0004_db: str) -> None:
    tenant = uuid.uuid4()
    f = sqli_finding()
    with tenant_session(pre_0004_db, tenant) as conn:
        create_tenant(conn, tenant, "pre")
        for a in ("A", "B"):
            new_assessment(conn, tenant, a)
        f.assessment_id = "A"
        save_finding(conn, tenant, f)  # first seen in A
        save_job(conn, tenant, Job(job_id_for("B", f.finding_id), State.CREATED),
                 finding_id=f.finding_id)  # post-023 job for B  # fmt: skip
        save_job(conn, tenant, Job(f"job-{f.finding_id}", State.COMPLETED),
                 finding_id=f.finding_id)  # legacy pre-023 job  # fmt: skip
    before = counts(pre_0004_db)

    assert migrate(pre_0004_db)[0] == "0004_finding_assessments"  # later migrations follow

    assert counts(pre_0004_db) == before  # no existing row added, changed or removed
    with tenant_session(pre_0004_db, tenant) as conn:
        links = conn.execute(
            "SELECT assessment_id FROM finding_assessments WHERE finding_id = %s ORDER BY 1",
            (f.finding_id,),
        ).fetchall()
        (entry,) = conn.execute(
            "SELECT entry FROM audit_log WHERE kind = 'migration.0004'"
        ).fetchone() or (None,)
        assert verify_chain(conn, tenant).ok
    assert links == [("A",), ("B",)]  # first assessment + the exact post-023 job; nothing guessed
    assert entry == {"links_backfilled": 2, "jobs_without_assessment": 1}

    # idempotent: re-running the backfill statements adds nothing
    sql = (MIGRATIONS_DIR / "0004_finding_assessments.sql").read_text("utf-8")
    inserts = [s for s in sql.split(";") if "INSERT INTO finding_assessments" in s]
    with psycopg.connect(pre_0004_db) as conn:
        for stmt in inserts:
            conn.execute(stmt)
        assert conn.execute("SELECT count(*) FROM finding_assessments").fetchone() == (2,)


def test_0004_refuses_a_role_that_cannot_bypass_rls(pre_0004_db: str) -> None:
    sql = (MIGRATIONS_DIR / "0004_finding_assessments.sql").read_text("utf-8")
    guard = sql[sql.index("DO $$") : sql.index("$$;") + 3]
    with psycopg.connect(pre_0004_db) as conn:
        conn.execute("SET ROLE autosp_app")
        with pytest.raises(psycopg.errors.RaiseException, match="bypasses row-level security"):
            conn.execute(guard)
