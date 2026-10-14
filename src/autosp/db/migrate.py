"""Minimal ordered SQL migration runner. Runs as the database owner, never as autosp_app."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from pathlib import Path

import psycopg

from autosp.db.audit import append_audit

MIGRATIONS_DIR = Path(__file__).resolve().parents[3] / "migrations"


def _report_0004(conn: psycopg.Connection) -> None:
    """Audit, per tenant, how many links 0004 backfilled and how many jobs it could not link
    (legacy pre-023 job ids carry no assessment). Runs in the migration's transaction."""
    for (tenant_id,) in conn.execute("SELECT id FROM tenants ORDER BY id").fetchall():
        (links,) = conn.execute(
            "SELECT count(*) FROM finding_assessments WHERE tenant_id = %s", (tenant_id,)
        ).fetchone() or (0,)
        (unlinked,) = conn.execute(
            "SELECT count(*) FROM jobs j WHERE j.tenant_id = %s AND j.finding_id IS NOT NULL "
            "AND NOT EXISTS (SELECT 1 FROM assessments a WHERE a.tenant_id = j.tenant_id "
            "AND j.job_id = 'job-' || a.assessment_id || '-' || j.finding_id)",
            (tenant_id,),
        ).fetchone() or (0,)
        append_audit(
            conn,
            uuid.UUID(str(tenant_id)),
            "migration.0004",
            {"links_backfilled": int(links), "jobs_without_assessment": int(unlinked)},
        )


def backfill_0005(conn: psycopg.Connection, tenant_id: uuid.UUID) -> tuple[int, int]:
    """Fill triage_decisions.assessment_id for one tenant where the audit log proves it.

    Each ingest writes its `assessment.ingested` entry and then one `triage.decision` entry per
    decision, in one transaction under a per-tenant lock. So every `triage.decision` entry belongs
    to the latest preceding `assessment.ingested` entry, and the k-th such entry matches the k-th
    triage_decisions row (by id). Pairs are checked field by field; at the first mismatch the rest
    stay NULL. Only NULLs are filled. Returns (backfilled, left NULL)."""
    tid = str(tenant_id)
    current: str | None = None
    owners: list[tuple[str | None, tuple[str, str, str, bool]]] = []
    for kind, entry in conn.execute(
        "SELECT kind, entry FROM audit_log WHERE tenant_id = %s "
        "AND kind IN ('assessment.ingested', 'triage.decision') ORDER BY seq",
        (tid,),
    ):
        if kind == "assessment.ingested":
            current = entry.get("assessment_id")
        else:
            key = (
                entry.get("finding_id"),
                entry.get("rule"),
                entry.get("reason"),
                entry.get("proceed"),
            )
            owners.append((current, key))
    rows = conn.execute(
        "SELECT id, finding_id, rule, reason, proceed, assessment_id FROM triage_decisions "
        "WHERE tenant_id = %s ORDER BY id",
        (tid,),
    ).fetchall()
    filled = 0
    for i, (row_id, fid, rule, reason, proceed, assessment) in enumerate(rows):
        if i >= len(owners) or owners[i][1] != (fid, rule, reason, proceed):
            break  # the log no longer lines up with the rows: stop, guess nothing
        owner = owners[i][0]
        if assessment is None and owner is not None:
            conn.execute(
                "UPDATE triage_decisions SET assessment_id = %s "
                "WHERE id = %s AND assessment_id IS NULL",
                (owner, row_id),
            )
            filled += 1
    (left,) = conn.execute(
        "SELECT count(*) FROM triage_decisions WHERE tenant_id = %s AND assessment_id IS NULL",
        (tid,),
    ).fetchone() or (0,)
    return filled, int(left)


def _report_0005(conn: psycopg.Connection) -> None:
    for (tenant_id,) in conn.execute("SELECT id FROM tenants ORDER BY id").fetchall():
        tid = uuid.UUID(str(tenant_id))
        filled, left = backfill_0005(conn, tid)
        append_audit(
            conn,
            tid,
            "migration.0005",
            {"decisions_backfilled": filled, "decisions_left_null": left},
        )


# Python steps that must run inside a migration's transaction, right after its SQL.
POST_STEPS: dict[str, Callable[[psycopg.Connection], None]] = {
    "0004_finding_assessments": _report_0004,
    "0005_triage_assessment": _report_0005,
}


def migrate(owner_dsn: str, directory: Path = MIGRATIONS_DIR) -> list[str]:
    """Apply pending migrations in filename order. Returns the versions applied now."""
    applied_now: list[str] = []
    with psycopg.connect(owner_dsn) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations "
            "(version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())"
        )
        conn.commit()
        done = {row[0] for row in conn.execute("SELECT version FROM schema_migrations")}
        for path in sorted(directory.glob("*.sql")):
            version = path.stem
            if version in done:
                continue
            with conn.transaction():
                conn.execute(path.read_text("utf-8"))
                if version in POST_STEPS:
                    POST_STEPS[version](conn)
                conn.execute("INSERT INTO schema_migrations (version) VALUES (%s)", (version,))
            applied_now.append(version)
    return applied_now
