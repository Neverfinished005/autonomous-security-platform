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


# Python steps that must run inside a migration's transaction, right after its SQL.
POST_STEPS: dict[str, Callable[[psycopg.Connection], None]] = {
    "0004_finding_assessments": _report_0004,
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
