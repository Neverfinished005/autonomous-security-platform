"""Operator commands for tenant setup (Task 035): add a tenant, map a GitHub App installation to it,
list tenants. Replaces hand-typed SQL in the onboarding runbook.

These run with the operator's database role, which must bypass RLS (as migrations 0004/0005
require): the app role can neither see other tenants nor write github_installations, by design.
Every change is refused on conflict rather than overwritten, and is written to the tenant's audit
log.
"""

from __future__ import annotations

import uuid
from typing import Any

import psycopg

from autosp.db import append_audit, create_tenant, tenant_session

MAX_NAME = 200


class SetupRefused(Exception):
    """An operator command that would conflict with existing state; nothing was changed."""


def _operator(dsn: str) -> psycopg.Connection:
    conn = psycopg.connect(dsn)
    row = conn.execute(
        "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user"
    ).fetchone()
    if not (row and row[0]):
        conn.close()
        raise SetupRefused("operator commands need a database role that bypasses RLS")
    return conn


def add_tenant(dsn: str, name: str, tenant_id: uuid.UUID | None = None) -> uuid.UUID:
    name = name.strip()
    if not name or len(name) > MAX_NAME:
        raise SetupRefused(f"tenant name must be 1-{MAX_NAME} characters")
    tenant_id = tenant_id or uuid.uuid4()
    with _operator(dsn) as conn:
        clash = conn.execute(
            "SELECT id FROM tenants WHERE id = %s OR lower(name) = lower(%s)",
            (str(tenant_id), name),
        ).fetchone()
    if clash:
        raise SetupRefused(f"a tenant with this id or name already exists ({clash[0]})")
    with tenant_session(dsn, tenant_id) as conn:
        create_tenant(conn, tenant_id, name)  # audited as tenant.created
    return tenant_id


def map_installation(dsn: str, tenant_id: uuid.UUID, installation_id: int) -> None:
    if installation_id <= 0:
        raise SetupRefused("installation id must be a positive integer")
    with _operator(dsn) as conn, conn.transaction():
        exists = conn.execute("SELECT 1 FROM tenants WHERE id = %s", (str(tenant_id),)).fetchone()
        if exists is None:
            raise SetupRefused(f"tenant {tenant_id} does not exist")
        mapped = conn.execute(
            "SELECT tenant_id FROM github_installations WHERE installation_id = %s",
            (installation_id,),
        ).fetchone()
        if mapped:
            owner = "this tenant" if str(mapped[0]) == str(tenant_id) else "another tenant"
            raise SetupRefused(f"installation {installation_id} is already mapped to {owner}")
        conn.execute(
            "INSERT INTO github_installations (installation_id, tenant_id) VALUES (%s, %s)",
            (installation_id, str(tenant_id)),
        )
    with tenant_session(dsn, tenant_id) as conn:
        append_audit(conn, tenant_id, "installation.mapped", {"installation_id": installation_id})


def list_tenants(dsn: str) -> list[dict[str, Any]]:
    with _operator(dsn) as conn:
        rows = conn.execute(
            "SELECT t.id, t.name, t.created_at, "
            "coalesce(array_agg(g.installation_id ORDER BY g.installation_id) "
            "FILTER (WHERE g.installation_id IS NOT NULL), '{}') "
            "FROM tenants t LEFT JOIN github_installations g ON g.tenant_id = t.id "
            "GROUP BY t.id ORDER BY t.created_at"
        ).fetchall()
    return [
        {"id": str(r[0]), "name": r[1], "created_at": r[2].isoformat(), "installations": list(r[3])}
        for r in rows
    ]
