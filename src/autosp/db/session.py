"""Tenant-scoped database sessions.

Each session is one transaction that switches to role autosp_app (subject to RLS) and sets the
tenant with SET LOCAL semantics, so the tenant never leaks to the next use of a pooled connection.
In production the login role should be a member of autosp_app only; tests connect as the owner and
rely on the role switch.
"""

from __future__ import annotations

import contextlib
import uuid
from collections.abc import Iterator

import psycopg


@contextlib.contextmanager
def tenant_session(dsn: str, tenant_id: uuid.UUID) -> Iterator[psycopg.Connection]:
    with psycopg.connect(dsn) as conn:
        with conn.transaction():
            conn.execute("SET LOCAL ROLE autosp_app")
            conn.execute("SELECT set_config('app.tenant_id', %s, true)", (str(tenant_id),))
            yield conn
