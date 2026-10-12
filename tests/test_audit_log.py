"""Hash-chained audit log: append-only and tamper-evident (Task 011)."""

import uuid

import psycopg
import pytest

from autosp.db import GENESIS, append_audit, create_tenant, tenant_session, verify_chain

pytestmark = pytest.mark.usefixtures("postgres_dsn")


@pytest.fixture
def tenant(postgres_dsn: str) -> uuid.UUID:
    tid = uuid.uuid4()
    with tenant_session(postgres_dsn, tid) as conn:
        create_tenant(conn, tid, "audit")
        for i in range(4):
            append_audit(conn, tid, "test.event", {"i": i, "note": f"event {i}", "f": 0.1})
    return tid


def seqs(owner_dsn: str, tenant: uuid.UUID) -> list[int]:
    with psycopg.connect(owner_dsn) as conn:
        return [
            r[0]
            for r in conn.execute(
                "SELECT seq FROM audit_log WHERE tenant_id = %s ORDER BY seq", (str(tenant),)
            )
        ]


def as_owner_without_trigger(owner_dsn: str, sql: str, params: tuple[object, ...]) -> None:
    """Simulate an attacker with owner rights who disables the append-only trigger."""
    with psycopg.connect(owner_dsn) as conn, conn.transaction():
        conn.execute("ALTER TABLE audit_log DISABLE TRIGGER audit_log_append_only")
        conn.execute(sql, params)
        conn.execute("ALTER TABLE audit_log ENABLE TRIGGER audit_log_append_only")


def check(owner_dsn: str, tenant: uuid.UUID):  # type: ignore[no-untyped-def]
    with tenant_session(owner_dsn, tenant) as conn:
        return verify_chain(conn, tenant)


def test_chain_verifies_and_starts_at_genesis(postgres_dsn: str, tenant: uuid.UUID) -> None:
    result = check(postgres_dsn, tenant)
    assert result.ok and result.rows == 5
    with tenant_session(postgres_dsn, tenant) as conn:
        first = conn.execute("SELECT prev_hash FROM audit_log ORDER BY seq LIMIT 1").fetchone()
    assert first == (GENESIS,)


def test_app_role_cannot_update_or_delete(postgres_dsn: str, tenant: uuid.UUID) -> None:
    for sql in ("UPDATE audit_log SET kind = 'x'", "DELETE FROM audit_log"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with tenant_session(postgres_dsn, tenant) as conn:
                conn.execute(sql)


def test_trigger_blocks_even_the_owner(postgres_dsn: str, tenant: uuid.UUID) -> None:
    with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
        with psycopg.connect(postgres_dsn) as conn:
            conn.execute("DELETE FROM audit_log WHERE tenant_id = %s", (str(tenant),))


def test_edited_row_detected(postgres_dsn: str, tenant: uuid.UUID) -> None:
    target = seqs(postgres_dsn, tenant)[2]
    as_owner_without_trigger(
        postgres_dsn,
        "UPDATE audit_log SET entry = jsonb_set(entry, '{note}', '\"rewritten\"') WHERE seq = %s",
        (target,),
    )
    result = check(postgres_dsn, tenant)
    assert not result.ok and result.broken_at_seq == target


def test_deleted_row_detected(postgres_dsn: str, tenant: uuid.UUID) -> None:
    s = seqs(postgres_dsn, tenant)
    as_owner_without_trigger(postgres_dsn, "DELETE FROM audit_log WHERE seq = %s", (s[2],))
    result = check(postgres_dsn, tenant)
    assert not result.ok and result.broken_at_seq == s[3]


def test_reordered_rows_detected(postgres_dsn: str, tenant: uuid.UUID) -> None:
    s = seqs(postgres_dsn, tenant)
    a, b = s[1], s[3]
    as_owner_without_trigger(
        postgres_dsn,
        "UPDATE audit_log SET seq = CASE seq WHEN %s THEN -1 ELSE seq END WHERE seq IN (%s)",
        (a, a),
    )
    as_owner_without_trigger(postgres_dsn, "UPDATE audit_log SET seq = %s WHERE seq = %s", (a, b))
    as_owner_without_trigger(postgres_dsn, "UPDATE audit_log SET seq = %s WHERE seq = -1", (b,))
    assert not check(postgres_dsn, tenant).ok


def test_chains_are_per_tenant(postgres_dsn: str, tenant: uuid.UUID) -> None:
    other = uuid.uuid4()
    with tenant_session(postgres_dsn, other) as conn:
        create_tenant(conn, other, "other")
        append_audit(conn, other, "x", {})
        assert verify_chain(conn, other).ok
        assert verify_chain(conn, tenant).rows == 0  # RLS hides the other tenant's chain
    assert check(postgres_dsn, tenant).ok
