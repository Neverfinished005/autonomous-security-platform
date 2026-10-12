"""Hash-chained, append-only audit log (per tenant).

hash = sha256(prev_hash + canonical_json({tenant_id, at, kind, entry})). The first row of a tenant
chains from GENESIS. UPDATE/DELETE are blocked by a trigger and by privileges; verify_chain()
detects edits, deletions and reordering if those protections are bypassed. Deleting the newest row
is only detectable once chain heads are anchored externally (S3 Object Lock, later).
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import psycopg

GENESIS = "0" * 64


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _hash(prev_hash: str, tenant_id: str, at: str, kind: str, entry: dict[str, Any]) -> str:
    body = canonical_json({"tenant_id": tenant_id, "at": at, "kind": kind, "entry": entry})
    return hashlib.sha256((prev_hash + body).encode()).hexdigest()


def append_audit(
    conn: psycopg.Connection, tenant_id: uuid.UUID, kind: str, entry: dict[str, Any]
) -> str:
    """Append one entry in the caller's transaction. Returns the new chain head hash."""
    tid = str(tenant_id)
    conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (tid,))  # serialize per tenant
    row = conn.execute(
        "SELECT hash FROM audit_log WHERE tenant_id = %s ORDER BY seq DESC LIMIT 1", (tid,)
    ).fetchone()
    prev = row[0] if row else GENESIS
    at = datetime.now(UTC).isoformat()
    entry_json = json.loads(canonical_json(entry))
    digest = _hash(prev, tid, at, kind, entry_json)
    conn.execute(
        "INSERT INTO audit_log (tenant_id, at, kind, entry, prev_hash, hash) "
        "VALUES (%s, %s, %s, %s::jsonb, %s, %s)",
        (tid, at, kind, canonical_json(entry_json), prev, digest),
    )
    return digest


@dataclass(frozen=True)
class ChainCheck:
    ok: bool
    rows: int
    broken_at_seq: int | None = None
    reason: str = ""


def verify_chain(conn: psycopg.Connection, tenant_id: uuid.UUID) -> ChainCheck:
    tid = str(tenant_id)
    rows = conn.execute(
        "SELECT seq, at, kind, entry, prev_hash, hash FROM audit_log "
        "WHERE tenant_id = %s ORDER BY seq",
        (tid,),
    ).fetchall()
    prev = GENESIS
    for seq, at, kind, entry, prev_hash, digest in rows:
        at_s = at.astimezone(UTC).isoformat() if isinstance(at, datetime) else str(at)
        if prev_hash != prev:
            return ChainCheck(False, len(rows), seq, "prev_hash does not match previous row")
        if _hash(prev, tid, at_s, kind, entry) != digest:
            return ChainCheck(False, len(rows), seq, "row content does not match its hash")
        prev = digest
    return ChainCheck(True, len(rows))
