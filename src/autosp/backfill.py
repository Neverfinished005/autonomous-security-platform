"""Backfill per-job records (Task 049). States what can't be recovered; never guesses.

The audit log kept each job's outcome but never its gates or hashes, and the shared findings row
kept only the latest write. A job's record is copied only with proof that it is that job's:

  report file   job id and outcome match, gates are present, and the patch hash matches the job's PR
                or approval where one exists
  findings row  its patch hash matches the job's PR or approval. A matching time is not proof.

Otherwise the job is `not-recoverable`, with the reason. Safe to re-run: a job that already has a
record is left alone. Report files are not hash-chained, so each copy is labelled and its sha256
goes in an audit entry.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import psycopg

from autosp.db import append_audit, append_job_record, latest_job_records, tenant_session

TIME_WINDOW_S = 120.0
STATUS_FROM_STATE = {
    "MERGE_REVIEW": "remediation-ready",
    "COMPLETED": "verified",
    "ROLLED_BACK": "confirmed",
}


@dataclass(frozen=True)
class Plan:
    job_id: str
    finding_id: str
    state: str
    status: str | None
    source: str
    record: dict[str, Any] | None
    reason: str
    source_sha256: str | None = None


def load_reports(artifacts: Path) -> dict[str, list[tuple[dict[str, Any], str]]]:
    """Every readable report under `artifacts`, by job id, with each file's sha256."""
    found: dict[str, list[tuple[dict[str, Any], str]]] = {}
    for path in sorted(artifacts.rglob("reports/*.json")):
        raw = path.read_bytes()
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        job_id = data.get("job_id") if isinstance(data, dict) else None
        if isinstance(job_id, str):
            found.setdefault(job_id, []).append((data, hashlib.sha256(raw).hexdigest()))
    return found


def record_from_report(data: dict[str, Any]) -> dict[str, Any]:
    keep = (
        "patch_sha256",
        "red_test_sha256",
        "gates",
        "profile",
        "upgrade",
        "rescan",
        "gate2_rule",
    )
    return {"outcome": data.get("verification_outcome"), **{k: data.get(k) for k in keep}}


def classify(
    job: dict[str, Any],
    reports: list[tuple[dict[str, Any], str]],
    shared: dict[str, Any],
    expected: set[str],
    closed_status: str | None,
    verified_at: datetime | None,
) -> Plan:
    """What may be said about one job. `expected` is the patch hashes on its PR and approvals."""
    status = closed_status or STATUS_FROM_STATE.get(job["state"])
    base = (job["job_id"], job["finding_id"], job["state"], status)
    outcome = job["verification"]
    if outcome is None and verified_at is None:
        return Plan(*base, "none-needed", None, "never verified")
    refused = "no report file for this job"
    candidates = sorted(reports, key=lambda r: str(r[0].get("generated_at") or ""), reverse=True)
    for data, sha in candidates:
        if not data.get("gates"):
            refused = "report file has no gates"
        elif data.get("verification_outcome") != outcome:
            refused = "report file's outcome differs from the job's"
        elif expected and data.get("patch_sha256") not in expected:
            refused = "report file's patch hash differs from the job's"
        else:
            return Plan(*base, "report-file", record_from_report(data), "report file checks", sha)
    hash_ok = bool(expected) and shared.get("patch_sha256") in expected
    if hash_ok and shared.get("outcome") == outcome:
        return Plan(*base, "finding-row-hash", shared, "findings row patch hash matches the job")
    at = shared.get("at")
    if at and verified_at is not None:
        gap = abs(datetime.fromisoformat(str(at)).timestamp() - verified_at.timestamp())
        if gap < TIME_WINDOW_S:
            refused = "findings row matches only by time, which is not proof it is this job's"
    return Plan(*base, "not-recoverable", None, refused)


def _plans(
    conn: psycopg.Connection, reports: dict[str, list[tuple[dict[str, Any], str]]]
) -> list[Plan]:
    jobs = conn.execute(
        "SELECT job_id, finding_id, state, verification FROM jobs ORDER BY job_id"
    ).fetchall()
    done = latest_job_records(conn, [j[0] for j in jobs])
    plans = []
    for job_id, finding_id, state, verification in jobs:
        if job_id in done:
            continue
        row = conn.execute(
            "SELECT data->>'verification_record' FROM findings WHERE finding_id = %s", (finding_id,)
        ).fetchone()
        expected = {
            str(r[0])
            for r in conn.execute(
                "SELECT patch_sha256 FROM pull_requests WHERE job_id = %s "
                "AND branch LIKE 'autosp/fix/%%' UNION SELECT patch_sha256 FROM merge_approvals "
                "WHERE job_id = %s",
                (job_id, job_id),
            )
        }
        closed = conn.execute(
            "SELECT entry->>'status' FROM audit_log WHERE kind = 'finding.closed' "
            "AND entry->>'job_id' = %s ORDER BY seq DESC LIMIT 1",
            (job_id,),
        ).fetchone()
        verified = conn.execute(
            "SELECT max(at) FROM audit_log WHERE kind = 'verification.completed' "
            "AND entry->>'job_id' = %s",
            (job_id,),
        ).fetchone()
        info = {"job_id": job_id, "finding_id": finding_id, "state": state,
                "verification": verification}  # fmt: skip
        plans.append(
            classify(
                info,
                reports.get(job_id, []),
                json.loads((row[0] if row else None) or "{}"),
                expected,
                str(closed[0]) if closed and closed[0] else None,
                verified[0] if verified else None,
            )
        )
    return plans


def run(dsn: str, tenant_id: uuid.UUID, artifacts: Path, *, dry_run: bool) -> list[Plan]:
    """Plan, and unless `dry_run`, append one record and one audit entry per job."""
    reports = load_reports(artifacts)
    with tenant_session(dsn, tenant_id) as conn:
        plans = _plans(conn, reports)
        if dry_run:
            return plans
        for p in plans:
            append_job_record(
                conn,
                tenant_id,
                job_id=p.job_id,
                finding_id=p.finding_id,
                finding_status=p.status,
                verification_record=json.dumps(p.record, sort_keys=True) if p.record else None,
                source=p.source,
                note=p.reason,
            )
            append_audit(
                conn,
                tenant_id,
                "job_record.backfilled",
                {
                    "job_id": p.job_id,
                    "finding_id": p.finding_id,
                    "source": p.source,
                    "reason": p.reason,
                    "source_sha256": p.source_sha256,
                },
            )
    return plans


def repair_rejected(dsn: str, tenant_id: uuid.UUID, *, dry_run: bool) -> list[str]:
    """Task 050: a REJECTED job whose record still says `remediation-ready` gets one new version
    saying `unresolved`, keeping its evidence. A null status stays null: nothing proves more."""
    with tenant_session(dsn, tenant_id) as conn:
        jobs = [
            str(r[0])
            for r in conn.execute(
                "SELECT job_id FROM jobs WHERE state = 'REJECTED' ORDER BY job_id"
            )
        ]
        stale = [
            r
            for r in latest_job_records(conn, jobs).values()
            if r.finding_status == "remediation-ready"
        ]
        if dry_run:
            return [r.job_id for r in stale]
        for r in stale:
            append_job_record(
                conn,
                tenant_id,
                job_id=r.job_id,
                finding_id=r.finding_id,
                finding_status="unresolved",
                verification_record=r.verification_record,
                patch_ref=r.patch_ref,
                cost_to_close=r.cost_to_close,
                source=r.record_source,
                note="repaired: the job was rejected before rejection updated its record",
            )
            entry = {"job_id": r.job_id, "finding_id": r.finding_id, "status": "unresolved"}
            append_audit(conn, tenant_id, "job_record.repaired", entry)
    return [r.job_id for r in stale]


def summary(plans: list[Plan]) -> list[str]:
    """Counts by source, state and reason, for the operator to read before a real run."""
    total = Counter((p.source, p.state, p.reason) for p in plans)
    lines = [f"Jobs without a record: {len(plans)}"]
    lines += [
        f"  {count:>3}  {source:<17} {state:<20} {reason}"
        for (source, state, reason), count in sorted(total.items())
    ]
    return lines
