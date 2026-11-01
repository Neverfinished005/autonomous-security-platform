"""False-closure sampling and tracking (Task 024).

A false closure is a fix autosp marked verified that a human auditor finds did not close the
finding. At completion, every verified fix gets a deterministic sampling decision, written to the
audit log with its inputs so it can be recomputed. Only a human records a verdict; verdicts are
append-only (a correction is a new row that names the one it corrects) and the latest per job
counts. The rate is always shown with its sample size, and not at all below a minimum.
"""

from __future__ import annotations

import hashlib
import math
import tomllib
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psycopg

from autosp.db import append_audit, latest_job_record

DEFAULT_POLICY = Path(__file__).resolve().parents[2] / "config" / "false_closure.toml"
SAMPLED, NOT_SAMPLED = "false_closure.sampled", "false_closure.not_sampled"
VERDICTS = ("confirmed", "false_closure")
BUCKETS = 10_000


@dataclass(frozen=True)
class SamplingPolicy:
    full_sample_until: int = 20
    rate: float = 0.2
    min_audited_for_rate: int = 10

    def rate_after(self, verified_before: int) -> float:
        return 1.0 if verified_before < self.full_sample_until else self.rate


def load_policy(path: Path = DEFAULT_POLICY) -> SamplingPolicy:
    data = tomllib.loads(path.read_text("utf-8"))
    policy = SamplingPolicy(
        int(data["full_sample_until"]), float(data["rate"]), int(data["min_audited_for_rate"])
    )
    if not 0.0 <= policy.rate <= 1.0 or policy.full_sample_until < 0:
        raise ValueError("false_closure.toml: rate must be within 0..1, threshold >= 0")
    return policy


def bucket(job_id: str) -> int:
    return int(hashlib.sha256(job_id.encode()).hexdigest(), 16) % BUCKETS


def is_sampled(job_id: str, rate: float) -> bool:
    return bucket(job_id) < round(rate * BUCKETS)


class AuditRefused(Exception):
    """A verdict was refused; nothing was written."""


def _decision(conn: psycopg.Connection, job_id: str) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT kind, entry FROM audit_log WHERE kind IN (%s, %s) AND entry->>'job_id' = %s "
        "ORDER BY seq LIMIT 1",
        (SAMPLED, NOT_SAMPLED, job_id),
    ).fetchone()
    return {"sampled": row[0] == SAMPLED, **dict(row[1])} if row else None


def decide(
    conn: psycopg.Connection,
    tenant_id: uuid.UUID,
    job_id: str,
    finding_id: str,
    policy: SamplingPolicy,
) -> bool:
    """Record the sampling decision for a newly verified fix, once; returns whether sampled."""
    if (existing := _decision(conn, job_id)) is not None:
        return bool(existing["sampled"])
    (verified_before,) = conn.execute(
        "SELECT count(*) FROM audit_log WHERE kind IN (%s, %s)", (SAMPLED, NOT_SAMPLED)
    ).fetchone() or (0,)
    rate = policy.rate_after(int(verified_before))
    sampled = is_sampled(job_id, rate)
    append_audit(
        conn,
        tenant_id,
        SAMPLED if sampled else NOT_SAMPLED,
        {
            "job_id": job_id,
            "finding_id": finding_id,
            "verified_before": int(verified_before),
            "rate": rate,
            "bucket": bucket(job_id),
            "rule": f"sha256(job_id) mod {BUCKETS} < round(rate * {BUCKETS})",
        },
    )
    return sampled


def record_verdict(
    conn: psycopg.Connection,
    tenant_id: uuid.UUID,
    job_id: str,
    verdict: str,
    auditor: str,
    notes: str = "",
    evidence_ref: str | None = None,
    corrects_id: int | None = None,
) -> int:
    """A human auditor's verdict on a sampled, completed, verified fix. Returns the new row id."""
    if verdict not in VERDICTS:
        raise AuditRefused(f"verdict must be one of {', '.join(VERDICTS)}")
    if not auditor.strip():
        raise AuditRefused("auditor must not be blank")
    if verdict == "false_closure" and not notes.strip():
        raise AuditRefused("a false_closure verdict needs notes saying what was found")
    if corrects_id is not None and not notes.strip():
        raise AuditRefused("a correction needs notes giving the reason")
    decision = _decision(conn, job_id)
    if decision is None or not decision["sampled"]:
        raise AuditRefused(f"job {job_id} was not sampled for audit")
    job = conn.execute(
        "SELECT state, finding_id FROM jobs WHERE job_id = %s",
        (job_id,),
    ).fetchone()
    own = latest_job_record(conn, job_id)  # Task 049: this job's status, not the latest anywhere
    if job is None or job[0] != "COMPLETED" or own is None or own.finding_status != "verified":
        raise AuditRefused(f"job {job_id} is not a completed, verified fix")
    if corrects_id is not None:
        target = conn.execute(
            "SELECT 1 FROM false_closure_audits WHERE id = %s AND job_id = %s",
            (corrects_id, job_id),
        ).fetchone()
        if target is None:
            raise AuditRefused(f"verdict {corrects_id} does not exist for job {job_id}")
    row = conn.execute(
        "INSERT INTO false_closure_audits (tenant_id, job_id, finding_id, verdict, auditor, notes, "
        "evidence_ref, corrects_id) VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
        (
            str(tenant_id),
            job_id,
            job[1],
            verdict,
            auditor.strip(),
            notes,
            evidence_ref,
            corrects_id,
        ),
    ).fetchone()
    assert row is not None
    append_audit(
        conn,
        tenant_id,
        "false_closure.verdict",
        {
            "id": row[0],
            "job_id": job_id,
            "finding_id": job[1],
            "verdict": verdict,
            "auditor": auditor.strip(),
            "corrects_id": corrects_id,
            "gates_available": bool(own.verification_record),  # Task 049
        },
    )
    return int(row[0])


def pending(conn: psycopg.Connection) -> list[str]:
    """Sampled jobs without any verdict yet, oldest first."""
    rows = conn.execute(
        "SELECT entry->>'job_id' FROM audit_log a WHERE kind = %s AND NOT EXISTS "
        "(SELECT 1 FROM false_closure_audits v WHERE v.job_id = a.entry->>'job_id') ORDER BY seq",
        (SAMPLED,),
    )
    return [str(r[0]) for r in rows]


def verdict_for(conn: psycopg.Connection, job_id: str) -> str | None:
    row = conn.execute(
        "SELECT verdict FROM false_closure_audits WHERE job_id = %s ORDER BY id DESC LIMIT 1",
        (job_id,),
    ).fetchone()
    return str(row[0]) if row else None


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval for k successes in n trials."""
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return (max(0.0, centre - half), min(1.0, centre + half))


@dataclass(frozen=True)
class Summary:
    verified: int
    sampled: int
    audited: int
    pending: int
    false_closures: int
    min_audited_for_rate: int

    @property
    def rate(self) -> float | None:
        if self.audited < self.min_audited_for_rate:
            return None
        return self.false_closures / self.audited

    @property
    def interval(self) -> tuple[float, float] | None:
        return wilson(self.false_closures, self.audited) if self.rate is not None else None

    def as_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "sampled": self.sampled,
            "audited": self.audited,
            "pending": self.pending,
            "false_closures": self.false_closures,
            "rate": self.rate,
            "interval_95": list(self.interval) if self.interval else None,
            "note": None if self.rate is not None else self.too_small(),
        }

    def too_small(self) -> str:
        return (
            f"sample too small to state a rate ({self.audited} audited, "
            f"needs {self.min_audited_for_rate})"
        )

    def lines(self) -> list[str]:
        out = [
            f"- Verified fixes: {self.verified}; sampled for audit: {self.sampled}; "
            f"audited: {self.audited}; pending: {self.pending}",
            f"- False closures found: {self.false_closures}",
        ]
        if self.rate is None or self.interval is None:
            out.append(f"- Rate: {self.too_small()}")
        else:
            lo, hi = self.interval
            out.append(
                f"- False-closure rate: {self.rate:.1%} "
                f"(95% interval {lo:.1%}-{hi:.1%}, n={self.audited})"
            )
        return out


def summary(conn: psycopg.Connection, policy: SamplingPolicy) -> Summary:
    counts: dict[str, int] = dict(
        conn.execute(
            "SELECT kind, count(*) FROM audit_log WHERE kind IN (%s, %s) GROUP BY kind",
            (SAMPLED, NOT_SAMPLED),
        ).fetchall()
    )
    latest = conn.execute(
        "SELECT DISTINCT ON (job_id) job_id, verdict FROM false_closure_audits "
        "ORDER BY job_id, id DESC"
    ).fetchall()
    sampled = int(counts.get(SAMPLED, 0))
    return Summary(
        verified=sampled + int(counts.get(NOT_SAMPLED, 0)),
        sampled=sampled,
        audited=len(latest),
        pending=len(pending(conn)),
        false_closures=sum(1 for _, v in latest if v == "false_closure"),
        min_audited_for_rate=policy.min_audited_for_rate,
    )
