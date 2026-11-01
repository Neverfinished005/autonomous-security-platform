"""Repository functions. Every state change writes its audit entry in the same transaction.

Callers pass a connection from `tenant_session`, so all reads and writes are tenant-scoped by RLS.
Merge approvals are only recorded here from verified human sources (Task 012 webhooks); agent code
must never import this module (enforced by a test).
"""

from __future__ import annotations

import dataclasses
import json
import uuid
from datetime import datetime
from typing import Any

import psycopg

from autosp.cost import CostEntry
from autosp.db.audit import append_audit, canonical_json
from autosp.models import Finding, FindingStatus, ModelProvenance, VerificationOutcome
from autosp.state_machine import HumanApproval, Job, State, transition
from autosp.triage import TriageDecision
from autosp.usage import LlmUsage, SandboxUsage, UsageEvent


class ApprovalError(Exception):
    """No recorded human approval matches this job and exact patch."""


def create_tenant(conn: psycopg.Connection, tenant_id: uuid.UUID, name: str) -> None:
    conn.execute("INSERT INTO tenants (id, name) VALUES (%s, %s)", (str(tenant_id), name))
    append_audit(conn, tenant_id, "tenant.created", {"name": name})


# ---------- findings ----------


def _finding_json(f: Finding) -> str:
    return canonical_json(dataclasses.asdict(f))


def finding_from_json(data: dict[str, Any]) -> Finding:
    d = dict(data)
    status = FindingStatus(d.pop("status"))
    d["model_provenance"] = [ModelProvenance(**p) for p in d.get("model_provenance", [])]
    d["created_at"] = datetime.fromisoformat(d["created_at"])
    d["updated_at"] = datetime.fromisoformat(d["updated_at"])
    f = Finding(**d)
    f.status = status  # suppression_reason is already set, so the model's guard still applies
    return f


def save_finding(conn: psycopg.Connection, tenant_id: uuid.UUID, f: Finding) -> None:
    conn.execute(
        """
        INSERT INTO findings (tenant_id, finding_id, assessment_id, source_tool, category,
            location, severity, confidence, status, suppression_reason, cost_to_close, data,
            created_at, updated_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s)
        ON CONFLICT (tenant_id, finding_id) DO UPDATE SET
            status = EXCLUDED.status, suppression_reason = EXCLUDED.suppression_reason,
            cost_to_close = EXCLUDED.cost_to_close, data = EXCLUDED.data,
            updated_at = EXCLUDED.updated_at
        """,
        (
            str(tenant_id),
            f.finding_id,
            f.assessment_id,
            f.source_tool,
            f.category,
            f.location,
            f.severity,
            f.confidence,
            f.status.value,
            f.suppression_reason,
            f.cost_to_close,
            _finding_json(f),
            f.created_at,
            f.updated_at,
        ),
    )
    append_audit(
        conn, tenant_id, "finding.saved", {"finding_id": f.finding_id, "status": f.status.value}
    )


UNRECOVERABLE = "gate details not recoverable for this job (recorded before per-job records)"


@dataclasses.dataclass(frozen=True)
class JobRecord:
    """One job's own result (Task 049). The findings row is only the latest event anywhere."""

    job_id: str
    finding_id: str
    finding_status: str | None
    verification_record: str | None  # JSON text, as on Finding
    patch_ref: str | None
    cost_to_close: float | None
    record_source: str
    note: str | None


_RECORD_COLUMNS = (
    "job_id, finding_id, finding_status, verification_record, patch_ref, cost_to_close, "
    "record_source, note"
)


def _job_record(row: Any) -> JobRecord:
    record = None if row[3] is None else json.dumps(row[3], sort_keys=True)
    return JobRecord(row[0], row[1], row[2], record, row[4], row[5], row[6], row[7])


def latest_job_record(conn: psycopg.Connection, job_id: str) -> JobRecord | None:
    row = conn.execute(
        f"SELECT {_RECORD_COLUMNS} FROM job_records WHERE job_id = %s ORDER BY id DESC LIMIT 1",  # noqa: S608
        (job_id,),
    ).fetchone()
    return _job_record(row) if row else None


def latest_job_records(conn: psycopg.Connection, job_ids: list[str]) -> dict[str, JobRecord]:
    rows = conn.execute(
        f"SELECT DISTINCT ON (job_id) {_RECORD_COLUMNS} FROM job_records "  # noqa: S608
        "WHERE job_id = ANY(%s) ORDER BY job_id, id DESC",
        (job_ids,),
    ).fetchall()
    return {r[0]: _job_record(r) for r in rows}


def append_job_record(
    conn: psycopg.Connection,
    tenant_id: uuid.UUID,
    *,
    job_id: str,
    finding_id: str,
    finding_status: str | None,
    verification_record: str | None,
    patch_ref: str | None = None,
    cost_to_close: float | None = None,
    source: str = "live",
    note: str | None = None,
) -> None:
    conn.execute(
        "INSERT INTO job_records (tenant_id, job_id, finding_id, finding_status, "
        "verification_record, patch_ref, cost_to_close, record_source, note) "
        "VALUES (%s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s)",
        (str(tenant_id), job_id, finding_id, finding_status, verification_record, patch_ref,
         cost_to_close, source, note),
    )  # fmt: skip


def save_job_record(
    conn: psycopg.Connection, tenant_id: uuid.UUID, job_id: str, f: Finding
) -> None:
    """Append this job's result, unless it is the same as its latest version."""
    latest = latest_job_record(conn, job_id)
    record = f.verification_record
    canonical = None if record is None else json.dumps(json.loads(record), sort_keys=True)
    if latest is not None and (
        latest.finding_status,
        latest.verification_record,
        latest.patch_ref,
        latest.cost_to_close,
    ) == (f.status.value, canonical, f.patch_ref, f.cost_to_close):
        return
    append_job_record(
        conn,
        tenant_id,
        job_id=job_id,
        finding_id=f.finding_id,
        finding_status=f.status.value,
        verification_record=canonical,
        patch_ref=f.patch_ref,
        cost_to_close=f.cost_to_close,
    )


def load_job_finding(conn: psycopg.Connection, job_id: str, finding_id: str) -> Finding | None:
    """The finding as this job knows it: its identity, with this job's own result on top. Nothing
    per-job comes from the shared row, so a job with no record has no verification record."""
    finding = load_finding(conn, finding_id)
    if finding is None:
        return None
    latest = latest_job_record(conn, job_id)
    finding.verification_record = latest.verification_record if latest else None
    finding.patch_ref = latest.patch_ref if latest else None
    finding.cost_to_close = latest.cost_to_close if latest else None
    if latest is not None and latest.finding_status is not None:
        finding.status = FindingStatus(latest.finding_status)
    return finding


def link_findings(
    conn: psycopg.Connection, tenant_id: uuid.UUID, assessment_id: str, finding_ids: list[str]
) -> None:
    """Record that this assessment reported these findings (Task 028). Re-linking is a no-op."""
    for fid in finding_ids:
        conn.execute(
            "INSERT INTO finding_assessments (tenant_id, finding_id, assessment_id) "
            "VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
            (str(tenant_id), fid, assessment_id),
        )


def load_finding(conn: psycopg.Connection, finding_id: str) -> Finding | None:
    row = conn.execute("SELECT data FROM findings WHERE finding_id = %s", (finding_id,)).fetchone()
    return finding_from_json(row[0]) if row else None


# ---------- jobs and transitions ----------


def save_job(
    conn: psycopg.Connection, tenant_id: uuid.UUID, job: Job, finding_id: str | None = None
) -> None:
    conn.execute(
        """
        INSERT INTO jobs (tenant_id, job_id, finding_id, state, verification, remediation_attempts)
        VALUES (%s, %s, %s, %s, %s, %s)
        ON CONFLICT (tenant_id, job_id) DO UPDATE SET
            state = EXCLUDED.state, verification = EXCLUDED.verification,
            remediation_attempts = EXCLUDED.remediation_attempts,
            finding_id = COALESCE(EXCLUDED.finding_id, jobs.finding_id), updated_at = now()
        """,
        (
            str(tenant_id),
            job.job_id,
            finding_id,
            job.state.value,
            job.verification.value if job.verification else None,
            job.remediation_attempts,
        ),
    )


def transition_and_persist(
    conn: psycopg.Connection,
    tenant_id: uuid.UUID,
    job: Job,
    to: State,
    approval: HumanApproval | None = None,
) -> None:
    """Apply a policy-checked transition and persist it plus its audit entry atomically."""
    frm = job.state
    transition(job, to, approval)
    save_job(conn, tenant_id, job)
    conn.execute(
        "INSERT INTO job_transitions (tenant_id, job_id, from_state, to_state) "
        "VALUES (%s, %s, %s, %s)",
        (str(tenant_id), job.job_id, frm.value, to.value),
    )
    entry: dict[str, Any] = {"job_id": job.job_id, "from": frm.value, "to": to.value}
    if approval is not None:
        entry["approver"] = approval.approver
    append_audit(conn, tenant_id, "job.transition", entry)


def persist_history(
    conn: psycopg.Connection,
    tenant_id: uuid.UUID,
    job: Job,
    start: int,
    finding_id: str | None = None,
) -> int:
    """Persist transitions already applied in memory (job.history[start:]) with audit entries.

    Used for transitions made inside stages (RED/BLUE/regression/verifier), which apply the state
    machine themselves. Returns the new persisted length of job.history.
    """
    for frm, to in job.history[start:]:
        conn.execute(
            "INSERT INTO job_transitions (tenant_id, job_id, from_state, to_state) "
            "VALUES (%s, %s, %s, %s)",
            (str(tenant_id), job.job_id, frm.value, to.value),
        )
        append_audit(
            conn,
            tenant_id,
            "job.transition",
            {"job_id": job.job_id, "from": frm.value, "to": to.value},
        )
    save_job(conn, tenant_id, job, finding_id)
    return len(job.history)


# ---------- triage, usage, cost ----------


def record_triage(
    conn: psycopg.Connection,
    tenant_id: uuid.UUID,
    decisions: list[TriageDecision],
    assessment_id: str | None = None,
) -> None:
    for d in decisions:
        conn.execute(
            "INSERT INTO triage_decisions (tenant_id, finding_id, rule, reason, proceed, "
            "decided_at, assessment_id) VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (
                str(tenant_id),
                d.finding_id,
                d.rule,
                d.reason,
                d.proceed,
                d.decided_at,
                assessment_id,
            ),
        )
        append_audit(
            conn,
            tenant_id,
            "triage.decision",
            {
                "finding_id": d.finding_id,
                "rule": d.rule,
                "reason": d.reason,
                "proceed": d.proceed,
                "assessment_id": assessment_id,
            },
        )


def record_usage(conn: psycopg.Connection, tenant_id: uuid.UUID, events: list[UsageEvent]) -> None:
    for e in events:
        kind = "llm" if isinstance(e, LlmUsage) else "sandbox"
        conn.execute(
            "INSERT INTO usage_events (tenant_id, job_id, finding_id, kind, event, at) "
            "VALUES (%s, %s, %s, %s, %s::jsonb, %s)",
            (
                str(tenant_id),
                e.job_id,
                e.finding_id,
                kind,
                canonical_json(dataclasses.asdict(e)),
                e.at,
            ),
        )


def record_cost_entries(
    conn: psycopg.Connection, tenant_id: uuid.UUID, entries: list[CostEntry]
) -> None:
    for c in entries:
        conn.execute(
            "INSERT INTO cost_entries "
            "(tenant_id, job_id, finding_id, kind, stage, usd, detail, at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
            (str(tenant_id), c.job_id, c.finding_id, c.kind, c.stage, c.usd, c.detail, c.at),
        )


# ---------- merge approvals ----------


def record_merge_approval(
    conn: psycopg.Connection,
    tenant_id: uuid.UUID,
    *,
    job_id: str,
    finding_id: str,
    approver: str,
    source: str,
    patch_sha256: str,
) -> None:
    if not approver.strip():
        raise ApprovalError("approver identity is required")
    conn.execute(
        "INSERT INTO merge_approvals (tenant_id, job_id, finding_id, approver, source, "
        "patch_sha256) VALUES (%s, %s, %s, %s, %s, %s)",
        (str(tenant_id), job_id, finding_id, approver, source, patch_sha256),
    )
    append_audit(
        conn,
        tenant_id,
        "merge.approved",
        {"job_id": job_id, "approver": approver, "source": source, "patch_sha256": patch_sha256},
    )


def complete_with_approval(
    conn: psycopg.Connection, tenant_id: uuid.UUID, job: Job, patch_sha256: str
) -> HumanApproval:
    """MERGE_REVIEW -> COMPLETED only with a stored approval for this exact patch hash."""
    row = conn.execute(
        "SELECT approver, source FROM merge_approvals WHERE job_id = %s AND patch_sha256 = %s "
        "ORDER BY approved_at DESC LIMIT 1",
        (job.job_id, patch_sha256),
    ).fetchone()
    if row is None:
        raise ApprovalError(f"no human approval recorded for job {job.job_id} and this patch")
    approval = HumanApproval(approver=row[0], note=row[1])
    transition_and_persist(conn, tenant_id, job, State.COMPLETED, approval)
    return approval


# ---------- jobs, usage and GitHub delivery state (Task 019) ----------


def load_job(conn: psycopg.Connection, job_id: str) -> Job | None:
    row = conn.execute(
        "SELECT state, verification, remediation_attempts FROM jobs WHERE job_id = %s", (job_id,)
    ).fetchone()
    if row is None:
        return None
    verification = VerificationOutcome(row[1]) if row[1] else None
    return Job(job_id, state=State(row[0]), verification=verification, remediation_attempts=row[2])


def load_usage(conn: psycopg.Connection, job_id: str) -> list[UsageEvent]:
    """Usage of one job only; other assessments of the same finding are separate jobs."""
    events: list[UsageEvent] = []
    for kind, event in conn.execute(
        "SELECT kind, event FROM usage_events WHERE job_id = %s ORDER BY id", (job_id,)
    ):
        data = dict(event)
        data["at"] = datetime.fromisoformat(data["at"])
        events.append(LlmUsage(**data) if kind == "llm" else SandboxUsage(**data))
    return events


def load_evidence_tier(conn: psycopg.Connection, job_id: str) -> str | None:
    """RED's evidence tier for a job, from its audit entry (None for jobs without RED)."""
    row = conn.execute(
        "SELECT entry->>'evidence_tier' FROM audit_log WHERE kind = 'red.completed' "
        "AND entry->>'job_id' = %s ORDER BY seq DESC LIMIT 1",
        (job_id,),
    ).fetchone()
    return str(row[0]) if row and row[0] else None


def save_pull_request(
    conn: psycopg.Connection,
    tenant_id: uuid.UUID,
    *,
    repo: str,
    number: int,
    job_id: str,
    finding_id: str,
    url: str,
    branch: str,
    head_sha: str,
    patch_sha256: str,
    check_run_id: int,
) -> None:
    conn.execute(
        "INSERT INTO pull_requests (tenant_id, repo, number, job_id, finding_id, url, branch, "
        "head_sha, patch_sha256, check_run_id) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
        (
            str(tenant_id),
            repo,
            number,
            job_id,
            finding_id,
            url,
            branch,
            head_sha,
            patch_sha256,
            check_run_id,
        ),
    )
    append_audit(
        conn,
        tenant_id,
        "pr.recorded",
        {"job_id": job_id, "finding_id": finding_id, "repo": repo, "number": number},
    )


def load_pull_request(conn: psycopg.Connection, repo: str, number: int) -> dict[str, Any] | None:
    cur = conn.execute(
        "SELECT repo, number, job_id, finding_id, url, branch, head_sha, patch_sha256, "
        "check_run_id FROM pull_requests WHERE repo = %s AND number = %s",
        (repo, number),
    )
    row = cur.fetchone()
    if row is None:
        return None
    return dict(zip([c.name for c in cur.description or []], row, strict=True))


def record_group_role(
    conn: psycopg.Connection,
    tenant_id: uuid.UUID,
    group_id: str,
    job_id: str,
    finding_id: str,
    role: str,
) -> None:
    """Task 046: append one membership row (`member`, then at most `left` or `split`)."""
    conn.execute(
        "INSERT INTO job_groups (tenant_id, group_id, job_id, finding_id, role) "
        "VALUES (%s, %s, %s, %s, %s)",
        (str(tenant_id), group_id, job_id, finding_id, role),
    )


def group_members(
    conn: psycopg.Connection, group_id: str, *, include_split: bool = False
) -> list[tuple[str, str]]:
    """(job_id, finding_id) of a group, in join order. By default only the members its PR covers;
    `include_split` adds those that shared the fix attempt but were not verified by it."""
    gone = ("left",) if include_split else ("left", "split")
    rows = conn.execute(
        "SELECT job_id, finding_id FROM job_groups g WHERE group_id = %s AND role = 'member' "
        "AND NOT EXISTS (SELECT 1 FROM job_groups x WHERE x.group_id = g.group_id "
        "AND x.job_id = g.job_id AND x.role = ANY(%s)) ORDER BY created_at, job_id",
        (group_id, list(gone)),
    ).fetchall()
    return [(str(r[0]), str(r[1])) for r in rows]


def job_group(conn: psycopg.Connection, job_id: str, *, include_split: bool = False) -> str | None:
    """The job's latest group, or None. Split members count only with `include_split`."""
    gone = ("left",) if include_split else ("left", "split")
    row = conn.execute(
        "SELECT group_id FROM job_groups g WHERE job_id = %s AND role = 'member' "
        "AND NOT EXISTS (SELECT 1 FROM job_groups x WHERE x.group_id = g.group_id "
        "AND x.job_id = g.job_id AND x.role = ANY(%s)) ORDER BY created_at DESC LIMIT 1",
        (job_id, list(gone)),
    ).fetchone()
    return str(row[0]) if row else None


def group_job_ids(conn: psycopg.Connection, job_id: str) -> list[str]:
    """Every job covered by the same fix as `job_id`: just itself unless it is in a group."""
    group = job_group(conn, job_id)
    return [j for j, _ in group_members(conn, group)] if group else [job_id]


def tenant_for_installation(conn: psycopg.Connection, installation_id: int) -> uuid.UUID | None:
    row = conn.execute(
        "SELECT tenant_id FROM github_installations WHERE installation_id = %s",
        (installation_id,),
    ).fetchone()
    return uuid.UUID(str(row[0])) if row else None


def record_delivery(conn: psycopg.Connection, delivery_id: str, event: str) -> bool:
    """True if this delivery id is new; False if it was seen before (replay)."""
    cur = conn.execute(
        "INSERT INTO webhook_deliveries (delivery_id, event) VALUES (%s, %s) "
        "ON CONFLICT (delivery_id) DO NOTHING",
        (delivery_id, event),
    )
    return cur.rowcount == 1
