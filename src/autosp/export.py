"""Assessment report and audit-trail export (Task 015).

Everything is read through a tenant session, so RLS scopes the export to one tenant. The export
includes the audit-chain verification result and chain head; a broken chain is reported first.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psycopg

from autosp.db import latest_job_records, tenant_session, verify_chain
from autosp.false_closure import load_policy, summary
from autosp.report import LIMITATIONS


@dataclass(frozen=True)
class ExportResult:
    json_path: Path
    md_path: Path
    chain_ok: bool
    found: bool


def _rows(conn: psycopg.Connection, sql: str, params: tuple[Any, ...]) -> list[dict[str, Any]]:
    cur = conn.execute(sql, params)
    cols = [c.name for c in cur.description or []]
    return [dict(zip(cols, row, strict=True)) for row in cur.fetchall()]


def collect(conn: psycopg.Connection, tenant_id: uuid.UUID, assessment_id: str) -> dict[str, Any]:
    assessment = _rows(
        conn,
        "SELECT assessment_id, project_id, scope, created_at FROM assessments "
        "WHERE assessment_id = %s",
        (assessment_id,),
    )
    findings = _rows(
        conn,
        "SELECT finding_id, source_tool, category, location, severity, status, suppression_reason "
        "FROM findings f WHERE EXISTS (SELECT 1 FROM finding_assessments l "
        "WHERE l.finding_id = f.finding_id AND l.assessment_id = %s) ORDER BY finding_id",
        (assessment_id,),
    )
    fids = [f["finding_id"] for f in findings]
    # Only this assessment's jobs (Task 023): exact ids, never a prefix match.
    jobs = _rows(
        conn,
        "SELECT job_id, finding_id, state, verification, remediation_attempts FROM jobs "
        "WHERE job_id = 'job-' || %s || '-' || finding_id ORDER BY job_id",
        (assessment_id,),
    )
    jids = [j["job_id"] for j in jobs]
    # Task 049: status, cost and record are this assessment's job's. A finding with no job here
    # (suppressed) keeps its own status and has no record.
    own = latest_job_records(conn, jids)
    job_by_finding = {j["finding_id"]: j["job_id"] for j in jobs}
    for f in findings:
        record = own.get(job_by_finding.get(f["finding_id"], ""))
        f["status"] = (record.finding_status if record else None) or f["status"]
        f["cost_to_close"] = record.cost_to_close if record else None
        f["verification_record"] = record.verification_record if record else None
        f["record_source"] = record.record_source if record else None
    transitions = _rows(
        conn,
        "SELECT job_id, from_state, to_state, at FROM job_transitions WHERE job_id = ANY(%s) "
        "ORDER BY id",
        (jids,),
    )
    decisions = _rows(
        conn,
        "SELECT finding_id, rule, reason, proceed, decided_at FROM triage_decisions "
        "WHERE assessment_id = %s ORDER BY id",
        (assessment_id,),
    )
    # Decisions recorded before Task 029 whose assessment the audit log could not prove: shown
    # separately and labelled, never dropped and never attributed to this assessment.
    legacy_decisions = _rows(
        conn,
        "SELECT finding_id, rule, reason, proceed, decided_at FROM triage_decisions "
        "WHERE assessment_id IS NULL AND finding_id = ANY(%s) ORDER BY id",
        (fids,),
    )
    approvals = _rows(
        conn,
        "SELECT job_id, finding_id, approver, source, patch_sha256, approved_at "
        "FROM merge_approvals WHERE job_id = ANY(%s) ORDER BY id",
        (jids,),
    )
    costs = _rows(
        conn,
        "SELECT finding_id, kind, stage, usd FROM cost_entries WHERE job_id = ANY(%s)",
        (jids,),
    )
    audit = _rows(
        conn,
        "SELECT seq, at, kind, entry, hash FROM audit_log WHERE entry->>'assessment_id' = %s "
        "OR entry->>'finding_id' = ANY(%s) OR entry->>'job_id' = ANY(%s) ORDER BY seq",
        (assessment_id, fids, jids),
    )
    false_closure = summary(conn, load_policy()).as_dict()  # tenant-wide, with its sample size
    head = conn.execute("SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    chain = verify_chain(conn, tenant_id)

    per_finding: dict[str, dict[str, Any]] = {}
    for c in costs:
        agg = per_finding.setdefault(
            c["finding_id"], {"total_usd": 0.0, "unpriced_entries": 0, "by_component": {}}
        )
        if c["usd"] is None:
            agg["unpriced_entries"] += 1
        else:
            agg["total_usd"] += c["usd"]
            agg["by_component"][c["kind"]] = agg["by_component"].get(c["kind"], 0.0) + c["usd"]
    priced = [v for v in per_finding.values() if v["unpriced_entries"] == 0]

    raw_hashes = sorted(
        {a["entry"]["raw_sha256"] for a in audit if a["kind"] == "assessment.ingested"}
    )
    prs = [a["entry"] for a in audit if a["kind"] == "pr.opened"]
    return {
        "assessment": assessment[0] if assessment else None,
        "raw_report_sha256": raw_hashes,
        "findings": findings,
        "triage_decisions": decisions,
        "triage_decisions_unknown_assessment": legacy_decisions,
        "jobs": jobs,
        "transitions": transitions,
        "pull_requests": prs,
        "approvals": approvals,
        "cost": {
            "per_finding": per_finding,
            "total_priced_usd": sum(v["total_usd"] for v in priced),
            "findings_with_unpriced_entries": sorted(
                k for k, v in per_finding.items() if v["unpriced_entries"]
            ),
        },
        "false_closure": false_closure,
        "audit_entries": audit,
        "integrity": {
            "chain_ok": chain.ok,
            "chain_rows": chain.rows,
            "broken_at_seq": chain.broken_at_seq,
            "reason": chain.reason,
            "chain_head_sha256": head[0] if head else None,
        },
        "exported_at": datetime.now(UTC).isoformat(),
    }


def render_markdown(data: dict[str, Any]) -> str:
    integrity = data["integrity"]
    lines = [f"# Assessment export: {data['assessment']['assessment_id']}", ""]
    if not integrity["chain_ok"]:
        lines += [
            "**AUDIT CHAIN BROKEN** at seq "
            f"{integrity['broken_at_seq']}: {integrity['reason']}. Do not rely on this record.",
            "",
        ]
    lines += [
        f"- Project: {data['assessment']['project_id']}",
        f"- Raw reports: {', '.join(data['raw_report_sha256']) or 'none'}",
        f"- Audit chain: {'verified' if integrity['chain_ok'] else 'BROKEN'} "
        f"({integrity['chain_rows']} rows, head {integrity['chain_head_sha256']})",
        "",
        "## Findings",
        "| Finding | Class | Location | Status | Job state | Cost to close |",
        "|---|---|---|---|---|---|",
    ]
    state_by_finding = {j["finding_id"]: j["state"] for j in data["jobs"]}
    for f in data["findings"]:
        cost = f["cost_to_close"]
        cost_s = f"${cost:.4f}" if cost is not None else "not closed / incomplete"
        lines.append(
            f"| {f['finding_id']} | {f['category']} | `{f['location']}` | {f['status']} | "
            f"{state_by_finding.get(f['finding_id'], '-')} | {cost_s} |"
        )
    suppressed = [f for f in data["findings"] if f["status"] == "suppressed"]
    lines += ["", "## Suppressed findings"]
    lines += [f"- {f['finding_id']}: {f['suppression_reason']}" for f in suppressed] or ["- none"]
    legacy = data.get("triage_decisions_unknown_assessment") or []
    if legacy:
        lines += ["", "## Triage decisions recorded before Task 029 (assessment unknown)"]
        lines += [f"- {d['finding_id']}: {d['rule']} ({d['reason']})" for d in legacy]
    lines += ["", "## Approvals"]
    lines += [
        f"- {a['job_id']}: approved by {a['approver']} ({a['source']}), patch {a['patch_sha256']}"
        for a in data["approvals"]
    ] or ["- none"]
    cost = data["cost"]
    lines += ["", "## Cost", f"- Total (fully priced findings): ${cost['total_priced_usd']:.4f}"]
    if cost["findings_with_unpriced_entries"]:
        lines.append(
            "- Findings with unpriced usage (excluded from the total, not counted as $0): "
            + ", ".join(cost["findings_with_unpriced_entries"])
        )
    fc = data["false_closure"]
    lines += ["", "## False-closure audit (tenant-wide)"]
    lines.append(
        f"- Verified fixes: {fc['verified']}; sampled: {fc['sampled']}; audited: {fc['audited']}; "
        f"pending: {fc['pending']}; false closures: {fc['false_closures']}"
    )
    if fc["rate"] is None:
        lines.append(f"- Rate: {fc['note']}")
    else:
        lo, hi = fc["interval_95"]
        lines.append(f"- Rate: {fc['rate']:.1%} (95% interval {lo:.1%}-{hi:.1%})")
    lines += ["", "## Limitations"] + [f"- {item}" for item in LIMITATIONS]
    lines += ["", f"Exported {data['exported_at']}."]
    return "\n".join(lines) + "\n"


def export_assessment(
    dsn: str, tenant_id: uuid.UUID, assessment_id: str, out_dir: Path
) -> ExportResult:
    with tenant_session(dsn, tenant_id) as conn:
        data = collect(conn, tenant_id, assessment_id)
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "assessment.json"
    md_path = out_dir / "assessment.md"
    if data["assessment"] is None:
        return ExportResult(json_path, md_path, data["integrity"]["chain_ok"], found=False)
    json_path.write_text(json.dumps(data, indent=2, sort_keys=True, default=str), "utf-8")
    md_path.write_text(render_markdown(data), "utf-8")
    return ExportResult(json_path, md_path, data["integrity"]["chain_ok"], found=True)
