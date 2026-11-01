"""Compliance evidence mapping (Task 042, Phase B1).

Maps each verified, merged fix (job COMPLETED: verified, approved by a human on the exact patch
hash, merged) and its audit trail to the SOC 2 / ISO/IEC 27001 controls it can support, and writes
an auditor-readable bundle. The mapping lives in config/compliance_controls.toml, never in code.
This is supporting evidence only: never a certification, attestation or audit opinion, and never a
claim that the application is secure (AGENTS.md: "supports evidence for"). No model calls.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import tomllib
import uuid
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import psycopg

from autosp.db import (
    UNRECOVERABLE,
    append_audit,
    group_job_ids,
    latest_job_record,
    tenant_session,
    verify_chain,
)

DEFAULT_PATH = Path(__file__).resolve().parents[2] / "config" / "compliance_controls.toml"
EVIDENCE_KINDS = frozenset(
    {
        "finding_detected",
        "reproduced",
        "verified",
        "human_approved",
        "merged",
        "regression_test_retained",
    }
)
REVIEWED = "advisor-reviewed"


def disclaimer(status: str) -> str:
    return (
        "Supporting evidence only. This is not a certification, attestation or audit opinion, and "
        f"it does not show that the application is secure. Control mappings: {status}."
    )


class MappingError(ValueError):
    """config/compliance_controls.toml is incomplete or uses an unknown evidence kind."""


@dataclass(frozen=True)
class Control:
    id: str
    framework: str
    title: str
    evidence: tuple[str, ...]
    relates: str


@dataclass(frozen=True)
class Mapping:
    status: str
    reviewed_by: str
    reviewed_on: str
    controls: tuple[Control, ...]
    sha256: str
    text: str

    @property
    def pending(self) -> bool:
        return self.status != REVIEWED


def load_mapping(path: Path = DEFAULT_PATH) -> Mapping:
    text = path.read_text("utf-8")
    data = tomllib.loads(text)
    status = str(data.get("status", "")).strip()
    if not status:
        raise MappingError("compliance_controls.toml: status is required")
    if status == REVIEWED and not (data.get("reviewed_by") and data.get("reviewed_on")):
        raise MappingError("compliance_controls.toml: advisor-reviewed needs reviewed_by and _on")
    controls = []
    for c in data.get("control", []):
        missing = [k for k in ("id", "framework", "title", "evidence", "relates") if not c.get(k)]
        if missing:
            raise MappingError(f"compliance_controls.toml: control missing {', '.join(missing)}")
        unknown = set(c["evidence"]) - EVIDENCE_KINDS
        if unknown:
            raise MappingError(f"compliance_controls.toml: unknown evidence {sorted(unknown)}")
        controls.append(
            Control(c["id"], c["framework"], c["title"], tuple(c["evidence"]), c["relates"])
        )
    if not controls:
        raise MappingError("compliance_controls.toml: no controls defined")
    return Mapping(
        status,
        str(data.get("reviewed_by", "")),
        str(data.get("reviewed_on", "")),
        tuple(controls),
        hashlib.sha256(text.encode()).hexdigest(),
        text,
    )


def _rows(conn: psycopg.Connection, sql: str, params: tuple[Any, ...]) -> list[dict[str, Any]]:
    cur = conn.execute(sql, params)
    cols = [c.name for c in cur.description or []]
    return [dict(zip(cols, r, strict=True)) for r in cur.fetchall()]


def _fix_evidence(conn: psycopg.Connection, job: dict[str, Any]) -> dict[str, Any]:
    """Everything recorded for one COMPLETED job, and which evidence kinds it actually has."""
    job_id, finding_id = job["job_id"], job["finding_id"]
    finding = conn.execute(
        "SELECT category, location, source_tool FROM findings WHERE finding_id = %s",
        (finding_id,),
    ).fetchone()
    audits = _rows(
        conn,
        "SELECT seq, at, kind, entry, hash FROM audit_log WHERE entry->>'job_id' = %s ORDER BY seq",
        (job_id,),
    )
    kinds = {a["kind"]: a["entry"] for a in audits}
    approvals = _rows(
        conn,
        "SELECT approver, source, patch_sha256, approved_at FROM merge_approvals "
        "WHERE job_id = %s ORDER BY id",
        (job_id,),
    )
    pr = conn.execute(  # the fix PR only; a group's is recorded under one member (Task 046)
        "SELECT url, head_sha FROM pull_requests WHERE job_id = ANY(%s) "
        "AND branch LIKE 'autosp/fix/%%' ORDER BY created_at DESC LIMIT 1",
        (group_job_ids(conn, job_id),),
    ).fetchone()
    ingested = _rows(
        conn,
        "SELECT a.entry->>'raw_sha256' AS raw FROM audit_log a JOIN "
        "finding_assessments l ON l.assessment_id = a.entry->>'assessment_id' "
        "WHERE a.kind = 'assessment.ingested' AND l.finding_id = %s AND "
        "'job-' || l.assessment_id || '-' || l.finding_id = %s",
        (finding_id, job_id),
    )
    own = latest_job_record(conn, job_id)  # Task 049: never the shared findings row
    record = json.loads((own.verification_record if own else None) or "{}")
    approved_hashes = {a["patch_sha256"] for a in approvals}
    # A cross-check, not the source: the job's record must be for the patch a human approved.
    own_record = record if record.get("patch_sha256") in approved_hashes else None
    red = kinds.get("red.completed") or {}
    have = {
        "finding_detected": bool(ingested),
        "reproduced": red.get("evidence_tier") == "E2",
        "verified": (kinds.get("verification.completed") or {}).get("outcome") == "VERIFIED_FIXED"
        and bool(record),
        "human_approved": bool(approvals),
        "merged": job["state"] == "COMPLETED" and pr is not None,
        "regression_test_retained": "retention.merged" in kinds,
    }
    return {
        "job_id": job_id,
        "finding_id": finding_id,
        "category": finding[0] if finding else None,
        "location": finding[1] if finding else None,
        "scanner": finding[2] if finding else None,
        "scanner_input_sha256": sorted({i["raw"] for i in ingested}),
        "evidence_tier": red.get("evidence_tier"),
        "pull_request": pr[0] if pr else None,
        "merged_head": pr[1] if pr else None,
        "approvals": [{**a, "approved_at": a["approved_at"].isoformat()} for a in approvals],
        "verification_record": own_record,
        "verification_record_note": None if own_record else UNRECOVERABLE,
        "record_source": own.record_source if own else "not-recoverable",
        "evidence_kinds": sorted(k for k, v in have.items() if v),
        "audit_entries": [
            {"seq": a["seq"], "at": a["at"].isoformat(), "kind": a["kind"], "hash": a["hash"]}
            for a in audits
        ],
    }


def collect(
    conn: psycopg.Connection,
    tenant_id: uuid.UUID,
    mapping: Mapping,
    since: date | None = None,
    until: date | None = None,
) -> dict[str, Any]:
    jobs = _rows(
        conn,
        "SELECT job_id, finding_id, state, updated_at FROM jobs "
        "WHERE (%s::date IS NULL OR updated_at::date >= %s::date) "
        "AND (%s::date IS NULL OR updated_at::date <= %s::date) ORDER BY job_id",
        (since, since, until, until),
    )
    included = [j for j in jobs if j["state"] == "COMPLETED"]
    excluded: dict[str, int] = {}
    for j in jobs:
        if j["state"] != "COMPLETED":
            excluded[j["state"]] = excluded.get(j["state"], 0) + 1
    recs = conn.execute(
        "SELECT count(*) FROM audit_log WHERE kind = 'recommendation.created'"
    ).fetchone()
    fixes = [_fix_evidence(conn, j) for j in included]
    controls = []
    for c in mapping.controls:
        rows = []
        for f in fixes:
            present = [k for k in c.evidence if k in f["evidence_kinds"]]
            if present:
                rows.append(
                    {
                        "job_id": f["job_id"],
                        "present": present,
                        "missing": [k for k in c.evidence if k not in present],
                    }
                )
        controls.append(
            {
                "id": c.id,
                "framework": c.framework,
                "title": c.title,
                "relates": c.relates,
                "evidence_kinds": list(c.evidence),
                "fixes": rows,
            }
        )
    chain = verify_chain(conn, tenant_id)
    head = conn.execute("SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    return {
        "disclaimer": disclaimer(mapping.status),
        "mapping_status": mapping.status,
        "mapping_sha256": mapping.sha256,
        "tenant_id": str(tenant_id),
        "range": {"since": str(since) if since else None, "until": str(until) if until else None},
        "fixes": fixes,
        "excluded": {
            "jobs_not_completed_by_state": excluded,
            "rolled_back": [j["job_id"] for j in jobs if j["state"] == "ROLLED_BACK"],  # Task 045
            "recommendations": int(recs[0]) if recs else 0,
            "reason": "only verified, human-approved and merged fixes (COMPLETED) are evidence "
            "here; a rolled-back fix was undone and is not; recommendations are advice, not fixes",
        },
        "controls": controls,
        "integrity": {
            "chain_ok": chain.ok,
            "chain_rows": chain.rows,
            "broken_at_seq": chain.broken_at_seq,
            "reason": chain.reason,
            "chain_head_sha256": head[0] if head else None,
        },
        "generated_at": datetime.now(UTC).isoformat(),
    }


def _banner(data: dict[str, Any]) -> list[str]:
    lines = [f"> **{data['disclaimer']}**", ""]
    if data["mapping_status"] != REVIEWED:
        lines += [
            "> **MAPPING PENDING COMPLIANCE-ADVISOR REVIEW.** Do not rely on the control "
            "mappings until an advisor has reviewed them.",
            "",
        ]
    integrity = data["integrity"]
    if not integrity["chain_ok"]:
        lines = [
            f"**AUDIT CHAIN BROKEN** at seq {integrity['broken_at_seq']}: "
            f"{integrity['reason']}. Do not rely on this bundle.",
            "",
            *lines,
        ]
    return lines


def render_readme(data: dict[str, Any]) -> str:
    ex = data["excluded"]
    states = ", ".join(f"{s}: {n}" for s, n in sorted(ex["jobs_not_completed_by_state"].items()))
    i = data["integrity"]
    lines = [
        "# autosp compliance evidence bundle",
        "",
        *_banner(data),
        f"- Tenant: {data['tenant_id']}",
        f"- Range: {data['range']['since'] or 'all'} to {data['range']['until'] or 'now'}",
        f"- Mapping: config/compliance_controls.toml (sha256 {data['mapping_sha256']}), status "
        f"**{data['mapping_status']}**",
        f"- Fixes included: {len(data['fixes'])} (verified, approved by a human on the exact "
        "patch hash, and merged)",
        f"- Excluded, not evidence here: jobs not completed ({states or 'none'}); "
        f"{ex['recommendations']} recommendation(s), which are advice, not fixes",
        f"- Rolled back (the fix was undone, not evidence): "
        f"{', '.join(ex.get('rolled_back') or []) or 'none'}",
        f"- Audit chain: {'verified' if i['chain_ok'] else 'BROKEN'} ({i['chain_rows']} rows, "
        f"head {i['chain_head_sha256']})",
        f"- Generated: {data['generated_at']}",
        "",
        "## Method",
        "- Each fix's evidence is read from autosp's database and hash-chained audit log; no model "
        "is involved. Per-fix detail is in fixes/<job_id>.json, the control view in controls.md.",
        "- An evidence kind is listed only if autosp recorded it for that exact job. Missing kinds "
        "are shown as missing, never assumed.",
        "- manifest.json holds the sha256 of every file in this bundle.",
    ]
    return "\n".join(lines) + "\n"


def render_controls(data: dict[str, Any]) -> str:
    lines = ["# Controls and supporting evidence", "", *_banner(data)]
    for c in data["controls"]:
        lines += [
            f"## {c['id']}: {c['title']}",
            f"*{c['framework']}*. Control title is a short name, not quoted control text.",
            "",
            f"How this evidence relates: {c['relates']}",
            f"Evidence kinds considered: {', '.join(c['evidence_kinds'])}",
            "",
        ]
        if not c["fixes"]:
            lines.append("- No included fix has evidence for this control.")
        for f in c["fixes"]:
            missing = f"; missing: {', '.join(f['missing'])}" if f["missing"] else ""
            lines.append(f"- `{f['job_id']}`: {', '.join(f['present'])}{missing}")
        lines.append("")
    return "\n".join(lines) + "\n"


@dataclass(frozen=True)
class BundleResult:
    directory: Path
    zip_path: Path
    chain_ok: bool
    manifest_sha256: str


def export(
    dsn: str,
    tenant_id: uuid.UUID,
    out_dir: Path,
    since: date | None = None,
    until: date | None = None,
    mapping_path: Path = DEFAULT_PATH,
) -> BundleResult:
    mapping = load_mapping(mapping_path)
    with tenant_session(dsn, tenant_id) as conn:
        data = collect(conn, tenant_id, mapping, since, until)
    root = out_dir / f"compliance-{tenant_id}-{datetime.now(UTC):%Y%m%d}"
    if root.exists():
        shutil.rmtree(root)
    (root / "fixes").mkdir(parents=True)
    files: dict[str, str] = {
        "README.md": render_readme(data),
        "controls.md": render_controls(data),
        "mapping.toml": mapping.text,
    }
    for f in data["fixes"]:
        files[f"fixes/{f['job_id']}.json"] = json.dumps(
            {"disclaimer": data["disclaimer"], **f}, indent=2, sort_keys=True, default=str
        )
    files["audit-chain.json"] = json.dumps(
        {"disclaimer": data["disclaimer"], **data["integrity"]}, indent=2, sort_keys=True
    )
    files["bundle.json"] = json.dumps(data, indent=2, sort_keys=True, default=str)
    for rel, text in files.items():
        (root / rel).write_text(text, "utf-8")
    manifest = {
        "disclaimer": data["disclaimer"],
        "files": {
            rel: hashlib.sha256((root / rel).read_bytes()).hexdigest() for rel in sorted(files)
        },
    }
    manifest_text = json.dumps(manifest, indent=2, sort_keys=True)
    (root / "manifest.json").write_text(manifest_text, "utf-8")
    digest = hashlib.sha256(manifest_text.encode()).hexdigest()
    zip_path = Path(shutil.make_archive(str(root), "zip", root_dir=root))
    with tenant_session(dsn, tenant_id) as conn:
        append_audit(
            conn,
            tenant_id,
            "compliance_export.generated",
            {
                "manifest_sha256": digest,
                "fixes": len(data["fixes"]),
                "mapping_status": mapping.status,
                "mapping_sha256": mapping.sha256,
            },
        )
    return BundleResult(root, zip_path, data["integrity"]["chain_ok"], digest)
