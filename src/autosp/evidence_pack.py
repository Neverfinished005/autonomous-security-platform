"""Pilot evidence pack (Task 034): one summary across a tenant's assessments.

Read through a tenant session (RLS), built only from the database: no model calls, and no writes
except one audit entry recording that a pack was generated, with its content hash. Every number is
shown with its denominator, every escalation with its recorded reason, and the limitations are
always present. A broken audit chain is printed first and the CLI exits non-zero (as in 015).
Task 050: an executive summary, an optional filter to named assessments, and a static HTML view
(evidence_html.py) built from the same collected data.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import psycopg

from autosp import speed as speed_metrics
from autosp.agents.providers import DEV_PROVIDERS
from autosp.cost import DEV_MODEL_LABEL
from autosp.db import (
    UNRECOVERABLE,
    append_audit,
    group_members,
    latest_job_records,
    tenant_session,
    verify_chain,
)
from autosp.evidence_html import render_html
from autosp.false_closure import load_policy, pending, summary, verdict_for
from autosp.github.pr_flow import BRANCH_PREFIX
from autosp.report import LIMITATIONS, lock_lines, scanner_summary
from autosp.rollback import ROLLBACK_BRANCH_PREFIX

CLASS_NAMES = {
    "CWE-89": "SQLi",
    "CWE-79": "XSS",
    "CWE-639": "IDOR",
    "CWE-78": "Command injection",
    "SCA": "Dependency",
}
SQL_FALLBACK = "red-assertions (no observable SQL)"
SQL_INTERPOLATED = "red-assertions (driver put values into the SQL text)"  # Task 060
LANGUAGE_NOTE = (
    "Python repositories (3.10-3.14, unittest or pytest, standard-library dependencies) and "
    "JavaScript repositories (Node 22, 24 or 26; node --test, Jest, Vitest or Mocha; npm "
    "dependencies from package-lock.json, pnpm-lock.yaml or yarn.lock; SQL injection, and "
    "command injection and server-side XSS when enabled; regression-test PRs run with "
    "node --test); other "
    "languages are not supported yet."
)

# Fixed escalation categories, in display order.
NO_REPRO = "No reproduction (RED did not produce a failing test)"
NO_PATCH = "BLUE produced no acceptable patch"
NOT_FIXED = "Not fixed after the retry budget"
REGRESSION = "Regression after the retry budget"
HUMAN_REVIEW = "Needs human review"
BUDGET = "Budget exceeded"
INCONCLUSIVE = "Verification inconclusive"
UPGRADE_REFUSED = "Dependency upgrade refused"
REJECTED = "Rejected by a human"
OTHER = "Other (see recorded reason)"
TERMINAL_NOT_FIXED = ("ESCALATED", "CLOSED_INCONCLUSIVE", "REJECTED")
CATEGORIES = (NO_REPRO, NO_PATCH, NOT_FIXED, REGRESSION, HUMAN_REVIEW, BUDGET, INCONCLUSIVE,
              UPGRADE_REFUSED, REJECTED, OTHER)  # fmt: skip


@dataclass(frozen=True)
class PackResult:
    json_path: Path
    md_path: Path
    chain_ok: bool
    content_sha256: str
    html_path: Path


def _rows(conn: psycopg.Connection, sql: str, params: tuple[Any, ...]) -> list[dict[str, Any]]:
    cur = conn.execute(sql, params)
    cols = [c.name for c in cur.description or []]
    return [dict(zip(cols, row, strict=True)) for row in cur.fetchall()]


def _category(job: dict[str, Any], audits: dict[str, list[dict[str, Any]]]) -> str:
    """The fixed reason category for a job that did not end verified, from recorded data only."""
    state, verification = job["state"], job["verification"]
    notes = " ".join(n for e in audits.get("finding.closed", []) for n in e.get("notes", []))
    red = audits.get("red.completed", [])
    if state == "REJECTED":
        return REJECTED
    if state == "CLOSED_INCONCLUSIVE":
        if red and red[-1].get("evidence_tier") in ("E0", "E1"):
            return NO_REPRO
        return UPGRADE_REFUSED if "Upgrade refused" in notes else OTHER
    if "budget" in notes:
        return BUDGET
    if verification == "NEEDS_HUMAN_REVIEW":
        return HUMAN_REVIEW
    if any(e.get("escalation") for e in audits.get("blue.completed", [])):
        return NO_PATCH
    return {"NOT_FIXED": NOT_FIXED, "REGRESSION": REGRESSION, "INCONCLUSIVE": INCONCLUSIVE}.get(
        verification or "", OTHER
    )


def _recorded_reasons(job: dict[str, Any], audits: dict[str, list[dict[str, Any]]]) -> list[str]:
    """The job's recorded notes; for jobs closed before Task 034, what the record still shows."""
    closed = audits.get("finding.closed", [])
    if closed and closed[-1].get("notes") is not None:
        return list(closed[-1]["notes"]) or ["no reason text recorded"]
    shown = [str(e["reason"]) for e in audits.get("job.rejected_overstated", []) if e.get("reason")]
    red = audits.get("red.completed", [])
    if red and red[-1].get("evidence_tier"):
        shown.append(f"RED evidence tier {red[-1]['evidence_tier']}")
    shown += [
        f"BLUE: {e['escalation']}" for e in audits.get("blue.completed", []) if e.get("escalation")
    ]
    if job["verification"]:
        shown.append(f"verification outcome {job['verification']}")
    note = "details not recorded: job closed before Task 034"
    return [f"{'; '.join(shown)} ({note})" if shown else note]


def _retention(audits: dict[str, list[dict[str, Any]]]) -> str:
    if audits.get("retention.merged"):
        return "regression-test PR merged"
    if audits.get("retention.opened"):
        return "regression-test PR opened"
    if audits.get("retention.off"):
        return "off (tenant policy)"
    skipped = audits.get("retention.skipped")
    if skipped:
        return f"not opened: {skipped[-1].get('reason', '')}"
    return "not recorded"


def collect(
    conn: psycopg.Connection,
    tenant_id: uuid.UUID,
    since: date | None = None,
    until: date | None = None,
    only: tuple[str, ...] = (),
) -> dict[str, Any]:
    named = list(only) or None
    assessments = _rows(
        conn,
        "SELECT assessment_id, project_id, scope, created_at FROM assessments "
        "WHERE (%s::date IS NULL OR created_at::date >= %s::date) "
        "AND (%s::date IS NULL OR created_at::date <= %s::date) "
        "AND (%s::text[] IS NULL OR assessment_id = ANY(%s)) ORDER BY created_at, assessment_id",
        (since, since, until, until, named, named),
    )
    aids = [a["assessment_id"] for a in assessments]
    if unknown := sorted(set(only) - set(aids)):
        raise ValueError(f"no such assessment for this tenant and range: {', '.join(unknown)}")
    raw = _rows(
        conn,
        "SELECT entry->>'assessment_id' AS assessment_id, entry->>'raw_sha256' AS sha256 "
        "FROM audit_log WHERE kind = 'assessment.ingested' AND entry->>'assessment_id' = ANY(%s)",
        (aids,),
    )
    discovered = _rows(  # Task 038: assessments where autosp ran the scanners itself
        conn,
        "SELECT entry FROM audit_log WHERE kind = 'discovery.completed' "
        "AND entry->>'assessment_id' = ANY(%s) ORDER BY seq",
        (aids,),
    )
    discovery_by = {d["entry"]["assessment_id"]: d["entry"] for d in discovered}
    deps_by = {  # Task 054: the customer wheels the tests ran with (audit: dependencies.prepared)
        d["entry"]["assessment_id"]: d["entry"]
        for d in _rows(
            conn,
            "SELECT entry FROM audit_log WHERE kind = 'dependencies.prepared' "
            "AND entry->>'assessment_id' = ANY(%s) ORDER BY seq",
            (aids,),
        )
    }
    recommendations = [  # Task 040: advice, counted separately from verified fixes
        r["entry"]["recommendation"]
        for r in _rows(
            conn,
            "SELECT entry FROM audit_log WHERE kind = 'recommendation.created' "
            "AND entry->>'assessment_id' = ANY(%s) ORDER BY seq",
            (aids,),
        )
    ]
    links = _rows(
        conn,
        "SELECT l.assessment_id, f.finding_id, f.category, f.location "
        "FROM finding_assessments l JOIN findings f ON f.finding_id = l.finding_id "
        "WHERE l.assessment_id = ANY(%s) ORDER BY l.assessment_id, f.finding_id",
        (aids,),
    )
    suppressed = _rows(
        conn,
        "SELECT assessment_id, finding_id, rule, reason FROM triage_decisions "
        "WHERE assessment_id = ANY(%s) AND NOT proceed ORDER BY id",
        (aids,),
    )
    # Exactly this assessment's jobs (Task 023 ids), never a prefix match.
    jobs = _rows(
        conn,
        "SELECT l.assessment_id, j.job_id, j.finding_id, j.state, j.verification "
        "FROM finding_assessments l JOIN jobs j "
        "ON j.job_id = 'job-' || l.assessment_id || '-' || l.finding_id "
        "WHERE l.assessment_id = ANY(%s) ORDER BY j.job_id",
        (aids,),
    )
    jids = [j["job_id"] for j in jobs]
    audit_rows = _rows(
        conn,
        "SELECT kind, entry FROM audit_log WHERE entry->>'job_id' = ANY(%s) ORDER BY seq",
        (jids,),
    )
    prs = _rows(
        conn,
        "SELECT job_id, url, branch, head_sha FROM pull_requests WHERE job_id = ANY(%s)",
        (jids,),
    )
    own_records = latest_job_records(conn, jids)  # Task 049: never the shared findings row
    group_rows = _rows(
        conn, "SELECT DISTINCT group_id FROM job_groups WHERE job_id = ANY(%s)", (jids,)
    )
    approvals = _rows(
        conn,
        "SELECT job_id, approver FROM merge_approvals WHERE job_id = ANY(%s) ORDER BY id",
        (jids,),
    )
    costs = _rows(
        conn,
        "SELECT job_id, usd, detail FROM cost_entries WHERE job_id = ANY(%s)",
        (jids,),
    )
    fc_policy = load_policy()
    fc = summary(conn, fc_policy).as_dict()
    fc["pending_jobs"] = pending(conn)
    speed = speed_metrics.collect(conn, since, until, jids if only else None)  # Task 044
    head = conn.execute("SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    chain = verify_chain(conn, tenant_id)

    by_job: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for row in audit_rows:
        by_job.setdefault(row["entry"]["job_id"], {}).setdefault(row["kind"], []).append(
            row["entry"]
        )
    finding_by_key = {(f["assessment_id"], f["finding_id"]): f for f in links}
    fix_pr = {p["job_id"]: p for p in prs if p["branch"].startswith(BRANCH_PREFIX)}
    revert_pr = {p["job_id"]: p for p in prs if p["branch"].startswith(ROLLBACK_BRANCH_PREFIX)}
    rolled_at = {
        r["job_id"]: r["at"]
        for r in _rows(
            conn,
            "SELECT entry->>'job_id' AS job_id, at FROM audit_log WHERE kind = 'rollback.merged' "
            "AND entry->>'job_id' = ANY(%s)",
            (jids,),
        )
    }
    group_of: dict[str, str] = {}  # Task 046: one PR recorded under one member, shared by all
    for row in group_rows:
        members = {j for j, _ in group_members(conn, row["group_id"])}
        group_of.update(dict.fromkeys(members, row["group_id"]))
        shared_pr = next((fix_pr[j] for j in sorted(members) if j in fix_pr), None)
        if shared_pr:
            fix_pr.update(dict.fromkeys(members, shared_pr))
    approver = {a["job_id"]: a["approver"] for a in approvals}
    cost_by_job: dict[str, dict[str, Any]] = {}
    for c in costs:
        agg = cost_by_job.setdefault(c["job_id"], {"usd": 0.0, "unpriced": 0, "dev_model": False})
        if c["usd"] is None:
            agg["unpriced"] += 1
            agg["dev_model"] = agg["dev_model"] or str(c["detail"]).startswith(DEV_MODEL_LABEL)
        else:
            agg["usd"] += c["usd"]
    # Cost entries are written when a job closes, so a job still in review has none. Its usage
    # events still show a dev model; without this the pack would read as $0 of priced spend.
    for row in _rows(
        conn,
        "SELECT DISTINCT job_id FROM usage_events WHERE job_id = ANY(%s) "
        "AND event->>'provider' = ANY(%s)",
        (jids, sorted(DEV_PROVIDERS)),
    ):
        blank = {"usd": 0.0, "unpriced": 0, "dev_model": False}
        cost_by_job.setdefault(row["job_id"], blank)["dev_model"] = True

    fixes: list[dict[str, Any]] = []
    awaiting: list[dict[str, Any]] = []
    not_fixed: list[dict[str, Any]] = []
    rolled_back: list[dict[str, Any]] = []
    interrupted: list[dict[str, Any]] = []
    in_progress: list[dict[str, Any]] = []
    for j in jobs:
        f = finding_by_key.get((j["assessment_id"], j["finding_id"])) or {}
        audits = by_job.get(j["job_id"], {})
        red = audits.get("red.completed", [])
        own = own_records.get(j["job_id"])
        record = json.loads((own.verification_record if own else None) or "{}")
        measured = None
        if j["state"] in ("COMPLETED", "ROLLED_BACK"):  # a rolled-back fix was merged first
            measured = speed_metrics.job_line(
                conn, j["job_id"], j["finding_id"], str(f.get("category"))
            )
        base = {
            "assessment_id": j["assessment_id"],
            "job_id": j["job_id"],
            "finding_id": j["finding_id"],
            "class": CLASS_NAMES.get(str(f.get("category")), str(f.get("category"))),
            "location": f.get("location"),
            "state": j["state"],
            "evidence_tier": red[-1].get("evidence_tier") if red else None,
            "gates": {g["gate"]: g["status"] for g in record.get("gates", [])},
            "record_source": own.record_source if own else "not-recoverable",
            "record_note": UNRECOVERABLE if j["verification"] and not record else None,
            "group": group_of.get(j["job_id"]),
            "pr_url": (fix_pr.get(j["job_id"]) or {}).get("url"),
            "cost": cost_by_job.get(j["job_id"]),
            "measured": measured,
        }
        if j["state"] in ("COMPLETED", "MERGE_REVIEW"):
            row = {
                **base,
                "merged_head": (fix_pr.get(j["job_id"]) or {}).get("head_sha"),
                "approver": approver.get(j["job_id"]),
                "gate2_rule": record.get("gate2_rule"),
                "rescan": (record.get("rescan") or {}).get("outcome")
                or (record.get("rescan") or {}).get("status"),
                "retention": _retention(audits),
                "false_closure_verdict": verdict_for(conn, j["job_id"]),
                "upgrade": record.get("upgrade"),
                "tests_left_out": record.get("tests_left_out") or [],  # Task 106
            }
            (fixes if j["state"] == "COMPLETED" else awaiting).append(row)
        elif j["state"] in TERMINAL_NOT_FIXED:
            not_fixed.append(
                {
                    **base,
                    "category": _category(j, audits),
                    "verification": j["verification"],
                    "reasons": _recorded_reasons(j, audits),
                    "red_tool_log": red[-1].get("tool_log") if red else None,
                }
            )
        elif j["state"] == "ROLLED_BACK":  # Task 045: a human merged autosp's revert
            opened = (audits.get("rollback.opened") or [{}])[-1]
            merged = (audits.get("rollback.merged") or [{}])[-1]
            rolled_back.append(
                {**base, "reason": opened.get("reason"), "revert_pr": opened.get("pr"),
                 "revert_url": (revert_pr.get(j["job_id"]) or {}).get("url"),
                 "merged_by": merged.get("by"),
                 "rolled_back_at": str(rolled_at.get(j["job_id"]) or "")[:16] or None}
            )  # fmt: skip
        elif j["state"] == "INTERRUPTED":  # Task 048: says nothing about the code
            stopped = (audits.get("job.interrupted") or [{}])[-1]
            interrupted.append({**base, "reason": stopped.get("reason")})
        else:  # still running, or stopped before reaching a final state
            in_progress.append(base)

    classes = sorted({CLASS_NAMES.get(str(f["category"]), str(f["category"])) for f in links})
    headline: dict[str, dict[str, int]] = {}
    for cls in classes:
        cls_links = [f for f in links if CLASS_NAMES.get(str(f["category"]), "") == cls
                     or str(f["category"]) == cls]  # fmt: skip
        keys = {(f["assessment_id"], f["finding_id"]) for f in cls_links}
        cls_jobs = [j for j in jobs if (j["assessment_id"], j["finding_id"]) in keys]
        headline[cls] = {
            "ingested": len(cls_links),
            "suppressed": sum((s["assessment_id"], s["finding_id"]) in keys for s in suppressed),
            "attempted": len(cls_jobs),
            "verified_merged": sum(j["state"] == "COMPLETED" for j in cls_jobs),
            "verified_awaiting_review": sum(j["state"] == "MERGE_REVIEW" for j in cls_jobs),
            "escalated": sum(j["state"] == "ESCALATED" for j in cls_jobs),
            "closed_inconclusive": sum(j["state"] == "CLOSED_INCONCLUSIVE" for j in cls_jobs),
            "rejected": sum(j["state"] == "REJECTED" for j in cls_jobs),
            "rolled_back": sum(j["state"] == "ROLLED_BACK" for j in cls_jobs),
            "interrupted": sum(j["state"] == "INTERRUPTED" for j in cls_jobs),
            "in_progress": sum(
                j["state"]
                not in (
                    "COMPLETED",
                    "MERGE_REVIEW",
                    "ROLLED_BACK",
                    "INTERRUPTED",
                    *TERMINAL_NOT_FIXED,
                )
                for j in cls_jobs
            ),
        }
    verified = fixes + awaiting
    # Every fix PR opened in scope, whatever happened to it later: a rolled-back fix still had one.
    prs_opened = len({fix_pr[j]["url"] for j in jids if j in fix_pr})
    data: dict[str, Any] = {
        "tenant_id": str(tenant_id),
        "filter": list(only) or None,
        "range": {"since": str(since) if since else None, "until": str(until) if until else None},
        "assessments": [
            {
                "assessment_id": a["assessment_id"],
                "project_id": a["project_id"],
                "created_at": a["created_at"].isoformat(),
                "authorization_basis": (a["scope"] or {}).get("authorization_basis"),
                "raw_report_sha256": sorted(
                    r["sha256"] for r in raw if r["assessment_id"] == a["assessment_id"]
                ),
                "discovery": discovery_by.get(a["assessment_id"]),
                "dependencies": deps_by.get(a["assessment_id"]),
            }
            for a in assessments
        ],
        "headline": headline,
        "suppressed": suppressed,
        "prs_vs_findings": {"prs_opened": prs_opened, "findings_fixed": len(verified)},
        "fixes_verified": fixes,
        "verified_awaiting_review": awaiting,
        "not_fixed": not_fixed,
        "rolled_back": rolled_back,
        "interrupted": interrupted,
        "in_progress": in_progress,
        "recommendations": recommendations,
        "speed": {**speed.as_dict(), "lines": speed.lines()},
        "false_closure": fc,
        "cost": {
            "priced_usd": sum(c["usd"] for c in cost_by_job.values() if not c["unpriced"]),
            "jobs_with_unpriced_usage": sorted(k for k, c in cost_by_job.items() if c["unpriced"]),
            "dev_model": any(c["dev_model"] for c in cost_by_job.values()),
        },
        "integrity": {
            "chain_ok": chain.ok,
            "chain_rows": chain.rows,
            "broken_at_seq": chain.broken_at_seq,
            "reason": chain.reason,
            "chain_head_sha256": head[0] if head else None,
        },
        "limitations": _limitations(verified, fc, cost_by_job, classes),
        "generated_at": datetime.now(UTC).isoformat(),
    }
    data["summary"] = _summary(data, speed)
    return data


def _summary(data: dict[str, Any], speed: speed_metrics.SpeedReport) -> dict[str, Any]:
    """The one-page view. Every figure is a count of what `collect` already returned."""
    rows = list(data["headline"].values())

    def total(key: str) -> int:
        return sum(int(h[key]) for h in rows)

    outcomes = [
        ("Verified and merged", total("verified_merged")),
        ("Verified, awaiting review", total("verified_awaiting_review")),
        ("Escalated to a human", total("escalated")),
        ("Inconclusive", total("closed_inconclusive")),
        ("Rejected by a human", total("rejected")),
        ("Rolled back", total("rolled_back")),
        ("Interrupted (a provider failure; no result either way)", total("interrupted")),
        ("In progress", total("in_progress")),
        ("Suppressed, with reasons", total("suppressed")),
    ]
    measured = [str(f["measured"]) for f in data["fixes_verified"] if f.get("measured")]
    if speed.completed >= speed_metrics.MIN_SAMPLE:
        time = speed.lines()[:7]
    elif measured:
        time = measured[:5]
    else:
        time = ["No completed fix to measure yet."]
    cost = data["cost"]
    dev = bool(cost["dev_model"])
    if dev:
        cost_line = "Not priced: these runs used a dev model."
    elif float(cost["priced_usd"]) > 0:
        cost_line = f"${float(cost['priced_usd']):.4f} priced spend."
    else:
        cost_line = "No cost closed yet."  # never a $0 that reads as free
    return {
        "findings_in": total("ingested"),
        "attempted": total("attempted"),
        "prs_opened": data["prs_vs_findings"]["prs_opened"],
        "verified_merged": total("verified_merged"),
        "awaiting_review": total("verified_awaiting_review"),
        "outcomes": outcomes,
        "time": time,
        "cost": cost_line,
        "dev_model": dev,
    }


def _summary_lines(data: dict[str, Any]) -> list[str]:
    s = data["summary"]
    i = data["integrity"]
    scope = f"{len(data['assessments'])} assessment(s)"
    if data["filter"]:
        scope += f", **filtered to {', '.join(data['filter'])}; not the whole tenant**"
    return [
        "## Executive summary",
        f"- Scope: {scope}",
        f"- Findings in: {s['findings_in']}. PRs opened: {s['prs_opened']}.",
        *(f"- {label}: {n}" for label, n in s["outcomes"]),
        *(f"- Time: {t}" for t in s["time"]),
        f"- Cost: {s['cost']}",
        f"- Audit chain: {'verified' if i['chain_ok'] else 'BROKEN'} ({i['chain_rows']} rows)",
        "- Limits: see Limitations at the end. Supports evidence for a security review; not a "
        "compliance attestation or a guarantee.",
        "",
    ]


def _limitations(
    verified: list[dict[str, Any]],
    fc: dict[str, Any],
    cost_by_job: dict[str, dict[str, Any]],
    classes: list[str],
) -> list[str]:
    items = [
        f"Vulnerability classes in this pack: {', '.join(classes) or 'none'}. autosp covers SQLi, "
        "XSS, IDOR and dependency upgrades only.",
        LANGUAGE_NOTE,
    ]
    fallback = sum(v.get("gate2_rule") == SQL_FALLBACK for v in verified)
    if fallback:
        items.append(
            f"{fallback} verified SQLi fix(es) used the weaker mutation check (RED's own "
            "assertions) because no SQL statement could be observed (the query-shape rule covers "
            "Python sqlite3, psycopg 3 and psycopg2, and Node pg, mysql2 and better-sqlite3)."
        )
    interpolated = sum(v.get("gate2_rule") == SQL_INTERPOLATED for v in verified)
    if interpolated:
        items.append(
            f"{interpolated} verified SQLi fix(es) did NOT get Gate 2's strong check: the database "
            "driver put the values into the SQL text itself (mogrify, execute_values / "
            "execute_batch or sql.Literal), so the weaker mutation check (RED's own assertions) "
            "was used instead."
        )
    items.append(
        f"False-closure audit: {fc['audited']} of {fc['sampled']} sampled fixes audited by a "
        f"human so far ({fc['pending']} pending)"
        + ("; sample too small to state a rate." if fc["rate"] is None else ".")
    )
    if any(c["dev_model"] for c in cost_by_job.values()):
        items.append(
            "Some runs used a development model (free tier): their model usage is unpriced and "
            "their reliability may differ from the production model."
        )
    return items + list(LIMITATIONS)


def _pct(n: int, d: int) -> str:
    return f"{n} of {d}" + (f" ({n / d:.0%})" if d else "")


def coverage_lines(discovered: list[dict[str, Any]]) -> list[str]:
    """The latest coverage statement of each language: JavaScript's differs (Task 112)."""
    latest = {d.get("language"): d.get("coverage", "") for d in discovered}
    return [f"- {text}" for text in latest.values()]


def dependency_lines(with_deps: list[dict[str, Any]]) -> list[str]:
    """The Dependencies section: what each assessment installed (Task 054; npm, Task 100)."""
    if not with_deps:
        return []
    lines: list[str] = []
    npm = any("packages" in a["dependencies"] for a in with_deps)  # Task 100, D-102
    what = "hash-checked wheels or npm packages" if npm else "hash-checked wheels"
    lines += ["", f"### Dependencies ({what}; audit event dependencies.prepared)"]
    for a in with_deps:
        d = a["dependencies"]
        locks = ", ".join(f"{s['path']} ({s['sha256'][:16]})" for s in d["sources"])
        if "composer" in d:  # Task 120: a PHP repo's, each checked by its git commit (D-129)
            lines.append(
                f"- {a['assessment_id']}: {len(d['composer'])} Composer packages from {locks}, "
                f"checked by commit, PHP {d['php']}; no scripts or plugins run"
            )
            continue
        if "packages" not in d:
            lines.append(
                f"- {a['assessment_id']}: {len(d['wheels'])} wheels from {locks}, "
                f"Python {d['python']} on {d['platform']}"
            )
            continue
        glibc = d.get("glibc")  # the image's own version (Task 108); older records have none
        line = (
            f"- {a['assessment_id']}: {len(d['packages'])} npm packages from {locks}, "
            f"Node {d['node']} on {d['platform']}{f' {glibc}' if glibc else ''}; "
            "install scripts never run"
        )
        if d["install_scripts_skipped"]:
            line += (
                "; unpacked with their install scripts skipped (operator's "
                "npm_skip_install_scripts): " + ", ".join(d["install_scripts_skipped"])
            )
        lines.append(line)
        for b in d.get("native_binaries", []):  # Task 106 (D-112): supplied in place of a script
            need = f"N-API {b['napi']}" if "napi" in b else f"Node ABI {b['abi']}"
            lines.append(
                f"  - native binary for {b['spec']} ({b['platform']}, {need}, glibc "
                f"{b['glibc']}), from autosp's reviewed list, its install script not run: "
                f"{b['url']} sha256 {b['sha256']}"
            )
    return lines


def render_markdown(data: dict[str, Any]) -> str:
    integrity = data["integrity"]
    lines = [f"# autosp pilot evidence pack: tenant {data['tenant_id']}", ""]
    if not integrity["chain_ok"]:
        lines += [
            f"**AUDIT CHAIN BROKEN** at seq {integrity['broken_at_seq']}: {integrity['reason']}. "
            "Do not rely on this pack.",
            "",
        ]
    rng = data["range"]
    lines += _summary_lines(data)
    lines += [
        f"- Assessments: {len(data['assessments'])} "
        f"(range: {rng['since'] or 'all'} to {rng['until'] or 'now'})",
        f"- Audit chain: {'verified' if integrity['chain_ok'] else 'BROKEN'} "
        f"({integrity['chain_rows']} rows, head {integrity['chain_head_sha256']})",
        f"- Generated: {data['generated_at']}",
        "",
        "## Scope",
        "| Assessment | Project | Date (UTC) | Authorization basis | Scanner input sha256 |",
        "|---|---|---|---|---|",
    ]
    for a in data["assessments"]:
        lines.append(
            f"| {a['assessment_id']} | {a['project_id']} | {a['created_at'][:10]} | "
            f"{a['authorization_basis'] or 'not recorded'} | "
            f"{', '.join(h[:16] for h in a['raw_report_sha256']) or 'none'} |"
        )
    discovered = [a for a in data["assessments"] if a.get("discovery")]
    if discovered:
        lines += ["", "### Discovery (autosp ran the scanners itself)"]
        for a in discovered:
            sums = "; ".join(scanner_summary(sc) for sc in a["discovery"].get("scanners", []))
            lines.append(f"- {a['assessment_id']}: {sums}")
        lines += coverage_lines([a["discovery"] for a in discovered])
    lines += dependency_lines([a for a in data["assessments"] if a.get("dependencies")])
    lines += [
        "",
        "## Headline numbers",
        "| Class | Findings | Suppressed | Attempted | Verified + merged | Verified, awaiting "
        "review | Escalated | Closed inconclusive | Rejected | Rolled back | Interrupted | "
        "In progress |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for cls, h in data["headline"].items():
        a = h["attempted"]
        lines.append(
            f"| {cls} | {h['ingested']} | {_pct(h['suppressed'], h['ingested'])} | {a} | "
            f"{_pct(h['verified_merged'], a)} | {_pct(h['verified_awaiting_review'], a)} | "
            f"{_pct(h['escalated'], a)} | {_pct(h['closed_inconclusive'], a)} | "
            f"{_pct(h['rejected'], a)} | {_pct(h.get('rolled_back', 0), a)} | "
            f"{_pct(h.get('interrupted', 0), a)} | {_pct(h['in_progress'], a)} |"
        )
    pf = data.get("prs_vs_findings") or {}
    lines += ["", "## Fixes verified and merged"]
    lines.append(
        f"Verified fixes: {pf.get('findings_fixed', 0)} finding(s) in {pf.get('prs_opened', 0)} "
        "PR(s). Findings in a group share one PR and are each verified on their own."
    )
    fixes = [*data["fixes_verified"], *data["verified_awaiting_review"]]
    copied = sum(f.get("record_source") == "report-file" for f in fixes)
    missing = sum(bool(f.get("record_note")) for f in fixes)
    if copied:
        lines.append(
            f"- {copied} fix record(s) copied from report files, which are not hash-chained."
        )
    if missing:
        lines.append(f"- {missing} fix(es): {UNRECOVERABLE}.")
    lines += _fix_table(data["fixes_verified"])
    if data["verified_awaiting_review"]:
        lines += ["", "## Verified, awaiting human review (not merged)"]
        lines += _fix_table(data["verified_awaiting_review"])
    relocked = [f for f in fixes if lock_lines(f.get("upgrade"))]
    if relocked:
        lines += ["", "### Lock upgrades (D-052: every package the new lock changed)"]
        for f in relocked:
            lines += [f"- {f['finding_id']}:", *(f"  {x}" for x in lock_lines(f["upgrade"]))]
    lines += ["", "## Not fixed, and why"]
    if not data["not_fixed"]:
        lines.append("- none")
    for cat in CATEGORIES:
        items = [n for n in data["not_fixed"] if n["category"] == cat]
        if not items:
            continue
        lines += ["", f"### {cat} ({len(items)})"]
        for n in items:
            lines.append(f"- `{n['job_id']}` ({n['class']}, `{n['location']}`, {n['state']})")
            lines.extend(f"  - {r}" for r in n["reasons"])
    if data.get("rolled_back"):
        lines += ["", "## Rolled back (fix undone by a human-merged revert; not counted as fixed)"]
        lines += [
            "| Job | Class | Location | Reason | Revert PR | Merged by | When (UTC) |",
            "|---|---|---|---|---|---|---|",
        ]
        lines += [
            f"| `{n['job_id']}` | {n['class']} | `{n['location']}` | {n['reason']} | "
            f"#{n['revert_pr']} | {n['merged_by']} | {n.get('rolled_back_at') or '-'} |"
            for n in data["rolled_back"]
        ]
    if data.get("interrupted"):
        lines += ["", "## Interrupted (a provider failure; no result either way)"]
        lines += [
            f"- `{n['job_id']}` ({n['class']}, `{n['location']}`): {n['reason']}"
            for n in data["interrupted"]
        ]
    if data["in_progress"]:
        lines += ["", "## In progress or interrupted (no final state yet)"]
        lines += [
            f"- `{n['job_id']}` ({n['class']}, `{n['location']}`, {n['state']})"
            for n in data["in_progress"]
        ]
    recs = data.get("recommendations") or []
    lines += ["", f"## Recommendations (advice, not verified fixes): {len(recs)}"]
    if recs:
        lines.append(f"*{recs[0]['label']}* These are not counted in any verified total.")
        for r in recs:
            lines.append(
                f"- {r['finding_id']} ({r['category']}, `{r['location']}`), priority "
                f"{r['priority']}, confidence {r['confidence']}: {r['change']}"
            )
            if r.get("attempted_fix"):
                lines.append(f"  - Fix attempted, did not pass: {r['attempted_fix']['summary']}")
    else:
        lines.append("- none")
    lines += ["", "## Suppressed findings"]
    lines += [
        f"- {s['finding_id']} ({s['assessment_id']}): {s['rule']}: {s['reason']}"
        for s in data["suppressed"]
    ] or ["- none"]
    fc = data["false_closure"]
    lines += ["", "## False-closure audit (tenant-wide)"]
    lines.append(
        f"- Verified fixes: {fc['verified']}; sampled: {fc['sampled']}; audited: {fc['audited']}; "
        f"pending: {fc['pending']}; false closures found: {fc['false_closures']}"
    )
    if fc["rate"] is None:
        lines.append(f"- Rate: {fc['note']}")
    else:
        lo, hi = fc["interval_95"]
        lines.append(f"- Rate: {fc['rate']:.1%} (95% interval {lo:.1%}-{hi:.1%})")
    if fc["pending_jobs"]:
        lines.append("- Not yet audited: " + ", ".join(f"`{j}`" for j in fc["pending_jobs"]))
    cost = data["cost"]
    lines += ["", "## Speed (measured from the audit log)", *data["speed"]["lines"]]
    lines += ["", "## Cost", f"- Total for fully priced jobs: ${cost['priced_usd']:.4f}"]
    if cost["jobs_with_unpriced_usage"]:
        label = " (dev model, not for pricing)" if cost["dev_model"] else ""
        lines.append(
            f"- Jobs with unpriced usage{label}, excluded from the total and never counted as "
            f"$0: {len(cost['jobs_with_unpriced_usage'])}"
        )
    lines += ["", "## Limitations"] + [f"- {item}" for item in data["limitations"]]
    return "\n".join(lines) + "\n"


def _fix_table(rows: list[dict[str, Any]]) -> list[str]:
    if not rows:
        return ["- none"]
    out = [
        "| Finding | Class | Location | Group | PR | Approver | Tier | Gates 1/2/3 | Gate 2 rule | "
        "Re-scan | Regression test | Audit verdict |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        g = r["gates"]
        gates = "/".join(g.get(k, "-") for k in ("gate1", "gate2", "gate3"))
        out.append(
            f"| {r['finding_id']} | {r['class']} | `{r['location']}` | {r.get('group') or '-'} | "
            f"{r['pr_url'] or '-'} | "
            f"{r['approver'] or '-'} | {r['evidence_tier'] or '-'} | {gates} | "
            f"{r['gate2_rule'] or '-'} | {r['rescan'] or '-'} | {r['retention']} | "
            f"{r['false_closure_verdict'] or 'not audited'} |"
        )
    for r in rows:  # Task 106 (Task 105's gap): a narrowed regression suite, said plainly
        if r.get("tests_left_out"):
            out.append(
                f"- {r['finding_id']}: **narrowed test run**, the operator's test settings left "
                f"out of the regression check (gate3): {'; '.join(r['tests_left_out'])}"
            )
    return out


def generate(
    dsn: str,
    tenant_id: uuid.UUID,
    out_dir: Path,
    since: date | None = None,
    until: date | None = None,
    only: tuple[str, ...] = (),
) -> PackResult:
    with tenant_session(dsn, tenant_id) as conn:
        data = collect(conn, tenant_id, since, until, only)
    md = render_markdown(data)
    page = render_html(data)
    digest = hashlib.sha256(md.encode()).hexdigest()
    html_digest = hashlib.sha256(page.encode()).hexdigest()
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = f"{tenant_id}-{datetime.now(UTC):%Y%m%d}"
    if only:  # a filtered pack never replaces the tenant's
        label = (
            only[0] if len(only) == 1 else hashlib.sha256("|".join(only).encode()).hexdigest()[:8]
        )
        stem = f"{stem}-{label}"
    json_path, md_path = out_dir / f"{stem}.json", out_dir / f"{stem}.md"
    html_path = out_dir / f"{stem}.html"
    html_path.write_text(page, "utf-8")
    json_path.write_text(json.dumps(data, indent=2, sort_keys=True, default=str), "utf-8")
    md_path.write_text(md, "utf-8")
    with tenant_session(dsn, tenant_id) as conn:
        append_audit(
            conn,
            tenant_id,
            "evidence_pack.generated",
            {"content_sha256": digest, "html_sha256": html_digest,
             "filter": data["filter"], "assessments": len(data["assessments"]),
             "since": data["range"]["since"], "until": data["range"]["until"]},
        )  # fmt: skip
    return PackResult(json_path, md_path, data["integrity"]["chain_ok"], digest, html_path)
