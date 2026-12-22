"""The dashboard's view of one assessment, built only from recorded data (no model calls).

`assessment_view` turns `export.collect()` output (plus titles and pull requests, which collect does
not select) into the JSON the dashboard renders. Every label is derived from job state, the per-job
verification record and the audit log; nothing here can turn an uncertain result into a pass.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from autosp.evidence_pack import CLASS_NAMES, _category
from autosp.report import LIMITATIONS

Corpus = Callable[[str], tuple[list[str], str]]

GATE_TITLES = {
    "gate1": ("Gate 1", "Exploit rerun"),
    "gate2": ("Gate 2", "Attack variants"),
    "gate3": ("Gate 3", "Regression, diff audit, re-scan"),
}
# Dependency upgrades (D-012a) use the same gate keys for different checks.
UPGRADE_TITLES = {
    "gate1": ("Gate 1", "Advisories on the new pin"),
    "gate2": ("Gate 2", "Not used for upgrades"),
    "gate3": ("Gate 3", "Regression on the upgrade"),
}
_VARIANTS = re.compile(r"variants=(\d+) ran=(\d+) failures=(\d+) errors=(\d+)")
_CORPUS_CLASSES = ("CWE-89", "CWE-79", "CWE-639", "CWE-78")

# Outcome keys the dashboard knows how to draw, in the order the summary lists them.
OUTCOMES = (
    "review",
    "merged",
    "escalated",
    "inconclusive",
    "rejected",
    "rolled-back",
    "interrupted",
    "cancelled",
    "running",
    "suppressed",
    "not-run",
)


def _record(raw: Any) -> dict[str, Any] | None:
    """The per-job verification record. collect() returns it as JSON text; tolerate a dict."""
    if raw is None:
        return None
    if isinstance(raw, dict):
        return raw
    value = json.loads(raw)
    return value if isinstance(value, dict) else None


def _audits_by_kind(audit: Sequence[Mapping[str, Any]], job_id: str) -> dict[str, list[Any]]:
    out: dict[str, list[Any]] = {}
    for a in audit:
        entry = a.get("entry") or {}
        if entry.get("job_id") == job_id:
            out.setdefault(str(a["kind"]), []).append(entry)
    return out


def outcome(
    finding: Mapping[str, Any],
    job: Mapping[str, Any] | None,
    audits: Mapping[str, list[Any]],
    approved: bool,
) -> dict[str, Any]:
    """What happened to one finding, as a key, a label, a tone and whether it waits on a person."""

    def out(
        key: str, label: str, tone: str, needs_you: bool = False, reason: str = ""
    ) -> dict[str, Any]:
        return {"key": key, "label": label, "tone": tone, "needs_you": needs_you, "reason": reason}

    if job is None:
        if finding.get("status") == "suppressed":
            return out(
                "suppressed",
                "Suppressed at triage",
                "idle",
                reason=finding.get("suppression_reason") or "",
            )
        return out("not-run", "Not processed in this assessment", "idle")
    state, verification = job["state"], job.get("verification")
    if state == "COMPLETED":
        if approved:
            return out("merged", "Verified and merged", "ok")
        return out("merged", "Completed", "ok", reason="no merge approval is recorded for this job")
    if state == "MERGE_REVIEW":
        return out("review", "Verified, awaiting review", "ok", needs_you=True)
    if state in ("ESCALATED", "FAILED"):
        hard = verification in ("NOT_FIXED", "REGRESSION")
        return out(
            "escalated",
            "Escalated to a human",
            "bad" if hard else "wait",
            True,
            _category(dict(job), dict(audits)),
        )
    if state == "CLOSED_INCONCLUSIVE":
        return out(
            "inconclusive", "Inconclusive", "idle", reason=_category(dict(job), dict(audits))
        )
    if state == "REJECTED":
        return out("rejected", "Rejected by a human", "idle")
    if state == "ROLLED_BACK":
        return out("rolled-back", "Rolled back", "wait", needs_you=True)
    if state == "INTERRUPTED":
        return out(
            "interrupted",
            "Stopped by a provider failure",
            "idle",
            reason="says nothing about the code; resume to rerun",
        )
    if state == "CANCELLED":
        return out("cancelled", "Cancelled", "idle")
    return out("running", "In progress", "idle", reason=state.replace("_", " ").lower())


def gates(record: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    """The recorded gates in order, with their own detail lines. No record means no gates."""
    if not record:
        return []
    shown = []
    for g in record.get("gates") or []:
        key = str(g.get("gate", ""))
        titles = UPGRADE_TITLES if record.get("profile") == "dependency-upgrade" else GATE_TITLES
        name, title = titles.get(key, (key, ""))
        shown.append({
            "key": key, "name": name, "title": title, "status": str(g.get("status", "n/a")),
            "outcome": str(g.get("outcome", "")),
            "details": [str(d) for d in g.get("details") or []],
        })  # fmt: skip
    return shown


def variants(category: str, record: Mapping[str, Any] | None, corpus: Corpus) -> dict[str, Any]:
    """Gate 2 as recorded: counts from the gate's detail line, payload text from the corpus.

    The record keeps totals, not a result per payload. So every payload shares one result when the
    totals are all-or-nothing, and is "mixed" otherwise: the dashboard must not say which failed.
    """
    payloads, current = corpus(category) if category in _CORPUS_CLASSES else ([], "none")
    base: dict[str, Any] = {
        "expected": 0, "ran": 0, "failures": 0, "errors": 0, "rule": None, "status": "n/a",
        "result": "not-run", "payloads": payloads, "corpus_version": None,
        "corpus_current": current, "corpus_matches": False,
    }  # fmt: skip
    if not record:
        return base
    recorded = record.get("corpus_version")
    base["corpus_version"] = recorded
    base["corpus_matches"] = bool(recorded) and recorded == current
    if not base["corpus_matches"]:
        base["payloads"] = []  # never pair counts from one corpus with text from another
    gate2 = next((g for g in record.get("gates") or [] if g.get("gate") == "gate2"), None)
    if gate2 is None:
        return base
    base["status"] = str(gate2.get("status", "n/a"))
    for line in gate2.get("details") or []:
        if m := _VARIANTS.search(str(line)):
            base.update(expected=int(m[1]), ran=int(m[2]), failures=int(m[3]), errors=int(m[4]))
        elif str(line).startswith("rule="):
            base["rule"] = str(line)[5:]
    expected, bad = base["expected"], base["failures"] + base["errors"]
    if base["status"] in ("n/a", "inconclusive") or expected == 0 or base["ran"] < expected:
        base["result"] = "not-run" if base["ran"] == 0 else "mixed"
    elif bad == 0:
        base["result"] = "held"
    elif base["failures"] >= expected:
        base["result"] = "breached"
    else:
        base["result"] = "mixed"
    return base


def explain(f: Mapping[str, Any]) -> dict[str, str]:
    """Three plain answers, each assembled from the finding's own recorded evidence."""
    o, v, g = f["outcome"], f["variants"], {x["key"]: x for x in f["gates"]}
    said = {
        "pass": "passed",
        "fail": "failed",
        "inconclusive": "was inconclusive",
        "n/a": "did not run",
    }
    parts = []
    for key in ("gate1", "gate2", "gate3"):
        gate = g.get(key)
        if gate is None:
            continue
        verb = said.get(gate["status"], gate["status"])
        reran = bool(gate["details"]) and gate["details"][0].startswith("original:")
        if key == "gate1" and gate["status"] == "pass" and reran:
            text = "the exploit test failed on the original code and passes on the patch"
        elif key == "gate2" and v["expected"]:
            text = (
                f"{v['ran']} of {v['expected']} variants ran, "
                f"{v['failures']} failed and {v['errors']} errored"
            )
        else:
            text = "; ".join(gate["details"]) or "no detail recorded"
        parts.append(f"{gate['name']} {verb}: {text}.")
    why = " ".join(parts) or "No verification record is stored for this job."
    if o["reason"]:
        why = f"{o['label']}: {o['reason']}. {why}"
    changed = "No patch is recorded for this job."
    if f.get("upgrade"):
        u = f["upgrade"]
        changed = (
            f"Upgrade {u.get('package', 'the package')} from {u.get('from')} to {u.get('to')}."
        )
    elif f.get("patch_sha256"):
        changed = (
            f"Patch sha256 {f['patch_sha256'][:12]}…, judged by rule {v['rule'] or 'not recorded'}."
        )
    if f.get("pull_request"):
        changed += f" Pull request: {f['pull_request']['url']}"
    nxt = {
        "review": "Review the pull request on GitHub and merge it if you agree. "
        "autosp never merges.",
        "merged": "Nothing to do. A person approved the merge.",
        "escalated": "Fix it yourself, starting from the failing test and the recorded reasons.",
        "inconclusive": "Reproduce it by hand or add a test that exercises it, then run again.",
        "rolled-back": "Check why the fix was undone before running it again.",
        "interrupted": "Resume the assessment; the interruption says nothing about the code.",
        "suppressed": "Nothing, unless you disagree with the recorded suppression reason.",
    }.get(o["key"], "Wait for the job to finish.")
    return {"why": why, "changed": changed, "next": nxt}


def assessment_view(
    data: Mapping[str, Any],
    titles: Mapping[str, str],
    pull_requests: Mapping[str, Mapping[str, Any]],
    corpus: Corpus,
) -> dict[str, Any]:
    """The whole dashboard payload for one assessment."""
    audit = data.get("audit_entries") or []
    jobs = {j["finding_id"]: j for j in data.get("jobs") or []}
    approvals: dict[str, list[dict[str, Any]]] = {}
    for a in data.get("approvals") or []:
        approvals.setdefault(a["job_id"], []).append(
            {"approver": a["approver"], "source": a["source"], "approved_at": str(a["approved_at"])}
        )
    costs = (data.get("cost") or {}).get("per_finding") or {}
    findings = []
    for row in data.get("findings") or []:
        fid, job = row["finding_id"], jobs.get(row["finding_id"])
        job_id = job["job_id"] if job else ""
        audits = _audits_by_kind(audit, job_id) if job else {}
        record = _record(row.get("verification_record"))
        f: dict[str, Any] = {
            "id": fid,
            "title": titles.get(fid) or f"{row['category']} in {row['location']}",
            "category": row["category"],
            "class_name": CLASS_NAMES.get(row["category"], row["category"]),
            "location": row["location"],
            "severity": row["severity"],
            "source_tool": row["source_tool"],
            "status": row["status"],
            "job": None if job is None else {
                "id": job_id, "state": job["state"], "verification": job.get("verification"),
                "attempts": job.get("remediation_attempts", 0),
            },
            "outcome": outcome(row, job, audits, bool(approvals.get(job_id))),
            "gates": gates(record),
            "variants": variants(row["category"], record, corpus),
            "profile": (record or {}).get("profile"),
            "patch_sha256": (record or {}).get("patch_sha256"),
            "red_test_sha256": (record or {}).get("red_test_sha256"),
            "verified_at": (record or {}).get("at"),
            "upgrade": (record or {}).get("upgrade"),
            "record_source": row.get("record_source"),
            "pull_request": dict(pull_requests[job_id]) if job_id in pull_requests else None,
            "approvals": approvals.get(job_id, []),
            "cost": costs.get(fid),
            "audit": [
                {"seq": a["seq"], "at": str(a["at"]), "kind": a["kind"], "hash": a["hash"]}
                for a in audit
                if (a.get("entry") or {}).get("finding_id") == fid
            ],
        }  # fmt: skip
        f["explain"] = explain(f)
        findings.append(f)
    order = {k: i for i, k in enumerate(OUTCOMES)}
    findings.sort(key=lambda f: (order.get(f["outcome"]["key"], len(order)), f["id"]))
    counts: dict[str, int] = {}
    for f in findings:
        counts[f["outcome"]["key"]] = counts.get(f["outcome"]["key"], 0) + 1
    assessment = data.get("assessment") or {}
    return {
        "assessment": {
            "id": assessment.get("assessment_id"),
            "project": assessment.get("project_id"),
            "created_at": str(assessment.get("created_at", "")),
        },
        "summary": {
            "total": len(findings),
            "needs_you": sum(f["outcome"]["needs_you"] for f in findings),
            "by_outcome": counts,
        },
        "findings": findings,
        "audit": [
            {
                "seq": a["seq"],
                "at": str(a["at"]),
                "kind": a["kind"],
                "hash": a["hash"],
                "finding_id": (a.get("entry") or {}).get("finding_id"),
            }
            for a in audit
        ],  # fmt: skip
        "integrity": data.get("integrity") or {},
        "false_closure": data.get("false_closure") or {},
        "limitations": list(LIMITATIONS),
        "exported_at": data.get("exported_at"),
    }
