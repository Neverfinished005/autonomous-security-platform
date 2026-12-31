"""Per-finding remediation report (Markdown + JSON), Task 013.

Honest by construction: it states the outcome as the state machine recorded it, shows every gate,
reports measured cost by component (or says it is incomplete), and never claims compliance.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from autosp.cost import CostSummary
from autosp.usage import LlmUsage, UsageEvent

NO_FINDINGS = "no findings from these scanners and rules"  # never "clean" (D-044)

LIMITATIONS = (
    "Verification covers the tested scope and the evidence listed here only; it is not a "
    "guarantee that the application is secure.",
    "A verified outcome can still be a false closure. autosp audits a sample of verified fixes "
    "by hand (Task 024).",
    "This report is evidence that can support a security review. It does not by itself "
    "establish compliance with any framework.",
)


def upgrade_warning(upgrade: dict[str, Any] | None) -> str | None:
    """The prominent major-version warning for dependency upgrades (Task 030)."""
    if not upgrade or not upgrade.get("major_jump"):
        return None
    n = int(upgrade["major_jump"])
    return (
        f"> **Major version jump: {upgrade['package']} {upgrade['from']} -> {upgrade['to']} "
        f"({n} major{'s' if n != 1 else ''}).** Breaking changes are possible; your CI on this "
        "pull request is what validates the new version."
    )


def lock_lines(upgrade: dict[str, Any] | None) -> list[str]:
    """D-052: how autosp rewrote the lock, every package it changed, what the tests installed."""
    lock = (upgrade or {}).get("lock")
    installed = (upgrade or {}).get("installed")
    lines = []
    if lock:
        lines += [
            f"- Lock `{lock['lock']}` rewritten by {lock['tool']}: `{' '.join(lock['command'])}` "
            f"(sha256 {lock['old_sha256'][:16]}... -> {lock['new_sha256'][:16]}...); "
            f"{len(lock['changes'])} package(s) changed:",
            *(
                f"  - {c['package']}: {c['from'] or 'added'} -> {c['to'] or 'removed'}"
                for c in lock["changes"]
            ),
            *([f"  - passed over {lock['skipped']}"] if lock.get("skipped") else []),
        ]
    if lock and (source := lock.get("hashes_from")):
        lines.append(
            f"- Hashes for {', '.join(source['packages'])}: every file PyPI lists, taken from "
            f"PyPI's JSON API ({source['api']}) when the update ran, {source['at']}."
        )
    if installed and "packages" in installed:  # npm (Task 102)
        lines.append(
            f"- The regression run installed {len(installed['packages'])} hash-checked npm "
            f"package(s) from the patched lock (Node {installed['node']} on "
            f"{installed['platform']}; install scripts never run)."
        )
    elif installed and "composer" in installed:  # Task 120 (D-136)
        lines.append(
            f"- The regression run installed {len(installed['composer'])} Composer package(s) from "
            f"the patched lock, each checked by its commit (PHP {installed['php']}; no scripts or "
            "plugins run)."
        )
    elif installed:
        lines.append(
            f"- The regression run installed {len(installed['wheels'])} hash-checked wheel(s) "
            f"from the patched lock (Python {installed['python']} on {installed['platform']})."
        )
    return lines


def gate2_rule_lines(rule: str | None) -> list[str]:
    """Which rule judged the mutation check, and a prominent note when it fell back (D-042)."""
    if not rule:
        return []
    if rule.startswith("red-assertions (no observable SQL"):
        return [
            "- Mutation check rule: RED's own assertions. **No SQL statement could be observed "
            "for this code (the query-shape rule covers Python sqlite3, psycopg 3 and psycopg2, "
            "and Node pg, mysql2 and better-sqlite3), "
            "so gate2 used the weaker check.**"
        ]
    if rule.startswith("red-assertions (driver put values"):
        return [
            "- Mutation check rule: RED's own assertions. **The database driver put the values "
            "into the SQL text itself (mogrify, execute_values / execute_batch or sql.Literal), so "
            "the query-shape rule could not tell a correct fix from string-built SQL. gate2 did "
            "not run its strong check; it used the weaker one.**"
        ]
    return [f"- Mutation check rule: {rule}"]


def scanner_summary(sc: dict[str, Any]) -> str:
    """One scanner's line in a discovery record: never 'clean', and an error is never zero."""
    if not str(sc.get("status", "")).startswith("ok"):
        return f"{sc.get('name')}: scanner {sc.get('status')}"
    found = f"{sc['findings']} finding(s)" if sc.get("findings") else NO_FINDINGS
    return f"{sc.get('name')}: {found}" + (f" ({sc['note']})" if sc.get("note") else "")


def render_markdown(data: dict[str, Any]) -> str:
    cost = data.get("cost") or {}
    warning = upgrade_warning(data.get("upgrade"))
    lines = [
        f"# autosp report: {data['finding_id']}",
        "",
        *([warning, ""] if warning else []),
        f"- Finding: {data['category']} at `{data['location']}` (source: {data['source_tool']})",
        f"- Final job state: **{data['final_state']}**; finding status: {data['finding_status']}",
        f"- Evidence tier: {data.get('evidence_tier') or 'none'}",
        f"- RED test sha256: {data.get('red_test_sha256') or 'n/a'}",
        f"- Patch sha256: {data.get('patch_sha256') or 'n/a'}",
        f"- Verification outcome: {data.get('verification_outcome') or 'not reached'}",
        *gate2_rule_lines(data.get("gate2_rule")),
        f"- Pull request: {data.get('pr_url') or 'not opened'}",
        f"- Approved by: {data.get('approver') or 'not approved'}",
        "",
    ]
    discovery = data.get("discovery")
    if discovery:  # Task 038: autosp ran the scanners; the coverage statement always goes with it
        lines += ["## Discovery (autosp ran the scanners)"]
        lines += [f"- {scanner_summary(sc)}" for sc in discovery.get("scanners", [])]
        if (worth := discovery.get("worth_checking")) is not None:  # Task 120 (D-134)
            lines += [
                f"- Worth checking, not sent to fixing by default: {len(worth)} (see the scan)"
            ]
        lines += [f"- {discovery.get('coverage', '')}", ""]
    lines += [
        "## Gates",
    ]
    gates = data.get("gates") or []
    if not gates:
        lines.append("- Verification did not run.")
    for g in gates:
        lines.append(f"- {g['gate']}: {g['status']} ({g['outcome']})")
        lines.extend(f"  - {d}" for d in g.get("details", []))
    if gates or data.get("rescan"):
        lines += ["", "## Scanner re-scan"]
        lines += rescan_lines(data.get("rescan"), str(data.get("profile") or "tri-gate"))
    retention = data.get("retention")
    if retention:
        lines += ["", "## Regression test (retention loop)"]
        status = retention.get("status")
        if status == "opened":
            lines.append(f"- Regression-test PR opened: {retention.get('pr_url')}")
            if retention.get("test_path"):
                lines.append(f"- Test: `{retention['test_path']}` (RED's original payload only)")
        elif status == "off":
            lines.append("- Not offered: tenant policy: retention = off.")
        else:
            lines.append(f"- No regression-test PR: {retention.get('reason')}")
    if data.get("provider_retries"):  # Task 048
        lines += ["", "## Provider", f"- Model calls retried: {data['provider_retries']}."]
    group = data.get("group")
    if group:  # Task 046: the gates above are this finding's own; the fix work was shared
        lines += [
            "",
            "## Group",
            f"- Fixed with one shared root-cause attempt: group `{group['id']}` "
            f"({group['findings']} findings). This finding's checks are its own.",
            "- Its cost includes an equal share of the group's BLUE and regression work, marked "
            '"shared" in the cost ledger.',
        ]
    if data.get("speed"):  # Task 044: completed jobs, from audit-log timestamps
        lines += ["", "## Speed", f"- {data['speed']}"]
    rec = data.get("recommendation")
    if rec:  # Task 040: advice, never a verified fix
        lines += ["", "## Recommendation (advice, not a verified fix)"]
        lines += [
            f"- *{rec['label']}*",
            f"- Priority {rec['priority']}, confidence "
            f"{rec['confidence']} ({rec['confidence_basis']})",
        ]
        if rec.get("attempted_fix"):
            lines.append(
                f"- **Fix attempted, did not pass verification:** {rec['attempted_fix']['summary']}"
            )
        lines += [
            f"- What is wrong: {rec['what_is_wrong']}",
            f"- Why it matters: {rec['why_it_matters']}",
            f"- Suggested change: {rec['change']}",
        ]
    lines += ["", "## Cost to close"]
    if cost.get("dev_model"):
        lines.append("- **dev model, not for pricing**: model usage is recorded but not priced.")
    if cost.get("complete"):
        lines.append(f"- Total: ${cost['total_usd']:.4f}")
    else:
        lines.append(
            f"- Incomplete: {cost.get('unpriced_entries', 0)} unpriced entries; priced subtotal "
            f"${cost.get('total_usd', 0.0):.4f}"
        )
    for kind, usd in sorted((cost.get("by_component") or {}).items()):
        lines.append(f"  - {kind}: ${usd:.4f}")
    notes = data.get("notes") or []
    if notes:
        lines += ["", "## Notes"] + [f"- {n}" for n in notes]
    audit = data.get("false_closure_audit")
    limitations = list(LIMITATIONS)
    if audit:
        lines += ["", "## False-closure audit"]
        if audit["sampled"]:
            lines.append(f"- This fix was sampled for a hand audit; verdict: {audit['verdict']}")
        else:
            lines.append("- This fix was not sampled for a hand audit.")
        limitations[1] += f" Current audited sample for this tenant: {audit['tenant_audited']}."
    lines += ["", "## Limitations"] + [f"- {item}" for item in limitations]
    lines += ["", f"Generated {data['generated_at']}."]
    return "\n".join(lines) + "\n"


RESCAN_MEANING = {
    "pass": "pass: the scanner re-checked this finding; it is no longer reported, and the patch "
    "introduced no new ERROR findings.",
    "n/a": "**n/a: the finding's rule is not in autosp's pinned set, so the scanner did NOT "
    "re-check this finding.** It only checked that the patch introduced no new ERROR findings.",
    "fail": "fail: see the details below.",
    "error": "**error: the scanner could not run, so nothing was re-checked; this is not a pass.**",
    "unclear": "**unclear: a similar line is still reported and could be this finding, so a human "
    "must decide; this is not a pass.**",
}


OSV_MEANING = {
    "pass": "pass: osv-scanner re-checked this finding's advisory; it is gone, and the upgrade "
    "brought no new advisory.",
    "n/a": "**n/a: osv-scanner did not report this finding's advisory, so it was NOT re-checked.** "
    "The manifest check decided Gate 1.",
    "fail": "fail: see the details below.",
    "error": "**error: osv-scanner could not run or its database was missing or stale; nothing was "
    "re-checked and this is not a pass.**",
}


def _osv_lines(record: dict[str, Any]) -> list[str]:
    status = str(record.get("status", "error"))
    lines = [f"- Gate 1 osv-scanner re-scan: {OSV_MEANING.get(status, status)}"]
    for key, label in (
        ("finding_still_reported", "still reported"),
        ("new_advisories", "new advisories (a human picks the version)"),
        ("preexisting_remaining", "already present before the upgrade, still present"),
    ):
        if record.get(key):
            lines.append(f"  - {label}: " + ", ".join(record[key]))
    if record.get("error"):
        lines.append(f"  - error: {record['error']}")
    lines.append(
        f"  - scanner: {record.get('scanner')}, database downloaded "
        f"{record.get('db_downloaded_at') or 'unknown'}"
    )
    return lines


def rescan_lines(record: dict[str, Any] | None, profile: str = "tri-gate") -> list[str]:
    """The scanner re-scan, stated explicitly for reports and PR bodies (Tasks 025/026)."""
    if profile == "dependency-upgrade" or (record or {}).get("kind") == "osv":
        if not record:
            return ["- Gate 1 osv-scanner re-scan: not run (no re-scan record)."]
        return _osv_lines(record)
    if not record:
        return ["- Gate 3 scanner re-scan: not run (no re-scan record)."]
    status = str(record.get("status", "error"))
    lines = [f"- Gate 3 scanner re-scan: {RESCAN_MEANING.get(status, status)}"]
    if record.get("finding_still_reported"):
        lines.append("  - still reported: " + "; ".join(record["finding_still_reported"]))
    if record.get("match_unclear"):
        lines.append("  - unclear: " + "; ".join(record["match_unclear"]))
    if record.get("other_findings_left"):
        lines.append(
            "  - **other reported lines this fix does not touch** (reported before it too; not "
            "checked, not fixed): " + "; ".join(record["other_findings_left"])
        )
    if record.get("new_error_hits"):
        lines.append("  - new ERROR findings: " + "; ".join(record["new_error_hits"]))
    if record.get("error"):
        lines.append(f"  - error: {record['error']}")
    lines.append(
        f"  - scanner: {record.get('scanner')}, rules sha256 "
        f"{str(record.get('rules_sha256', ''))[:16]}"
    )
    return lines


def audit_status(sampled: bool, tenant_audited: int, verdict: str | None = None) -> dict[str, Any]:
    """The report's false-closure section (Task 024). A new fix has no verdict yet."""
    return {
        "sampled": sampled,
        "verdict": (verdict or "pending") if sampled else None,
        "tenant_audited": tenant_audited,
    }


def cost_block(
    cost: CostSummary | None, usage: Iterable[UsageEvent], dev_providers: frozenset[str]
) -> dict[str, Any]:
    """The report's cost section; shared by the pipeline and the webhook service (Task 023)."""
    return {
        "dev_model": any(isinstance(e, LlmUsage) and e.provider in dev_providers for e in usage),
        "total_usd": cost.total_usd if cost else 0.0,
        "by_component": cost.by_component if cost else {},
        "complete": cost.complete if cost else False,
        "unpriced_entries": cost.unpriced_entries if cost else 0,
    }


def write_report(data: dict[str, Any], directory: Path) -> tuple[Path, Path]:
    """Files are named by job id, so each assessment of a finding keeps its own report."""
    directory.mkdir(parents=True, exist_ok=True)
    md_path = directory / f"{data['job_id']}.md"
    json_path = directory / f"{data['job_id']}.json"
    md_path.write_text(render_markdown(data), "utf-8")
    json_path.write_text(json.dumps(data, indent=2, sort_keys=True, default=str), "utf-8")
    return md_path, json_path
