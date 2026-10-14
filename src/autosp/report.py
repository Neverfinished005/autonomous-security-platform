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

LIMITATIONS = (
    "Verification covers the tested scope and the evidence listed here only; it is not a "
    "guarantee that the application is secure.",
    "A verified outcome can still be a false closure. autosp audits a sample of verified fixes "
    "by hand (Task 024).",
    "This report is evidence that can support a security review. It does not by itself "
    "establish compliance with any framework.",
)


def render_markdown(data: dict[str, Any]) -> str:
    cost = data.get("cost") or {}
    lines = [
        f"# autosp report: {data['finding_id']}",
        "",
        f"- Finding: {data['category']} at `{data['location']}` (source: {data['source_tool']})",
        f"- Final job state: **{data['final_state']}**; finding status: {data['finding_status']}",
        f"- Evidence tier: {data.get('evidence_tier') or 'none'}",
        f"- RED test sha256: {data.get('red_test_sha256') or 'n/a'}",
        f"- Patch sha256: {data.get('patch_sha256') or 'n/a'}",
        f"- Verification outcome: {data.get('verification_outcome') or 'not reached'}",
        f"- Pull request: {data.get('pr_url') or 'not opened'}",
        f"- Approved by: {data.get('approver') or 'not approved'}",
        "",
        "## Gates",
    ]
    gates = data.get("gates") or []
    if not gates:
        lines.append("- Verification did not run.")
    for g in gates:
        lines.append(f"- {g['gate']}: {g['status']} ({g['outcome']})")
        lines.extend(f"  - {d}" for d in g.get("details", []))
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
