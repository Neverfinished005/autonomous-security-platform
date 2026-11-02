"""Cost report across runs (Task 018): the numbers pricing decisions need (D-014).

Outcome per finding comes from its job's final state: COMPLETED -> verified, ESCALATED ->
escalated, CLOSED_INCONCLUSIVE -> inconclusive, REJECTED/FAILED/CANCELLED -> unresolved,
ROLLED_BACK -> rolled_back, INTERRUPTED -> interrupted, anything else -> in_progress. Findings with
any unpriced entry are reported separately and excluded from the statistics; they are never treated
as $0.
"""

from __future__ import annotations

import csv
import math
import statistics
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from autosp import speed as speed_metrics
from autosp.cost import DEV_MODEL_LABEL
from autosp.db import tenant_session
from autosp.false_closure import load_policy, summary

OUTCOME_BY_STATE = {
    "COMPLETED": "verified",
    "ESCALATED": "escalated",
    "CLOSED_INCONCLUSIVE": "inconclusive",
    "REJECTED": "unresolved",
    "FAILED": "unresolved",
    "CANCELLED": "unresolved",
    "ROLLED_BACK": "rolled_back",  # Task 045: spend counts, never a verified fix
    "INTERRUPTED": "interrupted",  # Task 048: a provider failure, no result either way
}


@dataclass
class FindingCost:
    finding_id: str
    outcome: str
    total_usd: float
    by_stage: dict[str, float] = field(default_factory=dict)
    unpriced_entries: int = 0
    dev_model: bool = False


@dataclass(frozen=True)
class Stats:
    count: int
    total: float
    mean: float
    median: float
    p90: float
    max: float


@dataclass
class CostReport:
    findings: list[FindingCost]
    overall: Stats
    by_outcome: dict[str, Stats]
    by_stage: dict[str, float]
    unpriced_findings: list[str]
    dev_model_findings: list[str]
    verified_fixes: int
    cost_per_verified_fix: float | None
    false_closure: list[str] = field(default_factory=list)  # Summary.lines(), Task 024
    shared_entries: int = 0  # Task 046: ledger entries that are a share of a group's work
    speed: list[str] = field(default_factory=list)  # SpeedReport.lines(), Task 044


def _stats(values: list[float]) -> Stats:
    if not values:
        return Stats(0, 0.0, 0.0, 0.0, 0.0, 0.0)
    ordered = sorted(values)
    p90 = ordered[max(0, math.ceil(0.9 * len(ordered)) - 1)]  # nearest-rank
    return Stats(
        count=len(values),
        total=sum(values),
        mean=statistics.fmean(values),
        median=statistics.median(values),
        p90=p90,
        max=ordered[-1],
    )


def build_report(dsn: str, tenant_id: uuid.UUID, since: datetime | None = None) -> CostReport:
    with tenant_session(dsn, tenant_id) as conn:
        rows = conn.execute(
            "SELECT c.finding_id, c.stage, c.usd, j.state, c.detail FROM cost_entries c "
            "LEFT JOIN jobs j ON j.job_id = c.job_id "
            "WHERE (%s::timestamptz IS NULL OR c.at >= %s::timestamptz)",
            (since, since),
        ).fetchall()
        false_closure = summary(conn, load_policy()).lines()
        speed = speed_metrics.collect(conn, since.date() if since else None).lines()  # Task 044
    per: dict[str, FindingCost] = {}
    for finding_id, stage, usd, state, detail in rows:
        fc = per.setdefault(
            finding_id,
            FindingCost(finding_id, OUTCOME_BY_STATE.get(state or "", "in_progress"), 0.0),
        )
        if usd is None:
            fc.unpriced_entries += 1
            fc.dev_model = fc.dev_model or str(detail).startswith(DEV_MODEL_LABEL)
            continue
        fc.total_usd += usd
        fc.by_stage[stage] = fc.by_stage.get(stage, 0.0) + usd

    priced = [f for f in per.values() if f.unpriced_entries == 0]
    outcomes = sorted({f.outcome for f in priced})
    by_stage: dict[str, float] = {}
    for f in priced:
        for stage, usd in f.by_stage.items():
            by_stage[stage] = by_stage.get(stage, 0.0) + usd
    verified = sum(1 for f in priced if f.outcome == "verified")
    total = sum(f.total_usd for f in priced)
    return CostReport(
        findings=sorted(per.values(), key=lambda f: f.finding_id),
        overall=_stats([f.total_usd for f in priced]),
        by_outcome={o: _stats([f.total_usd for f in priced if f.outcome == o]) for o in outcomes},
        by_stage=dict(sorted(by_stage.items())),
        unpriced_findings=sorted(f.finding_id for f in per.values() if f.unpriced_entries),
        dev_model_findings=sorted(f.finding_id for f in per.values() if f.dev_model),
        verified_fixes=verified,
        cost_per_verified_fix=(total / verified) if verified else None,
        false_closure=false_closure,
        speed=speed,
        shared_entries=sum(" (shared 1/" in str(r[4]) for r in rows),
    )


def _row(label: str, s: Stats) -> str:
    return (
        f"| {label} | {s.count} | ${s.total:.4f} | ${s.mean:.4f} | ${s.median:.4f} | "
        f"${s.p90:.4f} | ${s.max:.4f} |"
    )


def render_markdown(r: CostReport) -> str:
    cpv = f"${r.cost_per_verified_fix:.4f}" if r.cost_per_verified_fix is not None else "n/a"
    lines = [
        "# Cost report",
        "",
        f"- Cost per verified fix (all priced spend incl. failed attempts / verified fixes): {cpv}",
        f"- Verified fixes: {r.verified_fixes}",
        f"- Findings run on a {DEV_MODEL_LABEL} (excluded): {len(r.dev_model_findings)}",
        f"- Entries that are an equal share of a group's work (marked shared): {r.shared_entries}",
        f"- Findings excluded for unpriced usage: {len(r.unpriced_findings)}"
        + (f" ({', '.join(r.unpriced_findings)})" if r.unpriced_findings else ""),
        "",
        "## Cost per finding",
        "| Group | Count | Total | Mean | Median | p90 | Max |",
        "|---|---|---|---|---|---|---|",
        _row("all priced", r.overall),
        *(_row(outcome, s) for outcome, s in r.by_outcome.items()),
        "",
        "## Spend by stage",
        *(f"- {stage}: ${usd:.4f}" for stage, usd in r.by_stage.items()),
        "",
        "## False-closure audit",
        *r.false_closure,
        "",
        "## Speed (measured from the audit log)",
        *r.speed,
    ]
    return "\n".join(lines) + "\n"


def write_report(r: CostReport, out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    csv_path = out_dir / "costs.csv"
    md_path = out_dir / "costs.md"
    stages = sorted({s for f in r.findings for s in f.by_stage})
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["finding_id", "outcome", "total_usd", "unpriced_entries", *stages])
        for f in r.findings:
            total = "" if f.unpriced_entries else f"{f.total_usd:.6f}"
            writer.writerow(
                [f.finding_id, f.outcome, total, f.unpriced_entries]
                + [f"{f.by_stage.get(s, 0.0):.6f}" for s in stages]
            )
    md_path.write_text(render_markdown(r), "utf-8")
    return csv_path, md_path
