"""Speed metrics (Task 044, Phase A1): how long autosp takes to close findings, measured only from
the hash-chained audit log.

autosp's own time and the time spent waiting on a human are always reported apart; only "time to
close" spans both. Median and p90 (nearest rank) are shown only from MIN_SAMPLE completed jobs;
below that, the count alone. Jobs that did not complete are counted by state, and completed jobs
with a gap in their timeline are counted and named, never silently dropped. Wall-clock time,
weekends included. Any range that includes a dev-model (free-tier) job is labelled, because
free-tier rate-limit retries inflate autosp's time. No model calls.
"""

from __future__ import annotations

import math
import uuid
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Any

import psycopg

from autosp.cost import DEV_MODEL_LABEL

MIN_SAMPLE = 10  # the Task 024 rule
CLASS_NAMES = {
    "CWE-89": "SQLi",
    "CWE-79": "XSS",
    "CWE-639": "IDOR",
    "CWE-78": "Command injection",
    "SCA": "Dependency",
}
# (key, label, side): side says whose time it is; never mixed except "time to close".
STAGES = (
    ("ingest_to_verified", "ingest to verified fix", "autosp"),
    ("verified_to_pr", "verified fix to PR opened", "autosp"),
    ("pr_to_approval", "PR opened to human approval", "human"),
    ("approval_to_merge", "approval to merge", "human"),
    ("time_to_close", "time to close (ingest to merge)", "total"),
)
DEV_LABEL = "dev model: autosp time includes free-tier retries, not representative"
TOO_SMALL = "sample too small to state a speed"
WALL_CLOCK = "Wall-clock time, weekends included."


@dataclass(frozen=True)
class Timeline:
    job_id: str
    category: str
    ingest: datetime | None
    verified: datetime | None
    pr_opened: datetime | None
    approved: datetime | None
    completed: datetime | None
    dev_model: bool

    def durations(self) -> dict[str, float] | None:
        """Seconds per stage, or None if any boundary is missing (an incomplete timeline)."""
        i, v, p, a, c = self.ingest, self.verified, self.pr_opened, self.approved, self.completed
        if i is None or v is None or p is None or a is None or c is None:
            return None
        return {
            "ingest_to_verified": (v - i).total_seconds(),
            "verified_to_pr": (p - v).total_seconds(),
            "pr_to_approval": (a - p).total_seconds(),
            "approval_to_merge": (c - a).total_seconds(),
            "time_to_close": (c - i).total_seconds(),
        }


def _nearest_rank(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    return ordered[max(0, math.ceil(pct * len(ordered)) - 1)]


def human(seconds: float) -> str:
    s = int(round(seconds))
    days, s = divmod(s, 86400)
    hours, s = divmod(s, 3600)
    minutes, s = divmod(s, 60)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m {s}s"
    return f"{s}s"


@dataclass
class StageStats:
    n: int
    median: float | None
    p90: float | None

    def text(self) -> str:
        if self.median is None or self.p90 is None:
            return f"n={self.n}: {TOO_SMALL} (n of {MIN_SAMPLE})"
        return f"median {human(self.median)}, p90 {human(self.p90)} (n={self.n})"


def stats(values: list[float]) -> StageStats:
    if len(values) < MIN_SAMPLE:
        return StageStats(len(values), None, None)
    return StageStats(len(values), _nearest_rank(values, 0.5), _nearest_rank(values, 0.9))


@dataclass
class SpeedReport:
    completed: int
    overall: dict[str, StageStats]
    by_class: dict[str, dict[str, StageStats]]
    not_completed: dict[str, int]
    incomplete_timelines: list[str]
    dev_model: bool
    per_job: dict[str, dict[str, float]] = field(default_factory=dict)

    def lines(self) -> list[str]:
        out = [f"Completed jobs measured: {self.completed}. {WALL_CLOCK}"]
        if self.dev_model:
            out.append(f"**{DEV_LABEL}.**")
        for key, label, side in STAGES:
            who = {"autosp": "autosp time", "human": "waiting on a human", "total": "end to end"}
            out.append(f"- {label} ({who[side]}): {self.overall[key].text()}")
        for cls, rows in sorted(self.by_class.items()):
            out.append(f"- {cls}, time to close: {rows['time_to_close'].text()}")
        states = ", ".join(f"{s}: {n}" for s, n in sorted(self.not_completed.items()))
        out.append(f"- Not measured, jobs that did not complete: {states or 'none'}")
        if self.incomplete_timelines:
            out.append(
                "- Not measured, completed but missing a recorded step: "
                + ", ".join(f"`{j}`" for j in self.incomplete_timelines)
            )
        return out

    def as_dict(self) -> dict[str, Any]:
        def st(s: StageStats) -> dict[str, Any]:
            return {"n": s.n, "median_s": s.median, "p90_s": s.p90}

        return {
            "completed": self.completed,
            "min_sample": MIN_SAMPLE,
            "wall_clock": True,
            "dev_model": self.dev_model,
            "overall": {k: st(v) for k, v in self.overall.items()},
            "by_class": {c: {k: st(v) for k, v in r.items()} for c, r in self.by_class.items()},
            "not_completed": self.not_completed,
            "incomplete_timelines": self.incomplete_timelines,
        }


def _first(rows: list[tuple[str, dict[str, Any], datetime]], kind: str, **match: str) -> Any:
    for k, e, at in rows:
        if k == kind and all(e.get(f) == v for f, v in match.items()):
            return at
    return None


def timeline(conn: psycopg.Connection, job_id: str, finding_id: str, category: str) -> Timeline:
    rows = [
        (r[0], r[1], r[2])
        for r in conn.execute(
            "SELECT kind, entry, at FROM audit_log WHERE entry->>'job_id' = %s ORDER BY seq",
            (job_id,),
        ).fetchall()
    ]
    ingest = conn.execute(
        "SELECT min(a.at) FROM audit_log a JOIN finding_assessments l "
        "ON l.assessment_id = a.entry->>'assessment_id' WHERE a.kind = 'assessment.ingested' "
        "AND l.finding_id = %s AND 'job-' || l.assessment_id || '-' || l.finding_id = %s",
        (finding_id, job_id),
    ).fetchone()
    verified = [
        at
        for k, e, at in rows
        if k == "verification.completed" and e.get("outcome") == "VERIFIED_FIXED"
    ]
    dev = conn.execute(
        "SELECT EXISTS (SELECT 1 FROM cost_entries WHERE job_id = %s AND detail LIKE %s)",
        (job_id, DEV_MODEL_LABEL + "%"),
    ).fetchone()
    return Timeline(
        job_id=job_id,
        category=category,
        ingest=ingest[0] if ingest else None,
        verified=verified[-1] if verified else None,
        pr_opened=_first(rows, "pr.opened"),
        approved=_first(rows, "merge.approved"),
        completed=_first(rows, "job.transition", to="COMPLETED"),
        dev_model=bool(dev and dev[0]),
    )


def collect(
    conn: psycopg.Connection,
    since: date | None = None,
    until: date | None = None,
    job_ids: list[str] | None = None,
) -> SpeedReport:
    """`job_ids` limits the report to those jobs (Task 050: a filtered evidence pack)."""
    jobs = conn.execute(
        "SELECT j.job_id, j.finding_id, j.state, f.category FROM jobs j "
        "LEFT JOIN findings f ON f.finding_id = j.finding_id "
        "WHERE (%s::date IS NULL OR j.updated_at::date >= %s::date) "
        "AND (%s::date IS NULL OR j.updated_at::date <= %s::date) "
        "AND (%s::text[] IS NULL OR j.job_id = ANY(%s)) ORDER BY j.job_id",
        (since, since, until, until, job_ids, job_ids),
    ).fetchall()
    not_completed: dict[str, int] = {}
    incomplete: list[str] = []
    per_job: dict[str, dict[str, float]] = {}
    cls_of: dict[str, str] = {}
    dev = False
    for job_id, finding_id, state, category in jobs:
        if state != "COMPLETED":
            not_completed[state] = not_completed.get(state, 0) + 1
            continue
        t = timeline(conn, job_id, finding_id, str(category))
        d = t.durations()
        if d is None:
            incomplete.append(job_id)
            continue
        per_job[job_id] = d
        cls_of[job_id] = CLASS_NAMES.get(str(category), str(category))
        dev = dev or t.dev_model
    overall = {k: stats([d[k] for d in per_job.values()]) for k, _, _ in STAGES}
    by_class = {
        cls: {k: stats([per_job[j][k] for j in per_job if cls_of[j] == cls]) for k, _, _ in STAGES}
        for cls in sorted(set(cls_of.values()))
    }
    return SpeedReport(len(per_job), overall, by_class, not_completed, incomplete, dev, per_job)


def job_line(conn: psycopg.Connection, job_id: str, finding_id: str, category: str) -> str | None:
    """The per-job report line (completed jobs only); None if a step is missing."""
    t = timeline(conn, job_id, finding_id, category)
    d = t.durations()
    if d is None:
        return None
    autosp_time = d["ingest_to_verified"] + d["verified_to_pr"]
    waiting = d["pr_to_approval"] + d["approval_to_merge"]
    line = (
        f"Measured: ingest to merge {human(d['time_to_close'])} (autosp {human(autosp_time)}, "
        f"waiting on review {human(waiting)}). {WALL_CLOCK}"
    )
    return line + (f" {DEV_LABEL}." if t.dev_model else "")


def tenant_report(
    dsn: str, tenant_id: uuid.UUID, since: date | None = None, until: date | None = None
) -> SpeedReport:
    from autosp.db import tenant_session

    with tenant_session(dsn, tenant_id) as conn:
        return collect(conn, since, until)
