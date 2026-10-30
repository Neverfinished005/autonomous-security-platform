"""Task 044 (Phase A1): speed metrics from audit-log timestamps, honestly reported."""

import dataclasses
import hashlib
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from autosp.db import (
    append_audit,
    create_tenant,
    link_findings,
    save_finding,
    save_job,
    tenant_session,
)
from autosp.models import VerificationOutcome
from autosp.speed import (
    DEV_LABEL,
    MIN_SAMPLE,
    TOO_SMALL,
    Timeline,
    collect,
    human,
    job_line,
    stats,
)
from autosp.state_machine import Job, State
from tests.test_red import sqli_finding

T0 = datetime(2026, 10, 1, 9, 0, tzinfo=UTC)


def tl(**kw: object) -> Timeline:
    base: dict[str, object] = dict(
        job_id="j",
        category="CWE-89",
        ingest=T0,
        verified=T0 + timedelta(minutes=2),
        pr_opened=T0 + timedelta(minutes=3),
        approved=T0 + timedelta(hours=5),
        completed=T0 + timedelta(hours=5, minutes=1),
        dev_model=False,
    )
    base.update(kw)
    return Timeline(**base)  # type: ignore[arg-type]


# ---------- pure: durations and statistics ----------


def test_durations_keep_autosp_and_human_time_apart() -> None:
    d = tl().durations()
    assert d == {
        "ingest_to_verified": 120.0,
        "verified_to_pr": 60.0,  # autosp
        "pr_to_approval": 4 * 3600 + 57 * 60.0,
        "approval_to_merge": 60.0,  # human
        "time_to_close": 5 * 3600 + 60.0,  # the only number spanning both
    }
    assert tl(pr_opened=None).durations() is None  # incomplete timeline, never guessed


def test_below_minimum_sample_no_median_or_p90() -> None:
    s = stats([1.0] * (MIN_SAMPLE - 1))
    assert s.median is None and s.p90 is None and TOO_SMALL in s.text()


def test_nearest_rank_median_and_p90() -> None:
    s = stats([float(x) for x in range(1, 11)])  # 1..10
    assert (s.n, s.median, s.p90) == (10, 5.0, 9.0)
    s20 = stats([float(x) for x in range(1, 21)])
    assert (s20.median, s20.p90) == (10.0, 18.0)


def test_human_format() -> None:
    assert [human(x) for x in (5, 125, 3700, 90000)] == ["5s", "2m 5s", "1h 1m", "1d 1h"]


# ---------- database ----------

STEPS = ("verification.completed", "pr.opened", "merge.approved", "job.transition")


def seed(dsn: str, tenant: uuid.UUID, name: str) -> dict[str, str]:
    a = f"spd-{name}"
    ids: dict[str, str] = {}
    with tenant_session(dsn, tenant) as conn:
        create_tenant(conn, tenant, name)
        conn.execute(
            "INSERT INTO projects (tenant_id, project_id, name) VALUES (%s, 'p', 'p')",
            (str(tenant),),
        )
        conn.execute(
            "INSERT INTO assessments (tenant_id, assessment_id, project_id) VALUES (%s, %s, 'p')",
            (str(tenant), a),
        )
        raw = hashlib.sha256(a.encode()).hexdigest()
        append_audit(conn, tenant, "assessment.ingested", {"assessment_id": a, "raw_sha256": raw})
        for suffix, state, skip in [
            ("done", State.COMPLETED, None),
            ("gap", State.COMPLETED, "pr.opened"),
            ("open", State.MERGE_REVIEW, None),
            ("dev", State.COMPLETED, None),
        ]:
            f = dataclasses.replace(
                sqli_finding(),
                finding_id=f"f-{name}-{suffix}",
                evidence_refs=[],
                model_provenance=[],
            )
            save_finding(conn, tenant, f)
            link_findings(conn, tenant, a, [f.finding_id])
            job_id = f"job-{a}-{f.finding_id}"
            ids[suffix] = job_id
            save_job(
                conn,
                tenant,
                Job(job_id, state=state, verification=VerificationOutcome.VERIFIED_FIXED),
                finding_id=f.finding_id,
            )
            if state is not State.COMPLETED:
                continue
            base = {"job_id": job_id, "finding_id": f.finding_id}
            for kind in STEPS:
                if kind == skip:
                    continue
                extra = {"outcome": "VERIFIED_FIXED"} if kind == "verification.completed" else {}
                if kind == "job.transition":
                    extra = {"from": "MERGE_REVIEW", "to": "COMPLETED"}
                append_audit(conn, tenant, kind, {**base, **extra})
            if suffix == "dev":
                conn.execute(
                    "INSERT INTO cost_entries (tenant_id, job_id, finding_id, kind, stage, "
                    "usd, detail, at) VALUES (%s, %s, %s, 'llm', 'red', NULL, "
                    "'dev model, not for pricing: x', now())",
                    (str(tenant), job_id, f.finding_id),
                )
    return ids


@pytest.mark.usefixtures("postgres_dsn")
def test_collect_counts_exclusions_and_labels_dev(postgres_dsn: str) -> None:
    tenant = uuid.uuid4()
    ids = seed(postgres_dsn, tenant, f"a{tenant.hex[:6]}")
    seed(postgres_dsn, uuid.uuid4(), f"b{tenant.hex[:6]}")  # another tenant never counts
    with tenant_session(postgres_dsn, tenant) as conn:
        r = collect(conn)
        line = job_line(conn, ids["done"], f"f-a{tenant.hex[:6]}-done", "CWE-89")
        gap_line = job_line(conn, ids["gap"], f"f-a{tenant.hex[:6]}-gap", "CWE-89")
    assert r.completed == 2 and set(r.per_job) == {ids["done"], ids["dev"]}
    assert r.not_completed == {"MERGE_REVIEW": 1}
    assert r.incomplete_timelines == [ids["gap"]]
    assert r.dev_model is True and any(DEV_LABEL in x for x in r.lines())
    assert all(TOO_SMALL in r.overall[k].text() for k in r.overall)  # n=2 < 10
    text = "\n".join(r.lines())
    assert "autosp time" in text and "waiting on a human" in text and "fast" not in text.lower()
    assert line and line.startswith("Measured: ingest to merge") and "waiting on review" in line
    assert DEV_LABEL not in line  # the "done" job used no dev model
    assert gap_line is None  # a missing step is never guessed
