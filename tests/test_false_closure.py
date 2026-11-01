"""Task 024: false-closure sampling, human verdicts and the rate with its sample size."""

import json
import uuid
from pathlib import Path

import psycopg
import pytest

from autosp import false_closure as fc
from autosp.cli import main
from autosp.db import (
    create_tenant,
    save_finding,
    save_job,
    save_job_record,
    tenant_session,
    verify_chain,
)
from autosp.false_closure import AuditRefused, SamplingPolicy
from autosp.models import FindingStatus
from autosp.report import LIMITATIONS, audit_status, render_markdown
from autosp.state_machine import Job, State
from tests.test_job_identity import test_finalize_reports_only_the_completed_jobs_usage as e2e
from tests.test_red import sqli_finding

ALL = SamplingPolicy(full_sample_until=10**6, rate=1.0, min_audited_for_rate=10)
NONE = SamplingPolicy(full_sample_until=0, rate=0.0, min_audited_for_rate=10)


# ---------- sampling (no DB) ----------


def test_sampling_is_deterministic_and_respects_bounds() -> None:
    ids = [f"job-a-f-{i:05d}" for i in range(10_000)]
    assert [fc.is_sampled(j, 0.2) for j in ids] == [fc.is_sampled(j, 0.2) for j in ids]
    assert not any(fc.is_sampled(j, 0.0) for j in ids)
    assert all(fc.is_sampled(j, 1.0) for j in ids)
    share = sum(fc.is_sampled(j, 0.2) for j in ids) / len(ids)
    assert abs(share - 0.2) <= 0.02


def test_full_sample_below_threshold_then_rate() -> None:
    policy = fc.load_policy()
    assert policy == SamplingPolicy(20, 0.2, 10)
    assert policy.rate_after(0) == policy.rate_after(19) == 1.0
    assert policy.rate_after(20) == policy.rate_after(500) == 0.2


@pytest.mark.parametrize(
    ("k", "n", "lo", "hi"),
    [
        (0, 10, 0.0, 0.2775),
        (1, 10, 0.0179, 0.4042),
        (5, 10, 0.2366, 0.7634),
        (2, 50, 0.011, 0.1346),
    ],
)
def test_wilson_interval_matches_known_values(k: int, n: int, lo: float, hi: float) -> None:
    got = fc.wilson(k, n)
    assert got[0] == pytest.approx(lo, abs=1e-3) and got[1] == pytest.approx(hi, abs=1e-3)


def test_summary_hides_rate_below_minimum() -> None:
    small = fc.Summary(30, 25, 9, 16, 1, 10)
    assert small.rate is None and small.interval is None
    assert any("sample too small" in line for line in small.lines())
    enough = fc.Summary(30, 25, 10, 15, 1, 10)
    assert enough.rate == pytest.approx(0.1) and enough.interval is not None
    assert any("n=10" in line for line in enough.lines())


def test_report_states_audit_status_and_no_longer_says_planned() -> None:
    data = {
        "job_id": "j",
        "finding_id": "f",
        "category": "CWE-89",
        "location": "app/db.py:1",
        "source_tool": "t",
        "final_state": "COMPLETED",
        "finding_status": "verified",
        "generated_at": "now",
        "false_closure_audit": audit_status(True, 3),
    }
    md = render_markdown(data)
    assert "sampled for a hand audit; verdict: pending" in md
    assert "Current audited sample for this tenant: 3." in md
    assert "planned" not in " ".join(LIMITATIONS)
    not_sampled = render_markdown({**data, "false_closure_audit": audit_status(False, 3)})
    assert "was not sampled" in not_sampled


# ---------- database ----------


@pytest.fixture
def tenant(postgres_dsn: str) -> uuid.UUID:
    tid = uuid.uuid4()
    with tenant_session(postgres_dsn, tid) as conn:
        create_tenant(conn, tid, "fc")
    return tid


def completed_fix(
    conn: psycopg.Connection, tenant: uuid.UUID, job_id: str, state: State = State.COMPLETED
) -> str:
    finding = sqli_finding()
    finding.finding_id = "f-" + uuid.uuid4().hex[:20]
    finding.status = (
        FindingStatus.VERIFIED if state is State.COMPLETED else FindingStatus.UNRESOLVED
    )
    save_finding(conn, tenant, finding)
    save_job(conn, tenant, Job(job_id, state=state), finding_id=finding.finding_id)
    save_job_record(conn, tenant, job_id, finding)
    return finding.finding_id


def test_decision_is_recorded_once_with_its_inputs(postgres_dsn: str, tenant: uuid.UUID) -> None:
    with tenant_session(postgres_dsn, tenant) as conn:
        fid = completed_fix(conn, tenant, "job-x")
        assert fc.decide(conn, tenant, "job-x", fid, ALL) is True
        assert fc.decide(conn, tenant, "job-x", fid, NONE) is True  # first decision stands
        entries = conn.execute(
            "SELECT kind, entry FROM audit_log WHERE kind LIKE 'false_closure.%'"
        ).fetchall()
        assert verify_chain(conn, tenant).ok
    assert len(entries) == 1
    kind, entry = entries[0]
    assert kind == fc.SAMPLED and entry["rate"] == 1.0 and entry["verified_before"] == 0
    assert entry["bucket"] == fc.bucket("job-x")  # recomputable


def test_rate_switches_after_threshold(postgres_dsn: str, tenant: uuid.UUID) -> None:
    policy = SamplingPolicy(full_sample_until=2, rate=0.0, min_audited_for_rate=10)
    with tenant_session(postgres_dsn, tenant) as conn:
        results = []
        for i in range(4):
            fid = completed_fix(conn, tenant, f"job-{i}")
            results.append(fc.decide(conn, tenant, f"job-{i}", fid, policy))
        s = fc.summary(conn, policy)
    assert results == [True, True, False, False]
    assert (s.verified, s.sampled, s.pending) == (4, 2, 2)


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"verdict": "maybe"}, "verdict must be"),
        ({"auditor": "  "}, "auditor"),
        ({"verdict": "false_closure", "notes": ""}, "needs notes"),
        ({"job_id": "job-unsampled"}, "not sampled"),
        ({"job_id": "job-escalated"}, "not a completed, verified fix"),
        ({"corrects_id": 999_999, "notes": "fix"}, "does not exist"),
    ],
)
def test_refusals_write_nothing(
    postgres_dsn: str, tenant: uuid.UUID, kwargs: dict[str, object], message: str
) -> None:
    with tenant_session(postgres_dsn, tenant) as conn:
        fc.decide(conn, tenant, "job-ok", completed_fix(conn, tenant, "job-ok"), ALL)
        fc.decide(conn, tenant, "job-unsampled", completed_fix(conn, tenant, "job-unsampled"), NONE)
        esc = completed_fix(conn, tenant, "job-escalated", State.ESCALATED)
        fc.decide(conn, tenant, "job-escalated", esc, ALL)  # forced: record must still refuse
    args: dict[str, object] = {"job_id": "job-ok", "verdict": "confirmed", "auditor": "alice"}
    args.update(kwargs)
    with tenant_session(postgres_dsn, tenant) as conn:
        before = conn.execute("SELECT count(*) FROM audit_log").fetchone()
        with pytest.raises(AuditRefused, match=message):
            fc.record_verdict(conn, tenant, **args)  # type: ignore[arg-type]
        assert conn.execute("SELECT count(*) FROM false_closure_audits").fetchone() == (0,)
        assert conn.execute("SELECT count(*) FROM audit_log").fetchone() == before


def test_other_tenant_cannot_record_or_see(postgres_dsn: str, tenant: uuid.UUID) -> None:
    with tenant_session(postgres_dsn, tenant) as conn:
        fc.decide(conn, tenant, "job-t", completed_fix(conn, tenant, "job-t"), ALL)
        fc.record_verdict(conn, tenant, "job-t", "confirmed", "alice")
    other = uuid.uuid4()
    with tenant_session(postgres_dsn, other) as conn:
        create_tenant(conn, other, "other")
        with pytest.raises(AuditRefused, match="not sampled"):
            fc.record_verdict(conn, other, "job-t", "confirmed", "mallory")
        assert conn.execute("SELECT count(*) FROM false_closure_audits").fetchone() == (0,)


def test_verdicts_are_append_only_and_corrections_supersede(
    postgres_dsn: str, tenant: uuid.UUID
) -> None:
    policy = SamplingPolicy(10**6, 1.0, 1)
    with tenant_session(postgres_dsn, tenant) as conn:
        fc.decide(conn, tenant, "job-c", completed_fix(conn, tenant, "job-c"), policy)
        first = fc.record_verdict(conn, tenant, "job-c", "confirmed", "alice")
        fc.record_verdict(
            conn,
            tenant,
            "job-c",
            "false_closure",
            "bob",
            notes="payload via the sort parameter still reaches execute()",
            corrects_id=first,
        )
        s = fc.summary(conn, policy)
        assert conn.execute("SELECT count(*) FROM false_closure_audits").fetchone() == (2,)
        assert fc.verdict_for(conn, "job-c") == "false_closure"
        assert verify_chain(conn, tenant).ok
    assert (s.audited, s.false_closures, s.pending, s.rate) == (1, 1, 0, 1.0)
    for sql in (
        "UPDATE false_closure_audits SET verdict = 'confirmed'",
        "DELETE FROM false_closure_audits",
    ):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with tenant_session(postgres_dsn, tenant) as conn:
                conn.execute(sql)
    with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
        with psycopg.connect(postgres_dsn) as conn:  # even the owner is stopped by the trigger
            conn.execute("DELETE FROM false_closure_audits")


def test_cli_audit_commands(
    postgres_dsn: str,
    tenant: uuid.UUID,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("AUTOSP_DATABASE_URL", postgres_dsn)
    with tenant_session(postgres_dsn, tenant) as conn:
        fc.decide(conn, tenant, "job-cli", completed_fix(conn, tenant, "job-cli"), ALL)
    t = ["--tenant", str(tenant)]
    assert main(["audit", "pending", *t]) == 0 and "job-cli" in capsys.readouterr().out
    secret_note = "internal note text"
    refused = ["audit", "record", *t, "--job", "job-cli", "--verdict", "false_closure"]
    assert main([*refused, "--auditor", "alice"]) == 3
    assert "needs notes" in capsys.readouterr().err
    ok = ["audit", "record", *t, "--job", "job-cli", "--verdict", "false_closure"]
    assert main([*ok, "--auditor", "alice", "--notes", secret_note]) == 0
    out = capsys.readouterr()
    assert "recorded verdict" in out.out and secret_note not in out.out + out.err
    assert main(["audit", "summary", *t]) == 0
    assert "sample too small" in capsys.readouterr().out


# ---------- end to end through the webhook service ----------


def test_completed_fix_is_sampled_then_audited(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path
) -> None:
    e2e(postgres_dsn, tenant, tmp_path)  # approval + merge -> COMPLETED -> finalize
    (report_path,) = (tmp_path / "artifacts" / "reports").glob("*.json")
    report = json.loads(report_path.read_text("utf-8"))
    assert report["false_closure_audit"] == {
        "sampled": True,
        "verdict": "pending",
        "tenant_audited": 0,
    }
    job_id = report["job_id"]
    with tenant_session(postgres_dsn, tenant) as conn:
        assert fc.pending(conn) == [job_id]
        fc.record_verdict(conn, tenant, job_id, "confirmed", "alice")
        s = fc.summary(conn, fc.load_policy())
    assert (s.verified, s.sampled, s.audited, s.pending) == (1, 1, 1, 0)
