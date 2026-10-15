"""Cost report across runs (Task 018) against a real PostgreSQL."""

import csv
import os
import shutil
import subprocess
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from autosp.cli import main
from autosp.cost import CostEntry
from autosp.cost_report import build_report
from autosp.db import create_tenant, record_cost_entries, save_job, tenant_session
from autosp.state_machine import Job, State

ROOT = Path(__file__).resolve().parents[1]
BASH = shutil.which("bash") or "bash"  # on Windows a bare "bash" can resolve to WSL
NOW = datetime.now(UTC)
OLD = NOW - timedelta(days=30)


@pytest.fixture
def seeded(postgres_dsn: str) -> uuid.UUID:
    """f1 verified (red 1 + blue 2), f2 escalated (blue 4), f3 inconclusive (red 1),
    f4 has an unpriced entry, f5 only has an old entry (for --since)."""
    tenant = uuid.uuid4()
    jobs = {
        "f1": State.COMPLETED,
        "f2": State.ESCALATED,
        "f3": State.CLOSED_INCONCLUSIVE,
        "f4": State.ESCALATED,
        "f5": State.COMPLETED,
    }
    entries = [
        CostEntry("llm", "f1", "j-f1", "red", 1.0, "", NOW),
        CostEntry("llm", "f1", "j-f1", "blue", 2.0, "", NOW),
        CostEntry("llm", "f2", "j-f2", "blue", 4.0, "", NOW),
        CostEntry("llm", "f3", "j-f3", "red", 1.0, "", NOW),
        CostEntry("llm", "f4", "j-f4", "blue", 5.0, "", NOW),
        CostEntry("llm", "f4", "j-f4", "blue", None, "unpriced", NOW),
        CostEntry("llm", "f5", "j-f5", "red", 100.0, "", OLD),
    ]
    with tenant_session(postgres_dsn, tenant) as conn:
        create_tenant(conn, tenant, "costs")
        for fid, state in jobs.items():
            save_job(conn, tenant, Job(f"j-{fid}", state=state), finding_id=fid)
        record_cost_entries(conn, tenant, entries)
    return tenant


def test_aggregates_since_cutoff(postgres_dsn: str, seeded: uuid.UUID) -> None:
    r = build_report(postgres_dsn, seeded, since=NOW - timedelta(days=1))
    assert r.unpriced_findings == ["f4"]
    o = r.overall
    assert (o.count, o.total, o.median, o.p90, o.max) == (3, 8.0, 3.0, 4.0, 4.0)
    assert o.mean == pytest.approx(8.0 / 3)
    assert {k: v.total for k, v in r.by_outcome.items()} == {
        "escalated": 4.0,
        "inconclusive": 1.0,
        "verified": 3.0,
    }
    assert r.by_stage == {"blue": 6.0, "red": 2.0}
    assert r.verified_fixes == 1
    assert r.cost_per_verified_fix == pytest.approx(8.0)


def test_without_since_includes_old_entries(postgres_dsn: str, seeded: uuid.UUID) -> None:
    r = build_report(postgres_dsn, seeded)
    assert r.verified_fixes == 2 and r.overall.max == 100.0
    assert r.cost_per_verified_fix == pytest.approx(108.0 / 2)


def test_no_verified_fixes_reports_none(postgres_dsn: str) -> None:
    tenant = uuid.uuid4()
    with tenant_session(postgres_dsn, tenant) as conn:
        create_tenant(conn, tenant, "empty")
    r = build_report(postgres_dsn, tenant)
    assert r.cost_per_verified_fix is None and r.overall.count == 0


def test_cli_writes_csv_and_markdown(
    postgres_dsn: str, seeded: uuid.UUID, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AUTOSP_DATABASE_URL", postgres_dsn)
    since = (NOW - timedelta(days=1)).isoformat()
    args = ["costs", "--tenant", str(seeded), "--since", since, "--out", str(tmp_path)]
    assert main(args) == 0
    rows = list(csv.DictReader((tmp_path / "costs.csv").open(encoding="utf-8")))
    f4 = next(r for r in rows if r["finding_id"] == "f4")
    assert f4["total_usd"] == "" and f4["unpriced_entries"] == "1"  # never shown as 0
    md = (tmp_path / "costs.md").read_text("utf-8")
    assert "Cost per verified fix" in md and "$8.0000" in md


def test_benchmark_refuses_without_factory_and_ceiling() -> None:
    env = {k: v for k, v in os.environ.items() if k != "AUTOSP_DATABASE_URL"}
    proc = subprocess.run(
        [BASH, "scripts/benchmark.sh", "--runs", "1"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert proc.returncode == 2
    assert "required" in proc.stderr
