"""Task 031 (IDOR follow-up): RED's rejected tool calls are kept with their reasons."""

import uuid
from pathlib import Path

import pytest

from autosp.agents.model_client import FakeModelClient, ModelClient, ToolCall
from autosp.db import create_tenant, tenant_session
from autosp.pipeline import PipelineDeps, run_pipeline
from tests.test_blue import patch_script
from tests.test_pipeline import FIXTURE, config
from tests.test_red import REPRO_TEST, script_for


def factory(stage: str) -> ModelClient:
    if stage == "red":
        bad = [ToolCall("shell", {"cmd": "id"}), ToolCall("write_test", {"filename": "../x.py"})]
        return FakeModelClient([*bad, *script_for(REPRO_TEST, "string-built SQL")])
    return FakeModelClient(patch_script())


@pytest.mark.usefixtures("docker")
def test_rejected_reasons_reach_audit_and_report(postgres_dsn: str, tmp_path: Path) -> None:
    tenant = uuid.uuid4()
    with tenant_session(postgres_dsn, tenant) as conn:
        create_tenant(conn, tenant, "rejections")
    cfg = config(tenant, tmp_path, github_repo=None)
    (run,) = run_pipeline(FIXTURE.read_bytes(), cfg, PipelineDeps(postgres_dsn, factory)).runs
    with tenant_session(postgres_dsn, tenant) as conn:
        (entry,) = conn.execute(
            "SELECT entry FROM audit_log WHERE kind = 'red.completed'"
        ).fetchone() or (None,)
    assert entry["rejected_tool_calls"] == [
        "shell: not in allowlist",
        "write_test: bad filename '../x.py'",
    ]
    assert any("not in allowlist" in n for n in run.notes)


@pytest.mark.usefixtures("docker")
def test_tool_log_reaches_audit_and_report_without_file_contents(
    postgres_dsn: str, tmp_path: Path
) -> None:
    tenant = uuid.uuid4()
    with tenant_session(postgres_dsn, tenant) as conn:
        create_tenant(conn, tenant, "tool-log")
    cfg = config(tenant, tmp_path, github_repo=None)
    (run,) = run_pipeline(FIXTURE.read_bytes(), cfg, PipelineDeps(postgres_dsn, factory)).runs
    with tenant_session(postgres_dsn, tenant) as conn:
        (entry,) = conn.execute(
            "SELECT entry FROM audit_log WHERE kind = 'red.completed'"
        ).fetchone() or (None,)
    log = entry["tool_log"]
    assert log[:2] == ["shell: rejected (not in allowlist)", "write_test: rejected (bad filename)"]
    assert log[-1] == "tier: E2"
    assert "../x.py" not in str(log) and REPRO_TEST not in str(log)
    (note,) = [n for n in run.notes if n.startswith("RED tool log: ")]
    assert note.endswith("tier: E2")
