import shutil
from pathlib import Path

import pytest

from autosp.agents.blue import SYSTEM_PROMPT, Runner, remediate
from autosp.agents.model_client import FakeModelClient, ToolCall
from autosp.ingest import parse_sarif
from autosp.models import Finding, FindingStatus
from autosp.policy import is_protected
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.state_machine import Job, State
from autosp.usage import LlmUsage, SandboxUsage, UsageLog
from autosp.workspace import snapshot

APP = Path(__file__).resolve().parents[1] / "testapps" / "sqli_app"
FIXTURE = Path(__file__).parent / "fixtures" / "sarif" / "semgrep_sqli.sarif"
RED_PAYLOAD = "x' OR '1'='1"

PATCHED_DB = '''\
"""User lookup. Test target only, never deploy."""

import sqlite3


def init_db(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, secret TEXT)")
    conn.executemany(
        "INSERT INTO users (name, secret) VALUES (?, ?)",
        [("alice", "alice-secret"), ("bob", "bob-secret")],
    )


def find_user(conn: sqlite3.Connection, name: str) -> list[tuple[int, str]]:
    cur = conn.execute("SELECT id, name FROM users WHERE name = ?", (name,))
    return cur.fetchall()
'''


def confirmed_finding() -> Finding:
    f = parse_sarif(FIXTURE.read_bytes(), "a1").findings[0]
    f.status = FindingStatus.CONFIRMED
    f.reproduction = "autosp_red/test_repro.py (unittest, sandboxed)"
    f.evidence_refs.append("artifact:sha256:" + "0" * 64)
    return f


def remediation_job() -> Job:
    return Job("j1", state=State.REMEDIATION, remediation_attempts=1)


def fake_runner(stderr: str = "Ran 2 tests\n\nOK\n") -> tuple[Runner, list[SandboxSpec]]:
    calls: list[SandboxSpec] = []

    def runner(spec: SandboxSpec) -> SandboxResult:
        calls.append(spec)
        return SandboxResult(0, "", stderr, False, 0.4, "fake")

    return runner, calls


def patch_script(path: str = "app/db.py", content: str = PATCHED_DB) -> list[ToolCall]:
    return [
        ToolCall("read_file", {"path": "app/db.py"}),
        ToolCall("write_file", {"path": path, "content": content}),
        ToolCall("run_tests", {}),
        ToolCall("finish", {"root_cause": "string-built SQL", "residual_concerns": "none"}),
    ]


def go(script: list[ToolCall], repo: Path = APP, runner: Runner | None = None):  # type: ignore[no-untyped-def]
    f = confirmed_finding()
    job = remediation_job()
    usage = UsageLog()
    client = FakeModelClient(script)
    r = runner or fake_runner()[0]
    result = remediate(f, job, repo, client=client, usage=usage, runner=r)
    return f, job, result, client, usage


def test_requires_confirmed_finding_and_remediation_state() -> None:
    f = confirmed_finding()
    f.status = FindingStatus.SUSPECTED
    with pytest.raises(ValueError, match="CONFIRMED"):
        remediate(f, remediation_job(), APP, client=FakeModelClient([]), usage=UsageLog())
    with pytest.raises(ValueError, match="REMEDIATION"):
        remediate(
            confirmed_finding(),
            Job("j", state=State.TESTING),
            APP,
            client=FakeModelClient([]),
            usage=UsageLog(),
        )


def test_parameterized_patch_produces_diff_and_moves_only_to_testing() -> None:
    before = snapshot(APP)
    f, job, result, _, _ = go(patch_script())
    assert result.patch is not None
    assert result.patch.affected_files == ["app/db.py"]
    assert '+    cur = conn.execute("SELECT id, name FROM users WHERE name = ?", (name,))' in (
        result.patch.diff
    )
    assert result.patch.test_additions == []
    assert result.patch.rollback_instructions
    assert job.state is State.TESTING
    assert f.patch_ref and f.patch_ref.startswith("diff:sha256:")
    assert snapshot(APP) == before  # source repo byte-identical


@pytest.mark.parametrize(
    "path",
    [
        "tests/test_app.py",
        "tests/test_new.py",
        "conftest.py",
        ".github/workflows/ci.yml",
        ".semgrepignore",
    ],
)
def test_protected_writes_escalate_and_discard_patch(path: str) -> None:
    f, job, result, _, _ = go(patch_script(path=path, content="x = 1\n"))
    assert result.needs_human_review
    assert result.patch is None
    assert job.state is State.ESCALATED
    assert f.patch_ref is None


@pytest.mark.parametrize("path", ["requirements.txt", "uv.lock", "requirements/dev.txt"])
def test_dependency_file_writes_are_refused(path: str) -> None:
    """Task 054: a code fix never changes the lock the tests were installed from."""
    _, job, result, _, _ = go(patch_script(path=path, content="six==1.0\n"))
    assert result.patch is None and result.needs_human_review
    assert f"write_file: write to dependency file: {path!r}" in result.rejected_tool_calls
    assert job.state is State.ESCALATED


def test_suppression_marker_escalates() -> None:
    content = PATCHED_DB.replace("return cur.fetchall()", "return cur.fetchall()  # nosemgrep")
    _, job, result, _, _ = go(patch_script(content=content))
    assert result.needs_human_review
    assert "suppression" in result.escalation_reason
    assert job.state is State.ESCALATED


@pytest.mark.parametrize("path", ["../outside.py", "/etc/passwd", "C:/Windows/x.py"])
def test_writes_outside_workspace_escalate(path: str) -> None:
    _, job, result, _, _ = go(patch_script(path=path))
    assert result.needs_human_review
    assert job.state is State.ESCALATED


def test_disallowed_tools_rejected() -> None:
    script = [ToolCall("git_push", {}), ToolCall("http_get", {"url": "http://x"})] + patch_script()
    _, job, result, _, _ = go(script)
    assert [r.split(":")[0] for r in result.rejected_tool_calls] == ["git_push", "http_get"]
    assert job.state is State.TESTING


def test_no_git_history_or_red_payload_visible(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    shutil.copytree(APP, repo)
    (repo / ".git").mkdir()
    (repo / ".git" / "config").write_text("[remote]\n")
    (repo / "autosp_red").mkdir()
    (repo / "autosp_red" / "test_repro.py").write_text(f"PAYLOAD = {RED_PAYLOAD!r}\n")
    script = [
        ToolCall("read_file", {"path": ".git/config"}),
        ToolCall("read_file", {"path": "autosp_red/test_repro.py"}),
    ] + patch_script()
    _, _, result, client, _ = go(script, repo=repo)
    assert sum(r.startswith("read_file") for r in result.rejected_tool_calls) == 2
    everything = SYSTEM_PROMPT + "".join(m.content for r in client.requests for m in r.messages)
    assert RED_PAYLOAD not in everything
    assert "artifact:sha256:" not in everything


def test_no_change_is_not_a_patch() -> None:
    _, job, result, _, _ = go([ToolCall("finish", {})])
    assert result.patch is None
    assert not result.needs_human_review
    assert job.state is State.REMEDIATION


def test_sandbox_locked_down_and_usage_recorded() -> None:
    runner, calls = fake_runner()
    _, _, _, client, usage = go(patch_script(), runner=runner)
    assert all(s.network == "none" and not s.workspace_writable for s in calls)
    assert len([e for e in usage.events if isinstance(e, LlmUsage)]) == len(client.requests)
    assert len([e for e in usage.events if isinstance(e, SandboxUsage)]) == len(calls) == 2
    assert all(e.stage == "blue" for e in usage.events)


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("app/db.py", False),
        ("app/tests/test_x.py", True),
        ("Tests/Test_App.py", True),
        ("pyproject.toml", True),
        ("src/conftest.py", True),
        ("app/testing_utils.py", False),
        ("pytest.ini", True),  # Task 053
        ("sub/pytest.ini", True),
        (".python-version", True),
        ("app/version.py", False),
    ],
)
def test_is_protected(path: str, expected: bool) -> None:
    assert is_protected(path) is expected


@pytest.mark.usefixtures("docker")
def test_patched_app_passes_its_tests_in_real_sandbox() -> None:
    _, job, result, _, _ = go(patch_script(), runner=None)
    assert result.patch is not None
    assert "exit=0" in result.patch.test_results, result.patch.test_results
    assert "OK" in result.patch.test_results
    assert job.state is State.TESTING
