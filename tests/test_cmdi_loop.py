"""Command injection (CWE-78) through reproduce -> patch -> verify (Task 067, D-055).

Gate 2 is the code-owned argv-shape rule cmdi-argv-v1; models are scripted, nothing is paid for.
"""

import hashlib
import uuid
from pathlib import Path

import pytest

from autosp.agents.model_client import FakeModelClient, ModelClient, ToolCall
from autosp.github.client import GitHubClient
from autosp.ingest import parse_sarif
from autosp.models import Finding, VerificationOutcome
from autosp.pipeline import PipelineDeps, run_pipeline
from autosp.state_machine import Job, State
from autosp.triage import TriagePolicy, triage
from autosp.usage import UsageLog
from autosp.verifier import verify
from autosp.verifier.python_checks import audit_diff
from autosp.verifier.trigate import NO_PROCESS
from tests.fake_github import fake_github
from tests.test_cmdi_oracle import KNOWN_BAD, OK_ARGV, OK_QUOTE, ORIGINAL, REPRO_TEST
from tests.test_pipeline import config, tenant  # noqa: F401  (tenant is a fixture)
from tests.test_testing import patch_with
from tests.test_verifier import passing_regression

APP = Path(__file__).resolve().parents[1] / "testapps" / "cmdi_app"
FIXTURE = Path(__file__).parent / "fixtures" / "sarif" / "semgrep_cmdi.sarif"
VO = VerificationOutcome
RULE = "rule=cmdi-argv-v1"
# A fix that drops the process altogether: maybe right, but Gate 2 can't tell (founder, 2026-12-22).
NO_PROCESS_FIX = (
    '"""Word counts."""\n\n\ndef word_count(path: str) -> int:\n'
    '    with open(path, encoding="utf-8") as f:\n        return len(f.read().split())\n'
)


def cmdi_finding() -> Finding:
    return parse_sarif(FIXTURE.read_bytes(), "a1").findings[0]


def test_fixture_is_cwe78_and_only_enabled_by_policy() -> None:
    f = cmdi_finding()
    assert f.category == "CWE-78" and f.location == "app/files.py:7"
    assert triage([cmdi_finding()]).suppressed  # default policy: CWE-89 only
    assert triage([cmdi_finding()], TriagePolicy(enabled_cwes=frozenset({"CWE-78"}))).proceed


@pytest.mark.parametrize(
    ("content", "flagged"),
    [(ORIGINAL.replace("wc -w ", "wc -l "), True), (OK_ARGV, False), (OK_QUOTE, False)],
    ids=["still-unquoted", "argv", "shlex-quote"],
)
def test_gate3_audit_flags_an_unquoted_shell_command(content: str, flagged: bool) -> None:
    problems = audit_diff(APP, patch_with({"app/files.py": content}), "CWE-78")
    assert any("shell command built from unquoted input" in p for _, p in problems) is flagged


def run_verify(tmp_path: Path, content: str):  # type: ignore[no-untyped-def]
    art = tmp_path / "art"
    art.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(REPRO_TEST.encode()).hexdigest()
    (art / digest).write_bytes(REPRO_TEST.encode())
    job = Job("j1", state=State.RETEST, remediation_attempts=1)
    result = verify(
        cmdi_finding(), job, APP, patch_with({"app/files.py": content}), passing_regression(),
        red_test_ref=f"artifact:sha256:{digest}", artifact_dir=art, usage=UsageLog(),
    )  # fmt: skip
    return result, {g.gate: g for g in result.gates}


@pytest.mark.usefixtures("docker")
def test_argv_fix_is_verified_under_the_rule(tmp_path: Path) -> None:
    result, gates = run_verify(tmp_path, OK_ARGV)
    assert result.outcome is VO.VERIFIED_FIXED, [
        (g.gate, g.status, g.details) for g in result.gates
    ]
    assert RULE in gates["gate2"].details and result.gate2_rule == "cmdi-argv-v1"


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("name", sorted(KNOWN_BAD))
def test_known_bad_fixes_are_not_fixed(tmp_path: Path, name: str) -> None:
    result, gates = run_verify(tmp_path, KNOWN_BAD[name])
    assert result.outcome is VO.NOT_FIXED, name
    assert gates["gate2"].status == "fail" and RULE in gates["gate2"].details, gates["gate2"]


@pytest.mark.usefixtures("docker")
def test_a_fix_that_starts_no_process_goes_to_a_human(tmp_path: Path) -> None:
    result, gates = run_verify(tmp_path, NO_PROCESS_FIX)
    assert (gates["gate2"].status, gates["gate2"].outcome) == ("n/a", VO.NEEDS_HUMAN_REVIEW)
    assert NO_PROCESS in gates["gate2"].details and RULE in gates["gate2"].details
    assert result.outcome is VO.NEEDS_HUMAN_REVIEW  # never VERIFIED_FIXED


def factory(stage: str) -> ModelClient:
    if stage == "red":
        return FakeModelClient(
            [
                ToolCall("read_file", {"path": "app/files.py"}),
                ToolCall("write_test", {"filename": "test_repro.py", "content": REPRO_TEST}),
                ToolCall("run_tests", {}),
                ToolCall("finish", {"hypothesis": "path concatenated into a shell command",
                                    "confidence": 0.9}),
            ]
        )  # fmt: skip
    return FakeModelClient(
        [
            ToolCall("read_file", {"path": "app/files.py"}),
            ToolCall("write_file", {"path": "app/files.py", "content": OK_ARGV}),
            ToolCall("run_tests", {}),
            ToolCall("finish", {"root_cause": "shell command built from input",
                                "residual_concerns": "none"}),
        ]
    )  # fmt: skip


@pytest.mark.usefixtures("docker")
def test_cmdi_end_to_end_with_scripted_models(
    postgres_dsn: str,
    tenant: uuid.UUID,  # noqa: F811
    tmp_path: Path,
) -> None:
    with fake_github() as gh:
        cfg = config(tenant, tmp_path, repo=APP, project_id="cmdi-app", enabled_cwes=("CWE-78",))
        deps = PipelineDeps(
            dsn=postgres_dsn,
            model_factory=factory,
            github=GitHubClient(gh.base_url, gh.installation_token),
        )
        result = run_pipeline(FIXTURE.read_bytes(), cfg, deps)
        body = gh.body_of("POST", "/pulls")["body"]
    (run,) = result.runs
    assert run.verification is not None, run.notes
    assert run.verification.outcome is VO.VERIFIED_FIXED, run.verification.gates
    assert run.job.state is State.MERGE_REVIEW
    assert "cmdi-argv-v1" in body
