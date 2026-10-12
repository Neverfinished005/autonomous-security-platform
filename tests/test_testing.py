from pathlib import Path

import pytest

from autosp.agents.blue import BluePatch
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.state_machine import Job, State
from autosp.testing import (
    Baseline,
    RegressionOutcome,
    Runner,
    build_patched_tree,
    run_regression,
)
from autosp.unittest_output import UnitTestRun
from autosp.usage import SandboxUsage, UsageLog
from tests.test_blue import PATCHED_DB

APP = Path(__file__).resolve().parents[1] / "testapps" / "sqli_app"

BROKEN_DB = PATCHED_DB.replace("return cur.fetchall()", "return []")
TRIVIAL_TESTS = (
    "import unittest\n\n\nclass T(unittest.TestCase):\n    def test_ok(self):\n        pass\n"
)


def patch_with(files: dict[str, str | None]) -> BluePatch:
    return BluePatch(
        diff="",
        root_cause_analysis="",
        affected_files=sorted(files),
        test_additions=[],
        patched_files=files,
        test_commands=[],
        test_results="",
        residual_concerns="",
        rollback_instructions="",
    )


def job_in_testing(attempts: int = 1) -> Job:
    return Job("j1", state=State.TESTING, remediation_attempts=attempts)


def run_result(ran: int, failures: int = 0, errors: int = 0, exit_code: int = 0) -> UnitTestRun:
    return UnitTestRun(ran, failures, errors, 0, exit_code, False, "")


def scripted_runner(
    *stderrs: str, exit_codes: tuple[int, ...] = ()
) -> tuple[Runner, list[SandboxSpec]]:
    calls: list[SandboxSpec] = []

    def runner(spec: SandboxSpec) -> SandboxResult:
        i = len(calls)
        calls.append(spec)
        code = exit_codes[i] if i < len(exit_codes) else 0
        return SandboxResult(code, "", stderrs[min(i, len(stderrs) - 1)], False, 0.2, "fake")

    return runner, calls


# ---------- unit tests ----------


def test_protected_paths_come_from_original(tmp_path: Path) -> None:
    ignored = build_patched_tree(
        APP,
        patch_with({"app/db.py": PATCHED_DB, "tests/test_app.py": TRIVIAL_TESTS, "../x.py": "x"}),
        tmp_path,
    )
    assert sorted(ignored) == ["../x.py", "tests/test_app.py"]
    assert (tmp_path / "tests" / "test_app.py").read_bytes() == (
        APP / "tests/test_app.py"
    ).read_bytes()
    assert (tmp_path / "app" / "db.py").read_text("utf-8") == PATCHED_DB
    assert not (tmp_path.parent / "x.py").exists()


def test_deleted_file_is_removed(tmp_path: Path) -> None:
    build_patched_tree(APP, patch_with({"app/server.py": None}), tmp_path)
    assert not (tmp_path / "app" / "server.py").exists()


def test_test_count_drop_fails_even_if_all_pass() -> None:
    runner, _ = scripted_runner("Ran 1 test\n\nOK\n")
    job = job_in_testing()
    report = run_regression(
        APP,
        patch_with({"app/db.py": PATCHED_DB}),
        job,
        finding_id="f",
        usage=UsageLog(),
        runner=runner,
        baseline=Baseline(run_result(2)),
    )
    assert report.outcome is RegressionOutcome.FAIL
    assert any("count dropped" in r for r in report.reasons)
    assert job.state is State.REMEDIATION


def test_broken_baseline_is_inconclusive() -> None:
    runner, _ = scripted_runner("Ran 2 tests\n\nOK\n")
    report = run_regression(
        APP,
        patch_with({"app/db.py": PATCHED_DB}),
        job_in_testing(),
        finding_id="f",
        usage=UsageLog(),
        runner=runner,
        baseline=Baseline(run_result(2, failures=1, exit_code=1)),
    )
    assert report.outcome is RegressionOutcome.INCONCLUSIVE


def test_crash_is_inconclusive_not_pass() -> None:
    runner, _ = scripted_runner("Ran 2 tests\n\nOK\n", "Traceback: boom\n", exit_codes=(0, 1))
    job = job_in_testing()
    report = run_regression(
        APP,
        patch_with({"app/db.py": PATCHED_DB}),
        job,
        finding_id="f",
        usage=UsageLog(),
        runner=runner,
    )
    assert report.outcome is RegressionOutcome.INCONCLUSIVE
    assert job.state is State.REMEDIATION


def test_budget_exhausted_escalates() -> None:
    runner, _ = scripted_runner("Ran 2 tests\n\nFAILED (failures=1)\n", exit_codes=(1,))
    job = job_in_testing(attempts=3)
    report = run_regression(
        APP,
        patch_with({"app/db.py": BROKEN_DB}),
        job,
        finding_id="f",
        usage=UsageLog(),
        runner=runner,
        baseline=Baseline(run_result(2)),
    )
    assert report.outcome is RegressionOutcome.FAIL
    assert job.state is State.ESCALATED


def test_requires_testing_state() -> None:
    with pytest.raises(ValueError, match="TESTING"):
        run_regression(
            APP,
            patch_with({}),
            Job("j", state=State.REMEDIATION),
            finding_id="f",
            usage=UsageLog(),
        )


def test_usage_and_locked_down_sandbox() -> None:
    runner, calls = scripted_runner("Ran 2 tests\n\nOK\n")
    usage = UsageLog()
    run_regression(
        APP,
        patch_with({"app/db.py": PATCHED_DB}),
        job_in_testing(),
        finding_id="f",
        usage=usage,
        runner=runner,
    )
    assert len(calls) == 2  # baseline + patched
    assert all(s.network == "none" and not s.workspace_writable for s in calls)
    assert [e.stage for e in usage.events if isinstance(e, SandboxUsage)] == ["testing", "testing"]


# ---------- integration tests (real Docker) ----------


@pytest.mark.usefixtures("docker")
def test_good_patch_passes_in_real_sandbox() -> None:
    job = job_in_testing()
    report = run_regression(
        APP, patch_with({"app/db.py": PATCHED_DB}), job, finding_id="f", usage=UsageLog()
    )
    assert report.outcome is RegressionOutcome.PASS, report.run.output
    assert report.run.ran == report.baseline.run.ran == 2
    assert job.state is State.RETEST


@pytest.mark.usefixtures("docker")
def test_breaking_patch_fails_in_real_sandbox() -> None:
    job = job_in_testing()
    report = run_regression(
        APP, patch_with({"app/db.py": BROKEN_DB}), job, finding_id="f", usage=UsageLog()
    )
    assert report.outcome is RegressionOutcome.FAIL
    assert job.state is State.REMEDIATION


@pytest.mark.usefixtures("docker")
def test_edited_tests_are_ignored_and_original_tests_run() -> None:
    job = job_in_testing()
    report = run_regression(
        APP,
        patch_with({"app/db.py": BROKEN_DB, "tests/test_app.py": TRIVIAL_TESTS}),
        job,
        finding_id="f",
        usage=UsageLog(),
    )
    assert report.outcome is RegressionOutcome.FAIL
    assert "tests/test_app.py" in report.ignored_protected_paths
    assert report.run.ran == 2  # original suite, not BLUE's single trivial test
