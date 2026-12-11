"""Task 055: `autosp check-repo`, readiness with no model calls."""

import functools
import json
import os
from collections.abc import Iterator
from pathlib import Path

import pytest

from autosp import check_repo, cli
from autosp.agents import providers
from autosp.check_repo import NOT_READY, READY, REFUSED, check, diagnose, outcomes
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.testing import measure_baseline
from autosp.testplan import TestPlan, TestSetupError
from autosp.unittest_output import UnitTestRun
from autosp.usage import UsageLog

TESTAPPS = Path(__file__).resolve().parents[1] / "testapps"
SQLI = TESTAPPS / "sqli_app"

UNITTEST_OK = """\
test_a (tests.test_app.T.test_a) ... ok
test_b (tests.test_app.T.test_b) ... ok

----------------------------------------------------------------------
Ran 2 tests in 0.001s

OK
"""
UNITTEST_ONE_FAILS = UNITTEST_OK.replace("test_b) ... ok", "test_b) ... FAIL").replace(
    "\nOK\n", "\nFAILED (failures=1)\n"
)
PYTEST_OUT = """\
tests/test_app.py::test_a PASSED                                         [ 50%]
tests/test_app.py::test_b FAILED                                         [100%]
"""


def runs(*outputs: str, exit_code: int = 0) -> Iterator[SandboxResult]:
    for out in outputs:
        yield SandboxResult(exit_code, "", out, False, 0.1, "fake")


def fake_runner(*outputs: str):  # type: ignore[no-untyped-def]
    results = runs(*outputs)

    def run(spec: SandboxSpec) -> SandboxResult:
        assert spec.network == "none"
        return next(results)

    return run


def unit(output: str, ran: int = 1, failures: int = 0, errors: int = 0) -> UnitTestRun:
    return UnitTestRun(ran, failures, errors, 0, 1, False, output)


# ---------- reading the output ----------


def test_outcomes_from_both_runners() -> None:
    assert outcomes(UNITTEST_ONE_FAILS) == {
        "tests.test_app.T.test_a": "ok",
        "tests.test_app.T.test_b": "FAIL",
    }
    assert outcomes(PYTEST_OUT) == {
        "tests/test_app.py::test_a": "PASSED",
        "tests/test_app.py::test_b": "FAILED",
    }


@pytest.mark.parametrize(
    ("output", "deps", "cause", "fix"),
    [
        ("ModuleNotFoundError: No module named 'flask.views'", (), "missing package flask",
         "turn dependencies on"),
        ("ModuleNotFoundError: No module named 'flask'", ("auto",), "missing package flask",
         "not installed from the lock"),
        ("psycopg.OperationalError: connection failed", (), "needs a service", "no network"),
        ("ConnectionRefusedError: [Errno 111] Connection refused", (), "needs a service", "P4"),
        ('  File "a.py"\n    match x:\nSyntaxError: invalid syntax', (), "does not parse",
         "set python"),
    ],
)  # fmt: skip
def test_diagnosis_from_output(output: str, deps: tuple[str, ...], cause: str, fix: str) -> None:
    got_cause, got_fix, certain = diagnose(
        unit(output, errors=1), TestPlan(dependencies=deps), SQLI
    )
    assert cause in got_cause and fix in got_fix and certain is False


def test_diagnosis_from_counts(tmp_path: Path) -> None:
    cause, _, certain = diagnose(unit(UNITTEST_ONE_FAILS, 2, failures=1), TestPlan(), SQLI)
    assert cause == "1 failures, 0 errors on the unpatched repo: tests.test_app.T.test_b"
    assert certain
    cause, fix, _ = diagnose(unit("Ran 0 tests", ran=0), TestPlan(), tmp_path)
    assert cause == "no tests found by unittest" and "test_args" in fix
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_x.py").write_text("def test_x():\n    assert True\n")
    cause, fix, _ = diagnose(unit("Ran 0 tests", ran=0), TestPlan(), tmp_path)
    assert "looks like a pytest suite" in cause and "auto" in fix
    timed_out = UnitTestRun(0, 0, 1, 0, None, True, "")
    assert "time limit" in diagnose(timed_out, TestPlan(), SQLI)[0]


# ---------- the check, with a fake sandbox ----------


def test_ready_needs_two_equal_runs() -> None:
    report = check(SQLI, TestPlan(), "scope-1", runner=fake_runner(UNITTEST_OK, UNITTEST_OK))
    assert report.exit_code == READY and report.ready
    assert [s.status for s in report.steps] == ["PASS"] * 5
    assert "scope-1" in report.render()


def test_flaky_is_not_ready_and_names_the_tests() -> None:
    report = check(SQLI, TestPlan(), "s", runner=fake_runner(UNITTEST_OK, UNITTEST_ONE_FAILS))
    assert report.exit_code == NOT_READY
    assert report.cause == "flaky: tests.test_app.T.test_b changed"
    assert report.steps[-1].name == "stable" and report.steps[-1].status == "FAIL"


def test_failing_suite_is_not_ready() -> None:
    report = check(
        SQLI, TestPlan(), "s", runner=fake_runner(UNITTEST_ONE_FAILS, UNITTEST_ONE_FAILS)
    )
    assert report.exit_code == NOT_READY and "tests.test_app.T.test_b" in report.cause
    assert report.steps[-1].status == "SKIP"


def test_blank_authorization_is_refused() -> None:
    with pytest.raises(TestSetupError, match="authorization"):
        check(SQLI, TestPlan(), "  ", runner=fake_runner())


def test_refused_lock_exits_3(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("flask==3.0.0\n")
    plan = TestPlan(dependencies=("auto",))
    report = check(tmp_path, plan, "s", runner=fake_runner())
    assert report.exit_code == REFUSED and "--generate-hashes" in report.cause
    assert report.steps[-1].name == "dependencies" and report.steps[-1].status == "FAIL"


# ---------- the command ----------


def test_authorization_is_required(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        cli.main(["check-repo", "--repo", str(SQLI)])
    assert cli.main(["check-repo", "--repo", str(SQLI), "--authorization", " "]) == REFUSED
    assert "authorization" in capsys.readouterr().err


def test_command_builds_no_model_client_and_needs_no_database(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def no_model(*a: object, **kw: object) -> None:
        raise AssertionError("check-repo must not build a model client")

    monkeypatch.setattr(cli, "load_factory", no_model)
    monkeypatch.setattr(providers, "from_env", no_model)
    monkeypatch.delenv("AUTOSP_DATABASE_URL", raising=False)
    fake = functools.partial(check_repo.check, runner=fake_runner(UNITTEST_OK, UNITTEST_OK))
    monkeypatch.setattr(check_repo, "check", fake)
    argv = ["check-repo", "--repo", str(SQLI), "--authorization", "scope-1", "--json"]
    assert cli.main(argv) == READY
    out = json.loads(capsys.readouterr().out)
    assert out["ready"] and out["authorization"] == "scope-1"


def test_a_0700_repo_reaches_the_sandbox_readable(tmp_path: Path) -> None:
    """copytree copies the source root's mode onto the workspace; on Linux a 0700 repo would hide
    /workspace from the sandbox's non-root user and every test run would find nothing."""
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "tests" / "test_x.py").write_text("")
    repo.chmod(0o700)
    seen: list[int] = []

    def runner(spec: SandboxSpec) -> SandboxResult:
        seen.append(spec.workspace.stat().st_mode & 0o777)
        seen.append((spec.workspace / "tests" / "test_x.py").stat().st_mode & 0o777)
        return next(runs(UNITTEST_OK))

    measure_baseline(repo, job_id="j", finding_id="f", usage=UsageLog(), runner=runner)
    if os.name == "posix":
        assert seen == [0o755, 0o644]


# ---------- Docker, fully offline (network none; dependencies off) ----------


def _cli(capsys: pytest.CaptureFixture[str], repo: Path, *extra: str) -> tuple[int, dict]:  # type: ignore[type-arg]
    code = cli.main(["check-repo", "--repo", str(repo), "--authorization", "t", "--json", *extra])
    return code, json.loads(capsys.readouterr().out)


@pytest.mark.usefixtures("docker")
def test_real_ready_repo(capsys: pytest.CaptureFixture[str]) -> None:
    code, out = _cli(capsys, SQLI)
    assert code == READY, out
    assert out["steps"][3]["detail"] == "ran=2 failures=0 errors=0 skipped=0"


@pytest.mark.usefixtures("docker")
def test_real_pytest_suite_under_unittest(capsys: pytest.CaptureFixture[str]) -> None:
    # Python pinned to the default image: CI builds 3.13 only for the test that needs it.
    code, out = _cli(
        capsys, TESTAPPS / "pytest_sqli_app", "--test-runner", "unittest", "--python", "3.11"
    )
    assert code == NOT_READY and "looks like a pytest suite" in out["cause"], out


@pytest.mark.usefixtures("docker")
def test_real_missing_package(capsys: pytest.CaptureFixture[str]) -> None:
    code, out = _cli(capsys, TESTAPPS / "deps_sqli_app")
    assert code == NOT_READY and out["cause"] == "missing package markupsafe", out
    assert "turn dependencies on" in out["fix"]


@pytest.mark.usefixtures("docker")
def test_real_suite_needing_a_database(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "__init__.py").write_text("")
    (tmp_path / "tests" / "test_db.py").write_text(
        "import socket\nimport unittest\n\n\nclass T(unittest.TestCase):\n"
        "    def test_db(self):\n"
        "        socket.create_connection(('127.0.0.1', 5432), timeout=2)\n"
    )
    code, out = _cli(capsys, tmp_path)
    assert code == NOT_READY and "needs a service" in out["cause"], out


@pytest.mark.usefixtures("docker")
def test_real_failing_test_is_named(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "__init__.py").write_text("")
    (tmp_path / "tests" / "test_x.py").write_text(
        "import unittest\n\n\nclass T(unittest.TestCase):\n"
        "    def test_ok(self):\n        pass\n\n"
        "    def test_bad(self):\n        self.assertEqual(1, 2)\n"
    )
    code, out = _cli(capsys, tmp_path)
    assert code == NOT_READY and "tests.test_x.T.test_bad" in out["cause"], out


@pytest.mark.usefixtures("docker")
def test_real_ready_with_dependencies(capsys: pytest.CaptureFixture[str]) -> None:
    """Needs the network: fetches markupsafe and six from PyPI."""
    code, out = _cli(capsys, TESTAPPS / "deps_sqli_app", "--dependencies", "requirements.txt")
    assert code == READY, out
