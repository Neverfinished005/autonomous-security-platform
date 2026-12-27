"""Task 055: `autosp check-repo`, readiness with no model calls."""

import functools
import json
import os
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest

from autosp import check_repo, cli
from autosp.agents import providers
from autosp.check_repo import NOT_READY, READY, REFUSED, check, diagnose, outcomes
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.testing import measure_baseline
from autosp.testplan import TestPlan, TestSetupError, plan_for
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
        ("psycopg.OperationalError: connection failed", (), "needs a service",
         'services = ["postgres"]'),
        ("ConnectionRefusedError: [Errno 111] Connection refused", (), "needs a service",
         "--service postgres"),
        ("KeyError: 'DATABASE_URL'", (), "needs a service", "postgres_url_env"),
        ('  File "a.py"\n    match x:\nSyntaxError: invalid syntax', (), "does not parse",
         "set python"),
    ],
)  # fmt: skip
def test_diagnosis_from_output(output: str, deps: tuple[str, ...], cause: str, fix: str) -> None:
    got_cause, got_fix, certain = diagnose(
        unit(output, errors=1), TestPlan(dependencies=deps), SQLI
    )
    assert cause in got_cause and fix in got_fix and certain is False


# Task 056 P5, repo E: pytest's output when conftest dies at import (trimmed, real).
E_CONFTEST = """ImportError while loading conftest '/workspace/tests/conftest.py'.
tests/conftest.py:10: in <module>
    from main import app
app/core/security.py:17: in <module>
    SECRET_KEY = settings.jwt_secret_key
E   AttributeError: 'Settings' object has no attribute 'JWT_SECRET_KEY'
"""

UNITTEST_IMPORT = """ERROR: tests.test_app (unittest.loader._FailedTest.tests.test_app)
ImportError: Failed to import test module: tests.test_app
Traceback (most recent call last):
KeyError: 'SECRET'

Ran 1 test in 0.001s
"""


@pytest.mark.parametrize(
    ("output", "ran", "last"),
    [
        (E_CONFTEST, 0, "AttributeError: 'Settings' object has no attribute 'JWT_SECRET_KEY'"),
        (UNITTEST_IMPORT, 1, "KeyError: 'SECRET'"),
    ],
)
def test_import_error_is_named_not_no_tests_found(output: str, ran: int, last: str) -> None:
    cause, fix, certain = diagnose(unit(output, ran=ran, errors=1), TestPlan(), SQLI)
    assert cause == f"import error while loading the tests: {last}"
    assert "test_env" in fix and certain is False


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
    assert [s.status for s in report.steps] == ["PASS"] * 6  # 057 added "workspace"
    assert "scope-1" in report.render()


def test_a_narrowed_run_is_never_plain_ready() -> None:
    """Task 105: the operator may leave browser tests out; the report says so and what."""
    plan = TestPlan(args=("tests/test_app.py",), left_out=("browser tests: tests/e2e",))
    report = check(SQLI, plan, "s", runner=fake_runner(UNITTEST_OK, UNITTEST_OK))
    assert report.exit_code == READY and report.verdict == "READY (narrowed)"
    assert "\nREADY (narrowed)\n  left out (operator's test_args): browser tests: tests/e2e" in (
        report.render()
    )
    assert report.as_dict()["verdict"] == "READY (narrowed)"
    failing = check(SQLI, plan, "s", runner=fake_runner(UNITTEST_ONE_FAILS, UNITTEST_ONE_FAILS))
    assert failing.verdict == "NOT READY"


def test_left_out_needs_narrowing_args(tmp_path: Path) -> None:
    with pytest.raises(TestSetupError, match="set test_args too"):
        plan_for(SQLI, None, None, left_out=("browser tests",), path=tmp_path / "none.toml")
    plan = plan_for(SQLI, None, None, args=("t",), left_out=("e2e",), path=tmp_path / "none.toml")
    assert plan.left_out == ("e2e",) and TestPlan().left_out == ()  # nothing changes by default
    tenant = uuid.uuid4()
    policy = tmp_path / "tenant_policies.toml"
    policy.write_text(
        f'[tenant."{tenant}".repo."o/n"]\ntest_args = ["t"]\ntest_left_out = ["browser tests"]\n'
    )
    assert plan_for(SQLI, tenant, "o/n", path=policy).left_out == ("browser tests",)


def test_flaky_is_not_ready_and_names_the_tests() -> None:
    report = check(SQLI, TestPlan(), "s", runner=fake_runner(UNITTEST_OK, UNITTEST_ONE_FAILS))
    assert report.exit_code == NOT_READY
    assert report.cause == "flaky: tests.test_app.T.test_b changed"
    assert report.steps[-1].name == "stable" and report.steps[-1].status == "FAIL"


def long_run(first: int, **changed: str) -> str:
    """200 tests, over the 4000 characters autosp keeps, in an order that starts at `first`."""
    ids = [*range(first, 200), *range(first)]
    lines = [f"test_{i} (t.T.test_{i}) ... {changed.get(f'test_{i}', 'ok')}\n" for i in ids]
    failed = sum(v == "FAIL" for v in changed.values())
    skipped = sum(v.startswith("skipped") for v in changed.values())
    counts = [f"failures={failed}"] * bool(failed) + [f"skipped={skipped}"] * bool(skipped)
    end = ("FAILED" if failed else "OK") + (f" ({', '.join(counts)})" if counts else "")
    return "".join(lines) + f"\nRan 200 tests in 1.0s\n\n{end}\n"


def test_the_same_results_in_another_order_are_not_flaky() -> None:
    """Only the end of a long output is kept, and parallel test files finish in any order, so the
    two ends hold different tests. Nothing changed, so nothing is flaky."""
    first, second = long_run(0), long_run(120)
    assert outcomes(first[-4000:]).keys() != outcomes(second[-4000:]).keys()
    assert outcomes(first) == outcomes(second)
    report = check(SQLI, TestPlan(), "s", runner=fake_runner(first, second))
    assert report.exit_code == READY, report.cause


@pytest.mark.parametrize("start", [0, 120], ids=["same-order", "another-order"])
def test_long_runs_whose_results_really_differ_are_still_flaky(start: int) -> None:
    # a test that failed the second time, wherever it is in the output: the counts differ
    for name in ("test_5", "test_110"):
        report = check(
            SQLI,
            TestPlan(),
            "s",
            runner=fake_runner(long_run(0), long_run(start, **{name: "FAIL"})),
        )
        assert report.exit_code == NOT_READY and report.cause.startswith("flaky"), name
    # the same counts, but another test was skipped: seen in both kept ends
    no = "skipped 'no'"
    swapped = fake_runner(long_run(0, test_198=no), long_run(0, test_199=no))
    report = check(SQLI, TestPlan(), "s", runner=swapped)
    assert report.cause == "flaky: t.T.test_198, t.T.test_199 changed"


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
    assert "--generate-hashes" in report.fix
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
    assert out["steps"][4]["detail"] == "ran=2 failures=0 errors=0 skipped=0"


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
def test_real_postgres_suite_ready_with_the_service(capsys: pytest.CaptureFixture[str]) -> None:
    """Task 060 (D-051). Needs the network: fetches psycopg from PyPI. Each run inserts one row
    and expects one, so the stability re-run also shows two runs never share a database."""
    app = TESTAPPS / "pg_app"
    code, out = _cli(capsys, app, "--dependencies", "requirements.txt")
    assert code == NOT_READY and "needs a service" in out["cause"], out
    assert 'services = ["postgres"]' in out["fix"], out
    code, out = _cli(capsys, app, "--dependencies", "requirements.txt", "--service", "postgres")
    assert code == READY, out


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


# ---------- Task 057: the writable copy's fixed size ----------


def _big_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    with (repo / "data.bin").open("wb") as f:
        f.truncate(257 << 20)  # sparse where the filesystem allows: fast, but 257 MiB to copy
    return repo


def test_repo_over_256_mib_is_refused_in_words(tmp_path: Path) -> None:
    from types import SimpleNamespace

    from autosp import pipeline

    repo = _big_repo(tmp_path)
    report = check(repo, TestPlan(), "s", runner=fake_runner(UNITTEST_OK, UNITTEST_OK))
    assert report.exit_code == REFUSED
    assert report.cause == "workspace over 256 MiB: the repo copy is 257 MiB"
    assert report.steps[-1].name == "workspace" and report.steps[-1].status == "FAIL"
    assert "256 MiB" in report.fix
    with pytest.raises(TestSetupError, match="^workspace over 256 MiB"):  # every test run
        TestPlan().sandbox_spec(repo, ("true",), 1.0)
    cfg, deps = SimpleNamespace(repo=repo, tests=TestPlan()), SimpleNamespace(runner=fake_runner())
    with pytest.raises(TestSetupError, match="^workspace over 256 MiB"):  # a run, before any model
        pipeline._check_test_image(cfg, deps)  # type: ignore[arg-type]


def test_workspace_size_is_reported(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "a.py").write_bytes(b"x" * (3 << 20))
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "pack").write_bytes(b"x" * (5 << 20))  # not copied, not counted
    report = check(tmp_path, TestPlan(), "s", runner=fake_runner(UNITTEST_OK, UNITTEST_OK))
    assert report.workspace_mib == 3.0
    assert ("workspace", "PASS", "3.0 MiB of 256 MiB") in [
        (s.name, s.status, s.detail) for s in report.steps
    ]


@pytest.mark.usefixtures("docker")
def test_real_app_that_writes_next_to_its_code_is_ready(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """Task 056 P5, flaskr: the app factory creates its instance folder at start-up."""
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "__init__.py").write_text("")
    (tmp_path / "app.py").write_text("import os\nos.makedirs('instance', exist_ok=True)\n")
    (tmp_path / "tests" / "test_app.py").write_text(
        "import unittest\nimport app\n\n"
        "class T(unittest.TestCase):\n"
        "    def test_instance(self):\n        self.assertTrue(app.os.path.isdir('instance'))\n"
    )
    code, out = _cli(capsys, tmp_path)
    assert code == READY, out
    assert not (tmp_path / "instance").exists()
