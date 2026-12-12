"""Task 053: pytest parser, runner selection and Python version resolution (no Docker)."""

import uuid
from pathlib import Path

import pytest

from autosp.sandbox import SandboxResult
from autosp.tenant_policy import load_tenant_policy
from autosp.testplan import (
    TestPlan,
    TestSetupError,
    detect_runner,
    image_tag,
    load_images,
    plan_for,
    repo_python,
    resolve,
    satisfies,
)
from autosp.unittest_output import parse_pytest

# Recorded from autosp-python:3.11 (pytest 9.2.0, -vv -rfEs), trimmed to the lines parsed.
MIXED = """\
=========================== short test summary info ============================
FAILED autosp_red/test_a.py::Repro::test_assert_method - AssertionError: 1 != 2
FAILED autosp_red/test_a.py::Repro::test_crash - ZeroDivisionError: division by zero
FAILED autosp_red/test_a.py::Repro::test_fail - AssertionError: nope
FAILED autosp_red/test_a.py::Repro::test_plain_assert - AssertionError: plain
FAILED autosp_red/test_a.py::test_xpass_strict - [XPASS(strict)]
SKIPPED [1] autosp_red/test_a.py:15: autosp-sql-unobservable: no sqlite3
============== 5 failed, 1 passed, 1 skipped, 1 xfailed in 0.12s ===============
"""
COLLECTION_ERROR = """\
=========================== short test summary info ============================
ERROR c/test_c.py
=============================== 1 error in 0.16s ===============================
"""
NO_TESTS = "============================ no tests ran in 0.04s =============================\n"
PLAIN_FAIL = """\
FAILED e/test_p.py::test_p - assert 1 == 2
============================== 1 failed in 0.10s ===============================
"""
PASSED = "============================== 3 passed in 0.05s ===============================\n"
SLOW = "======================== 2 passed in 61.23s (0:01:01) ========================\n"


def res(out: str, code: int | None, timed_out: bool = False) -> SandboxResult:
    return SandboxResult(code, out, "", timed_out, 0.1, "n")


def test_pytest_crash_is_an_error_and_assertions_are_failures() -> None:
    r = parse_pytest(res(MIXED, 1))
    assert (r.failures, r.errors, r.skipped, r.ran) == (3, 2, 2, 8)
    assert not r.all_passed


def test_pytest_plain_assert_is_a_failure() -> None:
    r = parse_pytest(res(PLAIN_FAIL, 1))
    assert (r.ran, r.failures, r.errors) == (1, 1, 0)


def test_pytest_pass_and_long_runs() -> None:
    assert parse_pytest(res(PASSED, 0)).all_passed
    assert parse_pytest(res(PASSED, 0)).ran == 3
    assert parse_pytest(res(SLOW, 0)).ran == 2


def test_pytest_collection_error_and_no_tests() -> None:
    c = parse_pytest(res(COLLECTION_ERROR, 2))
    assert (c.failures, c.errors) == (0, 1)
    n = parse_pytest(res(NO_TESTS, 5))
    assert n.ran == 0 and n.errors == 1 and not n.all_passed


@pytest.mark.parametrize("code", [2, 3, 4, 5, 125, None])
def test_pytest_bad_exit_codes_are_errors(code: int | None) -> None:
    r = parse_pytest(res(PASSED, code))
    assert r.errors >= 1 and not r.all_passed


def test_pytest_missing_summary_or_timeout_is_never_a_pass() -> None:
    assert not parse_pytest(res("collected 3 items\n", 0)).all_passed
    assert not parse_pytest(res(PASSED, None, timed_out=True)).all_passed
    assert parse_pytest(res("", 1)).errors == 1


def test_pytest_xfail_and_skip_never_count_as_failures() -> None:
    out = "============ 1 skipped, 1 xfailed, 1 xpassed in 0.01s ============\n"
    r = parse_pytest(res(out, 0))
    assert (r.failures, r.errors, r.skipped, r.ran) == (0, 0, 3, 3)


def test_commands() -> None:
    assert TestPlan().command() == (
        "python", "-m", "unittest", "discover", "-s", "tests", "-t", ".", "-v",
    )  # fmt: skip
    assert TestPlan().command("autosp_red")[5] == "autosp_red"
    p = TestPlan("pytest", "3.12", ("tests/unit",))
    assert p.command()[:3] == ("python", "-m", "pytest") and p.command()[-1] == "tests/unit"
    assert p.command("autosp_red")[-3:] == ("-o", "python_files=test_*.py", "autosp_red")
    assert "tests/unit" not in p.command("autosp_red")
    assert TestPlan("unittest", args=("discover", "-s", "test")).command() == (
        "python", "-m", "unittest", "discover", "-s", "test",
    )  # fmt: skip


def test_plan_refuses_unknowns() -> None:
    with pytest.raises(TestSetupError, match="runner"):
        TestPlan("nose")
    with pytest.raises(TestSetupError, match="3.9 is not supported"):
        TestPlan(python="3.9")
    with pytest.raises(TestSetupError, match="NUL"):
        TestPlan("pytest", args=("a\0b",))
    with pytest.raises(TestSetupError):
        TestPlan("pytest", args=("x",) * 21)


def test_images_are_digest_pinned_and_tags_follow_inputs(tmp_path: Path) -> None:
    images = load_images()
    assert list(images) == ["3.10", "3.11", "3.12", "3.13", "3.14"]
    assert all("@sha256:" in i.base for i in images.values())
    for name in ("Dockerfile", "requirements.txt"):
        (tmp_path / name).write_text("x", "utf-8")
    before = image_tag(images["3.11"], tmp_path)
    assert before.startswith("autosp-python:3.11-")
    (tmp_path / "requirements.txt").write_text("y", "utf-8")
    assert image_tag(images["3.11"], tmp_path) != before


@pytest.mark.parametrize(
    "spec,version,ok",
    [
        (">=3.10", "3.12.16", True),
        (">=3.12", "3.11.18", False),
        (">=3.10,<3.13", "3.13.18", False),
        (">=3.10, <3.13", "3.12.16", True),
        ("~=3.10", "3.14.11", True),
        ("~=3.10.2", "3.11.18", False),
        ("~=3.10.2", "3.10.22", True),
        ("==3.11.*", "3.11.18", True),
        ("==3.11.*", "3.12.16", False),
        ("!=3.12.*", "3.12.16", False),
        ("!=3.12.*", "3.13.18", True),
        ("<=3.11", "3.11.18", False),  # PEP 440: <=3.11 means <=3.11.0
        (">3.10", "3.10.22", True),
        ("==3.12.16", "3.12.16", True),
        ("", "3.11.18", True),
    ],
)
def test_requires_python(spec: str, version: str, ok: bool) -> None:
    assert satisfies(version, spec) is ok


@pytest.mark.parametrize("spec", ["===3.11", ">=3.11rc1", ">=3.*", "~=3", "python3"])
def test_requires_python_refuses_what_it_cannot_read(spec: str) -> None:
    with pytest.raises(TestSetupError):
        satisfies("3.11.18", spec)


def project(tmp_path: Path, body: str) -> Path:
    (tmp_path / "pyproject.toml").write_text(body, "utf-8")
    return tmp_path


def test_repo_python_order(tmp_path: Path) -> None:
    assert repo_python(tmp_path) == "3.11"  # nothing declared: unchanged default
    project(tmp_path, '[project]\nrequires-python = ">=3.10,<3.13"\n')
    assert repo_python(tmp_path) == "3.12"  # newest supported that satisfies
    (tmp_path / ".python-version").write_text("# pyenv\n3.13.1\n", "utf-8")
    assert repo_python(tmp_path) == "3.13"  # .python-version wins over requires-python
    assert resolve(tmp_path, python="3.10").python == "3.10"  # operator wins over both


@pytest.mark.parametrize("pin", ["3.9", "pypy3.10", "system", "3.15.0", ""])
def test_unknown_python_version_file_is_refused(tmp_path: Path, pin: str) -> None:
    (tmp_path / ".python-version").write_text(pin, "utf-8")
    with pytest.raises(TestSetupError, match=".python-version"):
        repo_python(tmp_path)


def test_unsatisfiable_or_broken_pyproject_is_refused(tmp_path: Path) -> None:
    project(tmp_path, '[project]\nrequires-python = "<3.9"\n')
    with pytest.raises(TestSetupError, match="matches none"):
        repo_python(tmp_path)
    project(tmp_path, "[project\n")
    with pytest.raises(TestSetupError, match="pyproject.toml"):
        repo_python(tmp_path)


def test_auto_runner(tmp_path: Path) -> None:
    assert detect_runner(tmp_path) == "unittest"
    project(tmp_path, "[tool.pytest.ini_options]\naddopts = '-q'\n")
    assert detect_runner(tmp_path) == "pytest"
    other = tmp_path / "o"
    other.mkdir()
    (other / "conftest.py").write_text("", "utf-8")
    assert resolve(other, runner="auto").runner == "pytest"
    with pytest.raises(TestSetupError):
        resolve(other, runner="nose")


TID = uuid.UUID("00000000-0000-0000-0000-000000000053")
POLICY = f"""
[default]
test_runner = "unittest"

[tenant."{TID}"]
grouping = "off"

[tenant."{TID}".repo."o/py"]
test_runner = "pytest"
test_args = ["tests/unit"]
python = "3.12"
"""


def policy(tmp_path: Path, text: str = POLICY) -> Path:
    path = tmp_path / "tenant_policies.toml"
    path.write_text(text, "utf-8")
    return path


def test_settings_per_repo_and_flags_win(tmp_path: Path) -> None:
    path = policy(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    assert plan_for(repo, TID, "o/other", path=path) == TestPlan()
    assert plan_for(repo, TID, "o/py", path=path) == TestPlan("pytest", "3.12", ("tests/unit",))
    flags = plan_for(repo, TID, "o/py", runner="unittest", python="3.10", args=(), path=path)
    assert flags == TestPlan("unittest", "3.10", ())
    # the repo and test keys never reach TenantPolicy
    assert load_tenant_policy(TID, path).grouping == "off"


@pytest.mark.parametrize(
    "table",
    [
        'test_runner = "nose"',
        "python = 3.12",  # a float in TOML, not "3.12"
        'test_args = "tests"',
        'test_runer = "pytest"',  # typo: refused, not ignored
        'python = "3.9"',
    ],
)
def test_bad_settings_are_refused(tmp_path: Path, table: str) -> None:
    path = policy(tmp_path, f'[tenant."{TID}".repo."o/r"]\n{table}\n')
    with pytest.raises(TestSetupError):
        plan_for(tmp_path, TID, "o/r", path=path)


def test_cli_flags_reach_the_plan(tmp_path: Path) -> None:
    from autosp.cli import _test_plan, build_parser

    args = build_parser().parse_args(
        ["run", "--sarif", "x", "--repo", str(tmp_path), "--tenant", str(TID), "--project", "p",
         "--assessment", "a", "--authorization", "z", "--test-runner", "pytest",
         "--test-arg=-k", "--test-arg", "smoke", "--python", "3.13"]
    )  # fmt: skip
    assert _test_plan(args) == TestPlan("pytest", "3.13", ("-k", "smoke"))
    with pytest.raises(SystemExit):
        build_parser().parse_args(["run", "--sarif", "x", "--repo", "r", "--tenant", str(TID),
                                   "--project", "p", "--assessment", "a", "--authorization", "z",
                                   "--test-runner", "nose"])  # fmt: skip


# ---------- Task 057: operator-only dependency picks and test environment ----------


def test_extras_groups_and_test_env_come_from_the_policy(tmp_path: Path) -> None:
    path = policy(
        tmp_path,
        f'[tenant."{TID}".repo."o/e"]\ndependencies = "auto"\ndependency_extras = ["test"]\n'
        'dependency_groups = ["dev"]\ntest_env = { FAPI_JWT_SECRET_KEY = "p5-test-only" }\n',
    )
    plan = plan_for(tmp_path, TID, "o/e", path=path)
    assert (plan.extras, plan.groups) == (("test",), ("dev",))
    assert plan.env[-1] == ("FAPI_JWT_SECRET_KEY", "p5-test-only")  # after autosp's own
    assert plan_for(tmp_path, TID, "o/other", path=path).test_env == ()


@pytest.mark.parametrize(
    "table",
    [
        'test_env = { PYTHONPATH = "/evil" }',
        'test_env = { LD_PRELOAD = "/x.so" }',
        'test_env = { AUTOSP_DATABASE_URL = "x" }',
        'test_env = { path = "x" }',
        'test_env = { "1BAD" = "x" }',
        "test_env = { N = 1 }",
        'test_env = "N=1"',
        'dependency_extras = "test"',
        'dependency_groups = ["--all-groups"]',
    ],
)
def test_bad_test_env_or_picks_are_refused(tmp_path: Path, table: str) -> None:
    path = policy(tmp_path, f'[tenant."{TID}".repo."o/r"]\n{table}\n')
    with pytest.raises(TestSetupError):
        plan_for(tmp_path, TID, "o/r", path=path)


def test_test_env_limits() -> None:
    with pytest.raises(TestSetupError, match="at most 32"):
        TestPlan(test_env=tuple((f"V{i}", "x") for i in range(33)))
    with pytest.raises(TestSetupError, match="4096"):
        TestPlan(test_env=(("V", "x" * 4097),))


def test_run_repo_policy_loads_the_entry_without_a_github_client(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Task 058: P5 clones need their tenant_policies.toml entry (test_env, extras) but no GitHub.
    from types import SimpleNamespace
    from typing import Any

    from autosp import cli

    def no_github(*_a: object, **_k: object) -> None:
        raise AssertionError("GitHub client created")

    seen: list[str | None] = []

    def plan(repo: Path, tenant: uuid.UUID, name: str | None, **_k: object) -> TestPlan:
        seen.append(name)
        return TestPlan(runner="pytest")

    monkeypatch.setenv("AUTOSP_DATABASE_URL", "postgresql://unused")
    monkeypatch.setattr(cli, "_run_client", no_github)
    monkeypatch.setattr(cli, "checkout_mismatch", no_github)
    monkeypatch.setattr(cli, "plan_for", plan)
    ran: list[tuple[Any, Any]] = []

    def pipeline(_raw: bytes, cfg: Any, deps: Any) -> SimpleNamespace:
        ran.append((cfg, deps))
        return SimpleNamespace(findings_total=0, suppressed=0, runs=[])

    monkeypatch.setattr(cli, "run_pipeline", pipeline)
    sarif = Path(__file__).parent / "fixtures" / "sarif" / "semgrep_sqli.sarif"
    argv = ["run", "--sarif", str(sarif), "--repo", ".", "--tenant", str(uuid.uuid4())]
    argv += ["--project", "p", "--assessment", "a", "--authorization", "scope-1"]
    argv += ["--model-factory", "tests.test_pipeline:cli_factory", "--repo-policy", "p5/flaskr"]
    assert cli.main(argv) == 0
    cfg, deps = ran[0]
    assert seen == ["p5/flaskr"]
    assert deps.github is None and cfg.github_repo is None
