"""Task 059 / D-050: E2 needs RED's failing test to run the finding's statement, traced."""

from dataclasses import replace
from pathlib import Path

import pytest

from autosp.agents import red_trace
from autosp.agents.model_client import FakeModelClient
from autosp.agents.red import EvidenceTier, RedRun, Runner, reproduce
from autosp.agents.red_trace import target_lines
from autosp.models import Finding, FindingStatus
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.testplan import TestPlan
from autosp.usage import UsageLog
from tests.test_red import APP, PYTEST, REPRO_TEST, script_for, sqli_finding, trace_marker

ROUTE_APP = Path(__file__).resolve().parents[1] / "testapps" / "route_sqli_app"
FAILED_RUN = "Ran 1 test\n\nFAILED (failures=1)\n"


# ---------- the target statement ----------

SOURCE = '''\
import os

LIMIT = 10  # module level


@decorator
def find(conn, name):
    """Doc."""
    if not name:
        return []
    query = (
        "SELECT * FROM t "
        f"WHERE name = '{name}'"
    )

    def inner():
        return conn.execute(query)

    return inner()
'''


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (3, {3}),  # module level: that line
        (13, {11, 12, 13, 14}),  # f-string inside a multi-line statement: all of it
        (11, {11, 12, 13, 14}),
        (9, {9}),  # a compound statement's header, not its block
        (10, {10}),
        (17, {17}),  # nested function: the innermost statement
        (16, {16}),  # a def line is its own header
        (7, {7}),
    ],
)
def test_target_lines_is_the_innermost_statement(line: int, expected: set[int]) -> None:
    assert target_lines(SOURCE, line) == frozenset(expected)


@pytest.mark.parametrize("line", [2, 6, 15, 99, 0])  # blank, decorator, blank, past EOF, zero
def test_lines_outside_any_statement_have_no_target(line: int) -> None:
    assert target_lines(SOURCE, line) is None


def test_unparsable_file_has_no_target() -> None:
    assert target_lines("def broken(:\n    pass\n", 1) is None


def test_executed_reads_only_its_own_marker() -> None:
    assert red_trace.executed("x\nAUTOSP-TRACE-ab executed=1\n", "AUTOSP-TRACE-ab") == "yes"
    assert red_trace.executed("AUTOSP-TRACE-ab executed=0\n", "AUTOSP-TRACE-ab") == "no"
    assert red_trace.executed("AUTOSP-TRACE-cd executed=1\n", "AUTOSP-TRACE-ab") == "unknown"
    assert red_trace.executed("AUTOSP-TRACE-ab executed=yes\n", "AUTOSP-TRACE-ab") == "unknown"
    # a subprocess prints its own line: any run of the statement counts
    both = "AUTOSP-TRACE-ab executed=0\nAUTOSP-TRACE-ab executed=1\n"
    assert red_trace.executed(both, "AUTOSP-TRACE-ab") == "yes"


# ---------- RED with a fake sandbox ----------


def runner_with(trace: str | None, normal: str = FAILED_RUN) -> tuple[Runner, list[SandboxSpec]]:
    """Normal runs print `normal`; trace runs print FAILED_RUN plus the marker (None: no marker)."""
    calls: list[SandboxSpec] = []

    def runner(spec: SandboxSpec) -> SandboxResult:
        calls.append(spec)
        marker = trace_marker(spec, trace or "0")
        out = (FAILED_RUN + (marker if trace is not None else "")) if marker else normal
        return SandboxResult(1, "", out, False, 0.5, "fake")

    return runner, calls


def red(
    tmp_path: Path, runner: Runner, finding: Finding | None = None
) -> tuple[Finding, RedRun, FakeModelClient]:
    f = finding or sqli_finding()
    client = FakeModelClient(script_for(REPRO_TEST, "h"))  # then finish again (script exhausted)
    run = reproduce(
        f, APP, client=client, usage=UsageLog(), job_id="j1", artifact_dir=tmp_path / "art",
        runner=runner,
    )  # fmt: skip
    return f, run, client


def test_executed_target_reaches_e2_with_its_own_traced_run(tmp_path: Path) -> None:
    runner, calls = runner_with("1")
    f, run, _ = red(tmp_path, runner)
    assert run.report.evidence_tier is EvidenceTier.E2, run.report.observed_result
    assert f.status is FindingStatus.CONFIRMED
    traced = [c for c in calls if ("PYTHONPATH", "/workspace/autosp_red/_trace") in c.env]
    assert len(traced) == 2  # finish check, then the independent trace run
    assert all(c.network == "none" for c in calls)
    assert "executed target: yes" in run.tool_log[-2]


@pytest.mark.parametrize("marker", [None, "garbled"], ids=["no marker", "unparsable"])
def test_missing_or_unparsable_trace_fails_closed(tmp_path: Path, marker: str | None) -> None:
    runner, _ = runner_with(marker)
    f, run, _ = red(tmp_path, runner)
    assert run.report.evidence_tier is EvidenceTier.E1
    assert f.status is FindingStatus.SUSPECTED
    assert run.tool_log[-2].endswith("executed target: unknown")
    assert "trace result missing" in run.report.observed_result


def test_traced_run_that_passes_is_not_e2(tmp_path: Path) -> None:
    """The traced run's result must match the independent run's: both fail."""
    calls: list[SandboxSpec] = []

    def runner(spec: SandboxSpec) -> SandboxResult:
        calls.append(spec)
        marker = trace_marker(spec)
        return SandboxResult(1, "", ("Ran 1 test\n\nOK\n" + marker) if marker else FAILED_RUN,
                             False, 0.5, "fake")  # fmt: skip

    f, run, _ = red(tmp_path, runner)
    assert run.report.evidence_tier is EvidenceTier.E1
    assert "traced run did not fail" in run.report.observed_result


def test_red_is_told_once_when_the_test_never_runs_the_target(tmp_path: Path) -> None:
    runner, _ = runner_with("0")
    _, run, client = red(tmp_path, runner)
    assert run.tool_log.count("finish: deferred (test does not run the target)") == 1
    hint = [m.content for m in client.requests[-1].messages if "never runs" in m.content]
    assert hint == [
        "not finished: your test fails but never runs app/db.py line 15. Drive the code path "
        "that reaches it (going through the app's routes or entry points is fine), then run the "
        "test again, or call finish again to stop."
    ]
    assert run.report.evidence_tier is EvidenceTier.E1
    assert run.tool_log[-2].endswith("executed target: no")


def test_unlocatable_target_is_never_e2_and_never_traced(tmp_path: Path) -> None:
    runner, calls = runner_with("1")
    f = replace(sqli_finding(), location="app/db.py:2")  # a blank line
    f, run, _ = red(tmp_path, runner, f)
    assert run.report.evidence_tier is EvidenceTier.E1
    assert "target code could not be located" in run.report.observed_result
    assert not any(dict(c.env).get("PYTHONPATH") for c in calls)


# ---------- real Docker sandbox, testapps/route_sqli_app ----------

ROUTE_TEST = """\
import unittest

from app import create_app

PAYLOAD = "x' OR '1'='1"


class Repro(unittest.TestCase):
    def test_login_injection_returns_no_rows(self):
        rows = create_app().post({route!r}, {{"username": {user}}})
        self.assertEqual(rows, [], "injection payload returned rows")
"""

OTHER_FUNCTION = """\
import unittest

from app import views

PAYLOAD = "x' OR '1'='1"


class Repro(unittest.TestCase):
    def test_health(self):
        self.assertEqual(views.health({"username": PAYLOAD}), [], "health is not empty")
"""

IMPORT_ONLY = """\
import unittest

import app.views

PAYLOAD = "x' OR '1'='1"


class Repro(unittest.TestCase):
    def test_imported(self):
        self.assertIsNone(app.views, PAYLOAD)
"""

EARLY_RETURN = """\
import unittest

from app import create_app

PAYLOAD = ""  # an empty name: login returns before it builds the query


class Repro(unittest.TestCase):
    def test_login(self):
        self.assertNotEqual(create_app().post("/login", {"username": PAYLOAD}), [], "no rows")
"""

MODULE_LEVEL = """\
import unittest

from app import settings

PAYLOAD = "users WHERE 1=1 --"


class Repro(unittest.TestCase):
    def test_lookup_is_not_built_from_input(self):
        self.assertNotIn("FROM users", settings.LOOKUP, PAYLOAD)
"""


def finding_at(rel: str) -> Finding:
    lines = (ROUTE_APP / rel).read_text("utf-8").splitlines()
    line = next(i for i, text in enumerate(lines, 1) if text.endswith("# FINDING"))
    return replace(sqli_finding(), location=f"{rel}:{line}")


def docker_red(tmp_path: Path, source: str, rel: str, plan: TestPlan | None = None):  # type: ignore[no-untyped-def]
    f = finding_at(rel)
    run = reproduce(
        f, ROUTE_APP, client=FakeModelClient(script_for(source, "string-built SQL")),
        usage=UsageLog(), job_id="j1", artifact_dir=tmp_path / "art", plan=plan,
    )  # fmt: skip
    return f, run


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("plan", [None, PYTEST], ids=["unittest", "pytest"])
def test_route_test_never_importing_the_view_is_e2(tmp_path: Path, plan: TestPlan | None) -> None:
    f, run = docker_red(tmp_path, ROUTE_TEST.format(route="/login", user="PAYLOAD"),
                        "app/views.py", plan)  # fmt: skip
    assert run.report.evidence_tier is EvidenceTier.E2, (run.report.observed_result, run.tool_log)
    assert f.status is FindingStatus.CONFIRMED


@pytest.mark.usefixtures("docker")
def test_view_run_in_a_worker_thread_counts(tmp_path: Path) -> None:
    f, run = docker_red(tmp_path, ROUTE_TEST.format(route="/report", user="PAYLOAD"),
                        "app/views.py")  # fmt: skip
    assert run.report.evidence_tier is EvidenceTier.E2, (run.report.observed_result, run.tool_log)


@pytest.mark.usefixtures("docker")
def test_module_level_finding_counts_when_the_import_runs_it(tmp_path: Path) -> None:
    f, run = docker_red(tmp_path, MODULE_LEVEL, "app/settings.py")
    assert run.report.evidence_tier is EvidenceTier.E2, (run.report.observed_result, run.tool_log)


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize(
    "source",
    [
        OTHER_FUNCTION,  # imports the view module, calls another function, fails on its own
        IMPORT_ONLY,  # the module's def lines run at import; the function never does
        EARLY_RETURN,  # login runs, but returns before the finding's statement
    ],
    ids=["other function", "import only", "early return"],
)
def test_failing_test_that_never_runs_the_statement_is_refused(tmp_path: Path, source: str) -> None:
    f, run = docker_red(tmp_path, source, "app/views.py")
    assert run.report.evidence_tier is EvidenceTier.E1, (run.report.observed_result, run.tool_log)
    assert f.status is FindingStatus.SUSPECTED
    assert run.tool_log[-2] == "independent run: ran=1 failures=1 errors=0; executed target: no"
    assert "finish: deferred (test does not run the target)" in run.tool_log
