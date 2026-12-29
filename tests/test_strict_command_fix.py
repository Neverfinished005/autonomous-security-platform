"""D-207: the command-injection gate stays strict, and BLUE is told all of it: the rule before the
first attempt, which part failed after one, and a small edit instead of a whole file."""

import json
from dataclasses import replace

import pytest

from autosp.agents.blue import BLUE_TOOLS, BlueRun, remediate
from autosp.agents.model_client import FakeModelClient, ToolCall
from autosp.retry_feedback import from_verification
from autosp.usage import UsageLog
from autosp.verifier.cmdi_oracle import (
    OPTION_OPEN,
    OTHER_OPEN,
    SHELL_CLOSED,
    SHELL_OPEN,
    still_open,
)
from autosp.verifier.trigate import GateResult, VerificationResult
from tests import test_blue as blue

OPTION = "process 0: input can be read as an option (argument 5, no '--')"
SHELL = "process 0: input reaches a shell command without shell quoting"


def node(*messages: str) -> str:
    return "".join(
        "AUTOSP-TEST "
        + json.dumps({"name": "t", "file": "f", "status": "failed", "message": m},
                     separators=(",", ":")) + "\n"
        for m in messages
    )  # fmt: skip


def test_the_failed_part_of_the_rule_is_named() -> None:
    assert still_open(node(OPTION, OPTION), 2) == [SHELL_CLOSED, OPTION_OPEN]
    assert still_open(node(OPTION, SHELL), 2) == [OPTION_OPEN, SHELL_OPEN]
    assert still_open(node(f"{SHELL}; {OPTION} (payload 3)"), 1) == [SHELL_OPEN, OPTION_OPEN]
    assert still_open(node("processes started changed: 1 -> 2 (payload 3)"), 1) == [OTHER_OPEN]
    assert still_open("", 0) == []


def test_the_shell_is_called_closed_only_when_every_failure_was_read() -> None:
    assert still_open(node(OPTION), 2) == [OPTION_OPEN]  # one failure's message is missing
    assert still_open(node(OPTION, "something else"), 2) == [OPTION_OPEN]
    assert still_open(f"AssertionError: ['{OPTION}'] != []", 1) == [OPTION_OPEN]  # Python's output
    # the repo's own output is prefixed by the reporter and is no failed test
    assert still_open(f"| {SHELL}\n" + node(OPTION), 1) == [SHELL_CLOSED, OPTION_OPEN]


def test_the_reason_reaches_blues_next_attempt() -> None:
    from autosp.models import VerificationOutcome as VO

    gate = GateResult("gate2", "fail", VO.NOT_FIXED, [SHELL_CLOSED, OPTION_OPEN])
    result = VerificationResult.__new__(VerificationResult)
    result.gates = [gate]
    told = " ".join(from_verification(result, ("--secret",)))
    assert SHELL_CLOSED in told and OPTION_OPEN in told


def go(script: list[ToolCall], category: str = "CWE-89") -> tuple[BlueRun, FakeModelClient]:
    client = FakeModelClient(script)
    finding = replace(blue.confirmed_finding(), category=category)
    runner, _ = blue.fake_runner()
    run = remediate(
        finding, blue.remediation_job(), blue.APP, client=client, usage=UsageLog(), runner=runner
    )
    return run, client


def test_blue_sees_the_rule_and_the_code_first() -> None:
    _, client = go([ToolCall("finish", {})], "CWE-78")
    first = client.requests[0].messages[0].content
    assert "never be read as an option" in first and "No shell" in first
    assert "The finding is on line" in first and "def find_user" in first
    assert "No shell" not in go([ToolCall("finish", {})])[1].requests[0].messages[0].content


SOURCE = (blue.APP / "app" / "db.py").read_text("utf-8")
LINE = next(x for x in SOURCE.splitlines() if x.startswith("def find_user"))


def edit(old: str, new: str, path: str = "app/db.py") -> ToolCall:
    return ToolCall("edit_file", {"path": path, "old": old, "new": new})


def test_an_edit_changes_only_its_piece() -> None:
    assert "edit_file" in BLUE_TOOLS
    run, _ = go([edit(LINE, f"# fixed\n{LINE}"), ToolCall("finish", {"root_cause": "x"})])
    assert run.patch is not None
    assert run.patch.patched_files["app/db.py"] == SOURCE.replace(LINE, f"# fixed\n{LINE}")


@pytest.mark.parametrize(("old", "why"), [("not there", "occurs 0"), ("\n", "exactly once"),
                                          ("", "old is empty")])  # fmt: skip
def test_an_unclear_edit_is_refused_and_blue_goes_on(old: str, why: str) -> None:
    run, client = go([edit(old, "x"), edit(LINE, f"# ok\n{LINE}"), ToolCall("finish", {})])
    assert why in client.requests[1].messages[-1].content
    assert run.patch is not None and not run.needs_human_review


@pytest.mark.parametrize(("path", "new"), [("tests/test_db.py", "x"), ("../x.py", "x"),
                                           ("app/db.py", f"{LINE}  # nosec")])  # fmt: skip
def test_an_edit_has_every_limit_a_write_has(path: str, new: str) -> None:
    run, _ = go([edit(LINE, new, path), ToolCall("finish", {})])
    assert run.patch is None and run.needs_human_review
