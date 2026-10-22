"""Task 039 / D-045: Gate 2 never passes when its variants cannot reach the code under test."""

from pathlib import Path

import pytest

from autosp.agents.model_client import ToolCall
from autosp.agents.red import EvidenceTier
from autosp.models import Finding, VerificationOutcome
from autosp.payload import payload_unused
from autosp.state_machine import Job, State
from autosp.usage import UsageLog
from autosp.verifier import verify
from autosp.verifier.trigate import (
    PAYLOAD_UNUSED,
    SQL_FALLBACK_RULE,
    GateResult,
    VerificationResult,
)
from tests.test_blue import PATCHED_DB
from tests.test_idor_loop import IDOR_APP, OWNERSHIP, idor_finding
from tests.test_red import APP, REPRO_TEST, fake_runner, go, sqli_finding
from tests.test_testing import patch_with
from tests.test_verifier import passing_regression, store
from tests.test_xss_loop import ESCAPED, XSS_APP, xss_finding

VO = VerificationOutcome

# The RED test from the Task 038 baseline, SQLi run 1: PAYLOAD assigned, a different string used.
RUN1_TEST = """\
import sqlite3
import unittest
from app.db import init_db, find_user

PAYLOAD = "'; DROP TABLE users; --"

class TestSQLInjection(unittest.TestCase):
    def test_sql_injection_cwe89(self):
        conn = sqlite3.connect(":memory:")
        init_db(conn)
        injection_payload = "' OR 1=1 --"
        res = find_user(conn, injection_payload)
        self.assertEqual(len(res), 0, "SQL injection vulnerability detected")
"""

# PAYLOAD is read, but only in an assertion message: it never reaches the SQL.
PAYLOAD_IN_MESSAGE_ONLY = RUN1_TEST.replace(
    '"SQL injection vulnerability detected")', 'f"payload {PAYLOAD} got through")'
)

IDOR_UNUSED = """\
import unittest
from app.records import get_record

PAYLOAD = "2"


class Repro(unittest.TestCase):
    def test_alice_cannot_read_records_she_does_not_own(self):
        result = get_record("alice", "2")
        self.assertTrue(result is None or result["owner"] == "alice")
"""

XSS_UNUSED = """\
import unittest
from app.views import render_greeting

PAYLOAD = "<script>alert(1)</script>"


class Repro(unittest.TestCase):
    def test_payload_is_not_reflected_raw(self):
        out = render_greeting("<script>alert(1)</script>")
        self.assertNotIn("<script>", out)
"""


def test_payload_unused_detection() -> None:
    assert payload_unused(RUN1_TEST) and payload_unused(IDOR_UNUSED) and payload_unused(XSS_UNUSED)
    assert not payload_unused(PAYLOAD_IN_MESSAGE_ONLY)  # read: the runtime rule must catch it
    assert not payload_unused(REPRO_TEST)  # no PAYLOAD at all: hint substitution, unchanged
    assert not payload_unused("not python (")


def verify_with(
    tmp_path: Path, finding: Finding, app: Path, red: str, files: dict[str, str | None]
) -> VerificationResult:
    ref = store(tmp_path / "art", red)
    job = Job("j1", state=State.RETEST, remediation_attempts=1)
    return verify(finding, job, app, patch_with(files), passing_regression(), red_test_ref=ref,
                  artifact_dir=tmp_path / "art", usage=UsageLog())  # fmt: skip


def gate2(result: VerificationResult) -> GateResult:
    return next(g for g in result.gates if g.gate == "gate2")


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize(
    "finding, app, red, files",
    [
        (sqli_finding, APP, RUN1_TEST, {"app/db.py": PATCHED_DB}),
        (idor_finding, IDOR_APP, IDOR_UNUSED, {"app/records.py": OWNERSHIP}),
        (xss_finding, XSS_APP, XSS_UNUSED, {"app/views.py": ESCAPED}),
    ],
    ids=["sqli-run1", "idor", "xss"],
)
def test_unused_payload_is_never_verified(tmp_path: Path, finding, app, red, files) -> None:  # type: ignore[no-untyped-def]
    result = verify_with(tmp_path, finding(), app, red, files)
    g2 = gate2(result)
    assert g2.status == "n/a" and g2.outcome is VO.NEEDS_HUMAN_REVIEW, g2.details
    assert PAYLOAD_UNUSED in g2.details
    assert result.outcome is not VO.VERIFIED_FIXED


@pytest.mark.usefixtures("docker")
def test_payload_reaching_no_statement_is_human_review_not_fallback(tmp_path: Path) -> None:
    result = verify_with(tmp_path, sqli_finding(), APP, PAYLOAD_IN_MESSAGE_ONLY,
                         {"app/db.py": PATCHED_DB})  # fmt: skip
    g2 = gate2(result)
    assert g2.outcome is VO.NEEDS_HUMAN_REVIEW and g2.status == "n/a", g2.details
    assert any("payload not seen in any statement" in d for d in g2.details)
    assert result.gate2_rule != SQL_FALLBACK_RULE  # the mislabelled fallback cannot recur
    assert result.outcome is not VO.VERIFIED_FIXED


# ---------- RED is told at finish (fake model, fake runner) ----------

USES_PAYLOAD = RUN1_TEST.replace("find_user(conn, injection_payload)", "find_user(conn, PAYLOAD)")


def test_red_is_told_once_to_use_payload_then_reaches_e2(tmp_path: Path) -> None:
    runner, _ = fake_runner()
    script = [
        ToolCall("write_test", {"filename": "test_repro.py", "content": RUN1_TEST}),
        ToolCall("run_tests", {}),
        ToolCall("finish", {"hypothesis": "h"}),
        ToolCall("write_test", {"filename": "test_repro.py", "content": USES_PAYLOAD}),
        ToolCall("run_tests", {}),
        ToolCall("finish", {"hypothesis": "string-built SQL"}),
    ]
    _, result, client, _ = go(tmp_path, script, runner)
    assert result.tool_log.count("finish: deferred (PAYLOAD not used)") == 1
    told = [m.content for m in client.requests[-1].messages if "never uses it" in m.content]
    assert len(told) == 1
    assert result.report.evidence_tier is EvidenceTier.E2
    assert result.report.hypothesis == "string-built SQL"


def test_red_second_finish_is_accepted_and_used_payload_is_not_deferred(tmp_path: Path) -> None:
    runner, _ = fake_runner()
    write = ToolCall("write_test", {"filename": "test_repro.py", "content": RUN1_TEST})
    finish = ToolCall("finish", {"hypothesis": "h"})
    _, result, client, _ = go(tmp_path, [write, ToolCall("run_tests", {}), finish, finish], runner)
    assert result.tool_log.count("finish: deferred (PAYLOAD not used)") == 1
    assert len(client.requests) == 4
    write_ok = ToolCall("write_test", {"filename": "test_repro.py", "content": USES_PAYLOAD})
    _, ok, _, _ = go(tmp_path, [write_ok, ToolCall("run_tests", {}), finish], runner)
    assert not any("deferred" in t for t in ok.tool_log)
