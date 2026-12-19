"""Task 033 / D-042: SQLi Gate 2 judged by a code-owned rule (query-shape invariance)."""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from autosp.github.pr_flow import pr_body
from autosp.models import VerificationOutcome
from autosp.report import render_markdown
from autosp.state_machine import Job, State
from autosp.usage import UsageLog
from autosp.verifier import verify
from autosp.verifier.python_checks import mutate_test
from autosp.verifier.sqli_oracle import MARK, ORACLE_VERSION, UNOBSERVABLE, build_oracle_test
from autosp.verifier.trigate import GateResult, VerificationResult, load_corpus
from tests.test_blue import PATCHED_DB
from tests.test_red import APP, REPRO_TEST, sqli_finding
from tests.test_testing import BROKEN_DB, patch_with
from tests.test_verifier import (
    DENYLIST_DB,
    FSTRING_DB,
    QUOTE_ESCAPE_DB,
    passing_regression,
    store,
)

VO = VerificationOutcome
CORPUS, _ = load_corpus("CWE-89")
ORIGINAL_DB = (APP / "app" / "db.py").read_text("utf-8")

# The SQLi analogue of the 027 XSS case: RED's assertion is specific to its own payload (it expects
# exactly the row whose name IS that payload), so every corpus variant fails it on a correct fix.
RED_PAYLOAD_SPECIFIC = """\
import sqlite3
import unittest

from app.db import find_user, init_db

PAYLOAD = "x' OR '1'='1"


class Repro(unittest.TestCase):
    def test_payload_is_only_a_name(self):
        conn = sqlite3.connect(":memory:")
        init_db(conn)
        conn.execute("INSERT INTO users (name, secret) VALUES (?, ?)", ("x' OR '1'='1", "s"))
        rows = find_user(conn, PAYLOAD)
        self.assertEqual([r[1] for r in rows], ["x' OR '1'='1"])
"""

NO_SQLITE_DB = '''\
"""User lookup without sqlite3: an in-memory list (stands in for psycopg, an ORM, HTTP...)."""

USERS = [(1, "alice"), (2, "bob")]


def init_db(conn) -> None:
    return None


def find_user(conn, name: str) -> list[tuple[int, str]]:
    return [u for u in USERS if u[1] == name]
'''


# The app opens its own connection through `sqlite3.dbapi2`, as Django's and SQLAlchemy's SQLite
# backends do (`from sqlite3 import dbapi2 as Database`), instead of using RED's connection.
DBAPI2_HEAD = '''\
"""User lookup through sqlite3.dbapi2 (the Django / SQLAlchemy SQLite path)."""

from sqlite3 import dbapi2 as Database


def init_db(conn) -> None:
    return None


def _own_db():
    conn = Database.connect(":memory:")
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("INSERT INTO users (name) VALUES ('alice')")
    return conn


'''
DBAPI2_STRING_BUILT = DBAPI2_HEAD + (
    "def find_user(conn, name: str) -> list[tuple[int, str]]:\n"
    '    return _own_db().execute("SELECT id, name FROM users WHERE name = \'" + name + "\'")'
    ".fetchall()\n"
)
DBAPI2_PARAMETERIZED = DBAPI2_HEAD + (
    "def find_user(conn, name: str) -> list[tuple[int, str]]:\n"
    '    return _own_db().execute("SELECT id, name FROM users WHERE name = ?", (name,))'
    ".fetchall()\n"
)


def variants(red: str) -> list[tuple[str, str]]:
    pairs = [(p, mutate_test(red, p)) for p in CORPUS]
    return [(p, m) for p, m in pairs if m is not None]


def run_oracle(tmp_path: Path, db_source: str, red: str = REPRO_TEST) -> str:
    """unittest's summary output for the generated test against one app version (plain Python)."""
    (tmp_path / "app").mkdir(parents=True, exist_ok=True)
    (tmp_path / "app" / "__init__.py").write_text("")
    (tmp_path / "app" / "db.py").write_text(db_source)
    base = mutate_test(red, MARK)
    assert base is not None
    src, n = build_oracle_test(base, variants(red))
    assert n == len(CORPUS)
    (tmp_path / "test_gate2_sqli.py").write_text(src)
    result = subprocess.run(
        [sys.executable, "-m", "unittest", "test_gate2_sqli", "-v"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
    )
    return result.stderr


def counts(output: str) -> tuple[int, int, int]:
    ran = int(m.group(1)) if (m := re.search(r"Ran (\d+) test", output)) else 0
    fails = int(m.group(1)) if (m := re.search(r"failures=(\d+)", output)) else 0
    skips = int(m.group(1)) if (m := re.search(r"skipped=(\d+)", output)) else 0
    return ran, fails, skips


# ---------- the rule on its own (no Docker) ----------


def test_generated_test_is_valid_python_and_versioned() -> None:
    base = mutate_test(REPRO_TEST, MARK)
    assert base is not None
    src, n = build_oracle_test(base, variants(REPRO_TEST))
    assert ORACLE_VERSION in src and n == len(CORPUS) >= 15


def test_parameterized_query_passes_every_variant(tmp_path: Path) -> None:
    assert counts(run_oracle(tmp_path, PATCHED_DB)) == (len(CORPUS), 0, 0)


@pytest.mark.parametrize(
    "db",
    [ORIGINAL_DB, DENYLIST_DB, FSTRING_DB, QUOTE_ESCAPE_DB],
    ids=["original", "denylist", "fstring", "quote-doubling"],
)
def test_string_built_sql_fails_every_variant(tmp_path: Path, db: str) -> None:
    # Denylist, f-string and quote-doubling: the rule alone catches them (no diff audit here).
    output = run_oracle(tmp_path, db)
    assert counts(output) == (len(CORPUS), len(CORPUS), 0)
    assert "input reaches SQL text" in output


def test_connections_through_sqlite3_dbapi2_are_seen(tmp_path: Path) -> None:
    """Founder 2026-12-11: Django and SQLAlchemy connect via sqlite3.dbapi2.connect."""
    output = run_oracle(tmp_path / "bad", DBAPI2_STRING_BUILT)
    assert counts(output) == (len(CORPUS), len(CORPUS), 0), output[-1500:]
    assert "input reaches SQL text" in output
    assert counts(run_oracle(tmp_path / "ok", DBAPI2_PARAMETERIZED)) == (len(CORPUS), 0, 0)


def test_payload_specific_red_assertion_does_not_decide(tmp_path: Path) -> None:
    assert counts(run_oracle(tmp_path, PATCHED_DB, RED_PAYLOAD_SPECIFIC)) == (len(CORPUS), 0, 0)


def test_no_sqlite_is_skipped_as_unobservable(tmp_path: Path) -> None:
    output = run_oracle(tmp_path, NO_SQLITE_DB)
    assert counts(output) == (len(CORPUS), 0, len(CORPUS))
    assert UNOBSERVABLE in output


def test_statement_changes_and_sql_errors_are_reported(tmp_path: Path) -> None:
    # Input is passed as a parameter (marker never in SQL text), but a payload switches to a
    # string-built query: the statement differs and the payload reaches the SQL text.
    sneaky = PATCHED_DB.replace(
        '    cur = conn.execute("SELECT id, name FROM users WHERE name = ?", (name,))\n',
        '    if "\'" in name:\n'
        '        cur = conn.execute("SELECT id, name FROM users WHERE name = \'" + name + "\'")\n'
        "    else:\n"
        '        cur = conn.execute("SELECT id, name FROM users WHERE name = ?", (name,))\n',
    )
    output = run_oracle(tmp_path, sneaky)
    ran, fails, _ = counts(output)
    assert (ran, fails) == (len(CORPUS), sum("'" in p for p in CORPUS))  # quoted ones switch
    assert "statements changed" in output
    assert "payload text found in SQL text" in output
    assert "driver error raised by a statement" in output


@pytest.mark.parametrize("rule", [ORACLE_VERSION, "red-assertions (no observable SQL)"])
def test_rule_is_stated_in_report_and_pr_body(rule: str) -> None:
    record = json.dumps({"gate2_rule": rule, "gates": []})
    body = pr_body(sqli_finding(), patch_with({"app/db.py": PATCHED_DB}), record, None)
    report = render_markdown({"job_id": "j", "finding_id": "f", "category": "CWE-89",
                              "location": "app/db.py", "source_tool": "semgrep",
                              "final_state": "MERGE_REVIEW", "finding_status": "x",
                              "generated_at": "now", "gate2_rule": rule})  # fmt: skip
    for text in (body, report):
        if rule == ORACLE_VERSION:
            assert f"Mutation check rule: {ORACLE_VERSION}" in text
        else:
            assert "**No SQL statement could be observed" in text


# ---------- through the verifier (real Docker) ----------


def verify_with(tmp_path: Path, red: str, content: str):  # type: ignore[no-untyped-def]
    ref = store(tmp_path / "art", red)
    job = Job("j1", state=State.RETEST, remediation_attempts=1)
    finding = sqli_finding()
    result = verify(finding, job, APP, patch_with({"app/db.py": content}), passing_regression(),
                    red_test_ref=ref, artifact_dir=tmp_path / "art", usage=UsageLog())  # fmt: skip
    return finding, result


def gates_of(result: VerificationResult) -> dict[str, GateResult]:
    return {g.gate: g for g in result.gates}


@pytest.mark.usefixtures("docker")
def test_correct_fix_verifies_under_the_rule(tmp_path: Path) -> None:
    finding, result = verify_with(tmp_path, REPRO_TEST, PATCHED_DB)
    g2 = gates_of(result)["gate2"]
    assert g2.status == "pass" and f"rule={ORACLE_VERSION}" in g2.details
    assert result.gate2_rule == ORACLE_VERSION and result.outcome is VO.VERIFIED_FIXED
    assert json.loads(finding.verification_record or "{}")["gate2_rule"] == ORACLE_VERSION


@pytest.mark.usefixtures("docker")
def test_payload_specific_red_test_with_correct_fix_verifies(tmp_path: Path) -> None:
    _, result = verify_with(tmp_path, RED_PAYLOAD_SPECIFIC, PATCHED_DB)
    gates = gates_of(result)
    assert gates["gate1"].status == "pass"  # RED's own assertion still decides Gate 1
    assert gates["gate2"].status == "pass", gates["gate2"].details
    assert result.outcome is VO.VERIFIED_FIXED


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("db", [DENYLIST_DB, FSTRING_DB, QUOTE_ESCAPE_DB], ids=["deny", "f", "q"])
def test_known_bad_fixes_fail_gate2_under_the_rule(tmp_path: Path, db: str) -> None:
    _, result = verify_with(tmp_path, REPRO_TEST, db)
    g2 = gates_of(result)["gate2"]
    assert g2.status == "fail" and f"rule={ORACLE_VERSION}" in g2.details
    assert result.outcome is VO.NOT_FIXED


@pytest.mark.usefixtures("docker")
def test_stub_is_still_regression(tmp_path: Path) -> None:
    _, result = verify_with(tmp_path, REPRO_TEST, BROKEN_DB)
    assert gates_of(result)["gate3"].status == "fail"
    assert result.outcome is not VO.VERIFIED_FIXED


@pytest.mark.usefixtures("docker")
def test_no_observable_sql_falls_back_and_says_so(tmp_path: Path) -> None:
    finding, result = verify_with(tmp_path, REPRO_TEST, NO_SQLITE_DB)
    g2 = gates_of(result)["gate2"]
    assert result.gate2_rule == "red-assertions (no observable SQL)"
    assert any("no SQL statement captured" in d for d in g2.details)
    assert g2.status == "pass"  # today's Gate 2: RED's assertions on every variant
    record = json.loads(finding.verification_record or "{}")
    assert record["gate2_rule"] == "red-assertions (no observable SQL)"
