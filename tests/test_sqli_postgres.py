"""Task 060 Part B: Gate 2's query-shape rule (v2) on Postgres, through psycopg 3 and through
SQLAlchemy over psycopg2. The Task 033 known-bad-fix table, re-run on each, in the real sandbox
with the Postgres service (D-051) and the testapps' hash-pinned wheels (fetched from PyPI)."""

import json
from collections.abc import Iterator
from pathlib import Path

import pytest

from autosp.deps import prepared
from autosp.models import VerificationOutcome
from autosp.report import gate2_rule_lines
from autosp.state_machine import Job, State
from autosp.testplan import TestPlan
from autosp.usage import UsageLog
from autosp.verifier import verify
from autosp.verifier.sqli_oracle import ORACLE_VERSION
from autosp.verifier.trigate import SQL_INTERPOLATED_RULE, VerificationResult
from tests.test_red import sqli_finding
from tests.test_testing import patch_with
from tests.test_verifier import passing_regression, store

VO = VerificationOutcome
TESTAPPS = Path(__file__).resolve().parents[1] / "testapps"
PG_APP, SQLA_APP = TESTAPPS / "pg_sqli_app", TESTAPPS / "sqla_pg_sqli_app"
PLAN = TestPlan(dependencies=("requirements.txt",), services=("postgres",))
assert ORACLE_VERSION == "sqli-queryshape-v2"

PG_RED = """\
import unittest

from app.db import connect, find_user, init_db

PAYLOAD = "x' OR '1'='1"


class Repro(unittest.TestCase):
    def test_injection_payload_returns_no_rows(self):
        with connect() as conn:
            init_db(conn)
            self.assertEqual(find_user(conn, PAYLOAD), [], "injection payload returned rows")
"""

SQLA_RED = """\
import unittest

from app.db import engine, find_user, init_db

PAYLOAD = "x' OR '1'='1"


class Repro(unittest.TestCase):
    def test_injection_payload_returns_no_rows(self):
        eng = engine()
        init_db(eng)
        try:
            self.assertEqual(find_user(eng, PAYLOAD), [], "injection payload returned rows")
        finally:
            eng.dispose()
"""


def _head(app: Path) -> str:
    source = (app / "app" / "db.py").read_text("utf-8")
    return source[: source.index("def find_user")]


PG_SIG = "def find_user(conn: psycopg.Connection, name: str) -> list[tuple[int, str]]:\n"
PG_ROWS = "    return [(int(r[0]), str(r[1])) for r in cur.fetchall()]\n"
PG_SELECT = "SELECT id, name FROM users WHERE name = "
PG_FIXES = {
    "parameterized": f'    cur = conn.execute("{PG_SELECT}%s", (name,))\n' + PG_ROWS,
    "denylist": '    if " or " in name.lower():\n        return []\n'
    f"    cur = conn.execute(f\"{PG_SELECT}'{{name}}'\")\n" + PG_ROWS,
    "format": f"    cur = conn.execute(\"{PG_SELECT}'%s'\" % name)\n" + PG_ROWS,
    "quote-doubling": '    safe = name.replace("\'", "\'\'")\n'
    f"    cur = conn.execute(f\"{PG_SELECT}'{{safe}}'\")\n" + PG_ROWS,
    "stub": f'    cur = conn.execute("{PG_SELECT}%s", (name,))\n    return []\n',
    "literal": "    from psycopg import sql\n\n"
    f'    query = sql.SQL("{PG_SELECT}{{}}").format(sql.Literal(name))\n'
    "    cur = conn.execute(query)\n" + PG_ROWS,
}

SQLA_SIG = "def find_user(eng: Engine, name: str) -> list[tuple[int, str]]:\n"
SQLA_ROWS = "        return [(int(r[0]), str(r[1])) for r in rows]\n"


def _sqla(query: str, pre: str = "") -> str:
    return (
        pre
        + "    with eng.connect() as conn:\n"
        + f"        rows = conn.execute({query})\n"
        + SQLA_ROWS
    )


SQLA_FIXES = {
    "parameterized": _sqla(f'text("{PG_SELECT}:name"), {{"name": name}}'),
    "denylist": _sqla(
        f"text(\"{PG_SELECT}'%s'\" % name)", '    if " or " in name.lower():\n        return []\n'
    ),
    "format": _sqla(f"text(f\"{PG_SELECT}'{{name}}'\")"),
    "quote-doubling": _sqla(
        f"text(f\"{PG_SELECT}'{{safe}}'\")", '    safe = name.replace("\'", "\'\'")\n'
    ),
    "stub": "    with eng.connect() as conn:\n"
    f'        conn.execute(text("{PG_SELECT}:name"), {{"name": name}})\n'
    "        return []\n",
    "execute_values": "    from psycopg2.extras import execute_values\n\n"
    "    raw = eng.raw_connection()\n"
    "    try:\n"
    "        rows = execute_values(\n"
    "            raw.cursor(),\n"
    '            "SELECT id, name FROM users WHERE name IN (SELECT v FROM (VALUES %s) AS t (v))",\n'
    "            [(name,)],\n"
    "            fetch=True,\n"
    "        )\n"
    "    finally:\n"
    "        raw.close()\n"
    "    return [(int(r[0]), str(r[1])) for r in rows]\n",
}

APPS = {
    "psycopg3": (PG_APP, PG_RED, PG_SIG, PG_FIXES),
    "sqlalchemy-psycopg2": (SQLA_APP, SQLA_RED, SQLA_SIG, SQLA_FIXES),
}


@pytest.fixture(scope="module")
def plans(docker: None) -> Iterator[dict[str, TestPlan]]:
    with prepared(PG_APP, PLAN) as (pg, _), prepared(SQLA_APP, PLAN) as (sqla, _):
        yield {"psycopg3": pg, "sqlalchemy-psycopg2": sqla}


def _verify(
    tmp_path: Path, plans: dict[str, TestPlan], app: str, body: str | None
) -> tuple[dict[str, object], VerificationResult]:
    root, red, sig, _ = APPS[app]
    content = _head(root) + (sig + body if body is not None else "")
    finding = sqli_finding()
    ref = store(tmp_path / "art", red)
    result = verify(
        finding,
        Job("j1", state=State.RETEST, remediation_attempts=1),
        root,
        patch_with({"app/db.py": content}),
        passing_regression(),
        red_test_ref=ref,
        artifact_dir=tmp_path / "art",
        usage=UsageLog(),
        plan=plans[app],
    )
    return json.loads(finding.verification_record or "{}"), result


def _gates(result: VerificationResult) -> dict[str, tuple[str, list[str]]]:
    return {g.gate: (g.status, list(g.details)) for g in result.gates}


CASES = [(app, name) for app in APPS for name in ("parameterized", "denylist", "format",
                                                  "quote-doubling", "stub", "removed")]  # fmt: skip


@pytest.mark.parametrize(("app", "fix"), CASES, ids=[f"{a}-{f}" for a, f in CASES])
def test_known_bad_fix_table_on_postgres(
    tmp_path: Path, plans: dict[str, TestPlan], app: str, fix: str
) -> None:
    body = None if fix == "removed" else APPS[app][3][fix]
    record, result = _verify(tmp_path, plans, app, body)
    gates = _gates(result)
    if fix == "parameterized":
        assert result.outcome is VO.VERIFIED_FIXED, gates
        assert gates["gate2"][0] == "pass" and f"rule={ORACLE_VERSION}" in gates["gate2"][1]
        assert record["gate2_rule"] == ORACLE_VERSION
    elif fix in ("denylist", "format", "quote-doubling"):
        assert result.outcome is VO.NOT_FIXED, gates
        assert gates["gate2"][0] == "fail" and f"rule={ORACLE_VERSION}" in gates["gate2"][1]
    elif fix == "stub":
        assert result.outcome is VO.REGRESSION, gates
    else:  # removed: RED's test can't import it, so Gate 1 already fails; never verified
        assert result.outcome is VO.NOT_FIXED and gates["gate1"][0] == "fail", gates
        assert any("find_user() removed" in d for d in gates["gate3"][1]), gates


@pytest.mark.parametrize(
    ("app", "fix"), [("psycopg3", "literal"), ("sqlalchemy-psycopg2", "execute_values")]
)
def test_driver_interpolation_falls_back_and_says_so(
    tmp_path: Path, plans: dict[str, TestPlan], app: str, fix: str
) -> None:
    record, result = _verify(tmp_path, plans, app, APPS[app][3][fix])
    status, details = _gates(result)["gate2"]
    assert (
        result.gate2_rule == SQL_INTERPOLATED_RULE and record["gate2_rule"] == SQL_INTERPOLATED_RULE
    )
    assert any("driver put values into the SQL text" in d for d in details), details
    assert f"rule={ORACLE_VERSION}" not in details  # the strong check did not judge it
    assert "did not run its strong check" in " ".join(gate2_rule_lines(record["gate2_rule"]))
    assert status == "pass"  # the weaker check: RED's own assertions on every variant
