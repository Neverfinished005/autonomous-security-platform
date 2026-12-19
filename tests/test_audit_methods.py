"""Gate 3 diff audit inside classes and nested functions (Task 062)."""

import sqlite3
from pathlib import Path

import pytest

from autosp.models import VerificationOutcome
from autosp.usage import UsageLog
from autosp.verifier import verify
from autosp.verifier.python_checks import audit_diff
from tests.test_red import sqli_finding
from tests.test_testing import patch_with
from tests.test_verifier import passing_regression, retest_job, store

VO = VerificationOutcome

REPO = '''\
import sqlite3


class UserRepo:
    """Users."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def find(self, name: str) -> list[tuple[int, str]]:
        cur = self.conn.execute("SELECT id, name FROM users WHERE name = '" + name + "'")
        return cur.fetchall()

    def count(self) -> int:
        return len(self.conn.execute("SELECT id FROM users").fetchall())

    def _helper(self) -> str:
        return str(self.conn)
'''
VULN = """        cur = self.conn.execute("SELECT id, name FROM users WHERE name = '" + name + "'")
"""
SAFE = """        cur = self.conn.execute("SELECT id, name FROM users WHERE name = ?", (name,))
"""
FIXED = REPO.replace(VULN, SAFE)


def audit(
    tmp_path: Path, before: str, after: str | None, category: str = "CWE-89"
) -> list[tuple[VerificationOutcome, str]]:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "m.py").write_text(before, "utf-8")
    return audit_diff(tmp_path, patch_with({"app/m.py": after}), category)


def test_parameterized_method_is_clean(tmp_path: Path) -> None:
    assert REPO != FIXED
    assert audit(tmp_path, REPO, FIXED) == []


@pytest.mark.parametrize("prefix", ["", "async "], ids=["sync", "async"])
def test_string_built_sql_in_a_method_is_not_fixed(tmp_path: Path, prefix: str) -> None:
    after = REPO.replace(VULN, "        name = name.strip()\n" + VULN)
    before, after = (s.replace("    def find", f"    {prefix}def find") for s in (REPO, after))
    problems = audit(tmp_path, before, after)
    assert [o for o, _ in problems] == [VO.NOT_FIXED]
    assert "SQL still built from strings" in problems[0][1]


def test_stubbed_method_is_regression_and_named(tmp_path: Path) -> None:
    after = REPO.replace(VULN, "        return []\n" + SAFE)
    assert audit(tmp_path, REPO, after) == [
        (VO.REGRESSION, "app/m.py: UserRepo.find() returns/raises unconditionally (stubbed)")
    ]


def test_removed_public_method_is_regression(tmp_path: Path) -> None:
    after = FIXED.replace("def count", "def _count").replace("def _helper", "def _other")
    assert audit(tmp_path, REPO, after) == [
        (VO.REGRESSION, "app/m.py: public function UserRepo.count() removed")
    ]


def test_deleted_file_lists_public_methods_only(tmp_path: Path) -> None:
    messages = [m for _, m in audit(tmp_path, REPO, None)]
    assert messages == [
        "app/m.py: file with public UserRepo.find() deleted",
        "app/m.py: file with public UserRepo.count() deleted",
    ]


def test_methods_of_a_private_class_are_not_public(tmp_path: Path) -> None:
    before = REPO.replace("class UserRepo", "class _Repo")
    assert audit(tmp_path, before, "X = 1\n") == []


def test_unescaped_html_in_a_method_is_not_fixed(tmp_path: Path) -> None:
    before = (
        "class View:\n    def render(self, name):\n        return '<p>' + name.strip() + '</p>'\n"
    )
    after = before.replace("name.strip()", "name")
    problems = audit(tmp_path, before, after, "CWE-79")
    assert problems == [(VO.NOT_FIXED, "app/m.py:3: HTML built from unescaped input")]


def test_same_method_name_in_two_classes_is_kept_apart(tmp_path: Path) -> None:
    second = "\n\nclass Other:\n    def find(self):\n        return self.x()\n"
    after = REPO.replace(VULN, "        name = name.strip()\n" + VULN) + second
    assert [o for o, _ in audit(tmp_path, REPO + second, after)] == [VO.NOT_FIXED]


def test_property_setter_does_not_hide_the_getter(tmp_path: Path) -> None:
    before = (
        "class A:\n"
        "    @property\n"
        "    def rows(self):\n"
        "        return self.conn.execute('SELECT ' + self.col)\n"
        "    @rows.setter\n"
        "    def rows(self, v):\n"
        "        self._v = v\n"
    )
    after = before.replace("        return self.conn", "        x = 1\n        return self.conn")
    assert [o for o, _ in audit(tmp_path, before, after)] == [VO.NOT_FIXED]


def test_nested_function_is_audited_once(tmp_path: Path) -> None:
    before = (
        "def outer(conn):\n"
        "    def inner(name):\n"
        "        return conn.execute('SELECT ' + name)\n"
        "    return inner\n"
    )
    after = before.replace("        return", "        name = name.strip()\n        return")
    assert audit(tmp_path, before, after) == [
        (VO.NOT_FIXED, "app/m.py:4: SQL still built from strings")
    ]


def test_stubbed_nested_function_is_regression(tmp_path: Path) -> None:
    before = "def outer(x):\n    def inner(y):\n        return x + y\n    return inner\n"
    after = before.replace("return x + y", "return None")
    assert audit(tmp_path, before, after) == [
        (VO.REGRESSION, "app/m.py: outer.inner() returns/raises unconditionally (stubbed)")
    ]


def test_function_under_if_or_try_is_audited(tmp_path: Path) -> None:
    before = (
        "try:\n    import fast\nexcept ImportError:\n"
        "    def find(conn, name):\n        return conn.execute('SELECT ' + name)\n"
    )
    after = before.replace("        return", "        name = name.strip()\n        return")
    assert [o for o, _ in audit(tmp_path, before, after)] == [VO.NOT_FIXED]


def test_new_constant_method_is_not_a_stub(tmp_path: Path) -> None:
    """A fix may add a small class, such as an exception with a fixed message or an interface."""
    added = (
        "\n\nclass BadName(ValueError):\n"
        "    def __str__(self) -> str:\n        return 'bad name'\n\n"
        "    def detail(self) -> str:\n        raise NotImplementedError\n"
    )
    assert audit(tmp_path, REPO, FIXED + added) == []


def test_method_that_was_already_constant_is_not_a_stub(tmp_path: Path) -> None:
    constant = "\n    def label(self) -> str:\n        return 'users'\n"
    after = FIXED + constant.replace("'users'", "'people'")
    assert audit(tmp_path, REPO + constant, after) == []


def test_unchanged_vulnerable_method_elsewhere_is_not_reported(tmp_path: Path) -> None:
    """The audit covers what the patch touched, as it already does for functions."""
    other = "\n    def old(self, n):\n        return self.conn.execute('SELECT ' + n)\n"
    assert audit(tmp_path, REPO + other, FIXED + other) == []


# ---------- real Docker: the whole Tri-Gate on a class-based app ----------

CLASS_RED_TEST = """\
import sqlite3
import unittest

from app.db import UserRepo

PAYLOAD = "x' OR '1'='1"


class Repro(unittest.TestCase):
    def test_injection_payload_returns_no_rows(self):
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
        conn.execute("INSERT INTO users (name) VALUES ('alice')")
        self.assertEqual(UserRepo(conn).find(PAYLOAD), [])
"""


def run_class_app(tmp_path: Path, patched: str):  # type: ignore[no-untyped-def]
    app = tmp_path / "repo"
    (app / "app").mkdir(parents=True)
    (app / "app" / "__init__.py").write_text("")
    (app / "app" / "db.py").write_text(REPO, "utf-8")
    result = verify(
        sqli_finding(),
        retest_job(),
        app,
        patch_with({"app/db.py": patched}),
        passing_regression(),
        red_test_ref=store(tmp_path / "art", CLASS_RED_TEST),
        artifact_dir=tmp_path / "art",
        usage=UsageLog(),
    )
    return result, {g.gate: g for g in result.gates}


@pytest.mark.usefixtures("docker")
def test_class_based_fix_is_verified(tmp_path: Path) -> None:
    result, gates = run_class_app(tmp_path, FIXED)
    assert result.outcome is VO.VERIFIED_FIXED, [(g.gate, g.details) for g in gates.values()]


@pytest.mark.usefixtures("docker")
def test_class_based_stub_fails_gate3(tmp_path: Path) -> None:
    """Gates 1 and 2 can't object to a method that returns nothing; Gate 3 must."""
    result, gates = run_class_app(tmp_path, REPO.replace(VULN, "        return []\n" + SAFE))
    assert gates["gate3"].status == "fail"
    assert any("UserRepo.find() returns/raises" in d for d in gates["gate3"].details)
    assert result.outcome is not VO.VERIFIED_FIXED


def test_class_app_source_is_really_vulnerable() -> None:
    namespace: dict[str, type] = {}
    exec(REPO, namespace)  # noqa: S102 - our own fixture
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("INSERT INTO users (name) VALUES ('alice')")
    assert namespace["UserRepo"](conn).find("x' OR '1'='1")
