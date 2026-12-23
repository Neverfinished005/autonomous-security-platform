"""Task 100 push 5: Gate 3 for JavaScript. The code audit (Task 062's rules, applied to what the
pinned Semgrep reads in the changed files) and the re-scan with JavaScript's own taint rule."""

import shutil
from collections.abc import Callable
from pathlib import Path

import pytest

from autosp.agents.blue import BluePatch
from autosp.models import VerificationOutcome
from autosp.usage import UsageLog
from autosp.verifier.javascript_checks import audit_diff
from autosp.verifier.rescan import RULES_DIR, Scan, load_scanner, rules_for, rules_hash, scan_tree

VO = VerificationOutcome

ORIGINAL = """\
"use strict";
function findUser(db, name) {
  return db.query(`SELECT id, name FROM users WHERE name = '${name}'`);
}

function countUsers(db) {
  return db.query("SELECT COUNT(*) AS n FROM users");
}

const label = (user) => `${user.id}: ${user.name}`;

module.exports = { findUser, countUsers, label };
"""
FIND = "function findUser(db, name) {\n"
BODY = "  return db.query(`SELECT id, name FROM users WHERE name = '${name}'`);\n"


def patch(text: str | None, rel: str = "src/users.js") -> BluePatch:
    return BluePatch("", "", [rel], [], {rel: text}, [], "", "", "")


def scanner() -> Callable[[Callable[[Path], None], Path], Scan]:
    from autosp.sandbox import run

    def scan(build: Callable[[Path], None], rules: Path) -> Scan:
        return scan_tree(build, runner=run, usage=UsageLog(), job_id="j", finding_id="f",
                         scanner=load_scanner(), rules=rules)  # fmt: skip

    return scan


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "users.js").write_text(ORIGINAL, "utf-8")
    return tmp_path


# ---------- no Docker ----------


def test_only_javascript_files_are_read_and_none_without_a_scanner(repo: Path) -> None:
    assert audit_diff(repo, patch("x", "README.md"), "CWE-89", None) == []
    [(outcome, detail)] = audit_diff(repo, patch(ORIGINAL), "CWE-89", None)
    assert outcome is VO.NEEDS_HUMAN_REVIEW and "scanner" in detail


def test_a_scanner_failure_is_never_a_clean_audit(repo: Path) -> None:
    def broken(build: Callable[[Path], None], rules: Path) -> Scan:
        return Scan(False, error="scanner timed out")

    [(outcome, detail)] = audit_diff(repo, patch(ORIGINAL), "CWE-89", broken)
    assert outcome is VO.NEEDS_HUMAN_REVIEW and "scanner timed out" in detail


def test_python_rules_hash_and_files_are_unchanged() -> None:
    assert sorted(p.name for p in RULES_DIR.glob("*.yml")) == [
        "cwe78.yml",
        "cwe79.yml",
        "cwe89.yml",
    ]
    assert rules_for("python") == RULES_DIR and rules_for("javascript") == RULES_DIR / "javascript"
    assert rules_hash(RULES_DIR) != rules_hash(rules_for("javascript"))


# ---------- the pinned Semgrep image ----------

FIXES = {
    "parameterized": (
        BODY,
        '  return db.query("SELECT id, name FROM users WHERE name = $1", [name]);\n',
        set(),
    ),
    "concatenation": (
        BODY,
        '  return db.query("SELECT id, name FROM users WHERE name = \'" + name + "\'");\n',
        {(VO.NOT_FIXED, "src/users.js:3: SQL still built from strings")},
    ),
    "through a variable": (
        BODY,
        "  const sql = `SELECT id, name FROM users WHERE name = '${name.trim()}'`;\n"
        "  return db.query(sql);\n",
        {(VO.NOT_FIXED, "src/users.js:4: SQL still built from strings")},
    ),
    "returns a constant": (
        BODY,
        "  return [];\n",
        {(VO.REGRESSION, "src/users.js: findUser() returns/throws unconditionally (stubbed)")},
    ),
    "returns a constant first": (
        BODY,
        "  return [];\n" + BODY,
        {  # the dead query below the return is still string-built SQL, as Python's audit says
            (VO.REGRESSION, "src/users.js: findUser() returns/throws unconditionally (stubbed)"),
            (VO.NOT_FIXED, "src/users.js:4: SQL still built from strings"),
        },
    ),
    # Task 101: every return a constant, as Python's audit; the first statement alone missed these
    "a harmless line above a constant return": (
        BODY,
        "  const unused = String(name).trim();\n  return [];\n",
        {(VO.REGRESSION, "src/users.js: findUser() returns/throws unconditionally (stubbed)")},
    ),
    "constants on every branch": (
        BODY,
        '  if (!name) {\n    return null;\n  }\n  console.log("lookup");\n  return [];\n',
        {(VO.REGRESSION, "src/users.js: findUser() returns/throws unconditionally (stubbed)")},
    ),
    "an early constant return is fine": (
        BODY,
        "  if (!name) {\n    return [];\n  }\n"
        '  return db.query("SELECT id, name FROM users WHERE name = $1", [name]);\n',
        set(),
    ),
    "throws": (
        BODY,
        '  throw new Error("disabled");\n',
        {(VO.REGRESSION, "src/users.js: findUser() returns/throws unconditionally (stubbed)")},
    ),
    "emptied": (
        BODY,
        "",
        {(VO.REGRESSION, "src/users.js: findUser() returns/throws unconditionally (stubbed)")},
    ),
    "exported function removed": (
        FIND + BODY + "}\n",
        "",
        {(VO.REGRESSION, "src/users.js: exported function findUser() removed")},
    ),
}


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("name", sorted(FIXES))
def test_known_bad_fixes_are_named_and_good_ones_pass(repo: Path, name: str) -> None:
    old, new, expected = FIXES[name]
    assert ORIGINAL.count(old) == 1
    problems = audit_diff(repo, patch(ORIGINAL.replace(old, new)), "CWE-89", scanner())
    assert set(problems) == expected, problems


@pytest.mark.usefixtures("docker")
def test_deleted_file_and_unchanged_functions(repo: Path) -> None:
    deleted = audit_diff(repo, patch(None), "CWE-89", scanner())
    assert set(deleted) == {
        (VO.REGRESSION, f"src/users.js: file with exported {n}() deleted")
        for n in ("findUser", "countUsers", "label")
    }
    # a constant function that was already constant, and unchanged ones, are never reported
    same = ORIGINAL.replace(BODY, '  return db.query("SELECT 1 WHERE n = ?", [name]);\n')
    assert audit_diff(repo, patch(same + "function helper() {\n  return null;\n}\n"), "CWE-89",
                      scanner()) == []  # fmt: skip


@pytest.mark.usefixtures("docker")
def test_esm_exports_and_methods(tmp_path: Path) -> None:
    src = (
        "export function a(db, x) {\n  return db.all(`SELECT * FROM t WHERE x = '${x}'`);\n}\n"
        'class Repo {\n  find(db, x) {\n    return db.get("SELECT * FROM t WHERE x = ?", x);\n'
        "  }\n}\nexport { Repo };\n"
    )
    (tmp_path / "m.mjs").write_text(src, "utf-8")
    removed = src.replace("export function a(db, x) {\n", "").replace(
        "  return db.all(`SELECT * FROM t WHERE x = '${x}'`);\n}\n", ""
    )
    stubbed = src.replace(
        '    return db.get("SELECT * FROM t WHERE x = ?", x);\n', "    return null;\n"
    )
    assert audit_diff(tmp_path, patch(removed, "m.mjs"), "CWE-89", scanner()) == [
        (VO.REGRESSION, "m.mjs: exported function a() removed")
    ]
    assert audit_diff(tmp_path, patch(stubbed, "m.mjs"), "CWE-89", scanner()) == [
        (VO.REGRESSION, "m.mjs: find() returns/throws unconditionally (stubbed)")
    ]


# Task 101: the same audit for command injection and XSS, on the test apps' own files
APPS = Path(__file__).resolve().parents[1] / "testapps"
SHELL_LINE = '  const out = execSync(`wc -w ${path}`, { encoding: "utf8" }); // FINDING\n'
XSS_LINE = (
    '  return `<div class="card" title="${user.name}"><a href="${user.website}">${user.name}</a>'
    "</div>`; // FINDING\n"
)
CLASS_FIXES = {
    "CWE-78 argv": (
        "node_cmdi_app",
        "src/files.js",
        SHELL_LINE,
        '  const out = require("node:child_process").execFileSync("wc", ["-w", "--", path]);\n',
        set(),
    ),
    "CWE-78 quoted": (
        "node_cmdi_app",
        "src/files.js",
        SHELL_LINE,
        '  const out = execSync("wc -w -- " + shellQuote(path), { encoding: "utf8" });\n',
        set(),
    ),
    "CWE-78 double quotes": (
        "node_cmdi_app",
        "src/files.js",
        SHELL_LINE,
        '  const out = execSync(`wc -w "${path}"`, { encoding: "utf8" });\n',
        {(VO.NOT_FIXED, "src/files.js:6: shell command built from unquoted input")},
    ),
    "CWE-78 through a variable": (
        "node_cmdi_app",
        "src/files.js",
        SHELL_LINE,
        '  const cmd = "wc -w " + path.trim();\n  const out = execSync(cmd);\n',
        {(VO.NOT_FIXED, "src/files.js:7: shell command built from unquoted input")},
    ),
    "CWE-79 escaped": (
        "node_xss_app",
        "src/render.js",
        XSS_LINE,
        '  return `<div class="card" title="${escape(user.name)}">${escape(user.name)}</div>`;\n',
        set(),
    ),
    "CWE-79 one field still raw": (
        "node_xss_app",
        "src/render.js",
        XSS_LINE,
        '  return `<div class="card" title="${escape(user.name)}">${user.name}</div>`;\n',
        {(VO.NOT_FIXED, "src/render.js:5: HTML built from unescaped input")},
    ),
    "CWE-79 concatenation": (
        "node_xss_app",
        "src/render.js",
        XSS_LINE,
        '  const name = escape(user.name);\n  return "<p>" + name + "<i>" + user.website;\n',
        {(VO.NOT_FIXED, "src/render.js:6: HTML built from unescaped input")},
    ),
}


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("name", sorted(CLASS_FIXES))
def test_command_injection_and_xss_fixes(tmp_path: Path, name: str) -> None:
    app, rel, old, new, expected = CLASS_FIXES[name]
    shutil.copytree(APPS / app, tmp_path, dirs_exist_ok=True)
    original = (tmp_path / rel).read_text("utf-8")
    assert original.count(old) == 1
    category = name.split()[0]
    problems = audit_diff(tmp_path, patch(original.replace(old, new), rel), category, scanner())
    assert set(problems) == expected, problems
