"""Task 100 push 4 (D-104, D-105): Gate 2's query-shape rule for Node, sqli-queryshape-node-v1.

The known-bad-fix table of Tasks 033 and 060, re-run on better-sqlite3, pg (Postgres service) and
mysql2 (MySQL service), in the real sandbox with testapps/node_sqli_app's hash-checked packages
from the npm registry. sqlite3's capture is checked on a stand-in module here; since Task 106
(D-112) sqlite3 itself runs with autosp's listed binary (tests/test_node_binaries.py). Since
push 5, Gate 3 for JavaScript is real, so a good fix is VERIFIED_FIXED."""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest

from autosp.deps import DepsError, prepared
from autosp.models import VerificationOutcome
from autosp.node import npm
from autosp.sandbox import job_workspace
from autosp.sandbox.docker_runner import DEPS_PREFIX, ServiceLogin, _mysql_args, readable_by_sandbox
from autosp.state_machine import Job, State
from autosp.testplan import TestPlan, TestSetupError
from autosp.usage import UsageLog
from autosp.verifier import verify
from autosp.verifier.checks import checks_for
from autosp.verifier.javascript_checks import SQL_RULE
from autosp.verifier.sqli_oracle import ORACLE_VERSION
from autosp.verifier.trigate import SQL_INTERPOLATED_RULE, VerificationResult, load_corpus
from tests.test_node_npm import entry, scripted, write_lock
from tests.test_red import sqli_finding
from tests.test_testing import patch_with
from tests.test_verifier import passing_regression, store

VO = VerificationOutcome
ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "testapps" / "node_sqli_app"
JS = "javascript"
CHECKS = checks_for(JS)


# ---------- no Docker ----------


def test_the_rule_ids() -> None:
    assert CHECKS.sql_rule == SQL_RULE == "sqli-queryshape-node-v1"
    assert checks_for("python").sql_rule == ORACLE_VERSION == "sqli-queryshape-v2"


def test_javascript_reads_the_node_payloads_too_and_python_does_not() -> None:
    py, py_version = load_corpus("CWE-89")
    js, js_version = load_corpus("CWE-89", checks_for(JS).corpus_extra)
    assert py_version.startswith("cwe89.txt:sha256:") and "+" not in py_version
    assert js[: len(py)] == py and len(js) > len(py)
    assert js_version.startswith(py_version + "+cwe89_node.txt:sha256:")
    assert "\\' OR 1=1 -- -" in js and not any(p != p.rstrip() for p in js)


def test_mutate_test_replaces_only_the_payload_line() -> None:
    red = "const a = \"x\";\nconst PAYLOAD = \"x' OR '1'='1\";\nfind(PAYLOAD);\n"
    out = CHECKS.mutate_test(red, 'a"b\\c', "CWE-89")
    assert out == 'const a = "x";\nconst PAYLOAD = "a\\"b\\\\c";\nfind(PAYLOAD);\n'
    assert CHECKS.mutate_test("find('x');\n", "p", "CWE-89") is None
    # Task 101: the XSS and command rules build their data-only files from the same line
    assert CHECKS.xss_test(red, ["p"]) is not None and CHECKS.cmdi_test(red, ["p"]) is not None
    assert CHECKS.xss_test("find('x');\n", ["p"]) is None


def test_the_gate2_file_holds_only_data() -> None:
    src, n = CHECKS.sql_test("BASE", [("p1", "V1"), ("p2", "V2")]) or ("", 0)
    assert n == 2
    first, comment, call = src.splitlines()
    assert call.startswith('require("/opt/autosp/node/sqli-oracle.cjs").run(')
    data = json.loads(call[call.index("(", 10) + 1 : -2])
    assert data == {
        "baseline": "BASE",
        "variants": ["V1", "V2"],
        "payloads": ["p1", "p2"],
        "file": "/workspace/autosp_verify/red.test.cjs",
    }


def test_an_unlisted_sqlite3_is_refused_by_name_even_when_listed(tmp_path: Path) -> None:
    """Task 106 (D-112, replaces D-104's blanket refusal): a sqlite3 version without a binary on
    autosp's list is refused, naming the command that prints one; npm_skip_install_scripts can't
    let it through."""
    repo = write_lock(tmp_path, {"node_modules/sqlite3": entry("sqlite3", "5.0.0")})
    plan = TestPlan(
        "node", language=JS, dependencies=("auto",), npm_skip_scripts=("sqlite3@5.0.0",)
    )
    with pytest.raises(DepsError, match="sqlite3@5.0.0: a native module whose version") as exc:
        with npm.prepared(
            repo, plan, runner=scripted(), fetcher=scripted(), platform=npm.Platform()
        ):
            pass
    assert "uv run python -m autosp node-binary sqlite3@5.0.0" in exc.value.fix


def test_mysql_has_postgres_controls() -> None:
    args = _mysql_args("autosp-svc-x", "autosp-int-x", ServiceLogin(3306, "autosp", "pw", "autosp"))
    for flag in ("--read-only", "--cap-drop", "no-new-privileges", "--pids-limit", "--memory"):
        assert flag in " ".join(args)
    assert args[args.index("--user") + 1] == "999:999"
    assert "MYSQL_RANDOM_ROOT_PASSWORD=yes" in args and "--pull" in args
    assert any(a.startswith("mysql:8.4@sha256:") for a in args)


def test_one_service_per_plan_with_its_own_variable() -> None:
    plan = TestPlan("node", language=JS, services=("mysql",))
    with job_workspace() as ws:
        spec = plan.sandbox_spec(ws, ("true",), 10.0)
    assert spec.service == "mysql" and spec.service_env == "MYSQL_URL"
    with pytest.raises(TestSetupError, match="one of"):
        TestPlan(services=("postgres", "mysql"))
    with pytest.raises(TestSetupError, match="mysql_url_env"):
        TestPlan(services=("mysql",), mysql_url_env="PATH")
    with job_workspace() as ws:  # Python's Postgres plans are as before
        pg = TestPlan(services=("postgres",)).sandbox_spec(ws, ("true",), 10.0)
    assert pg.service == "postgres" and pg.service_env == "DATABASE_URL"


# ---------- Docker: the rule on the real drivers ----------

SQLITE_RED = """\
const test = require("node:test");
const assert = require("node:assert/strict");
const { connect, initDb, findUser } = require("../src/db/sqlite.js");
const PAYLOAD = "x' OR '1'='1";

test("injection payload returns no rows", () => {
  const db = connect();
  initDb(db);
  assert.deepEqual(findUser(db, PAYLOAD), [], "injection payload returned rows");
});
"""
ASYNC_RED = """\
const test = require("node:test");
const assert = require("node:assert/strict");
const {{ connect, initDb, findUser }} = require("../src/db/{module}.js");
const PAYLOAD = "x' OR '1'='1";

test("injection payload returns no rows", async () => {{
  const db = await connect();
  try {{
    await initDb(db);
    assert.deepEqual(await findUser(db, PAYLOAD), [], "injection payload returned rows");
  }} finally {{
    await db.end();
  }}
}});
"""
SELECT = "SELECT id, name FROM users WHERE name = "
ROWS = (
    "  return rows.map((r) => [Number(r.id), String(r.name)]);\n}\n\n"
    "module.exports = { connect, initDb, findUser };\n"
)

SQLITE_FIXES = {
    "parameterized": f'  const rows = db.prepare("{SELECT}?").all(name);\n' + ROWS,
    "denylist": '  if (name.toLowerCase().includes(" or ")) return [];\n'
    f"  const rows = db.prepare(`{SELECT}'${{name}}'`).all();\n" + ROWS,
    "concat": f'  const rows = db.prepare("{SELECT}\'" + name + "\'").all();\n' + ROWS,
    "quote-doubling": "  const safe = name.replace(/'/g, \"''\");\n"
    f"  const rows = db.prepare(`{SELECT}'${{safe}}'`).all();\n" + ROWS,
}
PG_ROWS = "  const rows = res.rows;\n" + ROWS
PG_FIXES = {
    "parameterized": f'  const res = await client.query("{SELECT}$1", [name]);\n' + PG_ROWS,
    "quote-doubling": "  const safe = name.replace(/'/g, \"''\");\n"
    f"  const res = await client.query(`{SELECT}'${{safe}}'`);\n" + PG_ROWS,
    "concat": f'  const res = await client.query("{SELECT}\'" + name + "\'");\n' + PG_ROWS,
    "escapeLiteral": "  const res = await client.query(\n"
    f"    `{SELECT}${{client.escapeLiteral(name)}}`,\n  );\n" + PG_ROWS,
}
MYSQL_FIXES = {
    "execute": f'  const [rows] = await conn.execute("{SELECT}?", [name]);\n' + ROWS,
    "concat": f'  const [rows] = await conn.query("{SELECT}\'" + name + "\'");\n' + ROWS,
    "query-values": f'  const [rows] = await conn.query("{SELECT}?", [name]);\n' + ROWS,
}
SIGS = {
    "sqlite": "function findUser(db, name) {\n",
    "pg": "async function findUser(client, name) {\n",
    "mysql": "async function findUser(conn, name) {\n",
}
REDS = {
    "sqlite": SQLITE_RED,
    "pg": ASYNC_RED.format(module="pg"),
    "mysql": ASYNC_RED.format(module="mysql"),
}
SERVICES = {"sqlite": (), "pg": ("postgres",), "mysql": ("mysql",)}


def _head(module: str) -> str:
    source = (APP / "src" / "db" / f"{module}.js").read_text("utf-8").replace("\r\n", "\n")
    return source[: source.index(SIGS[module])]


@pytest.fixture(scope="module")
def plans(docker: None) -> Iterator[dict[str, TestPlan]]:
    base = TestPlan("node", language=JS, dependencies=("auto",))
    with prepared(APP, base) as (ready, record):
        assert record is not None and record["install_scripts_skipped"] == []
        yield {m: replace(ready, services=svc) for m, svc in SERVICES.items()}


def _verify(
    tmp_path: Path, plans: dict[str, TestPlan], module: str, body: str | None
) -> VerificationResult:
    content = _head(module) + (SIGS[module] + body if body is not None else "")
    finding = replace(sqli_finding(), location=f"src/db/{module}.js:18")
    return verify(
        finding,
        Job("j1", state=State.RETEST, remediation_attempts=1),
        APP,
        patch_with({f"src/db/{module}.js": content}),
        passing_regression(),
        red_test_ref=store(tmp_path / "art", REDS[module]),
        artifact_dir=tmp_path / "art",
        usage=UsageLog(),
        plan=plans[module],
    )


def _gates(result: VerificationResult) -> dict[str, tuple[str, list[str]]]:
    return {g.gate: (g.status, list(g.details)) for g in result.gates}


CASES = [
    *[("sqlite", f) for f in (*SQLITE_FIXES, "removed")],
    *[("pg", f) for f in ("parameterized", "quote-doubling", "concat")],
    *[("mysql", f) for f in ("execute", "concat")],
]
GOOD = ("parameterized", "execute")


@pytest.mark.parametrize(("module", "fix"), CASES, ids=[f"{m}-{f}" for m, f in CASES])
def test_known_bad_fix_table_on_node_drivers(
    tmp_path: Path, plans: dict[str, TestPlan], module: str, fix: str
) -> None:
    fixes = {"sqlite": SQLITE_FIXES, "pg": PG_FIXES, "mysql": MYSQL_FIXES}[module]
    result = _verify(tmp_path, plans, module, None if fix == "removed" else fixes[fix])
    gates = _gates(result)
    if fix in GOOD:
        assert gates["gate2"][0] == "pass" and f"rule={SQL_RULE}" in gates["gate2"][1], gates
        assert result.gate2_rule == SQL_RULE
        assert result.outcome is VO.VERIFIED_FIXED and gates["gate3"][0] == "pass", gates
    elif fix == "removed":  # findUser is gone: RED's test errors, Gate 1 already fails
        assert result.outcome is VO.NOT_FIXED and gates["gate1"][0] == "fail", gates
    else:
        assert result.outcome is VO.NOT_FIXED, gates
        assert gates["gate2"][0] == "fail" and f"rule={SQL_RULE}" in gates["gate2"][1], gates


@pytest.mark.parametrize(("module", "fix"), [("pg", "escapeLiteral"), ("mysql", "query-values")])
def test_client_side_escaping_falls_back_and_says_so(
    tmp_path: Path, plans: dict[str, TestPlan], module: str, fix: str
) -> None:
    fixes = PG_FIXES if module == "pg" else MYSQL_FIXES
    result = _verify(tmp_path / "1", plans, module, fixes[fix])
    status, details = _gates(result)["gate2"]
    if status == "inconclusive":  # a database that cannot keep up under -n 8 load: one more run
        result = _verify(tmp_path / "2", plans, module, fixes[fix])
        status, details = _gates(result)["gate2"]
    assert result.gate2_rule == SQL_INTERPOLATED_RULE, details
    assert any("driver put values into the SQL text" in d for d in details), details
    assert f"rule={SQL_RULE}" not in details and status == "pass"


SQLITE3_STANDIN = """\
"use strict";
// A stand-in for the npm sqlite3 package (D-104): its API shape, no database at all.
const last = (args) => args.find((a) => typeof a === "function");
class Database {
  constructor(file, cb) { if (cb) cb(null); }
  all(sql, ...rest) { const cb = last(rest); if (cb) cb(null, []); return this; }
  run(sql, ...rest) { const cb = last(rest); if (cb) cb(null); return this; }
  exec(sql, cb) { if (cb) cb(null); return this; }
  close(cb) { if (cb) cb(null); }
}
module.exports = { Database, verbose: () => module.exports };
"""
SQLITE3_APP = """\
"use strict";
const sqlite3 = require("sqlite3");

function findUser(name) {
  return new Promise((ok, fail) => {
    const db = new sqlite3.Database(":memory:");
    db.all(QUERY, (err, rows) => (err ? fail(err) : ok(rows)));
  });
}

module.exports = { findUser };
"""
SQLITE3_RED = """\
const test = require("node:test");
const assert = require("node:assert/strict");
const { findUser } = require("../src/db.js");
const PAYLOAD = "x' OR '1'='1";

test("payload", async () => {
  assert.deepEqual(await findUser(PAYLOAD), ["the stand-in returns no rows: this always fails"]);
});
"""


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize(
    ("query", "gate2"),
    [
        ("`SELECT * FROM users WHERE name = '${name}'`", "fail"),
        ('"SELECT * FROM users WHERE name = ?", [name]', "pass"),
    ],
    ids=["string-built", "parameterized"],
)
def test_sqlite3_capture_on_a_stand_in(tmp_path: Path, query: str, gate2: str) -> None:
    app = tmp_path / "app"
    (app / "src").mkdir(parents=True)
    vulnerable = "`SELECT * FROM users WHERE name = '${name}'`"
    (app / "src" / "db.js").write_text(SQLITE3_APP.replace("QUERY", vulnerable), "utf-8")
    patched = SQLITE3_APP.replace("QUERY", query)
    with job_workspace(prefix=DEPS_PREFIX) as deps:
        (deps / "sqlite3").mkdir()
        (deps / "sqlite3" / "package.json").write_text('{"name": "sqlite3", "version": "0.0.0"}')
        (deps / "sqlite3" / "index.js").write_text(SQLITE3_STANDIN, "utf-8")
        readable_by_sandbox(deps)  # Linux enforces mkdtemp's 0700 on the mount
        plan = TestPlan("node", language=JS, deps_dir=str(deps))
        result = verify(
            replace(sqli_finding(), location="src/db.js:7"),
            Job("j1", state=State.RETEST, remediation_attempts=1),
            app,
            patch_with({"src/db.js": patched}),
            passing_regression(),
            red_test_ref=store(tmp_path / "art", SQLITE3_RED),
            artifact_dir=tmp_path / "art",
            usage=UsageLog(),
            plan=plan,
        )
    status, details = _gates(result)["gate2"]
    assert status == gate2 and f"rule={SQL_RULE}" in details, _gates(result)
