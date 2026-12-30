"""Task 115 (D-122): a sort column checked against a fixed list goes to a human, and only that.

SHAPES are the founder's bad shapes: each must be unrecognised, and NOT_FIXED through the real gates
on better-sqlite3. MORE are variants of them, checked on the text alone. No model is called.
"""

from __future__ import annotations

import copy
import json
import shutil
import uuid
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest

from autosp.agents.model_client import FakeModelClient, ModelClient, ToolCall
from autosp.deps import prepared
from autosp.github.client import GitHubClient
from autosp.models import VerificationOutcome
from autosp.pipeline import PipelineDeps, run_pipeline
from autosp.state_machine import Job, State
from autosp.testing import RegressionOutcome, RegressionReport
from autosp.testplan import TestPlan
from autosp.usage import UsageLog
from autosp.verifier import js_allowlist, verify
from autosp.verifier.js_allowlist import for_a_human, statements
from autosp.verifier.trigate import GateResult, VerificationResult, _gates_hold
from tests.fake_github import fake_github
from tests.test_node_pipeline import FIXTURE
from tests.test_node_sqli import APP
from tests.test_pipeline import config, tenant  # noqa: F401  (tenant is a fixture)
from tests.test_red import sqli_finding
from tests.test_testing import patch_with
from tests.test_verifier import passing_regression, store

VO = VerificationOutcome
MODULE = "src/db/sort.js"
LIST = 'const COLUMNS = ["id", "name"];\n'
CHECK = '  if (!COLUMNS.includes(sortBy)) {\n    throw new Error("cannot sort by this");\n  }\n'
QUERY = '  return db.prepare(`SELECT id, name FROM users ORDER BY "${sortBy}"`).all();\n'
SIG = 'function listUsers(db, sortBy = "id", dir = "ASC") {\n'


def module(body: str, top: str = LIST, sig: str = SIG) -> str:
    return (
        '"use strict";\nconst { connect, initDb } = require("./sqlite.js");\n'
        f"{top}\n{sig}{body}}}\n\nmodule.exports = {{ connect, initDb, listUsers }};\n"
    )


VULNERABLE = module(QUERY, top="")
GOOD = module(CHECK + QUERY)
LINE = VULNERABLE.splitlines().index(QUERY.rstrip("\n")) + 1
DIR_QUERY = '  return db.prepare(`SELECT id FROM users ORDER BY "${sortBy}" ${dir}`).all();\n'
DIRS = 'const DIRS = ["asc", "desc", "ASC", "DESC"];\n'
DIR_CHECK = '  if (!DIRS.includes(dir)) throw new Error("bad direction");\n'


def check(condition: str) -> str:
    return f'  if ({condition}) {{\n    throw new Error("cannot sort by this");\n  }}\n'


# ---------- recognised ----------

RECOGNISED = {
    "plain": GOOD,
    "one line, no braces": module(
        "  if (!COLUMNS.includes(sortBy)) throw new Error(`no ${sortBy}`);\n" + QUERY
    ),
    "no semicolons": module((CHECK + QUERY).replace(";", ""), top=LIST.replace(";", "")),
    "frozen": module(CHECK + QUERY, top='const COLUMNS = Object.freeze(["id", "name"]);\n'),
    "names in the message": module(
        CHECK.replace('"cannot sort by this"', '`${sortBy}: use ${COLUMNS.join(", ")}`') + QUERY
    ),
    "list in the function": module(f"  {LIST}{CHECK}{QUERY}", top=""),
    "query in a try": module(f"{CHECK}  try {{\n{QUERY}  }} catch (e) {{\n    throw e;\n  }}\n"),
    "direction": module(CHECK + DIR_CHECK + DIR_QUERY, top=LIST + DIRS),
    "from the request": module(
        '  const { sort: column = "id" } = db.query;\n'
        + (CHECK + QUERY).replace("(sortBy)", "(column)").replace("{sortBy}", "{column}"),
        sig="function listUsers(db) {\n",
    ),
    "a method": module(
        "",
        sig="",
        top=LIST
        + "class Users {\n"
        + SIG.replace("function ", "async ")
        + CHECK
        + "  const [rows] = await this.db\n    .query(\n"
        "      `SELECT * FROM \"users\" WHERE a = $1 ORDER BY users.\"${sortBy}\" LIMIT 5`,\n"
        "      { bind: [1] },\n    );\n  return rows;\n}\n",
    ),
}  # fmt: skip


@pytest.mark.parametrize("source", RECOGNISED.values(), ids=RECOGNISED.keys())
def test_the_strict_shape_is_recognised(source: str) -> None:
    (found,) = statements(source)
    lines = source.splitlines()
    assert "ORDER BY" in "".join(lines[found.first - 1 : found.last])
    column = found.values[0]
    assert column.names == ("id", "name") and not column.direction
    assert "includes(" in lines[column.check_line - 1] and "[" in lines[column.list_line - 1]


def test_a_direction_needs_the_same_check_and_is_named() -> None:
    (found,) = statements(RECOGNISED["direction"])
    assert [v.direction for v in found.values] == [False, True]
    assert statements(module(CHECK + DIR_QUERY)) == []


# ---------- the founder's bad shapes ----------

SHAPES: dict[str, str] = {
    "result ignored": module("  COLUMNS.includes(sortBy);\n" + QUERY),
    "only logs": module(CHECK.replace("throw new Error", "console.log") + QUERY),
    "logs, does not throw": module(
        "  if (!COLUMNS.includes(sortBy)) {\n    console.log(sortBy);\n  }\n" + QUERY
    ),
    "check after the query": module(QUERY.replace("return", "const rows =") + CHECK
                                    + "  return rows;\n"),
    "another variable": module(CHECK.replace("(sortBy)", "(dir)") + QUERY),
    "changed after the check": module(CHECK + "  sortBy = String(dir && sortBy);\n" + QUERY),
    "changed after, by destructuring": module(
        CHECK + "  [sortBy] = [sortBy + ''];\n" + QUERY),
    "includes on a string": module(CHECK + QUERY, top='const COLUMNS = "id, name";\n'),
    "startsWith": module(check('!["id", "name"].some((c) => sortBy.startsWith(c))') + QUERY),
    "loose regex": module(check("!/id|name/.test(sortBy)") + QUERY),
    "list from input": module(
        "  const COLUMNS = String(dir).split(',').concat(sortBy);\n" + CHECK + QUERY, top=""),
    "list changed at run time": module(
        "  if (dir) COLUMNS.push(sortBy);\n" + CHECK + QUERY),
    "list is exported": module(CHECK + QUERY, top=LIST + "exports.COLUMNS = COLUMNS;\n"),
    "another raw value": module(
        CHECK + '  return db.prepare(`SELECT id, name FROM users ORDER BY "${sortBy}" ${dir}`)'
        ".all();\n"),
    "object lookup": module(check("!COLUMNS[sortBy]") + QUERY,
                            top="const COLUMNS = { id: 1, name: 1 };\n"),
    "in operator": module(check("!(sortBy in COLUMNS)") + QUERY,
                          top="const COLUMNS = { id: 1, name: 1 };\n"),
    "an array gets through": module(
        check("![].concat(sortBy).some((c) => COLUMNS.includes(c))") + QUERY),
    "loose equality lets an array through": module(
        check("!COLUMNS.some((c) => c == sortBy)") + QUERY),
}  # fmt: skip

MORE: dict[str, str] = {
    "nothing": VULNERABLE,
    "not negated": module(CHECK.replace("!", "") + QUERY),
    "and": module(CHECK.replace("(sortBy))", "(sortBy) && dir)") + QUERY),
    "returns": module(CHECK.replace('throw new Error("cannot sort by this")', "return []") + QUERY),
    "throw is not first": module(CHECK.replace("throw", "if (dir) throw") + QUERY),
    "check in another block": module(f"  if (dir) {{\n{CHECK}  }}\n" + QUERY),
    "unbraced if around the check": module(f"  if (dir)\n{CHECK}" + QUERY),
    "else before the check": module("  if (dir) db.x = 1;\n  else\n" + CHECK + QUERY),
    "swallowed": module(f"  try {{\n{CHECK}  }} catch (e) {{}}\n" + QUERY),
    "check in a switch case": module(
        f"  switch (dir) {{\n    case 'a':\n{CHECK}      break;\n    default:\n{QUERY}  }}\n"
    ),
    "check in a callback": module(f"  [1].forEach(() => {{\n{CHECK}  }});\n" + QUERY),
    "query in an earlier function": module(
        f"  const go = () => {{\n{QUERY}  }};\n{CHECK}  go();\n"
    ),
    "query in a hoisted function": module(
        f"  if (dir) return go();\n{CHECK}  function go() {{\n{QUERY}  }}\n"
    ),
    "reassigned in a callback": module(
        CHECK + "  dir.forEach((d) => { sortBy = d; });\n" + QUERY
    ),
    "changed by arguments": module(CHECK + "  arguments[1] = dir;\n" + QUERY),
    "changed in the condition's body": module(
        CHECK.replace("new Error(", "(sortBy = dir) || new Error(") + QUERY
    ),
    "shadowed": module(CHECK + f"  if (dir) {{\n    const sortBy = dir;\n{QUERY}  }}\n"),
    "var": module("  var column = sortBy;\n" + CHECK.replace("(sortBy)", "(column)")
                  + QUERY.replace("{sortBy}", "{column}")),
    "an outer variable": module(CHECK + QUERY, sig="function listUsers(db) {\n"),
    "outer variable as a default": module(CHECK + QUERY,
                                          sig="function listUsers(db, a = [sortBy]) {\n"),
    "outer variable in a default object": module(
        CHECK + QUERY, sig="function listUsers(db, a = {sortBy}) {\n"),
    "a rest parameter": module(CHECK + QUERY, sig="function listUsers(db, ...sortBy) {\n"),
    "a changed value in the SQL": module(CHECK + QUERY.replace("{sortBy}", "{sortBy + dir}")),
    "text added": module(CHECK + QUERY.replace('"`)', '"` + dir)')),
    "text changed": module(CHECK + QUERY.replace('"`)', '"`.replace("a", dir))')),
    "tagged template": module(CHECK + QUERY.replace("(`", "(dir`")),
    "raw value in WHERE": module(CHECK + QUERY.replace(" ORDER", " WHERE a = ${dir} ORDER")),
    "table name": module(CHECK + "  return db.prepare(`SELECT * FROM ${sortBy}`).all();\n"),
    "column list": module(CHECK + "  return db.prepare(`SELECT ${sortBy} FROM a ORDER BY 1`);\n"),
    "limit": module(CHECK + QUERY.replace('"${sortBy}"', "1 LIMIT ${sortBy}")),
    "a second query on the line": module(
        CHECK + QUERY.replace("  return", "  db.exec('x' + dir); return")),
    "built text in the chained call": module(CHECK + QUERY.replace(".all()", ".all('x' + dir)")),
    "fromIndex": module(CHECK.replace("(sortBy)", "(sortBy, 1)") + QUERY),
    "list has a spread": module(CHECK + QUERY, top='const COLUMNS = ["id", ...process.argv];\n'),
    "list has a call": module(CHECK + QUERY, top='const COLUMNS = ["id", read()];\n'),
    "list has odd names": module(CHECK + QUERY, top='const COLUMNS = ["id", "name; DROP"];\n'),
    "list has an escape": module(CHECK + QUERY, top='const COLUMNS = ["id", "\\x22"];\n'),
    "empty list": module(CHECK + QUERY, top="const COLUMNS = [];\n"),
    "list is let": module(CHECK + QUERY, top=LIST.replace("const", "let")),
    "list grows": module(CHECK + QUERY, top='const COLUMNS = ["id"].concat(process.argv);\n'),
    "list grows on the next line": module(
        CHECK + QUERY, top='const COLUMNS = ["id"]\n  .concat(process.argv);\n'),
    "list changed by index": module("  COLUMNS[0] = dir;\n" + CHECK + QUERY),
    "list's length changed": module("  COLUMNS.length = 0;\n" + CHECK + QUERY),
    "list's includes replaced": module("  COLUMNS.includes = () => true;\n" + CHECK + QUERY),
    "list handed out": module("  fill(COLUMNS);\n" + CHECK + QUERY),
    "list is an ES export": module(CHECK + QUERY, top="export " + LIST),
    "list from another file": module(CHECK + QUERY, top='const COLUMNS = require("./c");\n'),
    "list in another function": module(CHECK + QUERY, top=f"function x() {{\n  {LIST}}}\n"),
    "Array.prototype": module(CHECK + QUERY, top=LIST + "Array.prototype.includes = yes;\n"),
    "Object replaced": module(
        CHECK + QUERY, top='const Object = fake;\nconst COLUMNS = Object.freeze(["id"]);\n'),
    "eval": module(CHECK + "  eval(dir);\n" + QUERY),
    "commented out": module(f"  /*\n{CHECK}  */\n" + QUERY),
    "in a string": module("  const s = `" + CHECK + "`;\n" + QUERY),
    "hidden by a regex": module("  if (dir) /`/.test(dir); /*`*/\n" + CHECK + QUERY),
    "hidden after a variable called of": module(CHECK + "  of / (sortBy = dir) / 1;\n" + QUERY),
    "hidden after an html comment": module(CHECK + "  /* */ --> `\n  sortBy = dir; //`\n" + QUERY),
    "html comment": module("<!-- x\n" + CHECK + QUERY),
    "a ternary direction": module(
        "  const way = dir === 'desc' ? 'DESC' : 'ASC';\n" + CHECK
        + DIR_QUERY.replace("{dir}", "{way}")),
    "a column list used as a direction": module(
        CHECK + DIR_CHECK + DIR_QUERY, top=LIST + 'const DIRS = ["asc", "name"];\n'),
    "not JavaScript": "if (((",
}  # fmt: skip


@pytest.mark.parametrize("source", [*SHAPES.values(), *MORE.values()], ids=[*SHAPES, *MORE])
def test_anything_else_is_not_recognised(source: str) -> None:
    assert statements(source) == []


# ---------- what a human is told ----------

BUILT = (VO.NOT_FIXED, f"{MODULE}:%d: SQL still built from strings")
STILL = f"autosp.cwe89.js-sql-built-from-strings at {MODULE}:%d"
FINDING = replace(sqli_finding(), location=f"{MODULE}:{LINE}")
AT = statements(GOOD)[0].first


def told(**change: object) -> list[str]:
    given: dict[str, object] = {
        "finding": FINDING, "patch": patch_with({MODULE: GOOD}),
        "problems": [(BUILT[0], BUILT[1] % AT)], "still": [STILL % AT], "new": [],
    }  # fmt: skip
    return for_a_human(**{**given, **change})  # type: ignore[arg-type]


def test_the_reason_names_the_line_the_list_and_what_to_check() -> None:
    text = "\n".join(told())
    assert f"{MODULE}:{AT}" in text and "a human must decide" in text
    assert "'sortBy'" in text and "allowed: id, name" in text
    assert [f"check {n}:" in text for n in (1, 2, 3, 4)] == [True] * 4


@pytest.mark.parametrize(
    "change",
    [
        {"problems": [], "still": []},  # nothing was rejected
        {"problems": [(VO.NOT_FIXED, f"{MODULE}:2: SQL still built from strings")]},
        {"problems": [(VO.NOT_FIXED, f"src/b.js:{AT}: SQL still built from strings")]},
        {"problems": [(VO.REGRESSION, f"{MODULE}: listUsers() returns unconditionally")]},
        {"still": [STILL % 2]},
        {"still": [STILL % AT, STILL % 2]},
        {"new": ["rule at x"]},
        {"finding": replace(FINDING, category="CWE-79")},
        {"patch": patch_with({MODULE: GOOD, "b.js": "Array.prototype.includes = () => true;\n"})},
    ],
)
def test_any_other_rejection_stays(change: dict[str, object]) -> None:
    assert told() and told(**change) == []


@pytest.mark.parametrize(
    ("gate1", "gate2", "detail", "holds"),
    [
        ("pass", "pass", "", True),
        ("pass", "n/a", "variants=28 ran=28 failures=0 errors=0", True),
        ("pass", "n/a", "variants=28 ran=27 failures=0 errors=0", False),
        ("pass", "n/a", "variants=28 ran=28 failures=1 errors=0", False),
        ("pass", "n/a", "no corpus or no substitutable payload literal", False),
        ("pass", "fail", "variants=28 ran=28 failures=0 errors=0", False),
        ("pass", "inconclusive", "variants=28 ran=28 failures=0 errors=0", False),
        ("fail", "pass", "", False),
    ],
)
def test_gates_1_and_2_must_hold(gate1: str, gate2: str, detail: str, holds: bool) -> None:
    gates = [GateResult("gate1", gate1, VO.VERIFIED_FIXED),
             GateResult("gate2", gate2, VO.NEEDS_HUMAN_REVIEW, [detail])]  # fmt: skip
    assert _gates_hold(gates) is holds


# ---------- Docker: the real gates on better-sqlite3 ----------

RED = """\
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { connect, initDb, listUsers } = require("../src/db/sort.js");
const PAYLOAD = "id\\" DESC --";

test("the sort field can't change the query", () => {
  const db = connect();
  initDb(db);
  let rows;
  try {
    rows = listUsers(db, PAYLOAD);
  } catch (error) {
    if (error.name === "SqliteError") throw error;
    return; // refused
  }
  assert.deepEqual(rows.map((r) => Number(r.id)), [1, 2], "the input changed the sort order");
});
"""


@pytest.fixture(scope="module")
def app(tmp_path_factory: pytest.TempPathFactory) -> Path:
    repo = tmp_path_factory.mktemp("sort") / "app"
    shutil.copytree(APP, repo, ignore=shutil.ignore_patterns("node_modules"))
    (repo / MODULE).write_text(VULNERABLE, "utf-8")
    return repo


@pytest.fixture(scope="module")
def plan(docker: None) -> Iterator[TestPlan]:
    base = TestPlan("node", language="javascript", dependencies=("auto",))
    with prepared(APP, base) as (ready, _):
        yield ready


def judge(
    app: Path, plan: TestPlan, tmp: Path, source: str, regression: RegressionReport | None = None
) -> VerificationResult:
    return verify(
        FINDING,
        Job("j1", state=State.RETEST, remediation_attempts=1),
        app,
        patch_with({MODULE: source}),
        regression or passing_regression(),
        red_test_ref=store(tmp / "art", RED),
        artifact_dir=tmp / "art",
        usage=UsageLog(),
        plan=plan,
    )


@pytest.mark.parametrize("name", ["plain", "direction"])
def test_a_correct_allowlist_goes_to_a_human(
    app: Path, plan: TestPlan, tmp_path: Path, name: str
) -> None:
    result = judge(app, plan, tmp_path, RECOGNISED[name])
    g1, g2, g3 = result.gates
    assert result.outcome is VO.NEEDS_HUMAN_REVIEW, result.gates
    assert (g1.status, g2.status, g3.status) == ("pass", "n/a", "inconclusive"), result.gates
    text = "\n".join(g3.details)
    assert "a human must decide" in text and "allowed: id, name" in text and "check 1:" in text
    assert js_allowlist.NOT_REACHED in g3.details
    # what the scanner saw is still on record
    assert result.rescan is not None and result.rescan["status"] == "fail"


def test_a_correct_allowlist_with_failing_tests_is_a_regression(
    app: Path, plan: TestPlan, tmp_path: Path
) -> None:
    failed = replace(passing_regression(), outcome=RegressionOutcome.FAIL)
    result = judge(app, plan, tmp_path, GOOD, failed)
    assert result.outcome is VO.NOT_FIXED
    assert "allowlist:" not in str(result.gates)


@pytest.mark.parametrize("name", SHAPES)
def test_a_bad_shape_is_not_fixed(app: Path, plan: TestPlan, tmp_path: Path, name: str) -> None:
    result = judge(app, plan, tmp_path, SHAPES[name])
    assert result.outcome is VO.NOT_FIXED, result.gates
    assert result.gates[2].outcome is VO.NOT_FIXED and "allowlist:" not in str(result.gates)


@pytest.mark.usefixtures("docker")
def test_no_pull_request_and_the_report_says_why(
    app: Path,
    postgres_dsn: str,
    tenant: uuid.UUID,  # noqa: F811
    tmp_path: Path,
) -> None:
    sarif = json.loads(FIXTURE.read_text("utf-8"))
    one = copy.deepcopy(sarif["runs"][0]["results"][0])
    at = one["locations"][0]["physicalLocation"]
    at["artifactLocation"]["uri"] = MODULE
    text = VULNERABLE.splitlines()[LINE - 1]
    at["region"] = {"startLine": LINE, "endLine": LINE, "startColumn": 3,
                    "endColumn": len(text) + 1, "snippet": {"text": text}}  # fmt: skip
    sarif["runs"][0]["results"] = [one]

    def make(stage: str) -> ModelClient:
        steps = [ToolCall("read_file", {"path": MODULE})]
        if stage == "red":
            steps.append(ToolCall("write_test", {"filename": "repro.test.cjs", "content": RED}))
            end = {"hypothesis": "the sort field is put into the SQL", "confidence": 0.9}
        else:
            steps.append(ToolCall("write_file", {"path": MODULE, "content": GOOD}))
            end = {"root_cause": "unchecked column", "residual_concerns": "none"}
        return FakeModelClient([*steps, ToolCall("run_tests", {}), ToolCall("finish", end)])

    with fake_github() as gh:
        cfg = config(tenant, tmp_path, repo=app, project_id="sort", authorized_paths=("src/*",),
                     test_plan=TestPlan("node", language="javascript",
                                        dependencies=("auto",)))  # fmt: skip
        deps = PipelineDeps(dsn=postgres_dsn, model_factory=make,
                            github=GitHubClient(gh.base_url, gh.installation_token))  # fmt: skip
        result = run_pipeline(json.dumps(sarif).encode(), cfg, deps)
        prs = [r for r in gh.requests if r.method == "POST" and r.path.endswith("/pulls")]
    (run,) = result.runs
    assert run.verification is not None, run.notes
    assert run.verification.outcome is VO.NEEDS_HUMAN_REVIEW, run.verification.gates
    assert run.job.state is State.ESCALATED and prs == []
    assert run.job.remediation_attempts == 1  # not sent back for another try
    reports = "\n".join(p.read_text("utf-8") for p in tmp_path.rglob("*.md"))
    assert "a human must decide" in reports and "allowed: id, name" in reports
    assert "check 1: every allowed name is a real column" in reports
    assert "- Pull request: not opened" in reports
