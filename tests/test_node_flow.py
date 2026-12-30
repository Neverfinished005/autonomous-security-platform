"""Task 116 part 4 (D-126): request values followed through calls, returns, imports and exports."""

import json
import shutil
import uuid
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from autosp import cli
from autosp.agents.blue import BluePatch
from autosp.agents.model_client import FakeModelClient, ModelClient, ToolCall
from autosp.discovery import discover
from autosp.github.client import GitHubClient
from autosp.models import Finding, VerificationOutcome
from autosp.node import flow
from autosp.node.discover import coverage
from autosp.node.flow import Flow, analyse, compare
from autosp.node.images import build_node_image
from autosp.pipeline import PipelineDeps, run_scan
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.sandbox import run as sandbox_run
from autosp.testplan import TestPlan, TestSetupError, plan_for
from autosp.usage import UsageLog
from tests.fake_github import fake_github
from tests.osv_support import TEST_OSV
from tests.test_pipeline import config, tenant  # noqa: F401  (tenant is a fixture)

VO = VerificationOutcome
APP = Path(__file__).resolve().parents[1] / "testapps" / "node_flow_app"
PLAN = TestPlan("node", language="javascript", follow_calls=True)
DB = 'const { Pool } = require("pg");\nconst db = new Pool();\n'
Q = "SELECT * FROM t WHERE a = '"

# name -> (files, the classes reported). One line per idea; the comment says what is tested.
FOUND: dict[str, dict[str, str]] = {
    "builder": {"a.js": f"""{DB}const make = (v) => "{Q}" + v + "'";
exports.h = (req, res) => db.query(make(req.query.v));"""},
    "wrapper": {"a.js": f"""{DB}const go = (sql) => db.query(sql);
exports.h = (req, res) => go(`{Q}${{req.body.v}}'`);"""},
    "two-files": {
        "a.js": 'const { find } = require("./b");\nexports.h = (req, res) => find(req.params.id);',
        "b.js": f"""{DB}exports.find = (id) => db.query("{Q}" + id + "'");"""},
    "esm-and-re-export": {
        "a.js": 'import { find as f } from "./i.js";\nexport const h = (req, res) => f(req.query);',
        "i.js": 'export * from "./b.js";\nexport { default as d } from "./b.js";',
        "b.js": f"""import db from "pg";
export function find({{ id }}) {{ return db.query(`{Q}${{id}}'`); }}
export default 1;"""},
    "import-cycle": {
        "a.js": 'import { q } from "./b.js";\nexport const ID = 1;\n'
                'export const h = (req, res) => q(req.query.id);',
        "b.js": f"""import {{ ID }} from "./a.js";
import db from "pg";
export const q = (v) => db.query("{Q}" + v + ID);"""},
    "class-and-this": {
        "a.js": """const Repo = require("./b");
const repo = new Repo(require("pg"));
exports.h = async (req, res) => { const r = await repo.find(req.query.id); res.json(r); };""",
        "b.js": f"""class Base {{ constructor(db) {{ this.db = db; }} }}
module.exports = class Repo extends Base {{
  where(id) {{ return "{Q}" + id + "'"; }}
  async find(id) {{ return this.db.query(this.where(id)); }}
}};"""},
    "factory": {"a.js": """module.exports = (db) => async (req, res) => {
  const add = (v) => " AND b = '" + v + "'";
  await db.query("SELECT 1 FROM t WHERE 1=1" + add(req.query.b));
};"""},
    "pieces-in-a-list": {"a.js": f"""{DB}const parts = (q) => {{
  const out = [];
  if (q.a) out.push("a = '" + q.a + "'");
  return out;
}};
exports.h = (req, res) => db.query("SELECT * FROM t WHERE " + parts(req.query).join(" AND "));"""},
    "promise": {"a.js": f"""{DB}const read = async (req) => req.body.v;
exports.h = (req, res) => read(req).then((v) => db.query("{Q}" + v + "'"));"""},
    "object-query": {"a.js": f"""{DB}const make = (v) => ({{ text: "{Q}" + v + "'", values: [] }});
exports.h = (req, res) => db.query(make(req.query.v));"""},
    "koa": {"a.js": f"""{DB}const make = (v) => "{Q}" + v + "'";
exports.h = async (ctx) => {{ ctx.body = await db.query(make(ctx.request.body.v)); }};"""},
    "only-one-branch-is-cleaned": {"a.js": f"""{DB}const make = (v, n) => {{
  if (n) v = Number(v);
  return "{Q}" + v + "'";
}};
exports.h = (req, res) => db.query(make(req.query.v, req.query.n));"""},
    "not-really-escaped": {"a.js": """const escapeHtml = (s) => s;
exports.h = (req, res) => res.send("<p>" + escapeHtml(req.query.v) + "</p>");"""},
    "page": {
        "a.js": 'const page = require("./b");\n'
                "exports.h = (req, res) => res.send(page({ title: req.query.t }));",
        "b.js": "module.exports = ({ title }) => `<h1>${title}</h1>`;"},
    "map-over-a-list": {"a.js": """const row = (x) => `<li>${x}</li>`;
exports.h = (req, res) => res.send(`<ul>${req.body.items.map(row).join("")}</ul>`);"""},
    "raw-text": {"a.js": """const say = (res, text) => res.send(text);
exports.h = (req, res) => say(res, req.query.v);"""},
    "sql-escaper-is-not-html": {"a.js": f"""{DB}const make = (v) => "{Q}" + escape(v) + "'";
exports.h = (req, res) => db.query(make(req.query.v));"""},
    "shared-name": {"a.js": """const make = (v) => "SELECT * FROM t WHERE a = " + v;
exports.h = (store) => (req, res) => store.all(make(req.query.v));"""},
}  # fmt: skip
CLEAN: dict[str, dict[str, str]] = {
    "bound-value": {"a.js": f"""{DB}const find = (id) => db.query("SELECT 1 WHERE a = $1", [id]);
exports.h = (req, res) => find(req.query.id);"""},
    "number": {"a.js": f"""{DB}const make = (v) => "SELECT 1 WHERE a = " + Number(v);
exports.h = (req, res) => db.query(make(req.query.v));"""},
    "cleaned-by-assignment": {"a.js": f"""{DB}const make = (v) => {{ v = parseInt(v, 10);
  return "SELECT 1 WHERE a = " + v; }};
exports.h = (req, res) => db.query(make(req.query.v));"""},
    "fixed-choice": {"a.js": f"""{DB}const COLS = {{ name: "name", id: "id" }};
const make = (k) => "SELECT 1 ORDER BY " + (COLS[k] || "id");
exports.h = (req, res) => db.query(make(req.query.sort));"""},
    "own-escape": {
        "a.js": 'const { escapeHtml } = require("./b");\nexports.h = (req, res) => '
                "res.send(`<p>${escapeHtml(req.query.v)}</p>`);",
        "b.js": 'exports.escapeHtml = (s) => String(s).replace(/</g, "&lt;");'},
    "nobody-sends-it": {"a.js": f"""{DB}const make = (v) => "SELECT 1 WHERE a = " + v;
exports.h = (req, res) => db.query(make("fixed"));
exports.other = (v) => db.query(make(v));"""},
    "a-key-not-sql": {"a.js": """const key = (id) => `user:${id}`;
exports.h = (cache) => (req, res) => cache.get(key(req.params.id));"""},
    "sql-tag": {"a.js": """const sql = require("postgres")();
const find = (id) => sql`SELECT 1 WHERE a = ${id}`;
exports.h = (req, res) => find(req.query.id);"""},
    "json": {"a.js": """const say = (res, v) => res.json({ v });
exports.h = (req, res) => say(res, req.query.v);"""},
    "one-function-is-semgreps": {"a.js": f"""{DB}exports.h = (req, res) =>
  db.query("SELECT 1 WHERE a = " + req.query.v);"""},
}  # fmt: skip
# name -> (files, the reason counted): never a finding, never silent
UNCLEAR: dict[str, tuple[dict[str, str], str]] = {
    "library": ({"a.js": """const lib = require("lib");
exports.h = (req, res) => lib.run2(req.query.v);"""}, "library"),
    "unread": ({"a.js": """const { f } = require("./not-there");
exports.h = (req, res) => f(req.query.v);"""}, "unread-file"),
    "dynamic": ({"a.js": 'exports.h = (n) => require("./" + n);'}, "dynamic-import"),
    "recursion": ({"a.js": """const f = (v, n) => (n ? f(v + "x", n - 1) : v);
exports.h = (req, res) => f(req.query.v, 3);"""}, "recursion"),
    "later-handler": ({"a.js": "exports.h = (req, res, next) => { req.v = req.query.v; next(); };"},
                      "stored"),
    "template": ({"a.js": 'exports.h = (req, res) => res.render("x", { v: req.query.v });'},
                 "template"),
    "checked-first": ({"a.js": f"""{DB}const COLS = ["a", "b"];
const make = (c) => {{ if (!COLS.includes(c)) throw new Error("no");
  return "SELECT 1 ORDER BY " + c; }};
exports.h = (req, res) => db.query(make(req.query.sort));"""}, "checked"),
    "unknown": ({"a.js": "exports.h = (f) => (req, res) => f(req.query.v);"}, "unknown-call"),
}  # fmt: skip


@pytest.fixture(scope="module")
def cases(docker: None, tmp_path_factory: pytest.TempPathFactory) -> Flow:
    """Every case in one tree, one folder each: one container for all of them."""
    build_node_image("24")
    root = tmp_path_factory.mktemp("cases")
    trees = {**FOUND, **CLEAN, **{k: v[0] for k, v in UNCLEAR.items()}}
    assert len(trees) == len(FOUND) + len(CLEAN) + len(UNCLEAR)
    for name, files in trees.items():
        for rel, text in files.items():
            (root / name).mkdir(exist_ok=True)
            (root / name / rel).write_text(text + "\n")
    return run_on(root)


def run_on(tree: Path, **kw: Any) -> Flow:
    def copy(dst: Path) -> None:
        shutil.copytree(tree, dst, dirs_exist_ok=True)

    return analyse(copy, runner=sandbox_run, usage=UsageLog(), job_id="t", **kw)


def of(result: Flow, name: str) -> list[dict[str, Any]]:
    return [f for f in result.findings if f["source"]["file"].startswith(name + "/")]


@pytest.mark.parametrize("name", FOUND)
def test_a_value_that_crosses_functions_or_files_is_found(cases: Flow, name: str) -> None:
    assert cases.ok, cases.error
    found = of(cases, name)
    html = name in ("not-really-escaped", "page", "map-over-a-list", "raw-text")
    assert {f["cwe"] for f in found} == {"CWE-79" if html else "CWE-89"}, cases.gaps
    for f in found:  # the whole way: from the request, through a call or a return, to the sink
        assert f["path"][0]["what"].startswith("req.")
        assert len(f["path"]) >= 3 and f["path"][-1]["line"] == f["sink"]["line"]


@pytest.mark.parametrize("name", CLEAN)
def test_safe_code_is_not_reported(cases: Flow, name: str) -> None:
    assert of(cases, name) == []


@pytest.mark.parametrize("name", UNCLEAR)
def test_a_link_it_can_not_follow_is_counted_with_its_reason(cases: Flow, name: str) -> None:
    assert of(cases, name) == []
    reasons = {g["reason"] for g in cases.gaps if g["file"].startswith(name + "/")}
    assert reasons == {UNCLEAR[name][1]}
    assert flow.REASONS[UNCLEAR[name][1]] in cases.note()


@pytest.mark.usefixtures("docker")
def test_the_repos_code_never_runs_and_can_not_speak_for_the_analysis(tmp_path: Path) -> None:
    build_node_image("24")
    fake = json.dumps({"autosp": "flow/1", "files": 1, "findings": [], "gaps": []})
    (tmp_path / "a.js").write_text(
        f"process.stdout.write({fake!r}); process.exit(0);\n"
        'require("fs").writeFileSync("/tmp/ran", "x");\n'
        + FOUND["builder"]["a.js"].replace("exports.h", "Object.prototype.t = [];\nexports.h")
    )
    (tmp_path / "package.json").write_text('{"main": "a.js", "type": "module"}')
    result = run_on(tmp_path)
    assert result.ok and len(result.findings) == 1


@pytest.mark.usefixtures("docker")
def test_a_file_it_can_not_read_is_an_error_never_no_findings(tmp_path: Path) -> None:
    build_node_image("24")
    (tmp_path / "a.js").write_text(FOUND["builder"]["a.js"])
    (tmp_path / "bad.js").write_text("const = ;")
    result = run_on(tmp_path)
    assert not result.ok and "bad.js" in result.error and len(result.findings) == 1


@pytest.mark.usefixtures("docker")
def test_a_function_that_is_too_large_is_counted_and_the_rest_still_read(tmp_path: Path) -> None:
    build_node_image("24")
    # every call has a different argument, so nothing can be remembered: 3^14 calls
    lines = [f"const f{i} = (v) => f{i + 1}(v + {i}) + f{i + 1}([v]) + f{i + 1}({{ v }});"
             for i in range(14)]  # fmt: skip
    (tmp_path / "big.js").write_text(
        "\n".join([*reversed(lines), "function f14(v) { return v; }",
                   "exports.h = (req, res) => f0(req.query.v);"])
    )  # fmt: skip
    (tmp_path / "a.js").write_text(FOUND["builder"]["a.js"])
    result = run_on(tmp_path)
    assert len([f for f in result.findings if f["file"] == "a.js"]) == 1
    assert not result.ok or any(g["reason"] in ("limit", "recursion") for g in result.gaps)


# ---------- limits and bad output, no Docker ----------


def answer(**over: Any) -> str:
    base = {"autosp": "flow/1", "files": 1, "functions": 1, "stopped": "", "errors": [],
            "more_gaps": False, "findings": [], "gaps": []}  # fmt: skip
    return json.dumps(base | over)


FOUND_ONE = {"cwe": "CWE-89", "file": "a.js", "line": 3,
             "source": {"file": "a.js", "line": 4, "text": "req.query.v"},
             "sink": {"file": "a.js", "line": 4, "text": "db.query"},
             "path": [{"file": "a.js", "line": 4, "what": "req.query.v"}]}  # fmt: skip


@pytest.mark.parametrize(
    ("result", "error"),
    [
        ({"stdout": answer(stopped="time")}, "limit"),
        ({"stdout": answer(more_gaps=True)}, "more links"),
        ({"stdout": answer(errors=[{"file": "a.js", "error": "x"}])}, "could not read"),
        ({"stdout": answer(files=2)}, "not for the files"),
        ({"stdout": answer(findings=[FOUND_ONE | {"file": "/etc/passwd"}])}, "not given"),
        ({"stdout": "", "exit_code": 134, "stderr": "heap out of memory"}, "code 134"),
        ({"stdout": "", "exit_code": None, "timed_out": True}, "timed out"),
        ({"stdout": "{}"}, "not a result"),
        ({"stdout": "nothing"}, "not a result"),
    ],
)
def test_every_failure_is_an_error(tmp_path: Path, result: dict[str, Any], error: str) -> None:
    seen: list[SandboxSpec] = []

    def runner(spec: SandboxSpec) -> SandboxResult:
        seen.append(spec)
        base: dict[str, Any] = {"exit_code": 0, "stdout": "", "stderr": "", "timed_out": False}
        return SandboxResult(**(base | result), wall_seconds=1.0, container_name="x")

    (tmp_path / "a.js").write_text("exports.h = 1;")

    def copy(dst: Path) -> None:
        shutil.copytree(tmp_path, dst, dirs_exist_ok=True)

    got = analyse(copy, runner=runner, usage=UsageLog(), job_id="t", present=lambda _: True)
    assert not got.ok and error in got.error
    assert seen[0].memory == "1536m" and seen[0].timeout_s == 120
    line, _, _, _ = flow.scan(
        tmp_path, None, runner=runner, usage=UsageLog(), job_id="t", present=lambda _: True
    )
    assert line.status.startswith("error: ")


def test_an_image_that_is_not_built_is_an_error(tmp_path: Path) -> None:
    def never(spec: SandboxSpec) -> SandboxResult:
        raise AssertionError

    line, sarif, _, _ = flow.scan(
        tmp_path, None, runner=never, usage=UsageLog(), job_id="t", present=lambda _: False
    )
    assert "setup-test-images" in line.status and sarif is None


# ---------- settings ----------


def test_it_is_off_unless_the_operator_turns_it_on(tmp_path: Path) -> None:
    def settings(text: str) -> TestPlan:
        policy = tmp_path / "p.toml"
        policy.write_text("[default]\n" + text)
        return plan_for(tmp_path, None, None, path=policy)

    js = 'language = "javascript"\ntest_runner = "node"\n'
    assert not settings(js).follow_calls and settings(js + "follow_calls = true").follow_calls
    for bad in ('follow_calls = true\nlanguage = "python"', js + 'follow_calls = "yes"'):
        with pytest.raises(TestSetupError):
            settings(bad)
    assert "not from one function or file to another" in coverage("")
    on = coverage("", follow_calls=True)
    assert "followed through calls" in on and "not from one function" not in on
    assert on.endswith("No findings does not mean the code is secure.")


# ---------- Gate 3: original against fixed ----------


def path_of(line: int = 3, text: str = "req.query.v", built: str = "a.js") -> dict[str, Any]:
    return FOUND_ONE | {
        "line": line, "file": built, "source": FOUND_ONE["source"] | {"text": text},  # type: ignore[operator]
    }  # fmt: skip


def finding(location: str = "a.js:3", tool: str = flow.TOOL) -> Finding:
    return Finding("f", tool, "a", "t", "CWE-89", location, "high", 0.5)


def outcomes(before: Flow, after: Flow, **kw: Any) -> set[VerificationOutcome]:
    return {o for o, _ in compare(finding(**kw), before, after).problems}


def test_the_fix_is_checked_by_the_same_analysis() -> None:
    one, none = Flow(True, findings=[path_of()]), Flow(True)
    assert outcomes(one, none) == set()
    assert outcomes(one, Flow(True, findings=[path_of(9)])) == {VO.NOT_FIXED}  # only moved
    assert outcomes(one, Flow(True, findings=[path_of(built="b.js")])) == {VO.NOT_FIXED}  # new path
    two = Flow(True, findings=[path_of(), path_of(30)])
    assert outcomes(two, two) == {VO.NOT_FIXED}
    assert outcomes(two, one) == {VO.NEEDS_HUMAN_REVIEW}  # which one is left?
    other = Flow(True, findings=[path_of(), path_of(30, "req.body.w")])
    assert outcomes(other, Flow(True, findings=[path_of(31, "req.body.w")])) == set()
    lost = Flow(True, gaps=[{"reason": "library", "file": "a.js", "line": 1, "detail": "x"}])
    assert outcomes(one, lost) == {VO.NEEDS_HUMAN_REVIEW}
    assert outcomes(one, Flow(False, "timed out")) == {VO.NEEDS_HUMAN_REVIEW}
    assert outcomes(none, none) == {VO.NEEDS_HUMAN_REVIEW}  # its own finding, not seen
    assert outcomes(none, none, tool="semgrep") == set()
    assert outcomes(none, one, tool="semgrep") == {VO.NOT_FIXED}


# ---------- --scan, end to end ----------


@pytest.mark.usefixtures("docker")
def test_scan_shows_every_path_only_when_on() -> None:
    build_node_image("24")
    off = discover(APP, "a1", osv=TEST_OSV, language="javascript")
    pages = [("CWE-79", "src/routes.js:10"), ("CWE-79", "src/routes.js:6")]
    assert sorted((f.category, f.location) for f in off.code_findings) == pages
    assert "flow" not in off.record() and not any(" Path: " in f.title for f in off.code_findings)
    on = discover(APP, "a1", osv=TEST_OSV, language="javascript", follow_calls=True)
    at = {(f.category, f.location): f for f in on.code_findings}
    assert sorted(at) == [*pages, ("CWE-89", "src/queries.js:5")]
    sql = at["CWE-89", "src/queries.js:5"]
    assert sql.source_tool == flow.TOOL
    assert "src/routes.js:9 req.query" in sql.title and "src/db.js:8 db.prepare" in sql.title
    # a place Semgrep reports too stays one finding, with the same id and the path added
    page = at["CWE-79", "src/routes.js:6"]
    assert page.source_tool != flow.TOOL and "Path: src/routes.js:12 req.query.q" in page.title
    assert {f.finding_id for f in off.code_findings} < {f.finding_id for f in on.code_findings}
    line = next(x for x in on.lines() if x.startswith("autosp-flow"))
    assert "1 finding(s)" in line and "0 link(s) it could not follow" in line
    assert "path added to 1 of Semgrep's" in line
    assert on.record()["flow"]["paths"][0]["path"][0]["what"].startswith("req.")


def test_the_command_passes_the_repos_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake(repo: Path, scope: str, **kw: Any) -> None:
        seen.update(kw)
        raise RuntimeError("stop here")

    def settings(_: uuid.UUID, name: str | None) -> dict[str, Any]:
        return {"language": "javascript", "follow_calls": True}

    monkeypatch.setattr("autosp.discovery.discover", fake)
    monkeypatch.setattr(cli, "load_settings", settings)
    args = cli.build_parser().parse_args(
        ["scan", "--repo", str(APP), "--tenant", str(uuid.uuid4()), "--authorization", "test"]
    )
    with pytest.raises(RuntimeError, match="stop here"):
        cli._scan(args, "")
    assert seen["follow_calls"] is True and seen["language"] == "javascript"


QUERIES, DB_FILE = "src/queries.js", "src/db.js"
BUILT = 'return "SELECT id, name FROM users WHERE name = \'" + name + "\'";'
CALL = "rows(byName(filter.name))"
FIXES: dict[str, tuple[list[tuple[str, str, str]], VerificationOutcome]] = {
    "parameters": ([
        (QUERIES, BUILT, 'return ["SELECT id, name FROM users WHERE name = ?", name];'),
        (QUERIES, CALL, "rows(...byName(filter.name))")], VO.VERIFIED_FIXED),
    # beats the one attack RED wrote; the value still becomes SQL text, one function further on
    "quotes-doubled-elsewhere": ([
        (QUERIES, "function byName", 'const quoted = (v) => "\'" + v.replace("\'", "\'\'") + "\'";'
         "\n\nfunction byName"),
        (QUERIES, BUILT, 'return "SELECT id, name FROM users WHERE name = " + quoted(name);')],
        VO.NOT_FIXED),
    # the text is built in the database file instead
    "moved-to-another-file": ([
        (QUERIES, BUILT, 'return ["SELECT id, name FROM users WHERE name = ", name];'),
        (QUERIES, CALL, "rows(...byName(filter.name))"),
        (DB_FILE, "exports.rows = (sql, ...values) => db.prepare(sql).all(...values);",
         "exports.rows = (sql, value) => typeof value === \"number\" ? db.prepare(sql).all(value)\n"
         "  : db.prepare(sql + \"'\" + value.replaceAll(\"'\", \"''\") + \"'\").all();")],
        VO.NOT_FIXED),
}  # fmt: skip
REPRO = """\
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { findUsers } = require("../src/queries");
const PAYLOAD = "x' OR '1'='1";

test("the name is data", () => assert.deepEqual(findUsers({ name: PAYLOAD }), []));
"""


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("fix", sorted(FIXES))
def test_scan_to_a_verdict(
    postgres_dsn: str,
    tenant: uuid.UUID,  # noqa: F811
    tmp_path: Path,
    fix: str,
) -> None:
    edits, outcome = FIXES[fix]
    fixed: dict[str, str] = {}
    for path, old, new in edits:
        text = fixed.get(path) or (APP / path).read_text("utf-8")
        assert text.count(old) == 1, old
        fixed[path] = text.replace(old, new)

    def make(stage: str) -> ModelClient:
        if stage == "red":
            return FakeModelClient([
                ToolCall("write_test", {"filename": "repro.test.cjs", "content": REPRO}),
                ToolCall("run_tests", {}),
                ToolCall("finish", {"hypothesis": "SQL from the name", "confidence": 0.9}),
            ])  # fmt: skip
        calls = []
        for path, text in fixed.items():
            calls += [ToolCall("read_file", {"path": path}),
                      ToolCall("write_file", {"path": path, "content": text})]  # fmt: skip
        return FakeModelClient([
            *calls, ToolCall("run_tests", {}),
            ToolCall("finish", {"root_cause": "SQL from strings", "residual_concerns": "-"}),
        ])  # fmt: skip

    build_node_image("24")
    found = discover(APP, "a1", osv=TEST_OSV, language="javascript", follow_calls=True)
    with fake_github() as gh:
        cfg = config(tenant, tmp_path, repo=APP, project_id="node-flow-app",
                     authorized_paths=("src/*",), test_plan=replace(PLAN),
                     enabled_cwes=("CWE-89",))  # fmt: skip
        deps = PipelineDeps(dsn=postgres_dsn, model_factory=make,
                            github=GitHubClient(gh.base_url, gh.installation_token))  # fmt: skip
        results = run_scan(cfg, deps, found)
        prs = [r for r in gh.requests if r.method == "POST" and r.path.endswith("/pulls")]
    (one,) = [r for x in results for r in x.runs if r.finding.category == "CWE-89"]
    assert one.verification is not None, one.notes
    gates = json.dumps([(g.gate, g.status, g.details) for g in one.verification.gates], indent=1)
    assert one.verification.outcome is outcome, gates
    assert "followed values" in gates
    if outcome is VO.NOT_FIXED:
        assert "followed values: a new path" in gates or "followed values: still there" in gates
    assert len(prs) == (1 if outcome is VO.VERIFIED_FIXED else 0)


def test_a_patch_is_applied_before_the_second_analysis(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []

    def fake(copy: Any, **kw: Any) -> Flow:
        from tempfile import TemporaryDirectory

        assert kw["inside"] is True
        with TemporaryDirectory() as d:
            copy(Path(d))
            seen.append((Path(d) / QUERIES).read_text())
        return Flow(True, findings=[path_of()] if len(seen) == 1 else [])

    monkeypatch.setattr(flow, "analyse", fake)
    patch = BluePatch("", "", [QUERIES], [], {QUERIES: "fixed"}, [], "", "", "")
    got = flow.recheck(finding(), APP, patch, runner=sandbox_run, usage=UsageLog(), job_id="j")
    assert got.problems == [] and seen[0] != "fixed" and seen[1] == "fixed"
