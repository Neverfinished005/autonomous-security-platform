"""Task 114 (D-121): one JavaScript bug, one pull request; every finding still proven on its own.

testapps/node_group_app/src/pages.js, found by autosp's own --scan. Scripted models, no paid call.
"""

import dataclasses
import json
import re
import uuid
from pathlib import Path
from typing import Any

import pytest

from autosp.agents.blue import BluePatch
from autosp.agents.model_client import FakeModelClient, ModelClient, ToolCall
from autosp.db import tenant_session, verify_chain
from autosp.github.client import GitHubClient
from autosp.grouping import plan
from autosp.models import VerificationOutcome
from autosp.node.discover import run_semgrep
from autosp.node.functions import innermost, locate
from autosp.node.own_line import doubt, put_back, statement_end
from autosp.pipeline import PipelineDeps, PipelineResult, run_pipeline
from autosp.sandbox import SandboxResult
from autosp.sandbox import run as sandbox_run
from autosp.state_machine import State
from autosp.tenant_policy import TenantPolicy
from autosp.testplan import TestPlan
from autosp.usage import UsageLog
from autosp.verifier.rescan import load_scanner
from autosp.verifier.trigate import GateResult, VerificationResult
from tests.fake_github import fake_github
from tests.test_grouping import finding, kinds
from tests.test_pipeline import config, tenant  # noqa: F401  (tenant is a fixture)

VO = VerificationOutcome
APP = Path(__file__).resolve().parents[1] / "testapps" / "node_group_app"
LIST, CONTACT = "src/list.js", "src/contact.js"
BADGE, LOOKUP = "src/badge.js", "src/lookup.js"
XSS = "CWE-79"
ESCAPE = """\
const escapeHtml = (v) =>
  String(v).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
"""


def text_of(rel: str) -> str:
    return (APP / rel).read_text("utf-8")


def line_of(rel: str, text: str) -> int:
    (n,) = [n for n, x in enumerate(text_of(rel).splitlines(), 1) if text in x]
    return n


NAMES, TITLE = line_of(LIST, "<li>"), line_of(LIST, "<h1>")
NO_EMAIL, HEADING = line_of(CONTACT, "<p>"), line_of(CONTACT, "<h1>")
INNER, OUTER = line_of(BADGE, "<b>"), line_of(BADGE, "<span>")
INVALID, NEAR = line_of(LOOKUP, "is not a valid"), line_of(LOOKUP, "Searching")


# ---------- which function a line is in ----------

FORMS = """\
const top = (q) => `<p>${q}</p>`;
send(top);
const arrow = (a) => {
  one(a);
};
class Page extends Base {
  constructor(a) {
    super(a);
  }
  async render(a) {
    two(a);
    const inner = (b) => {
      three(b);
    };
    four(inner);
  }
  static make(a) {
    five(a);
  }
  #hidden(a) {
    six(a);
  }
  field = (a) => {
    seven(a);
  };
}
function outer(a) {
  function nested(b) {
    eight(b);
  }
  nine(a.map((x) => `<li>${x}</li>`));
  ten(a.then((x) => `<li>${x}</li>`));
  a.forEach((x) => {
    eleven(x);
  });
  twelve(nested);
}
app.get("/a", async (req, res) => {
  thirteen(req);
});
app.get("/b", function (req, res) {
  fourteen(req);
});
const api = {
  find(a) {
    fifteen(a);
  },
  *walk(a) {
    sixteen(a);
  },
};
exports.wrapped = async (
  a,
  b,
) => {
  seventeen(a);
};
"""
WHERE = {
    "send(": None,
    "const top": None,
    "one(": "arrow",
    "super(": "constructor",
    "two(": "render",
    "three(": "inner",
    "four(": "render",
    "five(": "make",
    "six(": "#hidden",
    "seven(": "field",
    "eight(": "nested",
    "nine(": "outer",  # an array callback on one line is part of its function
    "ten(": None,  # any other function on the line: unclear
    "forEach(": None,  # a longer function starts here
    "eleven(": "forEach",
    "twelve(": "outer",
    "thirteen(": "get",
    "fourteen(": "get",
    "fifteen(": "find",
    "sixteen(": "walk",
    "seventeen(": None,  # its `=>` line can't be told from an unreported function
}


@pytest.mark.usefixtures("docker")
def test_the_innermost_function_of_every_form(tmp_path: Path) -> None:
    (tmp_path / "forms.js").write_text(FORMS)
    (tmp_path / "broken.js").write_text("function a() {\n  x(;\n  y(;\n}\n")
    lines = FORMS.splitlines()
    at = {
        t: next(n for n, x in enumerate(lines, 1) if re.search(rf"(?<!\w){re.escape(t)}", x))
        for t in WHERE
    }
    findings = [finding(t, f"forms.js:{n}", XSS) for t, n in at.items()]
    findings += [finding(f"broken{n}", f"broken.js:{n}", XSS) for n in (2, 3)]
    where, unclear = locate(findings, tmp_path, runner=sandbox_run, usage=UsageLog(), job_id="t")
    got = {t: where.get(t) for t in WHERE}
    starts = {t: None if g is None else lines[int(g.rsplit("@")[-1]) - 1] for t, g in got.items()}
    for text, name in WHERE.items():
        line = starts[text]
        assert (line is None) == (name is None), (text, got[text], unclear.get(text))
        assert name is None or (line is not None and name in line), (text, line)
    # one file that can't be parsed doesn't stop the other, and its findings run alone
    assert "could not be read" in unclear["broken2"] and "could not be read" in unclear["broken3"]
    items = plan(findings, tmp_path, where)
    assert sorted(f.finding_id for i in items for f in i.findings) == sorted(
        f.finding_id for f in findings
    )
    groups = {frozenset(f.finding_id for f in i.findings) for i in items if i.key}
    assert groups == {frozenset({"two(", "four("}), frozenset({"nine(", "twelve("})}


def test_a_function_the_scanner_missed_makes_the_line_unclear() -> None:
    source = "function a() {\n  const b = (c) => {\n    d(c);\n  };\n}\n"
    assert innermost(source, [(1, 5), (2, 4)], 3) == ((2, 4), "")
    found, why = innermost(source, [(1, 5)], 3)
    assert found is None and "did not report" in why
    assert innermost(source, [(1, 5)], 9)[0] is None


def test_nothing_is_scanned_when_nothing_could_group() -> None:
    def never(_: Any) -> SandboxResult:
        raise AssertionError("no scan needed")

    found = [finding("a", f"{LIST}:{NAMES}", XSS), finding("b", f"{LIST}:{TITLE}", "CWE-89")]
    found += [finding("c", "src/x.py:1", XSS), finding("d", "src/x.py:2", XSS)]
    assert locate(found, APP, runner=never, usage=UsageLog(), job_id="t") == ({}, {})


def test_a_scanner_that_cannot_start_groups_nothing() -> None:
    def broken(_: Any) -> SandboxResult:
        raise OSError("no docker")

    found = [finding("a", f"{LIST}:{NAMES}", XSS), finding("b", f"{LIST}:{TITLE}", XSS)]
    where, unclear = locate(found, APP, runner=broken, usage=UsageLog(), job_id="t")
    assert where == {} and set(unclear) == {"a", "b"}
    assert [i.key for i in plan(found, APP, where)] == [None, None]


@pytest.mark.usefixtures("docker")
def test_same_class_and_same_function_only() -> None:
    head, foot = line_of("src/frame.js", "<header>"), line_of("src/frame.js", "<footer>")
    found = [finding("names", f"{LIST}:{NAMES}", XSS), finding("title", f"{LIST}:{TITLE}", XSS)]
    found += [finding("head", f"src/frame.js:{head}", XSS)]
    found += [finding("foot", f"src/frame.js:{foot}", XSS)]
    found += [finding("sql1", f"{LIST}:{TITLE}", "CWE-89")]
    where, _ = locate(found, APP, runner=sandbox_run, usage=UsageLog(), job_id="t")
    items = plan(found, APP, where)
    groups = [[f.finding_id for f in i.findings] for i in items]
    assert groups == [["names", "title"], ["head"], ["foot"], ["sql1"]]
    assert items[0].key == f"{XSS}:{LIST}:listPage@{line_of(LIST, 'function listPage')}"


# ---------- putting one line back ----------


def swap(rel: str, *pairs: tuple[str, str]) -> str:
    out = text_of(rel)
    for old, new in pairs:
        assert old in out
        out = out.replace(old, new)
    return out.replace('"use strict";\n', '"use strict";\n' + ESCAPE, 1)


FIX_NAMES = ("${person.profile.name}", "${escapeHtml(person.profile.name)}")
FIX_TITLE = ("${page.meta.title}", "${escapeHtml(page.meta.title)}")
FIX_INVALID = ("${code}", "${escapeHtml(code)}")
FIX_NEAR = ("${clean}", "${escapeHtml(clean)}")


def test_only_the_members_own_line_goes_back() -> None:
    old, both = text_of(LIST), swap(LIST, FIX_NAMES, FIX_TITLE)
    assert put_back(old, both, NAMES, [TITLE]).source == swap(LIST, FIX_TITLE)
    assert put_back(old, both, TITLE, [NAMES]).source == swap(LIST, FIX_NAMES)
    assert put_back(old, swap(LIST, FIX_NAMES), TITLE, [NAMES]).unchanged


def test_a_statement_on_several_lines_goes_back_whole() -> None:
    old = 'function f(db, id) {\n  return db.query("SELECT " + id);\n}\n'
    new = 'function f(db, id) {\n  return db.query(\n    "SELECT ?",\n    [id],\n  );\n}\n'
    assert put_back(old, new, 2, []).source == old
    assert put_back(new, old, 2, []).source == new
    assert statement_end(new.splitlines(), 2) == 5


@pytest.mark.parametrize(
    ("new", "others", "why"),
    [
        ("function f(a) {\n  go();\n}\n", [], "too much"),
        ("function f(a) {\n  q(`<b>${e(a)}</b>` + `<i>${e(a)}</i>`);\n}\n", [3], "merged"),
    ],
)
def test_a_line_that_cannot_be_put_back(new: str, others: list[int], why: str) -> None:
    old = "function f(a) {\n  q(`<b>${a}</b>`);\n  q(`<i>${a}</i>`);\n}\n"
    got = put_back(old, new, 2, others)
    assert got.source is None and not got.unchanged and why in got.why


def test_a_deleted_line_goes_back() -> None:
    old = text_of(LOOKUP)
    new = old.replace(old.splitlines(keepends=True)[NEAR - 1], "")
    assert put_back(old, new, NEAR, []).source == old


def judged(
    new: str | None, line: int, outcome: VO, rescan: dict[str, Any], ran: tuple[bool, bool]
) -> str | None:
    gate1 = GateResult("gate1", "pass", VO.VERIFIED_FIXED, [])
    result = VerificationResult(outcome, [gate1], "", None, "", "", rescan=rescan)
    patch = BluePatch("", "", [LOOKUP], [], {LOOKUP: new}, [], "", "", "")
    other = finding("o", f"{LOOKUP}:{INVALID}", XSS)
    this = finding("t", f"{LOOKUP}:{line}", XSS)
    return doubt(this, [other], result, APP, patch, "", lambda _: ran)


def test_what_the_own_line_check_refuses() -> None:
    fixed, known = VO.VERIFIED_FIXED, {"finding_rechecked": True}
    both, one = swap(LOOKUP, FIX_INVALID, FIX_NEAR), swap(LOOKUP, FIX_INVALID)
    assert judged(both, NEAR, fixed, known, (True, False)) is None  # fails again: proven
    assert "another line" in str(judged(both, NEAR, fixed, known, (False, True)))
    assert "could not be judged" in str(judged(both, NEAR, fixed, known, (False, False)))
    still = {**known, "finding_still_reported": ["x"]}
    assert "still reports" in str(judged(one, NEAR, VO.NOT_FIXED, still, (True, False)))
    assert "can't say" in str(judged(one, NEAR, fixed, {}, (True, False)))
    assert judged(one, NEAR, fixed, known, (False, True)) is None  # one bug, fixed on another line
    assert judged(both, NEAR, VO.NOT_FIXED, still, (True, False)) is None  # the usual split
    assert "deletes" in str(judged(None, NEAR, fixed, known, (True, False)))


# ---------- the whole pipeline, from --scan ----------

GROUPED = TenantPolicy(grouping="same_function", retention="off")


@pytest.fixture(scope="module")
def scanned(docker: None) -> dict[str, Any]:
    run, sarif, _ = run_semgrep(
        APP, runner=sandbox_run, usage=UsageLog(), job_id="t", scanner=load_scanner()
    )
    assert run.status == "ok" and sarif is not None
    report: dict[str, Any] = json.loads(sarif)
    return report


def red(call: str, payload: str = "<script>alert(1)</script>") -> str:
    return f"""\
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const {{ listPage }} = require("../src/list.js");
const {{ contactPage }} = require("../src/contact.js");
const {{ badge }} = require("../src/badge.js");
const {{ lookup }} = require("../src/lookup.js");
const PAYLOAD = {json.dumps(payload)};

test("input stays text", () => {{
  assert.equal(({call}).includes("<script"), false, "a script tag from the input is in the page");
}});
"""


RED_NAMES = red('listPage({ meta: { title: "a" } }, [{ profile: { name: PAYLOAD } }])')
RED_TITLE = red("listPage({ meta: { title: PAYLOAD } }, [])")
RED_NO_EMAIL = red('contactPage({ meta: { title: "a" } }, { profile: { name: PAYLOAD } })')
RED_HEADING = red('contactPage({ meta: { title: PAYLOAD } }, { profile: { email: "a" } })')
RED_BADGE = red("badge(PAYLOAD)")
RED_INVALID = red("lookup(PAYLOAD)")
SNEAKY = red('lookup("AB1") + lookup(PAYLOAD)')  # runs the safe line, fails on the other
HARMLESS = RED_NO_EMAIL.replace("<script>alert(1)</script>", "nobody")


def go(
    dsn: str,
    tid: uuid.UUID,
    tmp_path: Path,
    scanned: dict[str, Any],
    module: str,
    lines: list[int],
    reds: list[str],
    fixes: list[str],
    policy: TenantPolicy = GROUPED,
) -> tuple[PipelineResult, list[dict[str, Any]]]:
    report = json.loads(json.dumps(scanned))
    results = report["runs"][0]["results"]
    places = [(r["locations"][0]["physicalLocation"], r) for r in results]
    keep = {
        at["region"]["startLine"]: r for at, r in places if at["artifactLocation"]["uri"] == module
    }
    report["runs"][0]["results"] = [keep[n] for n in lines]
    red_scripts, blue_scripts, last = iter(reds), iter(fixes), fixes[-1]

    def make(stage: str) -> ModelClient:
        steps = [ToolCall("read_file", {"path": module})]
        if stage == "red":
            test = {"filename": "repro.test.cjs", "content": next(red_scripts)}
            end = {"hypothesis": "input placed into HTML", "confidence": 0.9}
            steps += [ToolCall("write_test", test)]
        else:
            steps += [ToolCall("write_file", {"path": module, "content": next(blue_scripts, last)})]
            end = {"root_cause": "HTML built from input", "residual_concerns": "none"}
        return FakeModelClient([*steps, ToolCall("run_tests", {}), ToolCall("finish", end)])

    with fake_github() as gh:
        cfg = config(tid, tmp_path, repo=APP, project_id="node-group-app",
                     authorized_paths=("src/*",), enabled_cwes=(XSS,), tenant_policy=policy,
                     test_plan=TestPlan("node", language="javascript"))  # fmt: skip
        deps = PipelineDeps(dsn=dsn, model_factory=make,
                            github=GitHubClient(gh.base_url, gh.installation_token))  # fmt: skip
        result = run_pipeline(json.dumps(report).encode(), cfg, deps)
        prs = [r.body for r in gh.requests if r.method == "POST" and r.path.endswith("/pulls")]
    assert len(result.runs) == len(lines)  # nothing dropped or hidden
    with tenant_session(dsn, tid) as conn:
        assert verify_chain(conn, tid).ok
    return result, prs


def by_line(result: PipelineResult) -> dict[int, Any]:
    return {int(r.finding.location.rsplit(":", 1)[-1]): r for r in result.runs}


def outcome(run: Any) -> Any:
    return run.verification and run.verification.outcome


@pytest.mark.usefixtures("docker")
def test_two_lines_of_one_bug_open_one_pull_request(
    postgres_dsn: str,
    tenant: uuid.UUID,  # noqa: F811
    tmp_path: Path,
    scanned: dict[str, Any],
) -> None:
    """The value is escaped where it enters; the other line is right again without a change."""
    fixed = swap(BADGE, ("${label}", "${escapeHtml(label)}"))
    result, prs = go(postgres_dsn, tenant, tmp_path, scanned, BADGE, [INNER, OUTER],
                     [RED_BADGE, RED_BADGE], [fixed])  # fmt: skip
    assert [outcome(r) for r in result.runs] == [VO.VERIFIED_FIXED] * 2, result.runs[1].notes
    assert [r.job.state for r in result.runs] == [State.MERGE_REVIEW] * 2
    assert len(prs) == 1 and all(r.finding.finding_id in prs[0]["body"] for r in result.runs)
    formed = kinds(postgres_dsn, tenant, "group.formed")
    assert [f["key"] for f in formed] == [f"{XSS}:{BADGE}:badge@{line_of(BADGE, 'function badge')}"]


@pytest.mark.usefixtures("docker")
def test_two_bugs_and_one_fix_for_both(
    postgres_dsn: str,
    tenant: uuid.UUID,  # noqa: F811
    tmp_path: Path,
    scanned: dict[str, Any],
) -> None:
    result, prs = go(postgres_dsn, tenant, tmp_path, scanned, LIST, [NAMES, TITLE],
                     [RED_NAMES, RED_TITLE], [swap(LIST, FIX_NAMES, FIX_TITLE)])  # fmt: skip
    assert [outcome(r) for r in result.runs] == [VO.VERIFIED_FIXED] * 2, result.runs[0].notes
    assert len(prs) == 1


@pytest.mark.usefixtures("docker")
def test_a_fix_for_one_of_two_bugs_does_not_close_both(
    postgres_dsn: str,
    tenant: uuid.UUID,  # noqa: F811
    tmp_path: Path,
    scanned: dict[str, Any],
) -> None:
    """The heading is fixed, the other line is not, on the group's patch or on their own re-runs."""
    result, prs = go(postgres_dsn, tenant, tmp_path, scanned, CONTACT, [NO_EMAIL, HEADING],
                     [RED_NO_EMAIL, RED_HEADING], [swap(CONTACT, FIX_TITLE)])  # fmt: skip
    runs = by_line(result)
    assert outcome(runs[HEADING]) is VO.VERIFIED_FIXED, runs[HEADING].notes
    assert outcome(runs[NO_EMAIL]) is VO.NOT_FIXED, runs[NO_EMAIL].notes
    assert len(prs) == 1 and runs[HEADING].finding.finding_id in prs[0]["body"]
    assert runs[NO_EMAIL].finding.finding_id not in prs[0]["body"]
    split = kinds(postgres_dsn, tenant, "group.split")
    assert [s["finding_id"] for s in split] == [runs[NO_EMAIL].finding.finding_id]


@pytest.mark.usefixtures("docker")
def test_a_safe_line_is_not_reproduced_by_a_test_that_never_runs_it(
    postgres_dsn: str,
    tenant: uuid.UUID,  # noqa: F811
    tmp_path: Path,
    scanned: dict[str, Any],
) -> None:
    result, prs = go(postgres_dsn, tenant, tmp_path, scanned, LOOKUP, [INVALID, NEAR],
                     [RED_INVALID, RED_INVALID], [swap(LOOKUP, FIX_INVALID)])  # fmt: skip
    runs = by_line(result)
    assert outcome(runs[INVALID]) is VO.VERIFIED_FIXED, runs[INVALID].notes
    assert runs[NEAR].job.state is State.CLOSED_INCONCLUSIVE and outcome(runs[NEAR]) is None
    assert len(prs) == 1 and runs[NEAR].finding.finding_id not in prs[0]["body"]


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("fix", ["only the bug", "both lines"])
def test_a_safe_line_with_a_sneaky_test_goes_to_a_human(
    postgres_dsn: str,
    tenant: uuid.UUID,  # noqa: F811
    tmp_path: Path,
    scanned: dict[str, Any],
    fix: str,
) -> None:
    """Its test runs the safe line but fails because of the other one."""
    fixed = (
        swap(LOOKUP, FIX_INVALID) if fix == "only the bug" else swap(LOOKUP, FIX_INVALID, FIX_NEAR)
    )
    result, prs = go(postgres_dsn, tenant, tmp_path, scanned, LOOKUP, [INVALID, NEAR],
                     [RED_INVALID, SNEAKY], [fixed])  # fmt: skip
    safe = by_line(result)[NEAR]
    assert outcome(safe) is not VO.VERIFIED_FIXED and safe.job.state is State.ESCALATED
    assert any("does not prove this line" in n for n in safe.notes), safe.notes
    assert json.loads(safe.finding.verification_record)["outcome"] != "VERIFIED_FIXED"
    assert safe.finding.status.value == "unresolved"
    assert all(safe.finding.finding_id not in pr["body"] for pr in prs)
    assert kinds(postgres_dsn, tenant, "group.completed")[-1]["outcome"] == "SPLIT"
    if fix == "both lines":
        assert len(prs) == 1 and outcome(by_line(result)[INVALID]) is VO.VERIFIED_FIXED


@pytest.mark.usefixtures("docker")
def test_a_member_that_is_not_reproduced_leaves_with_its_reason(
    postgres_dsn: str,
    tenant: uuid.UUID,  # noqa: F811
    tmp_path: Path,
    scanned: dict[str, Any],
) -> None:
    result, prs = go(postgres_dsn, tenant, tmp_path, scanned, CONTACT, [NO_EMAIL, HEADING],
                     [HARMLESS, RED_HEADING], [swap(CONTACT, FIX_TITLE)])  # fmt: skip
    runs = by_line(result)
    assert runs[NO_EMAIL].job.state is State.CLOSED_INCONCLUSIVE
    assert any("Taken out of group" in n for n in runs[NO_EMAIL].notes)
    assert outcome(runs[HEADING]) is VO.VERIFIED_FIXED and len(prs) == 1


@pytest.mark.usefixtures("docker")
def test_off_is_as_before(
    postgres_dsn: str,
    tenant: uuid.UUID,  # noqa: F811
    tmp_path: Path,
    scanned: dict[str, Any],
) -> None:
    result, prs = go(postgres_dsn, tenant, tmp_path, scanned, LIST, [NAMES, TITLE],
                     [RED_NAMES, RED_TITLE], [swap(LIST, FIX_NAMES, FIX_TITLE)] * 2,
                     dataclasses.replace(GROUPED, grouping="off"))  # fmt: skip
    assert kinds(postgres_dsn, tenant, "group.formed") == [] and len(result.runs) == 2
    assert kinds(postgres_dsn, tenant, "group.unclear") == []
    assert len(prs) == 2  # one bug each here: grouped, they share one
