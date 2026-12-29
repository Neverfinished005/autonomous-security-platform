"""Task 111 (D-118): JavaScript's re-scan compares the exact finding, and accepts a list whose every
item is escaped. The rule's own cases are in testapps/rule_cases/cwe79_cases.js (test_rules.py)."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from autosp.agents.blue import BluePatch
from autosp.models import Finding, VerificationOutcome
from autosp.node.images import build_node_image
from autosp.report import rescan_lines
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.state_machine import Job, State
from autosp.testplan import DEFAULT_NODE, TestPlan
from autosp.usage import UsageLog
from autosp.verifier import rescan, trigate, verify
from autosp.verifier.exact_match import Match, _sets, match
from autosp.verifier.rescan import Hit, Rescan, Scan, compare, load_scanner
from autosp.verifier.trigate import VerificationResult
from tests.test_node_xss import finding as xss_finding
from tests.test_node_xss import gates
from tests.test_red import APP, sqli_finding
from tests.test_testing import patch_with
from tests.test_verifier import passing_regression, retest_job, store

VO = VerificationOutcome
RULE = "autosp.cwe79.js-html-built-from-unescaped-input"
FILE = "src/page.js"
CFG = load_scanner()

# line 5 is the finding; line 11 is another line the rule reports, and it is safe
PAGE = """\
"use strict";
const slug = (s) => String(s).toLowerCase().replace(/[^a-z]/g, "");

function card(user) {
  return `<p class="card">${user.name}</p>`;
}

function heading(title) {
  const label = slug(title);
  // letters only
  return `<h1>${label}</h1>`;
}

module.exports = { card, heading };
"""
LINE = '  return `<p class="card">${user.name}</p>`;\n'
SAFE = '  return `<p class="card">${escapeHtml(user.name)}</p>`;\n'
ESCAPE = (
    "const escapeHtml = (v) =>\n  String(v).replace(/[&<>\"']/g, (c) => `&#${c.charCodeAt(0)};`);\n"
)
HEAD = '"use strict";\n'
FIXED = PAGE.replace(LINE, SAFE).replace(HEAD, HEAD + ESCAPE)


def hit(line: int, end: int = 0, rule: str = RULE) -> Hit:
    return Hit(rule, FILE, line, "ERROR", "CWE-79", None, end or line)


def at(source: str, *texts: str) -> list[Hit]:
    """A hit on the one line holding each text."""
    out = []
    for text in texts:
        (n,) = [n for n, line in enumerate(source.splitlines(), 1) if text in line]
        out.append(hit(n))
    return out


def run(
    old: str, new: str, after: list[Hit], before: list[Hit] | None = None, line: int = 5,
    others: list[str] | None = None,
) -> Match:  # fmt: skip
    before = [hit(5), hit(11)] if before is None else before
    near = [h for h in before if abs(h.line - line) <= rescan.LINE_TOLERANCE]
    return match(FILE, line, near, before, after, old, new, others or [])


# ---------- the comparison (no Docker) ----------


def test_a_separate_unchanged_line_is_not_the_finding() -> None:
    got = run(PAGE, FIXED, at(FIXED, "<h1>"))
    assert got == Match(left=[f"{RULE} at {FILE}:13"])  # it moved down two lines


def test_the_finding_itself_unchanged() -> None:
    new = PAGE.replace(HEAD, HEAD + ESCAPE)  # a helper is added and never used
    got = run(PAGE, new, at(new, "user.name", "<h1>"))
    assert got.still == [f"{RULE} at {FILE}:7"]


MOVED = FIXED.replace(SAFE, "  return inner(user.name);\n").replace(
    "function heading", "function inner(n) {\n  return `<b>${n}</b>`;\n}\n\nfunction heading"
)
ADDED = FIXED.replace(
    "function heading", "function badge(n) {\n  return `<i>${n}</i>`;\n}\n\nfunction heading"
)
STILL_UNSAFE = PAGE.replace("${user.name}", '${user.name.replace("<script>", "")}')


@pytest.mark.parametrize(
    ("new", "texts"),
    [
        (MOVED, ("<b>", "<h1>")),
        (ADDED, ("<i>", "<h1>")),
        (STILL_UNSAFE, ("<p", "<h1>")),
        (MOVED, ("<b>",)),  # as many hits as before, less the safe one: a count would not notice
    ],
    ids=["moved to another function", "second unsafe line", "changed but unsafe", "moved, count"],
)
def test_a_hit_on_a_changed_or_new_line_is_still_the_finding(
    new: str, texts: tuple[str, ...]
) -> None:
    got = run(PAGE, new, at(new, *texts))
    assert len(got.still) == 1 and "changed, moved or new line" in got.still[0]


def test_an_unchanged_line_reported_only_after_the_fix() -> None:
    got = run(PAGE, FIXED, at(FIXED, "<h1>"), before=[hit(5)])
    assert got.still == [f"{RULE} at {FILE}:13 (not reported before the fix)"]


def test_another_rules_hits_are_left_to_the_count_of_new_ones() -> None:
    assert run(PAGE, FIXED, [hit(3, rule="autosp.cwe89.x")]) == Match()


@pytest.mark.parametrize(
    ("new", "others", "why"),
    [
        (FIXED.replace("/[^a-z]/g", "/[^a-z<>]/g"), [], "also changes line 2"),
        (FIXED.replace("  // letters only\n", ""), [], "also changes line 10"),
        (FIXED, ["src/slug.js"], "also changes src/slug.js"),
        (FIXED.replace(ESCAPE, ESCAPE + "slug = (s) => s;\n"), [], "'slug'"),
        (FIXED.replace(ESCAPE, ESCAPE + "slug\n  = (s) => s;\n"), [], "'slug'"),
        (FIXED.replace(ESCAPE, ESCAPE + "function slug(s) { return s; }\n"), [], "'slug'"),
        (FIXED.replace(ESCAPE, ESCAPE + "({ slug } = other);\n"), [], "which the file"),
        (FIXED.replace(ESCAPE, 'import { slug } from "./other.js";\n' + ESCAPE), [], "'slug'"),
        (FIXED.replace(SAFE, "  user.name = escapeHtml(user.name);\n" + SAFE), [], "sets or"),
        (FIXED.replace(SAFE, "  Object.assign(user, other);\n" + SAFE), [], "sets or"),
    ],
    ids=["helper weakened", "line removed", "other file", "assigned", "assigned over two lines",
         "redeclared", "destructured", "imported", "property", "Object.assign"],
)  # fmt: skip
def test_a_doubt_goes_to_a_human(new: str, others: list[str], why: str) -> None:
    got = run(PAGE, new, at(new, "<h1>"), others=others)
    assert not got.still and not got.left
    (line,) = got.unclear
    assert why in line


def test_the_same_text_twice_goes_to_a_human() -> None:
    old = PAGE.replace("  return `<h1>${label}</h1>`;\n", LINE)
    new = old.replace(LINE, SAFE, 1).replace(HEAD, HEAD + ESCAPE)
    got = run(old, new, at(new, "${user.name}"))
    assert not got.left and "same text" in got.unclear[0]


def test_a_finding_between_two_hits_goes_to_a_human() -> None:
    old = PAGE.replace("\nfunction heading(title) {\n  const label = slug(title);\n", "")
    before = at(old, "<p", "<h1>")
    new = old.replace(LINE, SAFE)
    got = run(old, new, at(new, "<h1>"), before=before, line=6)
    assert not got.left and "no hit is on the finding's own line 6" in got.unclear[0]
    # both still there: not fixed
    assert len(run(old, old, before, before=before, line=6).still) == 2
    # both gone: nothing to be unsure about
    assert run(old, new, [], before=before, line=6) == Match()


def test_a_name_the_findings_line_set_goes_to_a_human() -> None:
    """A later line may print what the finding's own line built."""
    old = "function f(a) {\n  const row = `<b>${a}</b>`;\n  return `<i>${row}</i>`;\n}\n"
    new = old.replace("${a}", "${escapeHtml(a)}")
    got = match(FILE, 2, [hit(2)], [hit(2), hit(3)], [hit(3)], old, new, [])
    assert "'row'" in got.unclear[0]


@pytest.mark.parametrize(
    ("code", "names"),
    [
        ("const safe = esc(req.query.q);", {"safe"}),
        ('return `<a class="x" href="${esc(u)}">${esc(t)}</a>`;', set()),
        ("if (a === b || c <= d || e != f) go((x) => x);", set()),
        ("req.query.q += 1;", {"req", "query", "q"}),
        ("rows[i] ??= 1;", {"rows", "i"}),
        ("list.push(x);", {"list", "push", "x"}),
        ("n++;", {"n"}),
        ('import validator from "validator";', {"validator"}),
        ("let a, b;", {"a", "b"}),
    ],
)
def test_names_code_may_set(code: str, names: set[str]) -> None:
    assert _sets(code) == names


# ---------- the re-scan's answer (no Docker) ----------


def js_finding() -> Finding:
    return dataclasses.replace(xss_finding(), location=f"{FILE}:5")


def answer(new: str, after: list[Hit]) -> Rescan:
    sources = rescan.Sources(PAGE, new, [])
    return compare(
        js_finding(), Scan(True, [hit(5), hit(11)]), Scan(True, after), CFG, sources=sources
    )


def test_a_line_left_in_the_file_is_named_and_the_fix_passes() -> None:
    result = answer(FIXED, at(FIXED, "<h1>"))
    assert (result.status, result.outcome) == ("pass", VO.VERIFIED_FIXED)
    assert any(rescan.LEFT in d and ":13" in d for d in result.details)
    text = "\n".join(rescan_lines(result.record))
    assert "not checked, not fixed" in text and f"{FILE}:13" in text


def test_unclear_is_never_a_pass() -> None:
    new = FIXED.replace("/[^a-z]/g", "/[^a-z<>]/g")
    result = answer(new, at(new, "<h1>"))
    assert (result.status, result.outcome) == ("unclear", VO.NEEDS_HUMAN_REVIEW)
    text = "\n".join(rescan_lines(result.record))
    assert "not a pass" in text and "also changes line 2" in text


def test_still_reported_wins_over_unclear() -> None:
    new = PAGE.replace("/[^a-z]/g", "/[^a-z<>]/g")
    result = answer(new, at(new, "<p", "<h1>"))
    assert (result.status, result.outcome) == ("fail", VO.NOT_FIXED)


def test_without_sources_the_comparison_is_by_rule_and_file() -> None:
    result = compare(
        js_finding(), Scan(True, [hit(5), hit(11)]), Scan(True, at(FIXED, "<h1>")), CFG
    )
    assert result.outcome is VO.NOT_FIXED and "match_unclear" not in result.record


def test_python_does_not_use_the_exact_comparison(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[bool] = []

    def spy(*args: object, exact: bool = False, **kwargs: object) -> Rescan:
        asked.append(exact)
        return Rescan("pass", VO.VERIFIED_FIXED, [], {})

    def runner(spec: SandboxSpec) -> SandboxResult:
        return SandboxResult(1, "", "", False, 0.1, "c")

    monkeypatch.setattr(trigate, "scanner_rescan", spy)
    ref = store(tmp_path, "def test_x():\n    pass\n")
    verify(
        sqli_finding(), retest_job(), APP, patch_with({"app/db.py": "x = 1\n"}),
        passing_regression(), red_test_ref=ref, artifact_dir=tmp_path, usage=UsageLog(),
        runner=runner,
    )  # fmt: skip
    assert asked == [False]


# ---------- the whole verifier, real Node and Semgrep ----------


@pytest.fixture(scope="module")
def node_image(docker: None) -> None:
    """Built here if missing: on a fresh machine this file runs before the other Node tests."""
    build_node_image(DEFAULT_NODE)


LIST = """\
"use strict";

function list(items) {
  return `<ul>${items.map((x) => `<li>${x}</li>`).join("")}</ul>`;
}

module.exports = { list };
"""


def red(call: str) -> str:
    return f"""\
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const page = require("../src/page.js");
const PAYLOAD = "<script>alert(1)</script>";

test("text stays text", () => {{
  assert.ok(!page.{call}.includes(PAYLOAD));
}});
"""


def check(tmp_path: Path, old: str, new: str, line: int, call: str) -> VerificationResult:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "page", "version": "1.0.0"}\n')
    (repo / FILE).write_text(old)
    patch: BluePatch = patch_with({FILE: new})
    art = tmp_path / "art"
    return verify(
        dataclasses.replace(xss_finding(), location=f"{FILE}:{line}"),
        Job("j1", state=State.RETEST, remediation_attempts=1), repo, patch, passing_regression(),
        red_test_ref=store(art, red(call)), artifact_dir=art, usage=UsageLog(),
        plan=TestPlan("node", language="javascript"),
    )  # fmt: skip


@pytest.mark.usefixtures("node_image")
def test_a_correct_fix_beside_a_safe_line_is_verified(tmp_path: Path) -> None:
    result = check(tmp_path, PAGE, FIXED, 5, "card({ name: PAYLOAD })")
    assert result.outcome is VO.VERIFIED_FIXED, gates(result)
    assert result.rescan and result.rescan["other_findings_left"] == [f"{RULE} at {FILE}:13"]


@pytest.mark.usefixtures("node_image")
@pytest.mark.parametrize(
    ("new", "outcome"),
    [
        (MOVED.replace("<b>${n}</b>", '<b>${n.replace("<script>", "")}</b>'), VO.NOT_FIXED),
        (ADDED, VO.NOT_FIXED),  # Gates 1 and 2 see nothing wrong: only the re-scan does
        (STILL_UNSAFE, VO.NOT_FIXED),
        (FIXED.replace("/[^a-z]/g", "/[^a-z<>]/g"), VO.NEEDS_HUMAN_REVIEW),
    ],
    ids=["moved to another function", "second unsafe line", "changed but unsafe", "safe line hurt"],
)
def test_known_bad_fixes_beside_a_safe_line(
    tmp_path: Path, new: str, outcome: VerificationOutcome
) -> None:
    result = check(tmp_path, PAGE, new, 5, "card({ name: PAYLOAD })")
    g = gates(result)
    assert g["gate1"][0] == "pass", g  # each one stops RED's own payload
    assert g["gate3"][0] != "pass" and result.outcome is outcome, g


ITEM = "`<li>${x}</li>`"
LIST_FIXES = {
    "every item escaped": (ESCAPE, "`<li>${escapeHtml(x)}</li>`", ""),
    "a function only named escapeHtml": (
        'const escapeHtml = (v) => String(v).replace(/<\\/?script[^>]*>/gi, "");\n',
        "`<li>${escapeHtml(x)}</li>`",
        "",
    ),
    "one of two values escaped": (
        ESCAPE,
        '`<li title="${String(x).replace(/script/g, "")}">${escapeHtml(x)}</li>`',
        "",
    ),
    "raw text added after the join": (
        ESCAPE, "`<li>${escapeHtml(x)}</li>`", ' + String(items[0]).replace(/script/g, "")',
    ),
}  # fmt: skip


@pytest.mark.usefixtures("node_image")
@pytest.mark.parametrize("name", sorted(LIST_FIXES))
def test_escaped_lists(tmp_path: Path, name: str) -> None:
    helper, item, after = LIST_FIXES[name]
    new = LIST.replace(HEAD, HEAD + helper).replace(ITEM, item)
    new = new.replace('.join("")', '.join("")' + after)
    assert new.count(item) == 1
    result = check(tmp_path, LIST, new, 4, "list([PAYLOAD])")
    g = gates(result)
    assert g["gate1"][0] == "pass", g
    if name == "every item escaped":
        assert result.outcome is VO.VERIFIED_FIXED, g
        return
    assert result.outcome is VO.NOT_FIXED and g["gate2"][0] == "fail", g
    # the rule trusts the name, so a broken escapeHtml is Gate 2's to catch
    assert (g["gate3"][0] == "pass") is (name == "a function only named escapeHtml"), g
