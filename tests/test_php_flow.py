"""Task 120: request values followed through PHP, --scan's two groups, and Gate 3's re-check
(D-134, D-135). The code read is testapps/php_flow, whose comments say what a line gives."""

from __future__ import annotations

import json
import shutil
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from autosp.deps import prepared
from autosp.ingest import parse_sarif
from autosp.models import VerificationOutcome as VO
from autosp.php.flow import Flow, _parse, analyse, compare, scan, split
from autosp.php.images import build_php_image
from autosp.sandbox import SandboxResult, SandboxSpec, run
from autosp.testplan import TestPlan
from autosp.usage import UsageLog
from tests.php_help import APP as NOTES
from tests.php_help import GOOD, fixed, gates, judge
from tests.test_red import sqli_finding

APP = Path(__file__).resolve().parents[1] / "testapps" / "php_flow"
LIKELY = {
    ("CWE-89", "app/C.php", 5), ("CWE-89", "app/C.php", 10), ("CWE-89", "app/C.php", 11),
    ("CWE-89", "app/C.php", 13), ("CWE-89", "app/S.php", 5), ("CWE-89", "plain.php", 4),
    ("CWE-89", "plain.php", 7), ("CWE-79", "plain.php", 11), ("CWE-79", "plain.php", 13),
    ("CWE-89", "plain.php", 17), ("CWE-79", "plain.php", 18), ("CWE-79", "tpl/page.php", 1),
    ("CWE-89", "values.php", 9), ("CWE-89", "values.php", 23), ("CWE-89", "values.php", 24),
    ("CWE-89", "values.php", 27), ("CWE-79", "values.php", 30), ("CWE-89", "values.php", 32),
    ("CWE-89", "values.php", 33), ("CWE-79", "values.php", 34),
    ("CWE-79", "views/components/card.blade.php", 1), ("CWE-79", "views/home.blade.php", 5),
    ("CWE-79", "views/home.blade.php", 8), ("CWE-79", "views/layout.blade.php", 1),
    ("CWE-79", "views/s.html.twig", 3), ("CWE-79", "views/s.html.twig", 4),
    ("CWE-79", "views/s.html.twig", 5), ("CWE-79", "views/s.html.twig", 6),
}  # fmt: skip
WEAK = {
    ("CWE-89", "plain.php", 10): "tests it",
    ("CWE-89", "values.php", 8): "quoting function",
    ("CWE-89", "values.php", 10): "quoting function",
    ("CWE-89", "values.php", 11): "quoting function",
    ("CWE-89", "values.php", 17): "tests it",
    ("CWE-79", "values.php", 20): "tests it",
    ("CWE-89", "values.php", 22): "tests it",
    ("CWE-89", "values.php", 25): "tests it",
}


def read(files: dict[str, str] | Path, folder: Path, *, strict: bool = False) -> Flow:
    def copy(dst: Path) -> None:
        if isinstance(files, Path):
            shutil.copytree(files, dst, dirs_exist_ok=True)
            return
        for name, text in files.items():
            (dst / name).parent.mkdir(parents=True, exist_ok=True)
            (dst / name).write_text(text, "utf-8")

    return analyse(copy, runner=run, usage=UsageLog(), job_id="flow", strict=strict)


@pytest.fixture(scope="module")
def whole(docker: None, tmp_path_factory: pytest.TempPathFactory) -> Flow:
    return read(APP, tmp_path_factory.mktemp("flow"))


def test_every_line_gives_what_its_comment_says(whole: Flow) -> None:
    assert whole.ok, whole.error
    got = {(f["cwe"], f["file"], f["line"]): f["weak"] for f in whole.findings}
    assert {k for k, weak in got.items() if not weak} == LIKELY
    assert {k for k, weak in got.items() if weak} == set(WEAK)
    assert all(WEAK[k] in weak for k, weak in got.items() if weak)
    assert [(g["reason"], g["file"], g["line"]) for g in whole.gaps] == [
        ("library", "plain.php", 21)
    ]


def test_a_path_goes_from_the_request_through_controller_and_templates(whole: Flow) -> None:
    [f] = [f for f in whole.findings if f["file"].endswith("card.blade.php")]
    assert [(s["file"], s["line"]) for s in f["path"]] == [
        ("app/C.php", 14), ("app/C.php", 14), ("views/home.blade.php", 10),
        ("views/components/card.blade.php", 1),
    ]  # fmt: skip
    [f] = [f for f in whole.findings if (f["file"], f["line"]) == ("plain.php", 7)]
    assert f["source"]["text"] == "$_POST['w']" and f["hops"] == 1


BUILDER = """<?php
namespace App;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\DB;
class Q { public function index(Request $request, $other) {
    %s;
} }
"""


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize(
    ("call", "counted"),
    [
        ("DB::table('x')->where('name', $request->input('s'))", False),
        ("DB::table('x')->where('name', 'ilike', '%' . $request->input('s') . '%')", False),
        ("DB::table('x')->where($request->input('s'), 'a')", True),
        ("DB::table('x')->where('name', $request->input('s'), 'a')", True),
        ("DB::table('x')->where($request->all())", True),
        ("$other->where('name', $request->input('s'))", True),
    ],
)
def test_a_bound_value_is_no_unfollowed_link_but_a_name_or_operator_is(
    tmp_path: Path, call: str, counted: bool
) -> None:
    got = read({"app/Q.php": BUILDER % call}, tmp_path, strict=True)
    assert got.ok, got.error
    assert [g["line"] for g in got.gaps if g["reason"] == "library"] == ([6] if counted else [])


def test_strict_reading_clears_nothing_for_a_quoting_functions_name(
    tmp_path: Path, docker: None
) -> None:
    flow = read({"values.php": (APP / "values.php").read_text("utf-8")}, tmp_path, strict=True)
    sure = {f["line"] for f in flow.findings if not f["weak"]}
    assert {8, 10, 11} <= sure and flow.ok


# ---------- what the repo's own files can't do ----------


def test_the_repos_code_is_never_run_and_cannot_answer_for_the_reader(
    docker: None, tmp_path: Path
) -> None:
    ours = '{"autosp":"flow/1","files":9,"findings":[],"gaps":[],"errors":[]}'
    flow = read({
        "index.php": f"<?php echo '{ours}'; exit(0);",
        "flow.php": "<?php exit(0);", "parser/PhpParser/Node.php": "<?php exit(0);",
        "flow/engine.php": "<?php namespace Autosp\\Flow; class Engine {} exit(0);",
        "php.ini": "auto_prepend_file=/workspace/src/index.php",
        "z.php": "<?php echo $_GET['q'];\n",
    }, tmp_path)  # fmt: skip
    assert flow.ok, flow.error
    assert [(f["file"], f["weak"]) for f in flow.findings] == [("z.php", "")]


@pytest.mark.parametrize(
    ("files", "said"),
    [
        ({"a.php": "<?php function ( {"}, "could not read 1 file(s): a.php"),
        ({"a.html.twig": "{{ x| }}{{ ) }}"}, "could not read 1 file(s): a.html.twig"),
        ({"a.php": "<?php $a = " + "(" * 60000 + "1" + ")" * 60000 + ";"}, ""),
    ],
)
def test_a_file_it_cannot_read_is_an_error(
    docker: None, tmp_path: Path, files: dict[str, str], said: str
) -> None:
    flow = read({**files, "b.php": "<?php echo $_GET['q'];"}, tmp_path)
    if said:  # it still says what it found in the rest
        assert not flow.ok and said in flow.error
        assert [f["file"] for f in flow.findings] == ["b.php"]
    else:  # read, or refused by name: never a silent nothing
        assert flow.findings if flow.ok else flow.error


HIT = {
    "ruleId": "rules.autosp.cwe79.php-page-prints-variable",
    "level": "error",
    "message": {"text": "m"},
    "locations": [
        {"physicalLocation": {"artifactLocation": {"uri": "a.php"}, "region": {"startLine": 2}}}
    ],
}
SARIF = json.dumps(
    {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Semgrep"}}, "results": [HIT]}]}
).encode()


@pytest.mark.parametrize(
    ("result", "said"),
    [
        (SandboxResult(None, "", "", True, 1.0, "c"), "timed out"),
        (SandboxResult(3, "", "boom", False, 1.0, "c"), "code 3: boom"),
        (SandboxResult(0, "nothing", "", False, 1.0, "c"), "not a result"),
        (
            SandboxResult(0, '{"autosp":"flow/1","files":7}', "", False, 1.0, "c"),
            "not for the files",
        ),
    ],
)
def test_without_the_reading_every_finding_is_kept_and_none_is_likely(
    tmp_path: Path, result: SandboxResult, said: str
) -> None:
    (tmp_path / "a.php").write_text("<b>\n<?= 1 ?>")

    def runner(spec: SandboxSpec) -> SandboxResult:
        return result

    out = scan(tmp_path, SARIF, runner=runner, usage=UsageLog(), job_id="j", present=lambda t: True)
    assert out.run.status.startswith("error:") and said in out.run.status
    assert out.likely is None and [w["line"] for w in out.worth_checking] == [2]
    assert out.rest is not None and out.semgrep is not None
    assert parse_sarif(out.semgrep, "x").findings == []


def test_a_large_repo_is_followed_in_parts_that_must_all_finish(tmp_path: Path) -> None:
    for n in range(650):
        (tmp_path / f"f{n:03}.php").write_text("<?php echo 1;")
    asked: list[str] = []

    def runner(spec: SandboxSpec) -> SandboxResult:
        script = next(a for a in spec.command if "flow.php" in a)
        asked.append(script.split()[-2] + "/" + script.split()[-1])
        part = int(script.split()[-2])
        doc = {
            "autosp": "flow/1", "files": 650, "functions": 1, "findings": [], "places": [],
            "numbers": {"f000.php:1": part != 1}, "gaps": [], "errors": [], "more_gaps": False,
            "stopped": "time" if part == 2 else "",
        }  # fmt: skip
        return SandboxResult(0, json.dumps(doc), "", False, 1.0, "c")

    def copy(dst: Path) -> None:
        shutil.copytree(tmp_path, dst, dirs_exist_ok=True)

    flow = analyse(copy, runner=runner, usage=UsageLog(), job_id="j", present=lambda t: True)
    assert sorted(asked) == ["0/3", "1/3", "2/3"]
    assert not flow.ok and "limit (time)" in flow.error  # one unfinished part is enough
    assert flow.numbers == {"f000.php:1": False}  # a number only when every part says so


def test_a_result_naming_another_file_is_refused() -> None:
    doc = {
        "autosp": "flow/1", "files": 1, "functions": 0, "findings": [], "numbers": {}, "gaps": [],
        "places": [{"file": "../x.php", "line": 1, "why": "w", "sure": True}],
        "errors": [], "stopped": "", "more_gaps": False,
    }  # fmt: skip
    assert "was not given" in _parse(json.dumps(doc), ["a.php"]).error


# ---------- Gate 3 ----------


def seen(
    code: str = "$db->query($q)", line: int = 5, weak: str = "", file: str = "a.php"
) -> dict[str, Any]:
    at = {"file": file, "line": line, "text": "query()"}
    return {"cwe": "CWE-89", "file": file, "line": line, "weak": weak, "code": code, "source": at,
            "sink": at, "path": []}  # fmt: skip


def finding(tool: str = "semgrep") -> Any:
    return replace(sqli_finding(), location="a.php:5", source_tool=tool)


@pytest.mark.parametrize(
    ("after", "want"),
    [
        (Flow(True), []),
        (Flow(True, findings=[seen(line=9)]), [VO.NOT_FIXED]),  # only its line moved
        (Flow(True, findings=[seen("$db->query($other)", 9)]), [VO.NOT_FIXED]),  # somewhere else
        (Flow(True, findings=[seen(weak="the code tests it")]), [VO.NEEDS_HUMAN_REVIEW]),
        (Flow(True, places=[{"file": "a.php", "line": 1, "why": "a script", "sure": True}]),
         [VO.NOT_FIXED]),
        (Flow(True, gaps=[{"reason": "library", "file": "a.php", "line": 1, "detail": ""}]),
         [VO.NEEDS_HUMAN_REVIEW]),
        (Flow(False, "it stopped at a limit"), [VO.NEEDS_HUMAN_REVIEW]),
    ],
)  # fmt: skip
def test_gate_3_only_adds_reasons_against_a_fix(after: Flow, want: list[VO]) -> None:
    before = Flow(True, findings=[seen()])
    assert [o for o, _ in compare(finding(), before, after).problems] == want


def test_a_reading_that_failed_is_said_and_for_a_person_if_it_found_the_bug() -> None:
    broken = Flow(False, "it timed out")
    other = compare(finding(), broken, broken)
    assert other.problems == [] and "not a pass" in other.notes[0]
    own = compare(finding("autosp-flow"), broken, Flow(True))
    assert [o for o, _ in own.problems] == [VO.NEEDS_HUMAN_REVIEW]


@pytest.fixture(scope="module")
def plan(docker: None) -> Iterator[TestPlan]:
    build_php_image("8.4")
    with prepared(NOTES, TestPlan("phpunit", language="php", dependencies=("auto",))) as (ready, _):
        yield ready


# the query's text now comes from another function: no single place looks wrong
SPREAD = r"""
function owned(): string
{
    return "owner = '" . $_GET['owner'] . "'";
}
function mine(\PDO $db): mixed
{
    $where = owned();
    return $db->query('SELECT body FROM notes WHERE ' . $where);
}
"""


def test_a_fix_with_a_new_path_across_functions_is_not_fixed(
    plan: TestPlan, tmp_path: Path
) -> None:
    good = judge(tmp_path / "a", plan, fixed(GOOD))
    assert good.outcome is VO.VERIFIED_FIXED, gates(good)
    assert any("followed values" in d for d in gates(good)["gate3"][1])
    bad = judge(tmp_path / "b", plan, fixed(GOOD, after=SPREAD))
    assert bad.outcome is VO.NOT_FIXED
    assert any("followed values: a new path" in d for d in gates(bad)["gate3"][1])


def test_split_joins_a_path_to_the_semgrep_result_on_its_line() -> None:
    f = {**seen(line=2), "cwe": "CWE-79"}
    f["source"] = {"file": "a.php", "line": 1, "text": "$_GET['q']"}
    out, pathed, numbers = split(SARIF, Flow(True, findings=[f]))
    assert (pathed, numbers, out.worth_checking, out.rest, out.likely) == (1, [], [], None, None)
    out, _, numbers = split(SARIF, Flow(True, numbers={"a.php:2": True}))
    assert numbers == ["a.php:2"] and out.worth_checking == []
    out, _, numbers = split(SARIF, Flow(False, "x", numbers={"a.php:2": True}))
    assert numbers == [] and len(out.worth_checking) == 1  # an unfinished reading proves nothing
