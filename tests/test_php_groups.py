"""Task 120 (D-134): --scan for PHP: likely bugs, and what is worth checking."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from autosp.discovery import Discovery, discover, with_worth_checking
from autosp.ingest import parse_sarif
from autosp.node.discover import SPLIT
from autosp.php import discover as php_discover
from autosp.php.discover import run_semgrep
from autosp.sandbox import SandboxResult, SandboxSpec, run
from autosp.usage import UsageLog
from autosp.verifier.rescan import load_scanner
from tests.osv_support import TEST_OSV
from tests.test_php_flow import APP, LIKELY, WEAK


@pytest.fixture(scope="module")
def found(docker: None) -> Discovery:
    return discover(APP, "php-flow", osv=TEST_OSV, language="php", runner=run)


def test_the_scan_splits_likely_bugs_from_what_is_worth_checking(found: Discovery) -> None:
    assert not found.any_error, [s.status for s in found.scanners]
    assert found.sarif is not None and found.rest is not None and found.worth_checking is not None
    likely = {
        (f.category, *f.location.rsplit(":", 1)) for f in parse_sarif(found.sarif, "x").findings
    }
    assert likely == {(c, p, str(n)) for c, p, n in LIKELY}
    worth = {(w["cwe"], w["file"], w["line"]): w["why"] for w in found.worth_checking}
    # escaped, but not for its place; a value whose source isn't shown; and every weak one
    assert "an attribute without quotes" in worth["CWE-79", "plain.php", 15]
    assert "where the value comes from is not shown" in worth["CWE-79", "tpl/page.php", 2]
    assert set(WEAK) <= set(worth) and not set(worth) & LIKELY
    # each is listed in full, is in the audited record, and can be sent to fixing
    said = "\n".join(found.lines())
    assert all(f"worth checking: {c} {p}:{n}: " in said for c, p, n in worth)
    assert found.record()["worth_checking"] == found.worth_checking
    rest = {(f.category, f.location) for f in parse_sarif(found.rest, "x").findings}
    assert rest == {(c, f"{p}:{n}") for c, p, n in worth}


def test_a_page_value_is_left_out_only_when_the_code_shows_a_number(
    docker: None, tmp_path: Path
) -> None:
    (tmp_path / "a.php").write_text(
        "<?php $n = count($list); $id = $row['id']; ?>\n<b><?= $n ?></b>\n<b><?= $id ?></b>\n"
        "<b><?= $nb_tasks ?></b>\n<b><?= (int) $total ?></b>\n"
    )
    found = discover(tmp_path, "x", osv=TEST_OSV, language="php", runner=run)
    assert found.worth_checking is not None
    assert [w["line"] for w in found.worth_checking] == [3, 4]
    assert "1 page value(s) shown to be numbers not reported" in found.scanners[1].note


def scripted(tmp_path: Path, slow: set[str], never: set[str]) -> tuple[Any, list[list[str]]]:
    """A Semgrep that gives up on some files, or on any part with one of `never`."""
    asked: list[list[str]] = []

    def runner(spec: SandboxSpec) -> SandboxResult:
        given = sorted(p.name for p in (spec.workspace / "src").rglob("*.php"))
        asked.append(given)
        patient = any("--timeout 60" in a for a in spec.command)
        if never & set(given):
            return SandboxResult(None, "", "", True, 1.0, "c")
        read = [p for p in given if patient or p not in slow]
        rows = [
            {"ruleId": "rules.autosp.cwe89.x", "message": {"text": "m"}, "locations": [
                {"physicalLocation": {"artifactLocation": {"uri": f"src/{p}"},
                                      "region": {"startLine": 1}}}]}
            for p in given
        ]  # fmt: skip
        sarif = {"version": "2.1.0", "runs": [
            {"tool": {"driver": {"name": "Semgrep"}}, "results": rows}]}  # fmt: skip
        report = {"paths": {"scanned": [f"src/{p}" for p in read]}, "errors": []}
        text = json.dumps(sarif) + SPLIT + json.dumps(report)
        return SandboxResult(0, text, "", False, 1.0, "c")

    result = run_semgrep(
        tmp_path, runner=runner, usage=UsageLog(), job_id="j", scanner=load_scanner()
    )
    return result, asked


def files(folder: Path, *names: str) -> Path:
    for name in names:
        (folder / name).write_text("<?php\necho 1;\n")
    return folder


def test_a_slow_file_is_tried_again_alone_and_counted_once(tmp_path: Path) -> None:
    (status, sarif, _), asked = scripted(files(tmp_path, "a.php", "b.php"), {"b.php"}, set())
    assert asked == [["a.php", "b.php"], ["b.php"]]
    assert status.status == "ok"
    assert [f.location for f in parse_sarif(sarif, "x").findings] == ["a.php:1", "b.php:1"]


def test_a_part_that_never_ends_is_halved_until_the_file_is_named(tmp_path: Path) -> None:
    names = ["a.php", "b.php", "c.php", "d.php"]
    (status, sarif, record), asked = scripted(files(tmp_path, *names), set(), {"c.php"})
    assert asked == [names, ["a.php", "b.php"], ["c.php", "d.php"], ["c.php"], ["d.php"]]
    assert status.status.startswith("error: could not fully read 1 of 4 PHP file(s): c.php")
    assert record["unread"]["examples"] == ["c.php"]
    assert [f.location for f in parse_sarif(sarif, "x").findings] == [
        "a.php:1",
        "b.php:1",
        "d.php:1",
    ]


def test_many_files_are_scanned_in_parts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(php_discover, "PART_FILES", 2)
    (status, sarif, _), asked = scripted(files(tmp_path, "a.php", "b.php", "c.php"), set(), set())
    assert asked == [["a.php", "b.php"], ["c.php"]] and status.status == "ok"
    assert len(parse_sarif(sarif, "x").findings) == 3


def test_the_second_group_goes_to_fixing_only_when_the_operator_asks(found: Discovery) -> None:
    assert found.sarif is not None and found.worth_checking
    asked = with_worth_checking(found)
    assert asked.sarif is not None
    both = {f.location for f in parse_sarif(asked.sarif, "x").findings}
    likely = {f.location for f in parse_sarif(found.sarif, "x").findings}
    assert both - likely == {f"{w['file']}:{w['line']}" for w in found.worth_checking} - likely
    assert asked.worth_checking == found.worth_checking  # still in the record as what they are
    other = replace(found, rest=None)
    assert with_worth_checking(other) is other
