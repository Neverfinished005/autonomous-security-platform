"""Task 119: autosp's PHP rules on their cases (PHP, Blade, Twig), and --scan for PHP (D-133)."""

from __future__ import annotations

import re
import shutil
from pathlib import Path

import pytest

from autosp.discovery import CODEQL_PYTHON_ONLY, discover
from autosp.ingest import parse_sarif
from autosp.lang import get_pack
from autosp.php.scan_files import GENERATED, LINK, OTHER, PACKAGE, TEST, select
from autosp.sandbox import SandboxResult, SandboxSpec, run
from autosp.usage import UsageLog
from autosp.verifier.rescan import load_scanner, rules_for, scan_tree

CASES = Path(__file__).resolve().parents[1] / "testapps" / "rule_cases"
FILES = sorted(p for p in CASES.iterdir() if p.name.endswith((".php", ".twig")))
MARK = re.compile(r"// (ruleid|ok): (\S+)")


def test_the_rules_find_every_case_and_nothing_else(docker: None) -> None:
    want: set[tuple[str, str, int]] = set()
    quiet: set[tuple[str, str, int]] = set()
    for file in FILES:
        for number, line in enumerate(file.read_text("utf-8").splitlines(), 1):
            if m := MARK.search(line):
                (want if m[1] == "ruleid" else quiet).add((m[2], file.name, number + 1))

    def build(folder: Path) -> None:
        for file in FILES:
            shutil.copy(file, folder / file.name)

    scan = scan_tree(build, runner=run, usage=UsageLog(), job_id="j", finding_id="f",
                     scanner=load_scanner(), rules=rules_for("php"), verify=True)  # fmt: skip
    assert scan.ok, scan.error
    got = {(h.rule, h.path, h.line) for h in scan.hits}
    assert want - got == set() and got - want == set()
    ids = {
        i for f in rules_for("php").glob("*.yml") for i in re.findall(r"- id: (\S+)", f.read_text())
    }  # noqa: E501
    assert ids == {rule for rule, _, _ in want}, "every rule needs a case it reports"
    assert len(quiet) >= 20


# ---------- which files ----------
TESTCASE = "<?php\nfinal class A extends TestCase { function t() { $_GET['a'] = 1; } }\n"
SERVER = "<?php\necho $_GET['x'];\n"


def tree(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    return root


@pytest.mark.parametrize(
    "path", ["vendor/a.php", "tests/a.php", "src/test/a.php", "cache/a.php", "fixtures/ATest.php"]
)
def test_a_folder_or_file_name_alone_never_skips_a_file(tmp_path: Path, path: str) -> None:
    assert select(tree(tmp_path, {path: SERVER})).checked == [path]


def test_what_is_skipped_is_counted_with_its_reason(tmp_path: Path) -> None:
    repo = tree(tmp_path / "r", {
        "a.php": SERVER,
        "src/ATest.php": TESTCASE,
        "tests/Feature/B.php": "<?php\nit('works', function () {});\n",
        "lib/autoload.php": "<?php\n", "lib/composer/installed.json": "{}", "lib/x/y.php": SERVER,
        "cache/v.php": "<?php echo 1; ?>\n<?php /**PATH /x/y.blade.php ENDPATH**/ ?>",
        "view.latte": "{$x}",
        "readme.md": "x",
    })  # fmt: skip
    (repo / "out.php").symlink_to("/etc/passwd")
    found = select(repo)
    assert found.checked == ["a.php"]
    assert found.skipped == {
        TEST: ["src/ATest.php", "tests/Feature/B.php"],
        PACKAGE: ["lib/autoload.php", "lib/x/y.php"],
        GENERATED: ["cache/v.php"],
        OTHER: ["view.latte"],
        LINK: ["out.php"],
    }
    assert all(reason in found.note() for reason in found.skipped)


# ---------- --scan ----------


def scan(repo: Path, runner: object = run) -> tuple[object, list[tuple[str, str]]]:
    """Everything it reports; which group each is in: test_php_flow.py (Task 120)."""
    found = discover(repo, "php-scan", language="php", runner=runner)  # type: ignore[arg-type]
    hits = [f for s in (found.sarif, found.rest) if s for f in parse_sarif(s, "x").findings]
    return found, sorted((f.category, f.location) for f in hits)


def test_scan_reports_each_bug_once_and_says_what_it_left_out(docker: None, tmp_path: Path) -> None:
    repo = tree(tmp_path, {
        "composer.json": "{}",
        "src/A.php": "<?php\nclass A {\n"
        " function f($db, $n) {\n  $q = \"SELECT * FROM t WHERE n = '$n'\";\n"
        "  return DB::select(DB::raw($q));\n }\n"
        " function key($c, $id) { return $c->get(\"user:$id\"); }\n"
        " function sh($f) { system('ls ' . $f); }\n}\n",
        "page.phtml": "<td><?= $row['id'] ?></td>\n<td><?= $row['name'] ?></td>\n"
        "<td><?= htmlspecialchars($row['name']) ?></td>\n",
        "v.blade.php": "<p>{{ $x }}</p>\n<p>{!! $x !!}</p>\n",
        "v.html.twig": "<p>{{ x }}</p>\n<p>{{ x|raw }}</p>\n",
    })  # fmt: skip
    found, hits = scan(repo)
    # Task 120 (D-134): `$row['id']` is listed too, its name proves nothing
    assert hits == [("CWE-79", "page.phtml:1"), ("CWE-79", "page.phtml:2"),
                    ("CWE-79", "v.blade.php:2"),
                    ("CWE-79", "v.html.twig:2"), ("CWE-89", "src/A.php:5")]  # fmt: skip
    text = repr(found)
    for words in ("command injection (CWE-78)", "does not mean the code is secure", "IDOR"):
        assert words in text, words


@pytest.mark.parametrize(
    "result",
    [
        SandboxResult(2, "", "boom", False, 1.0, "c"),
        SandboxResult(0, "not json", "", False, 1.0, "c"),
        SandboxResult(None, "", "", True, 1.0, "c"),
    ],
)
def test_a_scanner_error_is_never_nothing_found(tmp_path: Path, result: SandboxResult) -> None:
    def broken(spec: SandboxSpec) -> SandboxResult:
        return result

    found, hits = scan(tree(tmp_path, {"a.php": SERVER}), broken)
    assert hits == [] and "error:" in found.scanners[0].status  # type: ignore[attr-defined]


def test_no_php_file_is_an_error_and_codeql_is_refused(tmp_path: Path) -> None:
    found, _ = scan(
        tree(tmp_path, {"a.js": "1"}), lambda spec: SandboxResult(1, "", "", False, 1.0, "c")
    )
    assert "no PHP file to check" in found.scanners[0].status  # type: ignore[attr-defined]
    with pytest.raises(ValueError, match=re.escape(CODEQL_PYTHON_ONLY)):
        discover(tmp_path, "x", language="php", codeql_repo="a/b")


def test_a_file_php_cannot_read_is_an_error(docker: None, tmp_path: Path) -> None:
    found, hits = scan(tree(tmp_path, {"a.php": SERVER, "b.php": "<?php\nfunction ( { $$$ ;\n"}))
    assert hits == [("CWE-79", "a.php:2")]
    assert "could not fully read 1 of 2" in found.scanners[0].status  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("line", "value"),
    [
        ("private const PAYLOAD = 'a\\'b';", "a'b"),
        ("private const PAYLOAD = \"a' OR 'b\";", "a' OR 'b"),
        ('private const PAYLOAD = "a$b";', None),  # PHP would put a variable in
        ('private const PAYLOAD = "a\\n";', None),  # or change it
        ('private const PAYLOAD = "a" . "b";', None),
    ],
)
def test_reds_payload_is_read_only_when_it_means_what_it_says(line: str, value: str | None) -> None:
    assert get_pack("php").payload_value(line) == value
