"""Task 066: the Gate 3 re-scan rules in taint mode, run for real on annotated cases.

testapps/rule_cases/*.py mark each required hit with `# ruleid: <rule id>` on the line above it,
and each line that must stay quiet with `# ok: <rule id>`. The pinned Semgrep image scans the
cases in the locked-down sandbox, through the same scan_tree() the verifier uses, and the hits
must equal the required lines exactly: a miss and an extra hit both fail.
"""

import re
import shutil
from pathlib import Path

import pytest

from autosp.usage import UsageLog
from autosp.verifier.rescan import RULES_DIR, load_scanner, scan_tree

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "testapps" / "rule_cases"
ANNOTATION = re.compile(r"^\s*#\s*(ruleid|ok):\s*(\S+)\s*$")
RULE_IDS = {
    "autosp.cwe89.sql-built-from-strings",
    "autosp.cwe79.html-built-from-unescaped-input",
    "autosp.cwe78.command-built-from-input",
}


def annotations() -> tuple[set[tuple[str, str, int]], set[tuple[str, str, int]]]:
    """(rule, file, line) the rules must report, and those they must not."""
    required: set[tuple[str, str, int]] = set()
    quiet: set[tuple[str, str, int]] = set()
    for path in sorted(CASES.glob("*.py")):
        for number, text in enumerate(path.read_text("utf-8").splitlines(), start=1):
            match = ANNOTATION.match(text)
            if match:
                kind, rule = match.groups()
                assert rule in RULE_IDS, f"{path.name}:{number}: unknown rule {rule}"
                (required if kind == "ruleid" else quiet).add((rule, path.name, number + 1))
    return required, quiet


def test_every_rule_has_cases_both_ways() -> None:
    required, quiet = annotations()
    for rule in RULE_IDS:
        assert sum(r == rule for r, _, _ in required) >= 8, rule  # 4 forms x inline/variable
        assert any(r == rule for r, _, _ in quiet), rule


def test_rule_files_are_taint_mode() -> None:
    for path in sorted(RULES_DIR.glob("*.yml")):
        assert "mode: taint" in path.read_text("utf-8"), path.name


@pytest.mark.usefixtures("docker")
def test_rules_match_the_annotated_cases_exactly() -> None:
    from autosp.sandbox import run

    def copy_cases(dst: Path) -> None:
        shutil.copytree(CASES, dst, dirs_exist_ok=True)

    scan = scan_tree(copy_cases, runner=run, usage=UsageLog(), job_id="j", finding_id="rules",
                     scanner=load_scanner())  # fmt: skip
    assert scan.ok, scan.error
    got = {(h.rule, h.path, h.line) for h in scan.hits}
    required, quiet = annotations()
    assert not (got & quiet), f"reported on lines marked ok: {sorted(got & quiet)}"
    assert not (required - got), f"missed: {sorted(required - got)}"
    assert not (got - required), f"unexpected hits: {sorted(got - required)}"
    assert {h.severity for h in scan.hits} == {"ERROR"}
    assert {h.cwe for h in scan.hits} == {"CWE-78", "CWE-79", "CWE-89"}
