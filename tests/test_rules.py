"""Task 066: the Gate 3 re-scan rules in taint mode, run for real on annotated cases.

testapps/rule_cases/*.py mark each required hit with `# ruleid: <rule id>` on the line above it,
and each line that must stay quiet with `# ok: <rule id>`; the *.js cases do the same with `//`
for JavaScript's rules (Task 100 push 5), which live in rules/javascript/. The pinned Semgrep
image scans the cases in the locked-down sandbox, through the same scan_tree() the verifier
uses, and the hits must equal the required lines exactly: a miss and an extra hit both fail.
"""

import re
import shutil
from pathlib import Path

import pytest

from autosp.usage import UsageLog
from autosp.verifier.rescan import RULES_DIR, load_scanner, rules_for, scan_tree

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "testapps" / "rule_cases"
ANNOTATION = re.compile(r"^\s*(?:#|//)\s*(ruleid|ok):\s*(\S+)\s*$")
RULE_IDS = {
    "python": {
        "autosp.cwe89.sql-built-from-strings",
        "autosp.cwe79.html-built-from-unescaped-input",
        "autosp.cwe78.command-built-from-input",
    },
    "javascript": {
        "autosp.cwe89.js-sql-built-from-strings",
        "autosp.cwe78.js-command-built-from-input",
        "autosp.cwe78.js-command-text-from-input",
        "autosp.cwe79.js-html-built-from-unescaped-input",
    },
}
SUFFIX = {"python": "*.py", "javascript": "*.js"}
CWES = {"python": {"CWE-78", "CWE-79", "CWE-89"}, "javascript": {"CWE-78", "CWE-79", "CWE-89"}}


def annotations(language: str) -> tuple[set[tuple[str, str, int]], set[tuple[str, str, int]]]:
    """(rule, file, line) the rules must report, and those they must not."""
    required: set[tuple[str, str, int]] = set()
    quiet: set[tuple[str, str, int]] = set()
    for path in sorted(CASES.glob(SUFFIX[language])):
        pending: list[tuple[str, str]] = []  # stacked annotations all name the next code line
        for number, text in enumerate(path.read_text("utf-8").splitlines(), start=1):
            match = ANNOTATION.match(text)
            if match:
                kind, rule = match.groups()
                assert rule in RULE_IDS[language], f"{path.name}:{number}: unknown rule {rule}"
                pending.append((kind, rule))
                continue
            for kind, rule in pending:
                (required if kind == "ruleid" else quiet).add((rule, path.name, number))
            pending = []
    return required, quiet


@pytest.mark.parametrize("language", sorted(RULE_IDS))
def test_every_rule_has_cases_both_ways(language: str) -> None:
    required, quiet = annotations(language)
    for rule in RULE_IDS[language]:
        assert sum(r == rule for r, _, _ in required) >= 8, rule  # 4 forms x inline/variable
        assert any(r == rule for r, _, _ in quiet), rule


def test_rule_files_are_taint_mode() -> None:
    paths = sorted(RULES_DIR.glob("*.yml")) + sorted(rules_for("javascript").glob("*.yml"))
    assert len(paths) == 6
    for path in paths:
        assert "mode: taint" in path.read_text("utf-8"), path.name


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("language", sorted(RULE_IDS))
def test_rules_match_the_annotated_cases_exactly(language: str) -> None:
    from autosp.sandbox import run

    def copy_cases(dst: Path) -> None:
        shutil.copytree(CASES, dst, dirs_exist_ok=True)

    scan = scan_tree(copy_cases, runner=run, usage=UsageLog(), job_id="j", finding_id="rules",
                     scanner=load_scanner(), rules=rules_for(language))  # fmt: skip
    assert scan.ok, scan.error
    got = {(h.rule, h.path, h.line) for h in scan.hits}
    required, quiet = annotations(language)
    assert not (got & quiet), f"reported on lines marked ok: {sorted(got & quiet)}"
    assert not (required - got), f"missed: {sorted(required - got)}"
    assert not (got - required), f"unexpected hits: {sorted(got - required)}"
    assert {h.severity for h in scan.hits} == {"ERROR"}
    assert {h.cwe for h in scan.hits} == CWES[language]


def test_typescripts_rules_are_javascripts_for_typescript_files() -> None:
    """Task 203 (D-203): copies that must not drift; only the languages line differs, and the
    audit inventory adds the method rule."""
    js, ts = rules_for("javascript"), rules_for("typescript")
    assert ts != RULES_DIR and {p.name for p in ts.glob("*.yml")} == {
        p.name for p in js.glob("*.yml")
    }
    old, new = "languages: [javascript]", "languages: [typescript, javascript]"
    for path in js.glob("*.yml"):
        assert path.read_text("utf-8").replace(old, new) == (ts / path.name).read_text("utf-8")
    inventory = (js / "audit" / "inventory.yml").read_text("utf-8").replace(old, new)
    assert (ts / "audit" / "inventory.yml").read_text("utf-8").startswith(inventory)


@pytest.mark.usefixtures("docker")
def test_typescripts_rules_match_javascripts_cases(tmp_path: Path) -> None:
    from autosp.sandbox import run

    def copy_cases(dst: Path) -> None:
        for path in CASES.glob("*.js"):
            shutil.copyfile(path, dst / f"{path.stem}.ts")

    scan = scan_tree(copy_cases, runner=run, usage=UsageLog(), job_id="j", finding_id="rules",
                     scanner=load_scanner(), rules=rules_for("typescript"))  # fmt: skip
    assert scan.ok, scan.error
    required, _ = annotations("javascript")
    assert {(h.rule, h.path, h.line) for h in scan.hits} == {
        (rule, name.replace(".js", ".ts"), line) for rule, name, line in required
    }


PACKED = """\
import { TABLE } from "./tables";
export const typed = ({ dir, name }: { dir: string; name: string }): Row[] => {
  return db.all(`SELECT 1 FROM t WHERE n = '${name}'`); // BAD
};
export const all = ({ name = "x" }: { name?: string } = {}) =>
  db.all(`SELECT 1 FROM t WHERE n = '${name}'`); // BAD
export class Store {
  find({ by: { name } }: Query): Row[] {
    const sql = "SELECT 1 FROM t WHERE n = '" + name + "'";
    return this.db.all(sql); // BAD
  }
}
export const imported = ({ name }: { name: string }) => db.all(`SELECT 1 FROM ${TABLE}`, [name]);
export const loop = ({ name }: { name: string }) => {
  for (const i of [1, 2]) db.all(`SELECT ${i} FROM t WHERE n = ?`, [name]);
};
"""


@pytest.mark.usefixtures("docker")
def test_typed_parameters_taken_apart_are_inputs() -> None:
    """D-208: found on a real app, whose exported functions take `({ a, b }: { ... })`."""
    from autosp.sandbox import run

    def build(dst: Path) -> None:
        (dst / "a.ts").write_text(PACKED)

    scan = scan_tree(build, runner=run, usage=UsageLog(), job_id="j", finding_id="rules",
                     scanner=load_scanner(), rules=rules_for("typescript"))  # fmt: skip
    assert scan.ok, scan.error
    bad = {n for n, text in enumerate(PACKED.splitlines(), 1) if text.endswith("// BAD")}
    assert {h.line for h in scan.hits} == bad
