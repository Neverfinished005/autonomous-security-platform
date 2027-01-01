"""Which JavaScript function a finding is in, for grouping (Task 114, D-121).

The pinned Semgrep gives every function's first and last line (rules/javascript/functions); autosp
adds no JavaScript parser. A finding is known by its line only, so whenever a line does not say for
certain which function it is in, the answer is "unclear" and the finding runs alone.
"""

from __future__ import annotations

import re
import shutil
from collections import defaultdict
from collections.abc import Callable
from pathlib import Path

from autosp.grouping import Where, split_location
from autosp.models import Finding
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.usage import UsageLog
from autosp.verifier.rescan import RULES_DIR, Scan, ScannerConfig, load_scanner, scan_tree

FUNCTION_RULES = RULES_DIR / "javascript" / "functions"
SUFFIXES = (".js", ".cjs", ".mjs", ".jsx")
Range = tuple[int, int]
Runner = Callable[[SandboxSpec], SandboxResult]

# A one-line callback given straight to one of these runs as part of the code around it
_ARRAY_CALLBACK = re.compile(
    r"\.\s*(?:map|flatMap|filter|forEach|some|every|find|findIndex|reduce)\(\s*"
    r"(?:\([^()]*\)|[\w$]+)\s*=>"
)
# Text that starts a function. Too many matches only means fewer groups.
_LOOKS_LIKE_FUNCTION = re.compile(
    r"=>|\bfunction\b|"
    r"^\s*(?:(?:async|static|get|set)\s+)*\*?\s*(?!(?:if|for|while|switch|catch|with)\b)"
    r"[#\w$\[\]\"'.]+\s*\([^;]*\)\s*\{\s*$"
)
_NAME = re.compile(
    r"\bfunction\s*\*?\s*([\w$]+)|\b(?:const|let|var)\s+([\w$]+)\s*=|"
    r"([\w$]+)\s*[=:]\s*(?:async\b|function\b|\()|^\s*(?:async\s+|static\s+)*([#\w$]+)\s*\("
)


def innermost(source: str, functions: list[Range], line: int) -> tuple[Range | None, str]:
    """The innermost function holding `line`; None and the reason when that is not certain."""
    lines = source.splitlines()
    if not 1 <= line <= len(lines):
        return None, "the line is not in the file"
    if any(first < last and line in (first, last) for first, last in functions):
        return None, "a function starts or ends on the line"
    on_line = functions.count((line, line))
    if on_line != len(_ARRAY_CALLBACK.findall(lines[line - 1])):
        return None, "the line holds a function of its own"
    around = [(first, last) for first, last in functions if first < line < last]
    if not around:
        return None, "outside any function"
    best = max(around, key=lambda r: (r[0], -r[1]))
    starts = {first for first, _ in functions}
    for number in range(best[0] + 1, line + 1):
        text = lines[number - 1]
        if text.lstrip().startswith(("//", "/*", "*")) or number in starts:
            continue
        if _LOOKS_LIKE_FUNCTION.search(text):
            return None, f"line {number} looks like a function the scanner did not report"
    return best, ""


def _label(source: str, first: int) -> str:
    """For people: the function's name if its first line shows one, and always that line."""
    found = _NAME.search(source.splitlines()[first - 1])
    name = next((g for g in found.groups() if g), "function") if found else "function"
    return f"{name}@{first}"


def _candidates(
    findings: list[Finding], suffixes: tuple[str, ...] = SUFFIXES
) -> dict[str, list[tuple[Finding, int]]]:
    """Per file, the findings that could group: two or more of one class in it."""
    same: dict[tuple[str, str], list[tuple[Finding, int]]] = defaultdict(list)
    for f in findings:
        parsed = split_location(f.location)
        if parsed is not None and parsed[0].endswith(suffixes):
            same[(parsed[0], f.category)].append((f, parsed[1]))
    out: dict[str, list[tuple[Finding, int]]] = defaultdict(list)
    for (rel, _), members in same.items():
        if len(members) > 1:
            out[rel] += members
    return out


def _read(repo: Path, rel: str) -> str | None:
    root = repo.resolve()
    path = (root / rel).resolve()
    if root not in path.parents or not path.is_file():
        return None
    try:
        return path.read_text("utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def locate(
    findings: list[Finding],
    repo: Path,
    *,
    runner: Runner,
    usage: UsageLog,
    job_id: str,
    scanner: ScannerConfig | None = None,
) -> tuple[Where, dict[str, str]]:
    """(finding id -> "<file>:<function>", finding id -> why it is unclear). Findings that nothing
    could group with are in neither."""
    where: dict[str, str] = {}
    unclear: dict[str, str] = {}
    sources: dict[str, str] = {}
    candidates = _candidates(findings)
    for rel, members in candidates.items():
        source = _read(repo, rel)
        if source is None:
            unclear.update({f.finding_id: "the file can't be read" for f, _ in members})
        else:
            sources[rel] = source
    if not sources:
        return where, unclear
    config = scanner or load_scanner()

    def scan(rels: list[str]) -> Scan:
        def build(dst: Path) -> None:
            for rel in rels:
                (dst / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(repo / rel, dst / rel)
            (dst / ".semgrepignore").write_text("", "utf-8")  # no default ignore list

        return scan_tree(
            build, runner=runner, usage=usage, job_id=job_id, finding_id="-", scanner=config,
            rules=FUNCTION_RULES, verify=True,
        )  # fmt: skip

    rels = sorted(sources)
    together = scan(rels)
    for rel in rels:
        # one file with a problem must not decide for the others
        result = together if together.ok or len(rels) == 1 else scan([rel])
        functions = [(h.line, h.end_line) for h in result.hits if h.path == rel]
        for f, line in candidates[rel]:
            if not result.ok:
                unclear[f.finding_id] = f"the functions could not be read: {result.error}"
                continue
            found, why = innermost(sources[rel], functions, line)
            if found is None:
                unclear[f.finding_id] = why
            else:
                where[f.finding_id] = f"{rel}:{_label(sources[rel], found[0])}"
    return where, unclear
