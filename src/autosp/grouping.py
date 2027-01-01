"""Root-cause grouping (Task 046, Phase A3): which findings share one fix. Decided in code.

Findings group when they have the same class and their reported location sits in the same
enclosing function (Python `ast`). Two findings at the exact same file:line never reach this point:
triage already suppresses the second as a duplicate, with its reason recorded. An unparseable file,
a location outside any function and dependency findings run alone. Every input finding comes out in
exactly one plan item; grouping never drops one. No model is involved.

JavaScript's functions are found by the pinned scanner (node/functions.py, Task 114, D-121), which
the pipeline hands to plan() as `where`; PHP's by its own tokenizer (php/functions.py, D-137).
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

from autosp.ingest.sca import SCA_CATEGORY
from autosp.models import Finding

Where = dict[str, str]  # finding id -> "<file>:<function>"; not in it: runs alone
MAX_GROUP = 10  # keeps the PR reviewable; a larger set becomes several groups


@dataclass(frozen=True)
class PlanItem:
    findings: tuple[Finding, ...]
    key: str | None = None  # "<class>:<file>:<function>"; None means the finding runs alone


def split_location(location: str) -> tuple[str, int] | None:
    head, sep, tail = location.rpartition(":")
    return (head.replace("\\", "/"), int(tail)) if sep and tail.isdigit() else None


def _innermost(tree: ast.AST, line: int) -> str | None:
    """Qualified name of the innermost function containing `line`."""
    best: tuple[int, str] | None = None

    def walk(node: ast.AST, prefix: str) -> None:
        nonlocal best
        for child in ast.iter_child_nodes(node):
            name = prefix
            if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                name = f"{prefix}{child.name}."
                is_function = not isinstance(child, ast.ClassDef)
                end = child.end_lineno or child.lineno
                if is_function and child.lineno <= line <= end:
                    if best is None or child.lineno >= best[0]:
                        best = (child.lineno, name[:-1])
            walk(child, name)

    walk(tree, "")
    return best[1] if best else None


def enclosing_function(repo: Path, location: str) -> str | None:
    """`<file>:<function>` for a location, or None when it can't be told for certain."""
    parsed = split_location(location)
    if parsed is None:
        return None
    rel, line = parsed
    root = repo.resolve()
    path = (root / rel).resolve()
    if root not in path.parents or not path.is_file():
        return None
    try:
        tree = ast.parse(path.read_text("utf-8"))
    except (SyntaxError, UnicodeDecodeError, ValueError):
        return None
    function = _innermost(tree, line)
    return f"{rel}:{function}" if function else None


def plan(findings: list[Finding], repo: Path, where: Where | None = None) -> list[PlanItem]:
    """Every finding exactly once, in first-seen order. Groups have 2 to MAX_GROUP members.
    `where`: each finding's function, already known; None: read the repo's Python."""
    keyed: dict[str, list[Finding]] = {}
    order: list[str | Finding] = []
    for f in findings:
        if f.category == SCA_CATEGORY:
            function = None
        elif where is not None:
            function = where.get(f.finding_id)
        else:
            function = enclosing_function(repo, f.location)
        if function is None:
            order.append(f)
            continue
        key = f"{f.category}:{function}"
        if key not in keyed:
            keyed[key] = []
            order.append(key)
        keyed[key].append(f)
    items: list[PlanItem] = []
    for entry in order:
        if isinstance(entry, Finding):
            items.append(PlanItem((entry,)))
            continue
        members = keyed[entry]
        for start in range(0, len(members), MAX_GROUP):
            chunk = tuple(members[start : start + MAX_GROUP])
            items.append(PlanItem(chunk, entry if len(chunk) > 1 else None))
    return items
