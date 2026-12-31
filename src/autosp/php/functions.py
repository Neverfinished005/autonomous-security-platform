"""Which PHP function a finding is in, for grouping (Task 120, D-137).

PHP's own tokenizer reads the files in the sandbox (guard.read); no repo code runs. A finding is
known by its line only, so whenever a line does not say for certain which function it is in, the
answer is "unclear" and the finding runs alone. A template has no functions: alone too.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from autosp.grouping import Where
from autosp.models import Finding
from autosp.node.functions import _candidates, _read
from autosp.php import guard
from autosp.php.source import Token, close
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.usage import SandboxUsage, UsageLog

SUFFIXES = tuple(s for s in guard.PHP_FILES if s != ".phar")
Runner = Callable[[SandboxSpec], SandboxResult]


def ranges(tokens: list[Token]) -> list[tuple[int, int, str]]:
    """(first line, last line, name) of every function, method, closure and arrow function."""
    out: list[tuple[int, int, str]] = []
    for i, t in enumerate(tokens):
        if t.kind == "T_FN":
            end, depth = i, 0
            for end in range(i + 1, len(tokens)):
                kind = tokens[end].kind
                depth += kind in ("(", "[", "{", "T_CURLY_OPEN", "T_DOLLAR_OPEN_CURLY_BRACES")
                depth -= kind in (")", "]", "}")
                if depth < 0 or (depth == 0 and kind in (",", ";")):
                    break
            out.append((t.line, tokens[max(end - 1, i)].line, "function"))
            continue
        if t.kind != "T_FUNCTION" or (i and tokens[i - 1].kind == "T_USE"):
            continue
        at, name = i + 1, "function"
        while at < len(tokens) and tokens[at].kind != "(":
            name = tokens[at].text
            at += 1
        body = close(tokens, at) + 1
        while body < len(tokens) and tokens[body].kind not in ("{", ";"):
            if tokens[body].kind == "(":  # `use (...)`
                body = close(tokens, body)
            body += 1
        if body < len(tokens) and tokens[body].kind == "{":
            out.append((t.line, tokens[close(tokens, body)].line, name))
    return out


def innermost(found: list[tuple[int, int, str]], line: int) -> tuple[str | None, str]:
    """`<name>@<first line>` of the function that surely holds the line; else None and why."""
    if any(first < last and line in (first, last) for first, last, _ in found):
        return None, "a function starts or ends on the line"
    if any(first == last == line for first, last, _ in found):
        return None, "the line holds a function of its own"
    around = [r for r in found if r[0] < line < r[1]]
    if not around:
        return None, "outside any function"
    first, _, name = max(around, key=lambda r: (r[0], -r[1]))
    return f"{name}@{first}", ""


def locate(
    findings: list[Finding],
    repo: Path,
    *,
    image: str,
    runner: Runner,
    usage: UsageLog,
    job_id: str,
) -> tuple[Where, dict[str, str]]:
    """(finding id -> "<file>:<function>", finding id -> why it is unclear)."""
    where: Where = {}
    unclear: dict[str, str] = {}
    sources: dict[str, tuple[str, str]] = {}
    candidates = _candidates(findings, SUFFIXES)
    for rel, members in candidates.items():
        source = None if rel.endswith(guard.TEMPLATES) else _read(repo, rel)
        if source is None:
            why = "a template has no functions" if rel.endswith(guard.TEMPLATES) else "unreadable"
            unclear.update({f.finding_id: why for f, _ in members})
        else:
            sources[rel] = (rel, source)

    def record(result: SandboxResult, spec: SandboxSpec) -> None:
        usage.record(SandboxUsage(job_id, "-", "grouping", result.wall_seconds, float(spec.cpus)))

    try:
        files = guard.read(sources, image, runner, record)
        failed = ""
    except (guard.GuardError, OSError) as exc:
        files, failed = {}, str(exc)
    for rel in sources:
        file = files.get(rel)
        why = failed or (file.error if file else None) or ""
        found = ranges(file.tokens) if file and not why else []
        for f, line in candidates[rel]:
            name, reason = (
                (None, f"the functions could not be read: {why}") if why else innermost(found, line)
            )
            if name is None:
                unclear[f.finding_id] = reason
            else:
                where[f.finding_id] = f"{rel}:{name}"
    return where, unclear
