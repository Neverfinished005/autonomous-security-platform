"""Which re-scan hits are the finding itself (Task 111, D-118; JavaScript only).

The re-scan's usual comparison is by rule, file and enclosing Python function. A JavaScript file has
no function there, so any other hit of the same rule in the file read as "original finding still
reported" and a correct fix was rejected.

Here the finding is the hit on its own line, and lines are followed through a text diff of the file.
After the fix, a hit of the same rule in that file is one of:

  still    on the finding's line, on a changed, moved or new line, or newly reported -> NOT_FIXED
  left     on an unchanged line the rule already reported, and nothing the fix did could change what
           that line prints: another finding, named in the report, not called safe
  unclear  the same, but with a doubt -> a human decides, never a pass

A hit counts as `left` only if the fix changed nothing but the finding's own lines, apart from added
code that sets no name the file already uses. This module reads text, not JavaScript: every rule
here errs towards `unclear`.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from autosp.verifier.rescan import Hit

_ID = re.compile(r"[A-Za-z_$][\w$]*")
# `=`, `+=`, `??=` and the like; never `==`, `!=`, `<=`, `>=` or `=>`
_ASSIGN = re.compile(r"[-+*/%|&^?<>]{0,3}(?<![=!<>])=(?![=>])|(?:<<|>>>?)=(?!=)")
_TARGET = re.compile(r"[\w$]+(?:\s*\??\.\s*[\w$]+|\s*\[[^\[\]]*\])*\s*$")  # a.b[c], just before `=`
# the start of an HTML tag up to an attribute's name: `<a href="${x}" title` before its `=`
_ATTRIBUTE = re.compile(
    r"<[A-Za-z][\w-]*(?:\s+[\w:-]+(?:=\"(?:[^\"$`;]|\$\{[^{}]*\})*\")?)*\s+[\w:-]+$"
)
_DECLARED = re.compile(
    r"\b(?:function\s*\*?|class)\s*([\w$]+)|\b(?:let|var|const)\s+([^=;]+)|\bimport\b([^;'\"]*)"
)
# calls and operators that change a value in place: every name on the line counts
_MUTATES = re.compile(
    r"\+\+|--|\bdelete\b|\.\s*(?:push|unshift|splice|pop|shift|sort|reverse|fill|set|add|append|"
    r"assign|defineProperty|defineProperties|setPrototypeOf|copyWithin)\s*\("
)
_KEYWORDS = frozenset(
    "as async await break case catch class const continue default delete do else export extends "
    "finally for from function if import in instanceof let new null of require return static super "
    "switch this throw true false try typeof undefined var void while with yield".split()
)


@dataclass
class Match:
    still: list[str] = field(default_factory=list)
    left: list[str] = field(default_factory=list)
    unclear: list[str] = field(default_factory=list)


def _lines(hit: Hit) -> range:
    return range(hit.line, max(hit.line, hit.end_line) + 1)


def _text(source: list[str], lines: range) -> str:
    return " ".join(" ".join(source[n - 1] for n in lines if n <= len(source)).split())


def _names(code: str) -> set[str]:
    return set(_ID.findall(code)) - _KEYWORDS


def _sets(code: str) -> set[str]:
    """Names this code may set, declare or change in place: too many rather than too few."""
    names: set[str] = set()
    for found in _DECLARED.finditer(code):
        names |= _names(" ".join(g for g in found.groups() if g))
    for line in code.splitlines():
        if _MUTATES.search(line):
            names |= _names(line)
    for found in _ASSIGN.finditer(code):
        left = code[: found.start()]
        if _ATTRIBUTE.search(left[-400:]):
            continue
        target = _TARGET.search(left[-400:])
        names |= _names(target[0] if target else code)  # `{a, b} = x`: every name counts
    return names


def _known(source: list[str]) -> set[str]:
    """Names in the file, leaving out lines that are only a comment."""
    return _names("\n".join(s for s in source if not s.lstrip().startswith(("//", "/*", "* "))))


def _doubts(old: list[str], new: list[str], finding: set[int]) -> list[str]:
    """Why a hit left in the file might not be the separate, unchanged finding it looks like."""
    known = _known(old)
    for tag, a1, a2, b1, b2 in SequenceMatcher(None, old, new, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        if other := sorted(n for n in range(a1 + 1, a2 + 1) if n not in finding):
            return [f"the fix also changes line {other[0]}, which is not the finding's"]
        # what the finding's old lines set counts too: later code may have relied on it
        touched = _sets("\n".join(old[a1:a2])) | _sets("\n".join(new[b1:b2]))
        if reused := sorted(touched & known):
            return [f"the fix sets or changes {reused[0]!r}, which the file already uses"]
    return []


# PHP (Task 119): a function's variables are its own, so what a fix does to them can't reach another
# function. These can: a property, a static or global, a reference, a superglobal.
_SHARED = re.compile(
    r"(?:->|::)\s*[\w$]+(?:\s*\[[^\[\]]*\])*\s*(?:[-+*/%.|&^?<>]{0,3}=(?![=>])|\+\+|--)"
    r"|::\s*\$|\bglobal\b|\bstatic\s+\$|&\s*\$|\$GLOBALS|\$_[A-Z]+|\bextract\b|\bdefine\b"
)


def _elsewhere(old: list[str], new: list[str], hit: int, functions: list[tuple[int, int]]) -> bool:
    """Every change is inside one function, the hit is in another, and nothing they share is set."""
    ops = [
        o for o in SequenceMatcher(None, old, new, autojunk=False).get_opcodes() if o[0] != "equal"
    ]
    if not ops:
        return False
    first = min(a1 for _, a1, _, _, _ in ops) + 1
    last = max(max(a2, a1 + 1) for _, a1, a2, _, _ in ops)
    around = [f for f in functions if f[0] < first and last <= f[1]]
    if not around:
        return False
    inner = max(around)
    if inner[0] <= hit <= inner[1] or not any(a <= hit <= b for a, b in functions):
        return False
    text = "\n".join(line for _, a1, a2, b1, b2 in ops for line in (*old[a1:a2], *new[b1:b2]))
    return _SHARED.search(text) is None


def match(
    path: str,
    line: int,
    anchors: list[Hit],
    before: list[Hit],
    after: list[Hit],
    old_source: str,
    new_source: str,
    other_files: list[str],
    functions: list[tuple[int, int]] | None = None,
) -> Match:
    """`anchors`: the original hits near the finding. `other_files`: what else the fix changes.
    `functions`: the original file's function lines, for a language where a function's variables
    are its own (PHP)."""
    out = Match()
    on_line = [h for h in anchors if line in _lines(h)]
    finding = on_line or anchors
    rules = {h.rule for h in finding}
    old, new = old_source.splitlines(), new_source.splitlines()
    same: dict[int, int] = {}  # a line after the fix -> the same, unchanged line before it
    for a, b, size in SequenceMatcher(None, old, new, autojunk=False).get_matching_blocks():
        same.update({b + k + 1: a + k + 1 for k in range(size)})

    was = Counter((h.rule, h.line) for h in before if h.path == path)
    now = Counter((h.rule, h.line) for h in after if h.path == path)
    finding_lines = {(h.rule, h.line) for h in finding}
    # none on the finding's line and several near it: which is it? All still there: not fixed
    unsure = not on_line and len(anchors) > 1
    unmoved = {(h.rule, same.get(h.line)) for h in after if h.path == path}
    unsure = unsure and not finding_lines <= unmoved
    own = {n for h in finding for n in _lines(h)}
    texts = {_text(old, _lines(h)) for h in finding}
    doubts: list[str] | None = None
    seen: set[tuple[str, int]] = set()
    for h in sorted((h for h in after if h.path == path), key=lambda h: (h.line, h.rule)):
        if h.rule not in rules or (h.rule, h.line) in seen:
            continue
        seen.add((h.rule, h.line))
        where = f"{h.rule} at {path}:{h.line}"
        origin = same.get(h.line)
        unchanged = origin is not None and all(
            same.get(n) == origin + (n - h.line) for n in _lines(h)
        )
        if origin is None or not unchanged:
            out.still.append(f"{where} (a changed, moved or new line)")
        elif (h.rule, origin) in finding_lines and not unsure:
            out.still.append(where)
        elif now[(h.rule, h.line)] > was[(h.rule, origin)]:
            out.still.append(f"{where} (not reported before the fix)")
        else:
            why: list[str] = []
            if unsure:
                why.append(f"no hit is on the finding's own line {line}, and several are near it")
            if own & {origin + (n - h.line) for n in _lines(h)}:
                why.append("it overlaps the finding's own lines")
            if _text(new, _lines(h)) in texts:
                why.append("it has the same text as the finding's line")
            if other_files:
                why.append(f"the fix also changes {other_files[0]}")
            if functions is None or not _elsewhere(old, new, origin, functions):
                if doubts is None:
                    doubts = _doubts(old, new, own)
                why += doubts
            if why:
                out.unclear.append(f"{where}: {'; '.join(why)}")
            else:
                out.left.append(where)
    return out
