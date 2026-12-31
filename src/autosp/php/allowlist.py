"""A sort column checked against a fixed list, in PHP: a human decides (Task 119, D-132).

As for JavaScript (verifier/js_allowlist.py, D-122). A column name can't be a bound value, so the
right fix for `ORDER BY $sort` keeps building SQL from a string and Gate 3 rejects it. One strict
shape of that fix is recognised, with PHP's own tokens:

  private const COLUMNS = ['id', 'price'];              plain names, in this class (or written in
                                                        the check itself)
  if (!in_array($sort, self::COLUMNS, true)) {          exactly this check, strict, not inside any
      throw new InvalidArgumentException('...');        other block, before the SQL; it throws
  }
  ... "ORDER BY $sort" ...                              after it $sort is only read into the text

It only turns those NOT_FIXED rejections into NEEDS_HUMAN_REVIEW, never into a pass. Anything it is
not sure of is not recognised, which leaves NOT_FIXED. A fix that picks SQL text from a fixed list
some other way (`match`, `self::COLUMNS[$sort]`) goes to a human as well (`picks`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from autosp.models import Finding, VerificationOutcome
from autosp.php import source
from autosp.php.source import Function, Token
from autosp.verifier.js_allowlist import CHECKLIST

VO = VerificationOutcome
STILL = "SQL still built from strings"
_PLAIN = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?", re.A)
# any of these and a variable may not hold what was checked
_TRICKS = frozenset("extract parse_str eval compact settype array_walk get_defined_vars".split())
_TRICK_KINDS = frozenset("T_EVAL T_GOTO T_GLOBAL T_INCLUDE T_INCLUDE_ONCE T_REQUIRE T_REQUIRE_ONCE "
                         "T_DECLARE $".split())  # fmt: skip
_BEFORE = frozenset([".", "T_CURLY_OPEN", "T_ENCAPSED_AND_WHITESPACE", '"'])
_AFTER = frozenset([".", "}", "T_ENCAPSED_AND_WHITESPACE", '"', ";", ",", ")"])
_LOOKUPS = frozenset("in_array array_key_exists array_search array_intersect".split())


@dataclass(frozen=True)
class Checked:
    name: str
    line: int
    allowed: tuple[str, ...]
    end: int  # token position after the check


def _word(t: Token) -> str:
    return t.text.lower().removeprefix("\\")


def _text(t: Token) -> str | None:
    """A plain quoted string's text; None for anything with an escape."""
    if t.kind != "T_CONSTANT_ENCAPSED_STRING" or "\\" in t.text:
        return None
    return t.text[1:-1]


def _names(tokens: list[Token], at: int) -> tuple[tuple[str, ...], int] | None:
    """`['a', 'b']` at `at`: its plain names and the position after it."""
    if tokens[at].kind != "[":
        return None
    end, out = source.close(tokens, at), []
    inner = tokens[at + 1 : end]
    if inner and inner[-1].kind == ",":
        inner = inner[:-1]
    for i, t in enumerate(inner):
        if i % 2:
            if t.kind != ",":
                return None
            continue
        text = _text(t)
        if text is None or not _PLAIN.fullmatch(text):
            return None
        out.append(text)
    return (tuple(out), end + 1) if out and len(inner) % 2 else None


def _constant(tokens: list[Token], name: str) -> tuple[str, ...] | None:
    """`const NAME = [...]`, if the file has exactly one of that name."""
    found = [
        i for i, t in enumerate(tokens[:-3])
        if t.text == name and tokens[i + 1].kind == "=" and tokens[i + 2].kind == "["
        and any(tokens[j].kind == "T_CONST" for j in range(max(0, i - 2), i))
    ]  # fmt: skip
    if len(found) != 1:
        return None
    names = _names(tokens, found[0] + 2)
    return names[0] if names and tokens[names[1]].kind == ";" else None


def _check(tokens: list[Token], i: int, last: int) -> Checked | None:
    """The strict check that starts at token `i` (an `if`), or None."""
    t = tokens
    if i + 8 >= last or [x.kind for x in t[i : i + 3]] != ["T_IF", "(", "!"]:
        return None
    if _word(t[i + 3]) != "in_array" or t[i + 4].kind != "(" or t[i + 5].kind != "T_VARIABLE":
        return None
    if t[i + 6].kind != ",":
        return None
    at = i + 7
    listed = _names(t, at)
    if listed is None and t[at].text == "self" and t[at + 1].kind == "T_DOUBLE_COLON":
        constant = _constant(t, t[at + 2].text)
        listed = (constant, at + 3) if constant else None
    if listed is None:
        return None
    allowed, at = listed
    if [x.text.lower() for x in t[at : at + 4]] != [",", "true", ")", ")"]:
        return None
    at += 4
    braces = t[at].kind == "{"
    at += braces
    if (
        [x.kind for x in t[at : at + 2]] != ["T_THROW", "T_NEW"]
        or t[at + 3].kind != "("
        or (t[at + 2].kind not in source._NAMES)
    ):
        return None
    end = source.close(t, at + 3)
    fine = {"T_CONSTANT_ENCAPSED_STRING", "T_LNUMBER", ","}
    if any(x.kind not in fine for x in t[at + 4 : end]) or t[end + 1].kind != ";":
        return None
    if braces and t[end + 2].kind != "}":
        return None
    after = end + 2 + braces
    if after < last and t[after].kind in ("T_ELSE", "T_ELSEIF"):
        return None
    return Checked(t[i + 5].text, t[i].line, allowed, after)


def checks(tokens: list[Token], f: Function) -> list[Checked]:
    """The strict checks directly in this function's body, whose value is only read afterwards."""
    body = tokens[f.first : f.last]
    if any(t.kind in _TRICK_KINDS or _word(t) in _TRICKS for t in body):
        return []
    if any(tokens[i + 1].kind == "T_VARIABLE" for i in range(f.first, f.last - 1)
           if tokens[i].kind == "$" or tokens[i].text == "${"):  # fmt: skip
        return []
    for i, t in enumerate(tokens):  # PHP's own in_array, not one this file defines or imports
        if _word(t) == "in_array" and (
            tokens[i - 1].kind == "T_FUNCTION" or tokens[i + 1].kind != "("
        ):
            return []
    out, depth = [], 0
    for i in range(f.first, f.last):
        kind = tokens[i].kind
        if kind in ("(", "[") or kind in source._CURLY:
            depth += 1
        elif kind in (")", "]", "}"):
            depth -= 1
        elif depth == 0 and kind == "T_IF" and (one := _check(tokens, i, f.last)):
            uses = [j for j in range(one.end, f.last) if tokens[j].text == one.name]
            if all(
                tokens[j - 1].kind in _BEFORE and tokens[j + 1].kind in _AFTER for j in uses
            ) and not any(tokens[j].kind == "T_STRING_VARNAME" for j in uses):
                out.append(one)
    return out


def _sorts(tokens: list[Token], line: int, f: Function, name: str) -> bool:
    """The value is read into the text after ORDER BY, or into orderByRaw()."""
    for a, b in source.statements(tokens, f.first, f.last):
        if not (tokens[a].line <= line <= tokens[b - 1].line):
            continue
        for j in range(a, b):
            if tokens[j].text == name:
                before = "".join(t.text for t in tokens[a:j])
                if not re.search(r"\border\s+by\b[^()]*$|\borderByRaw\s*\([^()]*$", before, re.I):
                    return False
        return True
    return False


def for_a_human(
    finding: Finding,
    tokens: dict[str, list[Token]],
    problems: list[tuple[VerificationOutcome, str]],
    still: list[str],
    new: list[str],
) -> list[str]:
    """What to tell the human, if Gate 3 rejects this fix only for a strictly checked sort column;
    else nothing. `tokens`: the fixed files. `still`, `new`: the re-scan's hits on the finding, and
    hits the fix added."""
    path = finding.location.rpartition(":")[0]
    rejected = [text for outcome, text in problems if outcome is not VO.NEEDS_HUMAN_REVIEW]
    if finding.category != "CWE-89" or path not in tokens or new or not (rejected or still):
        return []
    if any(outcome not in (VO.NOT_FIXED, VO.NEEDS_HUMAN_REVIEW) for outcome, _ in problems):
        return []
    at = re.escape(path)
    found = [re.match(rf"{at}:(\d+): {STILL} \(", t) for t in rejected]
    found += [re.search(rf" at {at}:(\d+)(?: \(|$)", t) for t in still]
    code = tokens[path]
    out: list[str] = []
    for m in found:
        f = next((f for f in source.functions(code) if m and f.start <= int(m[1]) <= f.end), None)
        if f is None or m is None:
            return []
        good = {c.name: c for c in checks(code, f)}
        ends = max((c.end for c in good.values()), default=f.last)
        # nothing is built before the checks, and after them only from the checked values
        if source.sql_built(code, f.first, ends) or source.sql_built(
            code, ends, f.last, frozenset(good)
        ):
            return []
        used = [c for c in good.values() if any(
            t.text == c.name for t in code[c.end : f.last]
        )]  # fmt: skip
        if not used or not all(_sorts(code, int(m[1]), f, c.name) for c in used):
            return []
        for c in used:
            names = ", ".join(c.allowed)
            out.append(f"needs a human: {path}:{c.line} allows only these for {c.name}: {names}")
    return [*dict.fromkeys(out), *CHECKLIST]


def picks(old: list[Token], new: list[Token]) -> bool:
    """The new code chooses a value from a fixed list more often than the old code did."""

    def count(t: list[Token]) -> int:
        n = sum(x.kind == "T_MATCH" or _word(x) in _LOOKUPS for x in t)
        for i in range(len(t) - 3):
            if t[i].kind == "T_DOUBLE_COLON" and t[i + 2].kind == "[":
                n += 1  # self::COLUMNS[$sort]
            elif t[i].kind == "]" and t[i + 1].kind == "[":
                n += 1  # ['a' => 'b'][$sort]
        return n

    return count(new) > count(old)
