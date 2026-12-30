"""A sort column checked against a fixed list: a human decides (Task 115, D-122; JavaScript only).

A column name can't be a bound value, so the right fix for `ORDER BY "${sortBy}"` keeps building
SQL from a string and Gate 3 rejects it. This module recognises one strict shape of that fix:

  const COLUMNS = ["id", "price"];                      a const list of plain names, never exported,
                                                        used only for .includes( and .join(
  if (!COLUMNS.includes(sortBy)) { throw ...; }         exactly this check; it throws, first
  db.query(`... ORDER BY "${sortBy}"`, ...)             after it: every ${...} is a checked value

It only turns those NOT_FIXED rejections into NEEDS_HUMAN_REVIEW, never into a pass. autosp has no
JavaScript parser: a small tokenizer reads the file, and anything it is not sure of is not
recognised, which leaves NOT_FIXED.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass, field

from autosp.agents.blue import BluePatch
from autosp.models import Finding, VerificationOutcome

VO = VerificationOutcome
SINKS = frozenset("query execute run get all each exec prepare raw".split())
_OPEN = {"(": ")", "[": "]", "{": "}", "${": "}$"}
_CLOSE = {v: k for k, v in _OPEN.items()}
_WORD = re.compile(r"#?[^\W\d][\w$]*|\$[\w$]*")
_NUMBER = re.compile(r"(?:0[xXbBoO][\da-fA-F_]+|\d[\d_]*(?:\.[\d_]*)?(?:[eE][+-]?\d+)?|\.\d+)n?")
_PUNCT = re.compile(
    r">>>=|\.\.\.|===|!==|\*\*=|<<=|>>=|>>>|&&=|\|\|=|\?\?=|=>|==|!=|<=|>=|&&|\|\||\?\?|\?\.(?!\d)"
    r"|\+\+|--|\+=|-=|\*=|/=|%=|&=|\|=|\^=|<<|>>|\*\*|[{}()\[\];,<>+\-*/%&|^!~?:=.@]"
)
_CHANGES = frozenset(
    "= += -= *= /= %= **= <<= >>= >>>= &= |= ^= &&= ||= ??= ++ --".split()
)  # fmt: skip
# after these words a `/` starts a regular expression
_BEFORE_REGEX = frozenset(
    "return typeof instanceof in of new delete void throw case do else yield await".split()
)
_CONTROL = frozenset("if for while switch catch with".split())
# with any of these in the file, or a `with`, `includes` or the list may not be what they look like
_TRICK_TEXT = re.compile(
    r"\beval\b|__proto__|\bdefinePropert|\bsetPrototypeOf\b|\bArray\b[^\n]{0,20}\bprototype\b"
    r"|\bprototype\b[^\n]{0,20}\bincludes\b"
)
_PLAIN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ITEM = r"(?:\w+\.)?[\"\[`]?(?:\x01|\w+)[\"\]`]?(?:\s+(?:\x02|asc|desc))?"
# the whole ORDER BY: \x01 is a checked column, \x02 a checked ASC/DESC
_ORDER_BY = re.compile(
    rf"[^\x01\x02]*\border\s+by\s+{_ITEM}(?:\s*,\s*{_ITEM})*(?:\s[^\x01\x02]*|\s*[;)][^\x01\x02]*)?",
    re.IGNORECASE,
)

CHECKLIST = (
    "check 1: every allowed name is a real column, and one users may sort by",
    "check 2: the list has every name the callers use, and the default one",
    "check 3: a refused name now throws; the caller must turn that into a proper error answer",
    "check 4: the change does nothing else",
)
NOT_REACHED = (
    "allowlist: Gate 2 can't confirm this fix: the code refused every test value before any SQL "
    "ran (that is what the note under gate2 means)"
)


class _Unsure(Exception):
    """The text could not be read for certain."""


@dataclass
class _Token:
    kind: str  # "id" | "num" | "str" | "tpl" | "end" (of a template) | "re" | "p"
    text: str
    line: int
    texts: list[str] = field(default_factory=list)  # a template's literal parts


@dataclass(frozen=True)
class Allowed:
    """One checked value in the SQL."""

    name: str
    names: tuple[str, ...]
    check_line: int
    list_line: int
    direction: bool = False


@dataclass(frozen=True)
class Statement:
    """A query call recognised as the strict shape: its lines, and each value's list."""

    first: int
    last: int
    values: tuple[Allowed, ...]


# ---------- reading the file ----------


def _tokens(source: str) -> list[_Token]:
    text = source.replace("\r\n", "\n")
    if re.search(r"[\r\u2028\u2029]|<!--|-->", text):
        raise _Unsure
    starts = [0, *(m.end() for m in re.finditer("\n", text))]
    out: list[_Token] = []
    holes: list[tuple[int, _Token]] = []  # open `${`: how many `{` are open in it, its template
    depth = 0
    i = text.index("\n") if text.startswith("#!") and "\n" in text else 0

    def line(at: int) -> int:
        return bisect_right(starts, at)

    def template(at: int, owner: _Token) -> int:
        """Read a template's text from `at` to its end or its next `${`."""
        nonlocal depth
        start = at
        while at < len(text):
            if text[at] == "\\":
                at += 2
            elif text[at] == "`":
                owner.texts.append(text[start:at])
                out.append(_Token("end", "`", line(at)))
                return at + 1
            elif text.startswith("${", at):
                owner.texts.append(text[start:at])
                out.append(_Token("p", "${", line(at)))
                holes.append((depth, owner))
                depth = 0
                return at + 2
            else:
                at += 1
        raise _Unsure

    while i < len(text):
        c = text[i]
        if c.isspace():
            i += 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = len(text) if end < 0 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i)
            if end < 0:
                raise _Unsure
            i = end + 2
        elif c in "\"'":
            m = re.compile(rf"{c}((?:[^{c}\\\n]|\\[\s\S])*){c}").match(text, i)
            if not m:
                raise _Unsure
            out.append(_Token("str", m[1], line(i)))
            i = m.end()
        elif c == "`":
            owner = _Token("tpl", "`", line(i))
            out.append(owner)
            i = template(i + 1, owner)
        elif m := _WORD.match(text, i):
            out.append(_Token("id", m[0], line(i)))
            i = m.end()
        elif m := _NUMBER.match(text, i):
            out.append(_Token("num", m[0], line(i)))
            i = m.end()
        elif c == "/" and (end := _regex_end(text, i, out)):
            out.append(_Token("re", text[i:end], line(i)))
            i = end
        elif c == "}" and holes and depth == 0:
            depth, owner = holes.pop()
            out.append(_Token("p", "}$", line(i)))
            i = template(i + 1, owner)
        elif m := _PUNCT.match(text, i):
            depth += {"{": 1, "}": -1}.get(m[0], 0)
            out.append(_Token("p", m[0], line(i)))
            i = m.end()
        else:
            raise _Unsure
    if holes:
        raise _Unsure
    return out


def _regex_end(text: str, i: int, out: list[_Token]) -> int:
    """Where the regular expression starting at `i` ends; 0 if this `/` divides."""
    last = out[-1] if out else None
    if last is not None:
        # `of`, `yield` and `await` can also be variable names
        if last.text in (")", "}", "++", "--", "of", "yield", "await") and last.kind in ("id", "p"):
            rest = text[i + 1 : (text + "\n").index("\n", i)]
            if "/" in rest:  # a division or a regular expression: can't tell
                raise _Unsure
            return 0
        if last.kind in ("num", "str", "re", "end") or last.text == "]":
            return 0
        if last.kind == "id" and (last.text not in _BEFORE_REGEX or _is_member(out, len(out) - 1)):
            return 0
    m = re.compile(r"/(?:[^/\\\[\n]|\\.|\[(?:[^\]\\\n]|\\.)*\])+/[a-z]*").match(text, i)
    if not m:
        raise _Unsure
    return m.end()


def _is_member(tokens: list[_Token], i: int) -> bool:
    """tokens[i] is a property name: a.b"""
    return i > 0 and tokens[i - 1].text in (".", "?.") and tokens[i - 1].kind == "p"


class _File:
    def __init__(self, source: str) -> None:
        if _TRICK_TEXT.search(source):
            raise _Unsure
        self.t = _tokens(source)
        self.pair: dict[int, int] = {}  # a bracket -> its partner
        self.inside: list[int] = []  # each token -> the innermost bracket around it, or -1
        stack: list[int] = []
        for i, tok in enumerate(self.t):
            if tok.kind == "p" and tok.text in _CLOSE:
                if not stack or self.t[stack[-1]].text != _CLOSE[tok.text]:
                    raise _Unsure
                start = stack.pop()
                self.pair[start], self.pair[i] = i, start
            self.inside.append(stack[-1] if stack else -1)
            if tok.kind == "p" and tok.text in _OPEN:
                stack.append(i)
        if stack:
            raise _Unsure
        words = {tok.text for tok in self.t if tok.kind == "id"}
        if "with" in words or any(
            tok.text == "Object" and not _is_member(self.t, i) and self.text(i + 1) != "."
            for i, tok in enumerate(self.t)
            if tok.kind == "id"
        ):
            raise _Unsure

    def text(self, i: int) -> str:
        """The token's text; strings, templates and the file's ends read as nothing."""
        if not 0 <= i < len(self.t) or self.t[i].kind not in ("id", "p"):
            return ""
        return self.t[i].text

    def reads(self, i: int, *texts: str) -> bool:
        return all(self.text(i + n) == text for n, text in enumerate(texts))

    def uses(self, name: str, first: int, last: int) -> Iterator[int]:
        """Every place in [first, last] that names it, property names (`a.name`) aside."""
        for i in range(first, last + 1):
            if self.t[i].kind == "id" and self.t[i].text == name and not _is_member(self.t, i):
                yield i

    def block(self, i: int) -> int:
        """The `{` of the innermost block or object around tokens[i], or -1."""
        i = self.inside[i]
        while i >= 0 and self.t[i].text != "{":
            i = self.inside[i]
        return i

    def head(self, brace: int) -> tuple[str, int]:
        """What a `{` opens: ("function", its parameters' `(`), ("inner", 0) for a try, if or else
        block, or ("other", 0)."""
        before = self.text(brace - 1)
        if before in ("try", "else") and not _is_member(self.t, brace - 1):
            return "inner", 0
        close = brace - 2 if before == "=>" else brace - 1
        if self.text(close) != ")":
            return "other", 0
        paren = self.pair[close]
        word = self.text(paren - 1)
        if before != "=>" and word in _CONTROL and not _is_member(self.t, paren - 1):
            return ("inner", 0) if word == "if" else ("other", 0)
        if before != "=>" and (
            word == "await" or self.t[close].line != self.t[brace].line
        ):  # `for await (...)`; or a call, then a block on the next line
            return "other", 0
        return "function", paren


# ---------- the strict shape ----------


def _fixed_list(f: _File, name: str, chain: list[int], before: int) -> tuple[int, list[str]] | None:
    """The one `const NAME = ["a", "b"]`, if nothing else in the file can change it."""
    declared: list[int] = []
    for i in f.uses(name, 0, len(f.t) - 1):
        if f.text(i - 1) == "const":
            declared.append(i)
        elif not (f.reads(i + 1, ".", "includes", "(") or f.reads(i + 1, ".", "join", "(")):
            return None
    if len(declared) != 1:
        return None
    at = declared[0]
    where = f.inside[at]
    if f.text(at - 2) == "export" or not (where == -1 or (where in chain and at < before)):
        return None
    start = at + 2
    if f.reads(start, "Object", ".", "freeze", "("):
        start += 4
    if f.text(at + 1) != "=" or f.text(start) != "[":
        return None
    end = f.pair[start]
    items = f.t[start + 1 : end]
    if items and items[-1].text == "," and items[-1].kind == "p":
        items = items[:-1]
    names = [t.text for t in items[::2]]
    if (
        not names
        or len(items) % 2 == 0
        or any(t.kind != "str" or not _PLAIN.fullmatch(t.text) for t in items[::2])
        or any(t.kind != "p" or t.text != "," for t in items[1::2])
    ):
        return None
    if start > at + 2:
        end += 1
        if f.text(end) != ")":
            return None
    # the statement ends here: `["id"].concat(input)` is not a fixed list
    after = f.t[end + 1] if end + 1 < len(f.t) else None
    if after is None or after.text == ";" and after.kind == "p":
        return f.t[at].line, names
    if after.kind == "id" and after.line > f.t[end].line and after.text not in ("in", "instanceof"):
        return f.t[at].line, names
    return None


def _statement_start(f: _File, i: int) -> bool:
    """`if` is a reserved word: it starts a statement unless one of these holds it."""
    before = f.text(i - 1)
    if before in ("else", "do", ":", ".", "?."):
        return False
    if before == ")":
        word = f.text(f.pair[i - 1] - 1)
        return word not in _CONTROL and word != "await"
    return True


def _throws(f: _File, i: int) -> tuple[int, int] | None:
    """The throw that is all of an `if`'s body starting at tokens[i]: its first and last token."""
    if f.text(i) == "{":
        if f.text(i + 1) != "throw":
            return None
        span = (i + 1, f.pair[i] - 1)
    elif f.text(i) == "throw":
        end = i
        while end + 1 < len(f.t):
            following = f.t[end + 1]
            closes = following.kind == "p" and following.text in _CLOSE
            if closes or (following.line > f.t[end].line and following.kind == "id"):
                break
            end = end + 1
            if following.kind == "p" and following.text in _OPEN:
                end = f.pair[end]
            if following.text == ";" and following.kind == "p":
                break
        span = (i, end)
    else:
        return None
    for n in range(span[0], span[1] + 1):
        if f.text(n) in _CHANGES or f.text(n) in ("=>", "function", "class"):
            return None
    return span


def _binding(f: _File, i: int, chain: list[int], paren: int, before: int) -> bool:
    """tokens[i] declares the value: a parameter, or a `const` of an enclosing block."""
    prev, following = f.text(i - 1), f.text(i + 1)
    around = f.inside[i]
    if around == paren:  # (value) or (value = "id")
        return prev in ("(", ",") and following in (",", ")", "=")
    if prev == "const":  # const value = ...
        return following == "=" and around in chain and i < before
    if around < 0 or f.text(around) != "{" or following not in (",", "}", "="):
        return False
    if prev == ":":  # { sort: value }
        if f.text(i - 3) not in ("{", ",") or f.t[i - 2].kind != "id":
            return False
    elif prev not in ("{", ","):
        return False
    if f.inside[around] == paren:  # ({ value }) as a parameter
        return f.text(around - 1) in ("(", ",")
    return (  # const { value } = ...
        f.text(around - 1) == "const"
        and f.text(f.pair[around] + 1) == "="
        and f.inside[around] in chain
        and i < before
    )


def _checked(
    f: _File, hole: int, value: str, chain: list[int], paren: int, call: int
) -> Allowed | None:
    """The value in the SQL's hole, if the strict check holds for every use of it."""
    end = f.pair[chain[-1]]
    allowed = {hole}
    found: tuple[int, str] | None = None
    uses = list(f.uses(value, paren, end))
    for i in uses:
        start = i - 6  # if ( ! LIST . includes ( value ) )
        if not (
            f.reads(start - 1, "if", "(", "!")
            and f.reads(i - 3, ".", "includes", "(")
            and f.reads(i + 1, ")", ")")
            and start + 2 < len(f.t)
            and f.t[start + 2].kind == "id"
        ):
            continue
        at = start - 1
        body = _throws(f, i + 3)
        if found or body is None or not _statement_start(f, at) or at > call or body[1] > call:
            return None
        if f.inside[at] not in chain:  # the query must be in the check's block, or inside it
            return None
        found = at, f.t[start + 2].text
        allowed |= {i, *(n for n in uses if body[0] <= n <= body[1])}
    if found is None:
        return None
    declared = [i for i in uses if i not in allowed]
    if len(declared) != 1 or not _binding(f, declared[0], chain, paren, found[0]):
        return None
    fixed = _fixed_list(f, found[1], chain, found[0])
    if fixed is None:
        return None
    return Allowed(value, tuple(fixed[1]), f.t[found[0]].line, fixed[0])


def _runs_it(f: _File, i: int, end: int) -> bool:
    """tokens[i] is the `all` of `db.prepare(...).all(value)`, whose arguments build no text."""
    if f.text(i - 1) != "." or i - 2 != end:
        return False
    given = f.t[i + 2 : f.pair[i + 1]]
    return not any(t.kind == "tpl" or (t.kind == "p" and t.text == "+") for t in given)


def _statement(f: _File, tpl: int) -> Statement | None:
    """The query call whose first argument is this template, if it is the strict shape."""
    call = tpl - 1
    if f.text(call) != "(" or f.text(call - 1) not in SINKS or f.text(call - 2) != ".":
        return None
    holes = []
    i = tpl + 1
    while f.text(i) == "${":  # each hole is one bare name
        if f.pair[i] != i + 2 or f.t[i + 1].kind != "id":
            return None
        holes.append(i + 1)
        i += 3
    if not holes or f.t[i].kind != "end" or f.text(i + 1) not in (",", ")"):
        return None

    chain: list[int] = []  # the blocks around the call, up to its function's body
    paren = -1
    brace = f.block(tpl)
    while brace >= 0:
        chain.append(brace)
        kind, paren = f.head(brace)
        if kind == "function":
            break
        if kind == "other":
            return None
        brace = f.block(brace)
    if brace < 0:
        return None
    if any(f.t[n].text == "arguments" for n in range(paren, f.pair[brace])):
        return None

    first = call - 1  # back to the start of `this.db.query(`
    while f.text(first - 1) in (".", "?.") and f.t[first - 2].kind == "id":
        first -= 2
    lines = (f.t[first].line, f.t[i].line)
    calls = [
        n
        for n, t in enumerate(f.t)
        if lines[0] <= t.line <= lines[1]
        and t.text in SINKS
        and f.text(n + 1) == "("
        and not _runs_it(f, n, f.pair[call])
    ]
    if calls != [call - 1]:  # another query on these lines: which one is reported?
        return None

    values = []
    for hole in holes:
        checked = _checked(f, hole, f.t[hole].text, chain, paren, call)
        if checked is None:
            return None
        direction = all(n.upper() in ("ASC", "DESC") for n in checked.names)
        values.append(Allowed(**{**checked.__dict__, "direction": direction}))
    marks = ["\x02" if v.direction else "\x01" for v in values]
    parts = f.t[tpl].texts
    if any("\\" in p.replace("\\`", "") or set(p) & {"\x01", "\x02"} for p in parts):
        return None
    sql = "".join(p + m for p, m in zip(parts, [*marks, ""], strict=True)).replace("\\`", "`")
    if "--" in sql or "/*" in sql or not _ORDER_BY.fullmatch(sql):
        return None
    return Statement(*lines, tuple(values))


def statements(source: str) -> list[Statement]:
    """Every query call in the file that is the strict shape."""
    try:
        f = _File(source)
        found = [_statement(f, i) for i, t in enumerate(f.t) if t.kind == "tpl"]
    except (_Unsure, KeyError, IndexError):
        return []
    return [s for s in found if s is not None]


# ---------- Gate 3 ----------


def _why(path: str, statement: Statement) -> list[str]:
    out = [
        f"allowlist: {path}:{statement.first}: a human must decide. The SQL is still built from a "
        "string, but every value in it is first checked against a fixed list in the code. autosp "
        "can't prove that the list is right"
    ]
    for v in statement.values:
        what = "sort direction" if v.direction else "sort column"
        out.append(
            f"allowlist: {what} {v.name!r}, checked on line {v.check_line}, list on line "
            f"{v.list_line}, allowed: {', '.join(v.names)}"
        )
    return [*out, *CHECKLIST]


def for_a_human(
    finding: Finding,
    patch: BluePatch,
    problems: list[tuple[VerificationOutcome, str]],
    still: list[str],
    new: list[str],
) -> list[str]:
    """What to tell the human, if Gate 3 rejects this fix only for a strictly checked sort column;
    else nothing. `still` and `new`: the re-scan's hits on the finding, and hits the fix added."""
    path = finding.location.rpartition(":")[0]
    source = patch.patched_files.get(path)
    rejected = [text for outcome, text in problems if outcome is not VO.NEEDS_HUMAN_REVIEW]
    if finding.category != "CWE-89" or not source or new or not (rejected or still):
        return []
    if any(outcome not in (VO.NOT_FIXED, VO.NEEDS_HUMAN_REVIEW) for outcome, _ in problems):
        return []
    if any(text and _TRICK_TEXT.search(text) for text in patch.patched_files.values()):
        return []
    at = re.escape(path)
    lines = [re.match(rf"{at}:(\d+): SQL still built from strings$", t) for t in rejected]
    lines += [re.search(rf" at {at}:(\d+)(?: \(|$)", t) for t in still]
    known = statements(source)
    used: list[Statement] = []
    for m in lines:
        hit = next((s for s in known if m and s.first <= int(m[1]) <= s.last), None)
        if hit is None:
            return []
        if hit not in used:
            used.append(hit)
    return list(dict.fromkeys(line for s in used for line in _why(path, s)))
