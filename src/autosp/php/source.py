"""PHP source as PHP's own tokenizer reads it (Task 119, D-130): functions, statements, values.

The tokens come from docker/php-test/autosp/tokens.php, which runs no repo code. Everything here
reads one file at a time and follows variables inside one function only; what it can't follow is
"not safe".
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import NamedTuple


class Token(NamedTuple):
    kind: str  # PHP's token name, or the character itself
    text: str
    line: int


@dataclass(frozen=True)
class Function:
    name: str
    start: int  # lines
    end: int
    first: int  # token positions of its body, without the braces
    last: int
    public: bool
    in_class: bool

    def code(self, tokens: list[Token]) -> list[str]:
        return [t.text for t in tokens[self.first : self.last]]


_OPEN = {"(": ")", "[": "]", "{": "}"}
_CURLY = ("{", "T_CURLY_OPEN", "T_DOLLAR_OPEN_CURLY_BRACES")


def close(tokens: list[Token], at: int) -> int:
    """The position of the bracket that closes the one at `at`; the end if it never closes."""
    depth = 0
    for i in range(at, len(tokens)):
        kind = tokens[i].kind
        if kind in ("(", "[", "T_ATTRIBUTE") or kind in _CURLY:
            depth += 1
        elif kind in (")", "]", "}"):
            depth -= 1
            if depth == 0:
                return i
    return len(tokens) - 1


def functions(tokens: list[Token]) -> list[Function]:
    """Named functions and methods. A closure belongs to the function it is written in."""
    out: list[Function] = []
    classes: list[int] = []  # where each open class body ends
    for i, t in enumerate(tokens):
        while classes and i > classes[-1]:
            classes.pop()
        if t.kind in ("T_CLASS", "T_TRAIT", "T_ENUM", "T_INTERFACE") and (
            i == 0 or tokens[i - 1].kind != "T_DOUBLE_COLON"
        ):
            body = next((j for j in range(i, len(tokens)) if tokens[j].kind == "{"), None)
            if body is not None:
                classes.append(close(tokens, body))
        if t.kind != "T_FUNCTION" or (i and tokens[i - 1].kind == "T_USE"):
            continue
        name = i + 1
        if name < len(tokens) and tokens[name].text == "&":
            name += 1
        if name + 1 >= len(tokens) or tokens[name + 1].kind != "(":
            continue  # a closure
        body = close(tokens, name + 1) + 1
        while body < len(tokens) and tokens[body].kind not in ("{", ";"):
            body += 1
        if body >= len(tokens) or tokens[body].kind == ";":
            continue  # abstract
        end = close(tokens, body)
        before = {tokens[j].kind for j in range(max(0, i - 4), i)}
        hidden = bool(before & {"T_PRIVATE", "T_PROTECTED"}) and tokens[i - 1].kind != "}"
        out.append(Function(tokens[name].text, t.line, tokens[end].line, body + 1, end, not hidden,
                            bool(classes)))  # fmt: skip
    return out


def statements(tokens: list[Token], first: int, last: int) -> list[tuple[int, int]]:
    """Token ranges between `;`, `{` and `}`, in or out of brackets."""
    out, start = [], first
    for i in range(first, last):
        inside = tokens[i].kind in (";", "{", "T_OPEN_TAG", "T_CLOSE_TAG", "T_INLINE_HTML")
        # the `}` of "{$x}" in a string ends no statement
        if inside or (tokens[i].kind == "}" and not _in_string(tokens, start, i)):
            if i > start:
                out.append((start, i))
            start = i + 1
    if last > start:
        out.append((start, last))
    return out


def _in_string(tokens: list[Token], start: int, at: int) -> bool:
    depth = 0
    for t in tokens[start:at]:
        if t.kind in ("T_CURLY_OPEN", "T_DOLLAR_OPEN_CURLY_BRACES"):
            depth += 1
        elif t.kind == "}":
            depth -= 1
    return depth > 0


_LITERAL = frozenset(
    "T_CONSTANT_ENCAPSED_STRING T_LNUMBER T_DNUMBER T_ENCAPSED_AND_WHITESPACE".split()
)
_NAMES = ("T_STRING", "T_NAME_QUALIFIED", "T_NAME_FULLY_QUALIFIED", "T_NAME_RELATIVE")
_ARROWS = ("T_OBJECT_OPERATOR", "T_NULLSAFE_OBJECT_OPERATOR")
# Their result is only made of their arguments
_PURE = frozenset(
    "implode join str_repeat array_fill sprintf vsprintf trim rtrim ltrim array_merge strtolower "
    "strtoupper array_keys array_values array_map str_pad nl2br".split()
)
_NUMBERS = frozenset("count sizeof intval strlen mb_strlen floatval abs max min time".split())


def arguments(tokens: list[Token], at: int) -> list[tuple[int, int]]:
    """The token ranges of a call's arguments; `at` is its `(`."""
    end, out, start, depth = close(tokens, at), [], at + 1, 0
    for i in range(at + 1, end):
        kind = tokens[i].kind
        if kind in ("(", "[") or kind in _CURLY:
            depth += 1
        elif kind in (")", "]", "}"):
            depth -= 1
        elif kind == "," and depth == 0:
            out.append((start, i))
            start = i + 1
    if end > start:
        out.append((start, end))
    return out


class Values:
    """Which values in one function are written in the code, and so can't be an attacker's text."""

    def __init__(
        self, tokens: list[Token], first: int, last: int, escape: frozenset[str],
        checked: frozenset[str] = frozenset(),
    ) -> None:  # fmt: skip
        self.tokens, self.first, self.last, self.escape = tokens, first, last, escape
        self.checked = checked  # variables a strict check limits to names in the code
        self.busy: set[str] = set()

    def assigned(self, name: str) -> list[tuple[int, int]] | None:
        """What `name` is set to; None: never, or in a way that can't be followed."""
        out = []
        t = self.tokens
        for i in range(self.first, self.last):
            if t[i].kind != "T_VARIABLE" or t[i].text != name:
                continue
            j, before = i + 1, t[i - 1].kind if i else ""
            while j < self.last and t[j].kind == "[":
                j = close(t, j) + 1
            if before in ("&", "T_AS", "T_DOUBLE_ARROW", "T_GLOBAL", "T_INC", "T_DEC") or (
                t[i - 1].text == "&"
            ):
                if before != "T_DOUBLE_ARROW" or self._in_foreach(i):
                    return None
            if j < self.last and t[j].kind in ("=", "T_CONCAT_EQUAL", "T_COALESCE_EQUAL"):
                end, depth = j + 1, 0
                while end < self.last:
                    kind = t[end].kind
                    if kind in ("(", "[") or kind in _CURLY:
                        depth += 1
                    elif kind in (")", "]", "}"):
                        depth -= 1
                        if depth < 0:
                            break
                    elif depth == 0 and kind in (";", ","):
                        break
                    end += 1
                out.append((j + 1, end))
        return out or None

    def _in_foreach(self, at: int) -> bool:
        back = range(at - 1, max(self.first, at - 40), -1)
        return any(self.tokens[i].kind == "T_FOREACH" for i in back)

    def unsafe(self, first: int, last: int) -> str | None:
        """The first value in tokens [first, last) that may hold text from outside; None: none."""
        t, i = self.tokens, first
        while i < last:
            kind, text = t[i].kind, t[i].text
            after = t[i + 1].kind if i + 1 < last else ""
            if kind in ("T_INT_CAST", "T_DOUBLE_CAST", "T_BOOL_CAST"):
                i = self._operand_end(i + 1, last)
                continue
            if kind in ("T_VARIABLE", "T_STRING_VARNAME"):
                name = text if kind == "T_VARIABLE" else f"${text}"
                if name == "$this" and after in _ARROWS and i + 2 < last:
                    end = i + 3
                    if end < last and t[end].kind == "(":
                        if t[end + 1].kind != ")":
                            return f"$this->{t[i + 2].text}()"
                        end += 2
                    if end < last and t[end].kind in (*_ARROWS, "["):
                        return f"$this->{t[i + 2].text}"
                    i = end
                    continue
                if after in _ARROWS or after == "[" or name in self.busy:
                    return name
                if name in self.checked:
                    i += 1
                    continue
                known = self.assigned(name)
                if known is None:
                    return name
                self.busy.add(name)
                bad = next((b for a in known if (b := self.unsafe(*a))), None)
                self.busy.discard(name)
                if bad:
                    return bad
                i += 1
                continue
            if kind in ("T_STATIC", *_NAMES) and after == "T_DOUBLE_COLON" and i + 2 < last:
                end = i + 3
                if t[i + 2].kind == "T_VARIABLE" or (end < last and t[end].kind == "("):
                    return f"{text}::{t[i + 2].text}"
                if end < last and t[end].kind == "[":  # one entry of a constant list
                    end = close(t, end) + 1
                i = end
                continue
            if kind in _NAMES and after == "(":
                end, name = close(t, i + 1), text.lower().rsplit("\\", 1)[-1]
                if name in _NUMBERS or name in self.escape:
                    i = end + 1
                    continue
                if name == "array_map" and self._constant_callback(i + 1):
                    i = end + 1
                    continue
                if name not in _PURE:
                    return f"{text}()"
                i += 1
                continue
            if kind in ("T_FN", "T_FUNCTION", "T_NEW", "T_CLONE", "$", "`", "T_INCLUDE", "T_EVAL"):
                return text
            if kind == "T_MATCH" and after == "(":  # what decides is not part of the result
                i = close(t, i + 1) + 1
                continue
            i += 1
        return None

    def _constant_callback(self, at: int) -> bool:
        """`fn (...) => <text without a variable>` as the first argument."""
        first, last = arguments(self.tokens, at)[0]
        kinds = [self.tokens[i].kind for i in range(first, last)]
        if "T_FN" not in kinds or "T_DOUBLE_ARROW" not in kinds:
            return False
        body = kinds[kinds.index("T_DOUBLE_ARROW") + 1 :]
        return bool(body) and all(k in _LITERAL for k in body)

    def _operand_end(self, at: int, last: int) -> int:
        """After one operand: a value with its members, indexes and calls."""
        t = self.tokens
        if at < last and t[at].kind == "(":
            return close(t, at) + 1
        at += 1
        while at < last:
            if t[at].kind in ("[", "("):
                at = close(t, at) + 1
            elif t[at].kind in (*_ARROWS, "T_DOUBLE_COLON"):
                at += 2
            else:
                break
        return at


SQL_TEXT = re.compile(
    r"^[\s\"'(]*(?:select|insert|update|delete|replace|with|call|merge|truncate|alter|create|drop)"
    r"\s|\b(?:from|where|order\s+by|group\s+by|having|limit|values|set|and|or|like|join|on|in)\b"
    r"\s*(?:$|[('\"=%]|\S+\s*(?:=|<|>|like|in)\b)",
    re.I,
)
# The first argument is SQL text, whole or a part of it
RAW_SQL = frozenset(
    "raw whereraw orwhereraw orderbyraw groupbyraw havingraw orhavingraw selectraw joinsub "
    "fromraw".split()
)
SQL_CALLS = frozenset(
    "query exec prepare select selectone statement unprepared insert update delete "
    "affectingstatement executequery executestatement fetchallassociative fetchassociative "
    "fetchone fetchallnumeric fetchfirstcolumn createquery createnativequery mysqli_query "
    "mysqli_prepare mysqli_multi_query mysqli_real_query pg_query pg_prepare "
    "pg_query_params real_query multi_query execute_query cursor scalar".split()
)
SHELL_CALLS = frozenset("exec shell_exec system passthru popen proc_open pcntl_exec".split())


def sql_built(
    tokens: list[Token], first: int, last: int, checked: frozenset[str] = frozenset()
) -> list[tuple[int, str]]:
    """[line, value]: SQL text in this function made from a value that is not in the code."""
    values = Values(tokens, first, last, frozenset(), checked)
    out: list[tuple[int, str]] = []
    for i in range(first, last):
        t = tokens[i]
        if t.kind not in _NAMES or i + 1 >= last or tokens[i + 1].kind != "(":
            continue
        name = t.text.lower().rsplit("\\", 1)[-1]
        called = tokens[i - 1].kind in (*_ARROWS, "T_DOUBLE_COLON")
        raw = name in RAW_SQL and called
        if not raw and name not in SQL_CALLS:
            continue
        args = arguments(tokens, i + 1)
        if not args:
            continue
        at = 1 if name.startswith("mysqli_") else (len(args) - 1 if name == "pg_query" else 0)
        if at >= len(args):
            continue
        a, b = args[at]
        single = b - a == 1 and tokens[a].kind == "T_VARIABLE"
        if single and not raw and values.assigned(tokens[a].text) is None:
            continue  # a wrapper that passes its own SQL on builds none
        if not raw and tokens[a].kind in ("[", "T_ARRAY", "T_FN", "T_FUNCTION"):
            continue  # the query builder's update([...])
        if bad := values.unsafe(a, b):
            out.append((t.line, bad))
    for a, b in statements(tokens, first, last):  # SQL text put together before any call
        part = tokens[a:b]
        joined = any(x.kind in (".", "T_CONCAT_EQUAL", '"', "T_START_HEREDOC") for x in part)
        if not joined:
            continue
        for k in range(a, b):
            if tokens[k].kind in _LITERAL and SQL_TEXT.search(tokens[k].text.strip("\"'")):
                x, y = _joined(tokens, a, b, k)
                if y - x > 1 and (bad := values.unsafe(x, y)):
                    if not any(line == tokens[k].line for line, _ in out):
                        out.append((tokens[k].line, bad))
                    break
    return out


def _joined(tokens: list[Token], a: int, b: int, k: int) -> tuple[int, int]:
    """The widest `x . "sql" . y` or "sql $y" around token k, inside [a, b)."""
    stops = {",", "=", "?", ":", "T_DOUBLE_ARROW", "T_RETURN", "T_ECHO", "T_CONCAT_EQUAL",
             "T_COALESCE", "T_COALESCE_EQUAL"}  # fmt: skip
    x, depth = k, 0
    while x > a:
        kind = tokens[x - 1].kind
        if kind in (")", "]", "}"):
            depth += 1
        elif kind in ("(", "[") or kind in _CURLY:
            depth -= 1
            if depth < 0:
                break
        elif depth == 0 and kind in stops:
            break
        x -= 1
    y, depth = k, 0
    while y < b:
        kind = tokens[y].kind
        if kind in ("(", "[") or kind in _CURLY:
            depth += 1
        elif kind in (")", "]", "}"):
            depth -= 1
            if depth < 0:
                break
        elif depth == 0 and kind in stops:
            break
        y += 1
    return x, y


def shell_built(tokens: list[Token], first: int, last: int) -> list[tuple[int, str]]:
    """The same for shell commands: only escapeshellarg() makes a value safe to join."""
    values = Values(tokens, first, last, frozenset({"escapeshellarg"}))
    out: list[tuple[int, str]] = []
    for i in range(first, last):
        t = tokens[i]
        if t.kind == "`":
            end = next((j for j in range(i + 1, last) if tokens[j].kind == "`"), last)
            if bad := values.unsafe(i + 1, end):
                out.append((t.line, bad))
            continue
        if t.kind not in _NAMES or i + 1 >= last or tokens[i + 1].kind != "(":
            continue
        if tokens[i - 1].kind in (*_ARROWS, "T_DOUBLE_COLON"):
            continue
        if t.text.lower().lstrip("\\") not in SHELL_CALLS:
            continue
        args = arguments(tokens, i + 1)
        if args and tokens[args[0][0]].kind == "[":
            continue  # a list of arguments: no shell reads it
        if args and (bad := values.unsafe(*args[0])):
            out.append((t.line, bad))
    return out


def constant_only(tokens: list[Token], f: Function) -> bool:
    """Every return is a constant, or its first statement returns or throws one."""
    body = [(tokens[a:b]) for a, b in statements(tokens, f.first, f.last)]
    if not body:
        return True
    if body[0][0].kind == "T_THROW":
        return True
    returns = [s for s in body if s[0].kind == "T_RETURN"]
    fixed = [
        all(x.kind in _LITERAL or x.kind in ("[", "]", "T_STRING", "-", "T_ARRAY", "(", ")")
            for x in s[1:])
        for s in returns
    ]  # fmt: skip
    return bool(returns) and (all(fixed) or (body[0][0].kind == "T_RETURN" and fixed[0]))
