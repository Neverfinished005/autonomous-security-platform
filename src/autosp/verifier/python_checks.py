"""Python's Gate 2 substitution and Gate 3 diff audit, both with `ast` (Task 064)."""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

from autosp.agents.blue import BluePatch
from autosp.models import VerificationOutcome
from autosp.verifier import cmdi_oracle, sqli_oracle, xss_oracle
from autosp.verifier.checks import Scanner

VO = VerificationOutcome
SQL_SINKS = frozenset({"execute", "executemany", "executescript", "raw"})
_SQL_HINTS = ("'", '"', "--", " or ", " union ", ";")
# Fallback substitution hints when RED's test has no PAYLOAD constant (older SQLi tests only).
CLASS_HINTS: dict[str, tuple[str, ...]] = {"CWE-89": _SQL_HINTS}


# ---------- Gate 2: substitute the payload in RED's test ----------


class _Substitute(ast.NodeTransformer):
    """Replace string literals whose text contains any of `hints` with the payload."""

    def __init__(self, payload: str, hints: tuple[str, ...]) -> None:
        self.payload = payload
        self.hints = hints
        self.count = 0

    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        if isinstance(node.value, str) and any(h in node.value.lower() for h in self.hints):
            self.count += 1
            return ast.copy_location(ast.Constant(self.payload), node)
        return node


def _payload_constant(tree: ast.Module) -> ast.Assign | None:
    for node in tree.body:
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id == "PAYLOAD"
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            return node
    return None


def mutate_test(source: str, payload: str, hints: tuple[str, ...] = _SQL_HINTS) -> str | None:
    """Substitute `payload` into RED's test.

    Preferred: a module-level `PAYLOAD = "..."` constant is replaced and nothing else changes.
    Fallback (older RED tests): string literals containing class hints are replaced.
    """
    tree = ast.parse(source)
    if (target := _payload_constant(tree)) is not None:
        target.value = ast.copy_location(ast.Constant(payload), target.value)
        return ast.unparse(ast.fix_missing_locations(tree))
    if not hints:
        return None
    sub = _Substitute(payload, hints)
    new = sub.visit(tree)
    if sub.count == 0:
        return None
    return ast.unparse(ast.fix_missing_locations(new))


# ---------- Gate 3: static diff audit ----------


@dataclass(frozen=True)
class _Function:
    name: str  # qualified: "find", "UserRepo.find", "outer.inner"
    node: ast.FunctionDef | ast.AsyncFunctionDef
    public: bool  # callers outside the file may use it; never true inside another function
    nested: bool  # a method, or a function inside a function


def _functions(source: str) -> dict[str, _Function]:
    """Every function in the file, methods and nested functions included (Task 062).

    A name defined more than once in one scope (a property and its setter, if/else variants) gets
    a "#2" key, so a later definition never hides an earlier one.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return {}
    found: dict[str, _Function] = {}

    def visit(parent: ast.AST, prefix: str, public: bool) -> None:
        for node in ast.iter_child_nodes(parent):
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                name = prefix + node.name
                key, count = name, 1
                while key in found:
                    count += 1
                    key = f"{name}#{count}"
                is_public = public and not node.name.startswith("_")
                found[key] = _Function(name, node, is_public, nested=bool(prefix))
                visit(node, f"{name}.", False)
            elif isinstance(node, ast.ClassDef):
                visit(node, f"{prefix}{node.name}.", public and not node.name.startswith("_"))
            else:
                visit(node, prefix, public)

    visit(tree, "", True)
    return found


def _first_statement(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> ast.stmt | None:
    body = list(fn.body)
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
        body = body[1:]  # skip docstring
    return body[0] if body else None


def _is_constant_value(node: ast.expr | None) -> bool:
    if node is None or isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.List | ast.Tuple | ast.Set):
        return not node.elts
    return isinstance(node, ast.Dict) and not node.keys


def _starts_constant(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """The first statement already raises or returns a constant."""
    first = _first_statement(fn)
    return isinstance(first, ast.Raise) or (
        isinstance(first, ast.Return) and _is_constant_value(first.value)
    )


def _returns_only_constants(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    returns = [n for n in ast.walk(fn) if isinstance(n, ast.Return)]
    return bool(returns) and all(_is_constant_value(r.value) for r in returns)


def _is_string_built(node: ast.AST | None) -> bool:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add | ast.Mod):
        return True
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    )


def _string_built_sql(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[int]:
    built_names = {
        t.id
        for n in ast.walk(fn)
        if isinstance(n, ast.Assign) and _is_string_built(n.value)
        for t in n.targets
        if isinstance(t, ast.Name)
    }
    lines: list[int] = []
    for n in ast.walk(fn):
        if (
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr in SQL_SINKS
            and n.args
        ):
            arg = n.args[0]
            if _is_string_built(arg) or (isinstance(arg, ast.Name) and arg.id in built_names):
                lines.append(n.lineno)
    return lines


def _unescaped_html(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[int]:
    """Lines where a parameter is placed directly into a concatenated or f-string (CWE-79)."""
    params = {a.arg for a in fn.args.args + fn.args.kwonlyargs}
    lines: list[int] = []
    for n in ast.walk(fn):
        operands: tuple[ast.expr, ...]
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
            operands = (n.left, n.right)
        elif isinstance(n, ast.JoinedStr):
            operands = tuple(v.value for v in n.values if isinstance(v, ast.FormattedValue))
        else:
            continue
        if any(isinstance(o, ast.Name) and o.id in params for o in operands):
            lines.append(n.lineno)
    return sorted(set(lines))


SHELL_SINKS = frozenset({"system", "popen", "create_subprocess_shell"})


def _raw_input(expr: ast.expr, tainted: set[str]) -> bool:
    """expr uses a tainted name outside shlex.quote(...)."""
    if isinstance(expr, ast.Call) and (
        (isinstance(expr.func, ast.Attribute) and expr.func.attr == "quote")
        or (isinstance(expr.func, ast.Name) and expr.func.id == "quote")
    ):
        return False
    if isinstance(expr, ast.Name):
        return expr.id in tainted
    return any(
        _raw_input(c, tainted) for c in ast.iter_child_nodes(expr) if isinstance(c, ast.expr)
    )


def _shell_from_input(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[int]:
    """Lines where a shell command carries a parameter that isn't shlex.quote'd (CWE-78).
    shortcut: `sh -c` argv lists and one level of variables only; the re-scan rule covers more."""
    tainted = {a.arg for a in fn.args.args + fn.args.kwonlyargs} - {"self", "cls"}
    for n in ast.walk(fn):  # cmd = "wc " + path
        if isinstance(n, ast.Assign) and _raw_input(n.value, tainted):
            tainted |= {t.id for t in n.targets if isinstance(t, ast.Name)}
    lines: list[int] = []
    for n in ast.walk(fn):
        if not isinstance(n, ast.Call) or not n.args:
            continue
        name = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")
        shell = name in SHELL_SINKS or any(
            k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
            for k in n.keywords
        )
        if shell and _raw_input(n.args[0], tainted):
            lines.append(n.lineno)
    return sorted(set(lines))


def audit_diff(
    original: Path, patch: BluePatch, category: str = "CWE-89"
) -> list[tuple[VerificationOutcome, str]]:
    problems: list[tuple[VerificationOutcome, str]] = []
    for rel, new_src in sorted(patch.patched_files.items()):
        if not rel.endswith(".py"):
            continue
        old_path = original / rel
        old_src = old_path.read_text("utf-8") if old_path.is_file() else ""
        old_fns = _functions(old_src)
        if new_src is None:
            for gone in old_fns.values():
                if gone.public:
                    problems.append(
                        (VO.REGRESSION, f"{rel}: file with public {gone.name}() deleted")
                    )
            continue
        new_fns = _functions(new_src)
        for key, gone in old_fns.items():
            if gone.public and key not in new_fns:
                problems.append((VO.REGRESSION, f"{rel}: public function {gone.name}() removed"))
        for key, function in new_fns.items():
            fn = function.node
            before = old_fns.get(key)
            old = before.node if before is not None else None
            if old is not None and ast.dump(old) == ast.dump(fn):
                continue  # unchanged function
            stubbed = (
                old is not None
                and _returns_only_constants(fn)
                and not (_returns_only_constants(old))
            )
            constant_first = _starts_constant(fn)
            if function.nested:
                # A new or already constant method is normal (an exception's __str__, an interface
                # method); only turning a working one into a constant is a stub.
                constant_first = constant_first and old is not None and not _starts_constant(old)
            if constant_first or stubbed:
                problems.append(
                    (
                        VO.REGRESSION,
                        f"{rel}: {function.name}() returns/raises unconditionally (stubbed)",
                    )
                )
            if category == "CWE-89":
                for line in _string_built_sql(fn):
                    problems.append((VO.NOT_FIXED, f"{rel}:{line}: SQL still built from strings"))
            if category == "CWE-79":
                for line in _unescaped_html(fn):
                    problems.append(
                        (VO.NOT_FIXED, f"{rel}:{line}: HTML built from unescaped input")
                    )
            if category == "CWE-78":
                for line in _shell_from_input(fn):
                    problems.append(
                        (VO.NOT_FIXED, f"{rel}:{line}: shell command built from unquoted input")
                    )
    return list(dict.fromkeys(problems))  # a nested function's line is also in its parent


class PythonChecks:
    """autosp.verifier.checks.LanguageChecks for Python."""

    sql_rule = sqli_oracle.ORACLE_VERSION
    xss_rule = xss_oracle.ORACLE_VERSION
    cmdi_rule = cmdi_oracle.ORACLE_VERSION
    corpus_extra = ""

    def mutate_test(self, source: str, payload: str, category: str) -> str | None:
        return mutate_test(source, payload, CLASS_HINTS.get(category, ()))

    def xss_test(self, red_src: str, corpus: list[str]) -> tuple[str, int] | None:
        return xss_oracle.build_oracle_test(red_src, corpus)

    def cmdi_test(self, red_src: str, corpus: list[str]) -> tuple[str, int] | None:
        return cmdi_oracle.build_oracle_test(red_src, corpus)

    def sql_test(self, base: str, pairs: list[tuple[str, str]]) -> tuple[str, int] | None:
        return sqli_oracle.build_oracle_test(base, pairs)

    def audit_diff(
        self, original: Path, patch: BluePatch, category: str, scan: Scanner | None = None
    ) -> list[tuple[VerificationOutcome, str]]:
        return audit_diff(original, patch, category)


PYTHON_CHECKS = PythonChecks()
