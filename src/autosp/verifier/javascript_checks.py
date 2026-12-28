"""autosp.verifier.checks.LanguageChecks for JavaScript (Task 100, D-104).

Gate 2's SQL rule for Node, sqli-queryshape-node-v1, lives in the Node image
(docker/node-test/autosp/sqli-oracle.cjs); the file written here holds only data. The XSS and
command-injection rules (Task 101, D-107 and D-106) are xss-oracle.cjs and cmdi-oracle.cjs, built
the same way, all three driving RED's test through red-driver.cjs.

Gate 3's code audit (Task 100 push 5) applies Python's audit rules (Task 062) to an inventory the
pinned Semgrep takes of the changed files, original and patched (rules/javascript/audit): autosp
adds no JavaScript parser.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path

from autosp.agents.blue import BluePatch
from autosp.lang.javascript import _PAYLOAD_LINE, CONTAINER_ROOT
from autosp.models import VerificationOutcome
from autosp.node.images import AUTOSP_DIR
from autosp.verifier.checks import Scanner
from autosp.verifier.rescan import RULES_DIR, Hit

SQL_RULE = "sqli-queryshape-node-v1"
XSS_RULE = "xss-structure-node-v1"  # Task 101, D-107
CMDI_RULE = "cmdi-argv-node-v1"  # Task 101, D-106
# The harmless marker in each rule's baseline: the same as its oracle's MARK (tested).
XSS_MARK = "autospMARK7"
CMDI_MARK = "autospmark7"
# Where RED's source is compiled for the rule: beside autosp_red, so its relative requires resolve
RED_FILE = f"{CONTAINER_ROOT}/autosp_verify/red.test.cjs"


VO = VerificationOutcome
JS_FILES = (".js", ".cjs", ".mjs")
AUDIT_RULES = RULES_DIR / "javascript" / "audit"
TS_FILES = (".ts", ".cts", ".mts")  # Task 203: read with rules/typescript/audit
_NAME = re.compile(r"^[A-Za-z_$][\w$]*$")
_EXPORT_LIST = re.compile(r"\bexport\s*\{([^}]*)\}")


def _name(message: str) -> str:
    """exports.find / module.exports.find / this.find -> find."""
    return message.strip().rsplit(".", 1)[-1]


def _exports(hits: list[Hit], source: str) -> set[str]:
    names = {_name(h.message) for h in hits if h.rule == "autosp.audit.export"}
    for group in _EXPORT_LIST.findall(source):  # export { a, b as c }: the local names
        names |= {part.split(" as ")[0].strip() for part in group.split(",")}
    return {n for n in names if _NAME.fullmatch(n) and n != "$F"}


def _functions(hits: list[Hit], source: str) -> dict[tuple[str, int], tuple[int, int, str]]:
    """(name, nth of that name) -> (first line, last line, its text without layout)."""
    lines = source.splitlines()
    seen: dict[str, int] = defaultdict(int)
    out = {}
    for h in sorted((h for h in hits if h.rule == "autosp.audit.function"), key=lambda h: h.line):
        name = _name(h.message)
        end = max(h.end_line, h.line)
        text = " ".join(" ".join(lines[h.line - 1 : end]).split())
        out[(name, seen[name])] = (h.line, end, text)
        seen[name] += 1
    return out


_NOT_PUBLIC = re.compile(r"^\s*(?:(?:private|protected)\b|#|(?:const|let|var|function)\b)")


def _methods(hits: list[Hit], source: str) -> set[str]:
    """Public methods of classes, and none for JavaScript, whose inventory has no such rule. A
    function written inside a method (const, let, function) is not one."""
    lines = source.splitlines()
    return {
        _name(h.message)
        for h in hits
        if h.rule == "autosp.audit.method" and not _NOT_PUBLIC.match(lines[h.line - 1])
    }


def undeclared(
    original: Path, patch: BluePatch, red_src: str | None
) -> list[tuple[VerificationOutcome, str]]:
    """Task 104 (D-110): in a pnpm repo, a package that RED's test or BLUE's patch newly imports
    and package.json doesn't declare goes to a human, named (it loads only in autosp's layout)."""
    from autosp.node import locks

    sources = {
        rel: ((original / rel).read_text("utf-8") if (original / rel).is_file() else "", new)
        for rel, new in patch.patched_files.items()
        if new is not None and rel.endswith(JS_FILES + TS_FILES)
    }
    if red_src is not None:
        sources["RED's test"] = ("", red_src)
    return [(VO.NEEDS_HUMAN_REVIEW, line) for line in locks.undeclared(original, sources)]


def audit_diff(
    original: Path,
    patch: BluePatch,
    category: str,
    scan: Scanner | None,
    files: tuple[str, ...] = JS_FILES,
    rules: Path = AUDIT_RULES,
) -> list[tuple[VerificationOutcome, str]]:
    """files, rules: TypeScript passes its own (Task 203); the audit itself is the same."""
    changed = {rel: new for rel, new in patch.patched_files.items() if rel.endswith(files)}
    if not changed:
        return []
    if scan is None:
        return [(VO.NEEDS_HUMAN_REVIEW, "code audit: JavaScript is read through the scanner")]
    before = {
        rel: (original / rel).read_text("utf-8") for rel in changed if (original / rel).is_file()
    }

    def build(dst: Path) -> None:
        for side, files in (("a", before), ("b", changed)):
            for rel, text in files.items():
                if text is not None:
                    target = dst / side / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(text, "utf-8")

    result = scan(build, rules)
    if not result.ok:
        return [(VO.NEEDS_HUMAN_REVIEW, f"code audit could not read the patch: {result.error}")]
    hits: dict[str, list[Hit]] = defaultdict(list)
    for h in result.hits:
        hits[h.path].append(h)

    problems: list[tuple[VerificationOutcome, str]] = []
    for rel, new_src in sorted(changed.items()):
        old_src = before.get(rel, "")
        old_hits, new_hits = hits[f"a/{rel}"], hits[f"b/{rel}"]
        old_fns = _functions(old_hits, old_src)
        exported = _exports(old_hits, old_src)
        if new_src is None:
            for name in sorted(exported & {n for n, _ in old_fns}):
                problems.append((VO.REGRESSION, f"{rel}: file with exported {name}() deleted"))
            continue
        new_fns = _functions(new_hits, new_src)
        for name in sorted(exported & {n for n, _ in old_fns} - {n for n, _ in new_fns}):
            problems.append((VO.REGRESSION, f"{rel}: exported function {name}() removed"))
        for name in sorted(_methods(old_hits, old_src) - _methods(new_hits, new_src)):
            problems.append((VO.REGRESSION, f"{rel}: public method {name}() removed"))
        old_stubs = {(_name(h.message), h.line) for h in old_hits if h.rule == "autosp.audit.stub"}
        new_stubs = {(_name(h.message), h.line) for h in new_hits if h.rule == "autosp.audit.stub"}
        built = sorted(h.line for h in new_hits if h.rule == _BUILT.get(category, ""))
        for key, (start, end, text) in new_fns.items():
            old = old_fns.get(key)
            if old is not None and old[2] == text:
                continue  # unchanged function
            name = key[0]
            # stubbed: the first statement now returns a constant or throws, or every return
            # is now a constant (Task 101: one harmless line above `return []` no longer hides it)
            if old is not None and (
                ((name, start) in new_stubs and (name, old[0]) not in old_stubs)
                or (
                    _only_constants(new_hits, start, end)
                    and not _only_constants(old_hits, old[0], old[1])
                )
            ):
                problems.append(
                    (VO.REGRESSION, f"{rel}: {name}() returns/throws unconditionally (stubbed)")
                )
            for line in (n for n in built if start <= n <= end):
                problems.append((VO.NOT_FIXED, f"{rel}:{line}: {_STILL[category]}"))
    return list(dict.fromkeys(problems))  # a nested function's line is also in its parent


# Gate 3's check per class: the inventory rule, and what its hit in a changed function means
_BUILT = {
    "CWE-89": "autosp.audit.sql-built",
    "CWE-78": "autosp.audit.shell-built",
    "CWE-79": "autosp.audit.html-built",
}
_STILL = {
    "CWE-89": "SQL still built from strings",
    "CWE-78": "shell command built from unquoted input",
    "CWE-79": "HTML built from unescaped input",
}
# The stub rule's constants in inventory.yml: null, undefined, booleans, numbers, plain strings,
# an empty array or object
_CONSTANT = re.compile(
    r"""^(null|undefined|true|false|-?[0-9][0-9.]*|"[^"]*"|'[^']*'|`[^`$]*`|\[\s*\]|\{\s*\})$"""
)


def _only_constants(hits: list[Hit], start: int, end: int) -> bool:
    """Python's _returns_only_constants: a return in the lines, and every one a constant."""
    returns = [
        h
        for h in hits
        if h.rule in ("autosp.audit.return", "autosp.audit.return-none") and start <= h.line <= end
    ]
    return bool(returns) and all(
        h.rule == "autosp.audit.return-none" or _CONSTANT.match(" ".join(h.message.split()))
        for h in returns
    )


def _oracle_file(
    rule: str, oracle: str, base: str, pairs: list[tuple[str, str]]
) -> tuple[str, int]:
    """The Gate 2 file: data only, run by the rule in the Node image (D-104's shape)."""
    data = {
        "baseline": base,
        "variants": [v for _, v in pairs],
        "payloads": [p for p, _ in pairs],
        "file": RED_FILE,
    }
    src = (
        f'"use strict";\n// autosp Gate 2: {rule} (generated, data only)\n'
        f"require({json.dumps(AUTOSP_DIR + '/' + oracle)}).run({json.dumps(data)});\n"
    )
    return src, len(pairs)


class JavaScriptChecks:
    sql_rule = SQL_RULE
    xss_rule = XSS_RULE
    cmdi_rule = CMDI_RULE
    corpus_extra = "_node"  # cwe89_node.txt: backslash and MySQL comment forms

    def mutate_test(self, source: str, payload: str, category: str) -> str | None:
        """RED's one `const PAYLOAD = "...";` line with the payload as a JSON string."""
        found = list(_PAYLOAD_LINE.finditer(source))
        if len(found) != 1:
            return None
        m = found[0]
        return source[: m.start(1)] + json.dumps(payload) + source[m.end(1) :]

    def _marked(
        self, red_src: str, corpus: list[str], mark: str, category: str
    ) -> tuple[str, list[tuple[str, str]]] | None:
        """RED's test with the harmless marker, and with each attack; None without one PAYLOAD."""
        base = self.mutate_test(red_src, mark, category)
        pairs = [(p, v) for p in corpus if (v := self.mutate_test(red_src, p, category))]
        return (base, pairs) if base is not None and pairs else None

    def xss_test(self, red_src: str, corpus: list[str]) -> tuple[str, int] | None:
        marked = self._marked(red_src, corpus, XSS_MARK, "CWE-79")
        return _oracle_file(XSS_RULE, "xss-oracle.cjs", *marked) if marked else None

    def cmdi_test(self, red_src: str, corpus: list[str]) -> tuple[str, int] | None:
        marked = self._marked(red_src, corpus, CMDI_MARK, "CWE-78")
        return _oracle_file(CMDI_RULE, "cmdi-oracle.cjs", *marked) if marked else None

    def sql_test(self, base: str, pairs: list[tuple[str, str]]) -> tuple[str, int] | None:
        return _oracle_file(SQL_RULE, "sqli-oracle.cjs", base, pairs)

    def audit_diff(
        self, original: Path, patch: BluePatch, category: str, scan: Scanner | None = None
    ) -> list[tuple[VerificationOutcome, str]]:
        return audit_diff(original, patch, category, scan)


JAVASCRIPT_CHECKS = JavaScriptChecks()
