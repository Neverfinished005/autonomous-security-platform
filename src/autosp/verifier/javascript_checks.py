"""autosp.verifier.checks.LanguageChecks for JavaScript (Task 100, D-104).

Gate 2's SQL rule for Node, sqli-queryshape-node-v1, lives in the Node image
(docker/node-test/autosp/sqli-oracle.cjs); the file written here holds only data. XSS and
command-injection rules for JavaScript don't exist yet: None, so Gate 2 goes to a human.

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
# Where RED's source is compiled for the rule: beside autosp_red, so its relative requires resolve
RED_FILE = f"{CONTAINER_ROOT}/autosp_verify/red.test.cjs"


VO = VerificationOutcome
JS_FILES = (".js", ".cjs", ".mjs")
AUDIT_RULES = RULES_DIR / "javascript" / "audit"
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


def audit_diff(
    original: Path, patch: BluePatch, category: str, scan: Scanner | None
) -> list[tuple[VerificationOutcome, str]]:
    changed = {rel: new for rel, new in patch.patched_files.items() if rel.endswith(JS_FILES)}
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

    result = scan(build, AUDIT_RULES)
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
        old_stubs = {(_name(h.message), h.line) for h in old_hits if h.rule == "autosp.audit.stub"}
        new_stubs = {(_name(h.message), h.line) for h in new_hits if h.rule == "autosp.audit.stub"}
        sql = sorted(h.line for h in new_hits if h.rule == "autosp.audit.sql-built")
        for key, (start, end, text) in new_fns.items():
            old = old_fns.get(key)
            if old is not None and old[2] == text:
                continue  # unchanged function
            name = key[0]
            if old is not None and (name, start) in new_stubs and (name, old[0]) not in old_stubs:
                problems.append(
                    (VO.REGRESSION, f"{rel}: {name}() returns/throws unconditionally (stubbed)")
                )
            if category == "CWE-89":
                for line in (n for n in sql if start <= n <= end):
                    problems.append((VO.NOT_FIXED, f"{rel}:{line}: SQL still built from strings"))
    return list(dict.fromkeys(problems))  # a nested function's line is also in its parent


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

    def xss_test(self, red_src: str, corpus: list[str]) -> tuple[str, int] | None:
        return None

    def cmdi_test(self, red_src: str, corpus: list[str]) -> tuple[str, int] | None:
        return None

    def sql_test(self, base: str, pairs: list[tuple[str, str]]) -> tuple[str, int] | None:
        data = {
            "baseline": base,
            "variants": [v for _, v in pairs],
            "payloads": [p for p, _ in pairs],
            "file": RED_FILE,
        }
        src = (
            f'"use strict";\n// autosp Gate 2: {SQL_RULE} (generated, data only)\n'
            f"require({json.dumps(AUTOSP_DIR + '/sqli-oracle.cjs')}).run({json.dumps(data)});\n"
        )
        return src, len(pairs)

    def audit_diff(
        self, original: Path, patch: BluePatch, category: str, scan: Scanner | None = None
    ) -> list[tuple[VerificationOutcome, str]]:
        return audit_diff(original, patch, category, scan)


JAVASCRIPT_CHECKS = JavaScriptChecks()
