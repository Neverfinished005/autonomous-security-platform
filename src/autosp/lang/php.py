"""The PHP pack (Tasks 118 and 119, D-129 and D-130): RED writes one PHPUnit test class, run by
PHPUnit whatever runner the repo's own suite uses (Pest runs on it).

The class may extend the repo's own test case, so it can use the app's routes and database. It is
renamed to match its file before it runs (docker/php-test/autosp/own.php).
"""

from __future__ import annotations

import re
import secrets
from pathlib import Path

from autosp.lang import Env

# RED's attack input: exactly one line `const PAYLOAD = '...';` inside the class. In double
# quotes it is read only when it means what it says: no backslash and no "$"
PAYLOAD_LINE = re.compile(
    r"^([ \t]*(?:(?:public|protected|private|final)[ \t]+)*const[ \t]+(?:string[ \t]+)?PAYLOAD"
    r"[ \t]*=[ \t]*)('(?:[^'\\\n]|\\.)*'|\"[^\"\\\n$]*\")([ \t]*;[ \t]*)$",
    re.M,
)
_PAYLOAD_NAME = re.compile(r"\bPAYLOAD\b")
_COMMENT_ONLY = ("//", "/*", "*", "#", "{{--")
_LOAD_PROBLEMS = (
    (re.compile(r'Class \\?"([^"]+)\\?" not found'), "the class {0} was not found"),
    (re.compile(r"Failed opening required '([^']+)'"), "the file {0} was not found"),
    (re.compile(r"put everything inside the one test class[^\"\n]*"), "one test class only"),
    (re.compile(r"the test is not valid PHP: ([^\"\n]*)"), "the test is not valid PHP: {0}"),
)


def php_string(text: str) -> str:
    """A PHP single-quoted string."""
    return "'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'"


class PhpPack:
    id = "php"
    test_name = re.compile(r"^[A-Z][A-Za-z0-9]{0,39}Test\.php$")
    test_name_hint = "<Name>Test.php (a class name ending in Test)"
    red_test_kind = "PHP PHPUnit"

    def red_note(self, runner: str) -> str:
        note = (
            " Write exactly one test class and nothing outside it; it may extend the repo's own "
            "test case. PHP has no module-level constant here: put the attack input on one line "
            "inside the class, exactly `const PAYLOAD = '...';`, and use self::PAYLOAD. To test "
            "HTML, get the real output (the response, or echo captured with ob_start() and "
            "ob_get_clean()) and check it with assertStringNotContainsString or "
            "assertStringContainsString. autosp runs the test again with other inputs, so nothing "
            "else may depend on this one."
        )
        if runner != "phpunit":
            note += f" The repo's own suite runs under {runner}, but your test runs with PHPUnit."
        return note

    def test_file(self, stem: str) -> str:
        parts = re.split(r"[^A-Za-z0-9]+", stem)
        return "".join(p[:1].upper() + p[1:] for p in parts if p) + "Test.php"

    def prepare_test_dir(self, folder: Path) -> None:
        folder.mkdir(exist_ok=True)

    def payload_value(self, source: str) -> str | None:
        found = list(PAYLOAD_LINE.finditer(source))
        if len(found) != 1:
            return None
        return re.sub(r"\\([\\'])", r"\1", found[0][2][1:-1])

    def payload_unused(self, source: str) -> bool:
        """No single PAYLOAD line, or its name appears nowhere else (D-045)."""
        found = list(PAYLOAD_LINE.finditer(source))
        if len(found) != 1:
            return True
        rest = source[: found[0].start()] + source[found[0].end() :]
        return _PAYLOAD_NAME.search(rest) is None

    def target_lines(self, source: str, line: int) -> frozenset[int] | None:
        """The finding's line if it holds code; the image finds its statement."""
        lines = source.splitlines()
        if not 1 <= line <= len(lines):
            return None
        text = lines[line - 1].strip()
        return None if not text or text.startswith(_COMMENT_ONLY) else frozenset({line})

    def install_tracer(
        self, ws: Path, target: str, lines: frozenset[int], env: Env
    ) -> tuple[Env, str]:
        """Xdebug's line coverage in autosp's own run (lines.php). The supervisor keeps both values
        from the child and prints the answer itself."""
        mark = secrets.token_hex(16)
        traced = {"AUTOSP_LINE": f"{target}:{min(lines)}", "AUTOSP_LINE_MARK": mark}
        return (*((k, v) for k, v in env if k not in traced), *traced.items()), mark

    def remove_tracer(self, ws: Path) -> None:
        return None  # nothing was written

    def executed(self, output: str, marker: str) -> str:
        found = re.findall(rf"^AUTOSP-LINE {re.escape(marker)} (yes|no|unknown)$", output, re.M)
        return found[0] if len(found) == 1 else "unknown"

    def load_problem(self, output: str) -> str | None:
        for pattern, reason in _LOAD_PROBLEMS:
            if m := pattern.search(output):
                return reason.format(*m.groups())
        return None


PHP = PhpPack()
