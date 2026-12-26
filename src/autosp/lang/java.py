"""The Java pack (Task 302, D-300 and D-301): RED writes one JUnit 5 test class, compiled alone by
autosp's launcher and run in a fresh class loader next to the app's classes.

RED's file is saved under other names later (`test_file("red")`, `test_file("mut_000")`), so its
class must not be public: a public class must match its file name (tasks/300, trap 1). The tracer
is a stub until Task 304: every traced run answers "unknown", so no Java finding reaches E2 yet.
"""

from __future__ import annotations

import json
import re
import secrets
from pathlib import Path

from autosp.lang import Env

# RED's attack input: exactly one line `static final String PAYLOAD = "<JSON string>";`, with
# optional `private`. A JSON string is a valid Java string literal for what autosp writes; one Java
# accepts but JSON doesn't (an octal or \' escape) gives None: not usable, a human decides.
_PAYLOAD_LINE = re.compile(
    r"^[ \t]*(?:private[ \t]+)?static[ \t]+final[ \t]+String[ \t]+PAYLOAD[ \t]*=[ \t]*"
    r'("(?:[^"\\\n]|\\.)*")[ \t]*;[ \t]*$',
    re.M,
)
_PAYLOAD_NAME = re.compile(r"\bPAYLOAD\b")
_COMMENT_ONLY = ("//", "/*", "*")


def _camel(stem: str) -> str:
    """mut_000 -> Mut000, repro -> Repro: a Java class name from autosp's file stems."""
    return "".join(part[:1].upper() + part[1:] for part in re.split(r"[^A-Za-z0-9]+", stem) if part)


class JavaPack:
    id = "java"
    test_name = re.compile(r"^[A-Z][A-Za-z0-9]{0,39}Test\.java$")
    test_name_hint = "<Name>Test.java (a class name ending in Test)"
    red_test_kind = "Java JUnit 5"

    def red_note(self, runner: str) -> str:
        return (
            " Write ONE top-level class, NOT public (autosp saves your file under other names), "
            "declared in the package of the code under test so package-private code is "
            "reachable. Use org.junit.jupiter.api.Test and the static methods of "
            "org.junit.jupiter.api.Assertions only: no AssertJ, Hamcrest, Mockito or Spring "
            "test context. Construct the class under test directly, with a DataSource or "
            "JdbcTemplate if it needs one. Put the attack input on its own line, exactly "
            '`static final String PAYLOAD = "...";` (a JSON-style string). No network and no '
            "files outside the test."
        )

    def test_file(self, stem: str) -> str:
        return f"{_camel(stem)}Test.java"

    def prepare_test_dir(self, folder: Path) -> None:
        folder.mkdir(exist_ok=True)

    def _payload_line(self, source: str) -> re.Match[str] | None:
        found = list(_PAYLOAD_LINE.finditer(source))
        return found[0] if len(found) == 1 else None

    def payload_value(self, source: str) -> str | None:
        m = self._payload_line(source)
        if m is None:
            return None
        try:
            value = json.loads(m[1])
        except json.JSONDecodeError:
            return None
        return value if isinstance(value, str) else None

    def payload_unused(self, source: str) -> bool:
        """Defined on its line but named nowhere else (D-045)."""
        m = self._payload_line(source)
        if m is None:
            return False
        rest = source[: m.start()] + source[m.end() :]
        return _PAYLOAD_NAME.search(rest) is None

    def target_lines(self, source: str, line: int) -> frozenset[int] | None:
        """The finding's line if it holds code. Whether javac gave it a line-table entry is known
        only to the agent (Task 304), which answers "unknown" when it has none."""
        lines = source.splitlines()
        if not 1 <= line <= len(lines):
            return None
        text = lines[line - 1].strip()
        if not text or text.startswith(_COMMENT_ONLY):
            return None
        return frozenset({line})

    def install_tracer(
        self, ws: Path, target: str, lines: frozenset[int], env: Env
    ) -> tuple[Env, str]:
        """shortcut: no agent until Task 304. The marker is one the run never prints, so
        `executed` answers "unknown": never E2."""
        return env, f"AUTOSPTRACE{secrets.token_hex(8)}"

    def remove_tracer(self, ws: Path) -> None:
        return None  # nothing was written

    def executed(self, output: str, marker: str) -> str:
        """shortcut: always "unknown" until Task 304's agent prints a result."""
        return "unknown"

    def load_problem(self, output: str) -> str | None:
        return None  # Task 304 reads compile errors in the app here


JAVA = JavaPack()
