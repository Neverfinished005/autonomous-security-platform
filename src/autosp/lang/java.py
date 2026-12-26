"""The Java pack (Task 302, D-300 and D-301): RED writes one JUnit 5 test class, compiled alone by
autosp's launcher and run in a fresh class loader next to the app's classes.

RED's file is saved under other names later (`test_file("red")`, `test_file("mut_000")`), so its
class must not be public: a public class must match its file name (tasks/300, trap 1). E2 comes
from autosp's agent (Task 304, D-303), docker/java-test/autosp/agent/.
"""

from __future__ import annotations

import json
import re
import secrets
from pathlib import Path

from autosp.java.images import AUTOSP_DIR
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
AGENT_JAR = f"{AUTOSP_DIR}/autosp-agent.jar"
# The launcher's own lines start a line and can't be forged by a test: Guard defuses "autosp-" in
# everything code under test prints (D-301).
_TEST_LINE = re.compile(r"^AUTOSP-TEST (\{.*\})[ \t]*$", re.M)
# Why the code under test could not load, read from a failing run's output: (pattern, reason).
_LOAD_PROBLEMS = (
    (
        re.compile(r"UnsupportedClassVersionError|class file has wrong version"),
        "a class or jar needs a newer Java than the one autosp chose",
    ),
    (
        re.compile(
            r"NoClassDefFoundError: ([\w/$.]{1,200})|ClassNotFoundException: ([\w$.]{1,200})"
        ),
        "a class the code needs is missing at run time ({0}): a jar the lock doesn't list, or "
        "generated code",
    ),
)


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
        """D-303: autosp's agent, loaded through JAVA_TOOL_OPTIONS (reserved: a repo's test_env
        can't set it). Nothing is written to the workspace. The marker stays out of
        JAVA_TOOL_OPTIONS, which the JVM echoes on stderr (trap 9)."""
        marker = f"AUTOSPTRACE{secrets.token_hex(8)}"
        traced = {
            "JAVA_TOOL_OPTIONS": f"-javaagent:{AGENT_JAR}",
            "AUTOSP_TRACE_FILE": target,
            "AUTOSP_TRACE_LINES": ",".join(str(n) for n in sorted(lines)),
            "AUTOSP_TRACE_MARKER": marker,
        }
        return (*((k, v) for k, v in env if k not in traced), *traced.items()), marker

    def remove_tracer(self, ws: Path) -> None:
        return None  # nothing was written

    def executed(self, output: str, marker: str) -> str:
        """yes | no | unknown, from the agent's one line. Only `<marker> executed=0|1` counts:
        `executed=unknown`, a garbled line or none at all is "unknown", never E2."""
        seen = set(re.findall(re.escape(marker) + r" executed=([01])\b", output))
        return "yes" if "1" in seen else "no" if seen else "unknown"

    def load_problem(self, output: str) -> str | None:
        """Why the app could not be compiled or loaded, from a failing run's output; None if
        none. RED's own file failing to compile is RED's problem, never the app's."""
        for raw in _TEST_LINE.findall(output):
            try:
                line = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if isinstance(line, dict) and line.get("name") == "compile src/main/java":
                first = str(line.get("message") or "")[:300]
                return f"the app's src/main/java does not compile ({first})"
        for pattern, reason in _LOAD_PROBLEMS:
            if m := pattern.search(output):
                return reason.format(*(g for g in m.groups() if g))
        return None


JAVA = JavaPack()
