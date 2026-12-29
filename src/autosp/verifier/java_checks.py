"""autosp.verifier.checks.LanguageChecks for Java (Task 305, D-304).

Gate 2's SQL rule for Java, sqli-queryshape-java-v1, lives in the Java image
(docker/java-test/autosp/src/autosp/java/launcher/SqlOracle.java); the file written here holds
only data and calls it, once per payload. It captures SQL through autosp's agent at the JDBC
driver's calls, as tasks/301 S4 did.

XSS and command injection are not built for Java (tasks/300 Scope): their tests return None, so
Gate 2 goes to a human. Gate 3's code audit for Java is Task 306.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

from autosp.agents.blue import BluePatch
from autosp.lang.java import _PAYLOAD_LINE
from autosp.models import VerificationOutcome
from autosp.verifier.checks import Scanner

SQL_RULE = "sqli-queryshape-java-v1"
XSS_RULE = "xss-structure-java-none"  # not built: xss_test returns None
CMDI_RULE = "cmdi-argv-java-none"  # not built: cmdi_test returns None
ORACLE_CLASS = "autosp.java.launcher.SqlOracle"
# A Java string constant holds at most 65535 bytes of modified UTF-8; base64 text is ASCII.
CHUNK = 30_000

VO = VerificationOutcome


def gate2_data(base: str, pairs: list[tuple[str, str]]) -> str:
    """What SqlOracle.load reads: "v1", the baseline, N, then each payload and variant, base64."""

    def b64(text: str) -> str:
        return base64.b64encode(text.encode("utf-8")).decode("ascii")

    lines = ["v1", b64(base), str(len(pairs))]
    for payload, variant in pairs:
        lines += [b64(payload), b64(variant)]
    return "\n".join(lines)


def _oracle_file(base: str, pairs: list[tuple[str, str]]) -> tuple[str, int]:
    """The Gate 2 file: data only, one test per payload, each calling the oracle in the image.

    The class is in no package and not public (its file is Gate2SqliTest.java either way). The
    oracle is reached by name through the system class loader, so this file compiles against
    the app and JUnit only, like any own file."""
    data = gate2_data(base, pairs)
    chunks = ",\n        ".join(json.dumps(data[i : i + CHUNK]) for i in range(0, len(data), CHUNK))
    tests = "".join(
        f"\n    @Test\n    void p{i:03d}() throws Throwable {{\n        call({i});\n    }}\n"
        for i in range(len(pairs))
    )
    src = f"""\
// autosp Gate 2: {SQL_RULE} (generated, data only)
import org.junit.jupiter.api.Test;

class Gate2SqliTest {{
    static final String[] DATA = {{
        {chunks}
    }};

    private static void call(int i) throws Throwable {{
        try {{
            Class.forName({json.dumps(ORACLE_CLASS)}, true, ClassLoader.getSystemClassLoader())
                    .getMethod("variant", String[].class, int.class)
                    .invoke(null, DATA, i);
        }} catch (java.lang.reflect.InvocationTargetException e) {{
            throw e.getCause();
        }}
    }}
{tests}}}
"""
    return src, len(pairs)


class JavaChecks:
    sql_rule = SQL_RULE
    xss_rule = XSS_RULE
    cmdi_rule = CMDI_RULE
    corpus_extra = "_java"  # cwe89_java.txt: the database forms of cwe89_node.txt

    def mutate_test(self, source: str, payload: str, category: str) -> str | None:
        """RED's one `static final String PAYLOAD = "...";` line with the payload as a JSON
        string, which is the same string in Java (tests/test_java_red.py checks every payload)."""
        found = list(_PAYLOAD_LINE.finditer(source))
        if len(found) != 1:
            return None
        m = found[0]
        return source[: m.start(1)] + json.dumps(payload) + source[m.end(1) :]

    def xss_test(self, red_src: str, corpus: list[str]) -> tuple[str, int] | None:
        return None  # not built for Java: Gate 2 goes to a human

    def cmdi_test(self, red_src: str, corpus: list[str]) -> tuple[str, int] | None:
        return None  # not built for Java: Gate 2 goes to a human

    def sql_test(self, base: str, pairs: list[tuple[str, str]]) -> tuple[str, int] | None:
        return _oracle_file(base, pairs) if pairs else None

    def audit_diff(
        self, original: Path, patch: BluePatch, category: str, scan: Scanner | None = None
    ) -> list[tuple[VerificationOutcome, str]]:
        """shortcut: no Java code audit until Task 306; a human reads the patch."""
        return [(VO.NEEDS_HUMAN_REVIEW, "code audit: not built for Java yet (Task 306)")]


JAVA_CHECKS = JavaChecks()
