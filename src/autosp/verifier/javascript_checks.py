"""autosp.verifier.checks.LanguageChecks for JavaScript (Task 100, D-104).

Gate 2's SQL rule for Node, sqli-queryshape-node-v1, lives in the Node image
(docker/node-test/autosp/sqli-oracle.cjs); the file written here holds only data. XSS and
command-injection rules for JavaScript don't exist yet: None, so Gate 2 goes to a human.
"""

from __future__ import annotations

import json
from pathlib import Path

from autosp.agents.blue import BluePatch
from autosp.lang.javascript import _PAYLOAD_LINE, CONTAINER_ROOT
from autosp.models import VerificationOutcome
from autosp.node.images import AUTOSP_DIR

SQL_RULE = "sqli-queryshape-node-v1"
# Where RED's source is compiled for the rule: beside autosp_red, so its relative requires resolve
RED_FILE = f"{CONTAINER_ROOT}/autosp_verify/red.test.cjs"


class JavaScriptChecks:
    sql_rule = SQL_RULE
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
        self, original: Path, patch: BluePatch, category: str
    ) -> list[tuple[VerificationOutcome, str]]:
        # shortcut: Gate 3's code checks for JavaScript land in Task 100 push 5; until then every
        # JavaScript fix goes to a human, never VERIFIED_FIXED.
        return [(VerificationOutcome.NEEDS_HUMAN_REVIEW, "Gate 3 for JavaScript: push 5")]


JAVASCRIPT_CHECKS = JavaScriptChecks()
