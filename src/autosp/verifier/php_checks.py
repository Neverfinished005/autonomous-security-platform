"""autosp.verifier.checks.LanguageChecks for PHP (Task 119, D-130).

Gate 2's three rules live in the PHP image (docker/php-test/autosp/own.php, seen.php, judge.php);
the file written here holds only data. They are judged by autosp's supervisor process on Xdebug's
trace, not by PHP code that shares a process with the code under test.

Gate 3 reads the patch with PHP's own tokenizer, which needs the PHP image and not the scanner:
autosp.php.guard, called by the verifier for every PHP fix.
"""

from __future__ import annotations

import json
from pathlib import Path

from autosp.agents.blue import BluePatch
from autosp.lang.php import PAYLOAD_LINE, php_string
from autosp.models import VerificationOutcome
from autosp.verifier.checks import Scanner

SQL_RULE = "sqli-queryshape-php-v1"
XSS_RULE = "xss-structure-php-v1"
CMDI_RULE = "cmdi-argv-php-v1"
MARK = "autospmark7"  # sqli_oracle.MARK (tested)


class PhpChecks:
    sql_rule = SQL_RULE
    xss_rule = XSS_RULE
    cmdi_rule = CMDI_RULE
    corpus_extra = "_php"

    def mutate_test(self, source: str, payload: str, category: str) -> str | None:
        """RED's one `const PAYLOAD = '...';` line with the payload as a PHP string."""
        found = list(PAYLOAD_LINE.finditer(source))
        if len(found) != 1:
            return None
        m = found[0]
        return source[: m.start(2)] + php_string(payload) + source[m.end(2) :]

    def _gate(self, rule: str, red_src: str, corpus: list[str]) -> tuple[str, int] | None:
        base = self.mutate_test(red_src, MARK, "")
        pairs = [(p, v) for p in corpus if (v := self.mutate_test(red_src, p, ""))]
        return self._file(rule, base, pairs) if base is not None and pairs else None

    @staticmethod
    def _file(rule: str, base: str, pairs: list[tuple[str, str]]) -> tuple[str, int]:
        data = {
            "rule": rule, "mark": MARK, "baseline": base,
            "variants": [v for _, v in pairs], "payloads": [p for p, _ in pairs],
        }  # fmt: skip
        return json.dumps(data), len(pairs)

    def xss_test(self, red_src: str, corpus: list[str]) -> tuple[str, int] | None:
        return self._gate("html", red_src, corpus)

    def cmdi_test(self, red_src: str, corpus: list[str]) -> tuple[str, int] | None:
        return self._gate("run", red_src, corpus)

    def sql_test(self, base: str, pairs: list[tuple[str, str]]) -> tuple[str, int] | None:
        return self._file("sql", base, pairs)

    def audit_diff(
        self, original: Path, patch: BluePatch, category: str, scan: Scanner | None = None
    ) -> list[tuple[VerificationOutcome, str]]:
        """The verifier calls autosp.php.guard instead, which needs the plan's image. On its own
        this reads nothing, so it never says a patch is fine."""
        return [(VerificationOutcome.NEEDS_HUMAN_REVIEW, "PHP is read by autosp.php.guard")]


PHP_CHECKS = PhpChecks()
