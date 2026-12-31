"""The verifier's half of a language pack (Task 064): what Gates 2 and 3 need per language.

Kept out of autosp.lang so that RED and BLUE never import the code that judges them.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

from autosp.agents.blue import BluePatch
from autosp.lang import PAGE_PACK
from autosp.models import VerificationOutcome

if TYPE_CHECKING:
    from autosp.verifier.rescan import Scan

# Runs the pinned Semgrep on a tree the first argument builds, with the rules in the second; it
# counts in usage like the re-scan (Task 100: JavaScript's audit reads code through Semgrep).
Scanner = Callable[[Callable[[Path], None], Path], "Scan"]


class LanguageChecks(Protocol):
    sql_rule: str  # Gate 2's query-shape rule id for this language (Task 100)
    xss_rule: str  # Gate 2's markup-structure rule id (D-041; Task 101)
    cmdi_rule: str  # Gate 2's argv-shape rule id (D-055; Task 101)
    corpus_extra: str  # payloads/<cwe><corpus_extra>.txt is read after <cwe>.txt; "" for none

    def mutate_test(self, source: str, payload: str, category: str) -> str | None:
        """RED's test with its attack input replaced; None if it has none to replace."""

    def xss_test(self, red_src: str, corpus: list[str]) -> tuple[str, int] | None:
        """The code-owned XSS rule as one test file, and how many tests it must run (D-041).
        None: not possible here, so Gate 2 goes to a human."""

    def sql_test(self, base: str, pairs: list[tuple[str, str]]) -> tuple[str, int] | None:
        """The same for the query-shape SQLi rule (D-042)."""

    def cmdi_test(self, red_src: str, corpus: list[str]) -> tuple[str, int] | None:
        """The same for the argv-shape command-injection rule (D-055)."""

    def audit_diff(
        self, original: Path, patch: BluePatch, category: str, scan: Scanner | None = None
    ) -> list[tuple[VerificationOutcome, str]]:
        """Gate 3: problems found by reading the patch (Python's needs no scanner)."""


def checks_for(language: str) -> LanguageChecks:
    from autosp.verifier.java_checks import JAVA_CHECKS
    from autosp.verifier.javascript_checks import JAVASCRIPT_CHECKS
    from autosp.verifier.php_checks import PHP_CHECKS
    from autosp.verifier.python_checks import PYTHON_CHECKS

    checks: dict[str, LanguageChecks] = {
        "python": PYTHON_CHECKS,
        "javascript": JAVASCRIPT_CHECKS,
        "java": JAVA_CHECKS,  # Task 305
        "php": PHP_CHECKS,  # Task 119
    }
    if language == PAGE_PACK:  # Task 116 (D-127)
        from autosp.verifier.javascript_checks import PAGE_CHECKS

        return PAGE_CHECKS
    if language not in checks:
        raise ValueError(f"no verifier checks for {language!r}")
    return checks[language]
