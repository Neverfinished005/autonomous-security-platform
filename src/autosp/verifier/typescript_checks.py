"""autosp.verifier.checks.LanguageChecks for TypeScript (Task 202, D-202; Rudra's, D-100).

Gate 2 is JavaScript's: the three rules in the Node image drive RED's CommonJS test, and
ts-hooks.cjs has already turned the repo's .ts files into the JavaScript that runs, so the rules see
the same driver calls, process starts and HTML. The rule ids and payloads are JavaScript's too.

Gate 3's code audit and re-scan for TypeScript come with Task 203. Until then every TypeScript fix
goes to a human, whatever Gates 1 and 2 say.
"""

from __future__ import annotations

from pathlib import Path

from autosp.agents.blue import BluePatch
from autosp.models import VerificationOutcome
from autosp.verifier.checks import Scanner
from autosp.verifier.javascript_checks import JavaScriptChecks

AUDIT_PENDING = "code audit: autosp doesn't read TypeScript patches yet (Task 203)"


class TypeScriptChecks(JavaScriptChecks):
    def audit_diff(
        self, original: Path, patch: BluePatch, category: str, scan: Scanner | None = None
    ) -> list[tuple[VerificationOutcome, str]]:
        return [(VerificationOutcome.NEEDS_HUMAN_REVIEW, AUDIT_PENDING)]


TYPESCRIPT_CHECKS = TypeScriptChecks()
