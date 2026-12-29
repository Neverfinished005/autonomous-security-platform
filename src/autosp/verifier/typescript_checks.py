"""autosp.verifier.checks.LanguageChecks for TypeScript (Tasks 202 and 203; Rudra's, D-100).

Gate 2 is JavaScript's (D-202): the three rules in the Node image drive RED's CommonJS test, and
ts-hooks.cjs has already turned the repo's .ts files into the JavaScript that runs, so the rules see
the same driver calls, process starts and HTML. The rule ids and payloads are JavaScript's too.

Gate 3 (D-203) is JavaScript's audit over rules/typescript/, plus removed public methods; the type
check is typecheck.py.
"""

from __future__ import annotations

from pathlib import Path

from autosp.agents.blue import BluePatch
from autosp.models import VerificationOutcome
from autosp.verifier.checks import Scanner
from autosp.verifier.javascript_checks import JS_FILES, TS_FILES, JavaScriptChecks, audit_diff
from autosp.verifier.rescan import RULES_DIR

AUDIT_RULES = RULES_DIR / "typescript" / "audit"
TSX = "code audit: autosp doesn't read .tsx files, so a human must check this change"


class TypeScriptChecks(JavaScriptChecks):
    def audit_diff(
        self, original: Path, patch: BluePatch, category: str, scan: Scanner | None = None
    ) -> list[tuple[VerificationOutcome, str]]:
        problems = audit_diff(original, patch, category, scan, JS_FILES + TS_FILES, AUDIT_RULES)
        problems += [
            (VerificationOutcome.NEEDS_HUMAN_REVIEW, f"{rel}: {TSX}")
            for rel in sorted(patch.patched_files)
            if rel.endswith((".tsx", ".jsx"))
        ]
        return problems


TYPESCRIPT_CHECKS = TypeScriptChecks()
