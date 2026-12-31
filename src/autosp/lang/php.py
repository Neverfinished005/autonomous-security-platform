"""The PHP pack, first stage (Task 118, D-129): a PHP repo's own suite runs, and that is all.

autosp writes no PHP tests and no PHP fixes yet, and the verifier has no PHP checks
(autosp.verifier.checks), so no PHP finding can become VERIFIED_FIXED. What this pack can't do it
says ("unknown", None); the one thing that would start RED is refused outright.
"""

from __future__ import annotations

import re
from pathlib import Path

from autosp.lang import Env


class PhpPack:
    id = "php"
    test_name = re.compile(r"^[A-Z][A-Za-z0-9]{0,39}Test\.php$")
    test_name_hint = "<Name>Test.php (a class name ending in Test)"
    red_test_kind = "PHP PHPUnit"

    def red_note(self, runner: str) -> str:
        return ""

    def test_file(self, stem: str) -> str:
        parts = re.split(r"[^A-Za-z0-9]+", stem)
        return "".join(p[:1].upper() + p[1:] for p in parts if p) + "Test.php"

    def prepare_test_dir(self, folder: Path) -> None:
        raise NotImplementedError("autosp writes no PHP tests yet (Task 118)")

    def payload_value(self, source: str) -> str | None:
        return None

    def payload_unused(self, source: str) -> bool:
        return True

    def target_lines(self, source: str, line: int) -> frozenset[int] | None:
        return None

    def install_tracer(
        self, ws: Path, target: str, lines: frozenset[int], env: Env
    ) -> tuple[Env, str]:
        return env, ""

    def remove_tracer(self, ws: Path) -> None:
        return None

    def executed(self, output: str, marker: str) -> str:
        return "unknown"

    def load_problem(self, output: str) -> str | None:
        return None


PHP = PhpPack()
