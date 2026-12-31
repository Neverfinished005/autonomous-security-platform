"""Language packs (Task 064): what RED and the test runs need to know about a repo's language.

Python, JavaScript (Task 100), Java (Task 302) and PHP (Task 118, tests only). The verifier's
half is separate
(autosp.verifier.checks), so the agents never reach the code that judges them. A pack that can't
do something says so (None, "unknown"), and the caller records it as not shown; nothing passes by
default (D-045).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Protocol

Env = tuple[tuple[str, str], ...]
PAGE_PACK = "javascript-page"


class LanguagePack(Protocol):
    @property
    def id(self) -> str: ...

    @property
    def test_name(self) -> re.Pattern[str]:
        """What RED may call its test file."""

    @property
    def test_name_hint(self) -> str:
        """The same rule, in words RED is shown when it breaks it."""

    @property
    def red_test_kind(self) -> str:
        """Completes "by writing ONE ... file" in RED's prompt."""

    def red_note(self, runner: str) -> str:
        """Extra prompt text for one test runner; may be empty."""

    def test_file(self, stem: str) -> str:
        """The file name of a test autosp writes itself."""

    def prepare_test_dir(self, folder: Path) -> None:
        """Create a folder for autosp's tests, so that the test runner finds them."""

    def payload_unused(self, source: str) -> bool:
        """The test defines its attack input but never uses it (D-045)."""

    def payload_value(self, source: str) -> str | None:
        """The test's attack input, which BLUE must never be told (Task 063)."""

    def target_lines(self, source: str, line: int) -> frozenset[int] | None:
        """Lines of the statement at `line`; None if there is none (D-050)."""

    def install_tracer(
        self, ws: Path, target: str, lines: frozenset[int], env: Env
    ) -> tuple[Env, str]:
        """Set up a traced test run: (its environment, the marker `executed` looks for)."""

    def remove_tracer(self, ws: Path) -> None: ...

    def executed(self, output: str, marker: str) -> str:
        """Did the traced run reach those lines? yes | no | unknown."""

    def load_problem(self, output: str) -> str | None:
        """Why the test runner could not load the code under test, read from a failing run's
        output (Task 100); None when the output shows no such problem."""


def get_pack(language: str) -> LanguagePack:
    if language == PAGE_PACK:  # Task 116 (D-127): set by autosp for one finding, never a setting
        from autosp.node.page import PAGE

        return PAGE
    from autosp.lang.java import JAVA
    from autosp.lang.javascript import JAVASCRIPT
    from autosp.lang.php import PHP
    from autosp.lang.python import PYTHON

    packs: dict[str, LanguagePack] = {PYTHON.id: PYTHON, JAVASCRIPT.id: JAVASCRIPT, JAVA.id: JAVA}
    packs[PHP.id] = PHP  # Task 118: runs a suite; autosp has no PHP checks, so it fixes none
    if language not in packs:
        raise ValueError(f"no language pack for {language!r}; autosp has {sorted(packs)}")
    return packs[language]
