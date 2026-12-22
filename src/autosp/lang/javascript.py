"""The JavaScript pack (Task 100): RED writes one CommonJS node:test file, run with `node --test`
whatever runner the repo's own suite uses (D-101). The TypeScript pack subclasses this one.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from autosp.lang import Env

# RED's attack input: exactly one top-level line `const PAYLOAD = "<JSON string>";`
_PAYLOAD_LINE = re.compile(r'^const PAYLOAD = ("(?:[^"\\\n]|\\.)*");[ \t]*$', re.M)
_PAYLOAD_NAME = re.compile(r"\bPAYLOAD\b")
_COMMENT_ONLY = ("//", "/*", "*")


class JavaScriptPack:
    id = "javascript"
    test_name = re.compile(r"^[a-z0-9_]{1,40}\.test\.cjs$")
    test_name_hint = "*.test.cjs"
    red_test_kind = "Node.js node:test (CommonJS)"

    def red_note(self, runner: str) -> str:
        note = (
            " Write CommonJS: `const test = require('node:test');` and "
            "`const assert = require('node:assert/strict');`, no other test library and no runner "
            "globals; load the app with require(). Put the attack input on one top-level line, "
            'exactly `const PAYLOAD = "...";` (a JSON string).'
        )
        if runner != "node":
            note += (
                f" The repo's own suite runs under {runner}, but your test runs with node --test."
            )
        return note

    def test_file(self, stem: str) -> str:
        return f"{stem}.test.cjs"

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
        """Defined on its line but named nowhere else. A use inside a comment passes here; the
        Gate 2 rule still sees that no statement received the input (D-045)."""
        m = self._payload_line(source)
        if m is None:
            return False
        rest = source[: m.start()] + source[m.end() :]
        return _PAYLOAD_NAME.search(rest) is None

    def target_lines(self, source: str, line: int) -> frozenset[int] | None:
        """The finding's line if it holds code (no JavaScript parser here: D-103)."""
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
        # shortcut: the V8-coverage tracer lands in Task 100 push 3; until then no marker is ever
        # printed, so `executed` says unknown and nothing reaches E2 (fail closed).
        return env, "AUTOSP-TRACE-not-built"

    def remove_tracer(self, ws: Path) -> None:
        return None

    def executed(self, output: str, marker: str) -> str:
        return "unknown"


JAVASCRIPT = JavaScriptPack()
