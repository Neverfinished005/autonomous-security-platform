"""The JavaScript pack (Task 100): RED writes one CommonJS node:test file, run with `node --test`
whatever runner the repo's own suite uses (D-101). The TypeScript pack subclasses this one.
"""

from __future__ import annotations

import json
import re
import secrets
from pathlib import Path

from autosp.lang import Env
from autosp.node.images import AUTOSP_DIR

# RED's attack input: exactly one top-level line `const PAYLOAD = "<JSON string>";`
_PAYLOAD_LINE = re.compile(r'^const PAYLOAD = ("(?:[^"\\\n]|\\.)*");[ \t]*$', re.M)
_PAYLOAD_NAME = re.compile(r"\bPAYLOAD\b")
_COMMENT_ONLY = ("//", "/*", "*")
CONTAINER_ROOT = "/workspace"
# Why node --test could not load the code under test (D-101): (pattern, reason). Read only from
# a failing run's output, to say why RED's result is INCONCLUSIVE.
_LOAD_PROBLEMS = (
    (
        re.compile(r"ERR_UNKNOWN_FILE_EXTENSION[^\n]*?(\.[A-Za-z0-9]+)\b"),
        "Node can't load {0} files",
    ),
    (
        re.compile(r"Unexpected token '<'"),
        "JSX or similar syntax that only a build step (babel, esbuild) turns into JavaScript",
    ),
    (
        re.compile(r"Cannot use import statement outside a module|Unexpected token 'export'"),
        'ES module syntax in a file Node loads as CommonJS (package.json has no "type": '
        '"module" for it)',
    ),
    (
        re.compile(r"Cannot find (?:module|package) '([@~#][^'/]*/[^']*)'"),
        "an import path only the repo's bundler or runner resolves ({0})",
    ),
)


class JavaScriptPack:
    id = "javascript"
    test_name = re.compile(r"^[a-z0-9_]{1,40}\.test\.cjs$")
    test_name_hint = "*.test.cjs"
    red_test_kind = "Node.js node:test (CommonJS)"
    node_options = ""  # a subclass's preload for every Node process (TypeScript, Task 200)

    def red_note(self, runner: str) -> str:
        note = (
            " Write CommonJS: `const test = require('node:test');` and "
            "`const assert = require('node:assert/strict');`, no other test library and no runner "
            "globals; load the app with require() (it also loads ES modules), or with "
            "`await import()` inside an async test for a module that uses top-level await. Put "
            'the attack input on one top-level line, exactly `const PAYLOAD = "...";` (a JSON '
            "string)."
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
        """D-103: docker/node-test/autosp/trace.cjs, preloaded in every Node process and worker
        of the run through NODE_OPTIONS (reserved: a repo's test_env can't set it). Nothing is
        written to the workspace. The marker has no "autosp-" in it, because the node --test
        reporter defuses that spelling in a test's own output."""
        marker = f"AUTOSPTRACE{secrets.token_hex(8)}"
        traced = {
            "NODE_OPTIONS": f"--require {AUTOSP_DIR}/trace.cjs",
            "AUTOSP_TRACE_FILE": f"{CONTAINER_ROOT}/{target}",
            "AUTOSP_TRACE_LINES": json.dumps(sorted(lines)),
            "AUTOSP_TRACE_MARKER": marker,
        }
        return (*((k, v) for k, v in env if k not in traced), *traced.items()), marker

    def remove_tracer(self, ws: Path) -> None:
        return None  # nothing was written

    def executed(self, output: str, marker: str) -> str:
        """yes | no | unknown. Every process prints its own line: any 'yes' counts."""
        seen = set(re.findall(re.escape(marker) + r" executed=([01])\b", output))
        return "yes" if "1" in seen else "no" if seen else "unknown"

    def load_problem(self, output: str) -> str | None:
        """Why node --test could not load the code, from a failing run's output; None if none."""
        for pattern, reason in _LOAD_PROBLEMS:
            if m := pattern.search(output):
                return reason.format(*m.groups())
        return None


JAVASCRIPT = JavaScriptPack()
