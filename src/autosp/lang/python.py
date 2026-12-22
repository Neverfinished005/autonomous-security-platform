"""The Python pack (Task 064): unittest.TestCase tests, run by unittest or pytest (D-047)."""

from __future__ import annotations

import re
from pathlib import Path

from autosp import payload
from autosp.agents import red_trace
from autosp.lang import Env


class PythonPack:
    id = "python"
    test_name = re.compile(r"^test_[a-z0-9_]{1,40}\.py$")
    test_name_hint = "test_*.py"
    red_test_kind = "Python unittest"

    def red_note(self, runner: str) -> str:
        # Still unittest.TestCase classes under pytest; the Gate 2 rules drive those (D-047).
        if runner != "pytest":
            return ""
        return (
            " This repo's tests run under pytest with its own pytest configuration and root "
            "conftest.py; still write unittest.TestCase classes, without pytest fixture arguments."
        )

    def test_file(self, stem: str) -> str:
        return f"test_{stem}.py"

    def prepare_test_dir(self, folder: Path) -> None:
        folder.mkdir(exist_ok=True)
        (folder / "__init__.py").write_text("", "utf-8")  # unittest discovery needs a package

    def payload_unused(self, source: str) -> bool:
        return payload.payload_unused(source)

    def payload_value(self, source: str) -> str | None:
        return payload.payload_value(source)

    def target_lines(self, source: str, line: int) -> frozenset[int] | None:
        return red_trace.target_lines(source, line)

    def install_tracer(
        self, ws: Path, target: str, lines: frozenset[int], env: Env
    ) -> tuple[Env, str]:
        path, marker = red_trace.install(ws, target, lines)
        out = dict(env)
        out["PYTHONPATH"] = ":".join(p for p in (path, out.get("PYTHONPATH")) if p)
        return tuple(out.items()), marker

    def remove_tracer(self, ws: Path) -> None:
        red_trace.remove(ws)

    def executed(self, output: str, marker: str) -> str:
        return red_trace.executed(output, marker)

    def load_problem(self, output: str) -> str | None:
        return None  # Python's import errors reach RED as they are (Task 100 adds this for Node)


PYTHON = PythonPack()
