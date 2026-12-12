"""Task 059 / D-050: did RED's test run the finding's statement? Seen in the sandbox.

The trace run is RED's own test command with one extra PYTHONPATH entry holding a generated
`sitecustomize.py`. Python imports it at startup, so RED's tests run exactly as in the independent
run (same runner, same conftest), plus `sys.settrace` on frames from the finding's file only. At
exit it prints one marker line carrying a per-run nonce; no marker means "unknown" (fail closed).
The directory lives inside RED's read-only scratch dir only for that run, so RED never sees it.
"""

from __future__ import annotations

import ast
import re
import secrets
import shutil
from pathlib import Path

TRACE_DIR = "autosp_red/_trace"  # no __init__.py and no test_*.py: never collected as tests
CONTAINER_ROOT = "/workspace"

_TRACER = """\
import atexit, os, sys, threading

_FILE = {file!r}
_LINES = frozenset({lines!r})
_hit = []
_mine = {{}}


def _local(frame, event, arg):
    if event == "line" and frame.f_lineno in _LINES:
        _hit.append(1)
    return None if _hit else _local


def _global(frame, event, arg):
    if _hit:
        return None
    name = frame.f_code.co_filename
    mine = _mine.get(name)
    if mine is None:
        mine = _mine[name] = os.path.realpath(name) == _FILE
    return _local if mine else None


sys.settrace(_global)
threading.settrace(_global)
atexit.register(lambda: print("\\n{marker} executed=" + ("1" if _hit else "0"), flush=True))
"""


def target_lines(source: str, line: int) -> frozenset[int] | None:
    """Lines of the innermost statement containing `line`; only the header of a compound one.

    None when the file doesn't parse or no statement holds the line (blank, comment, `else:`):
    then nothing can count as reaching the finding.
    """
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return None
    best: ast.stmt | None = None
    for node in ast.walk(tree):
        if isinstance(node, ast.stmt) and node.lineno <= line <= (node.end_lineno or node.lineno):
            # innermost: starts latest, then ends earliest
            if best is None or (node.lineno, -(node.end_lineno or 0)) > (
                best.lineno,
                -(best.end_lineno or 0),
            ):
                best = node
    if best is None:
        return None
    end = best.end_lineno or best.lineno
    body = getattr(best, "body", None)
    if isinstance(body, list) and body and isinstance(body[0], ast.stmt):
        end = max(best.lineno, body[0].lineno - 1)  # the header, not the block under it
    lines = frozenset(range(best.lineno, end + 1))
    return lines if line in lines else None


def install(ws: Path, target: str, lines: frozenset[int]) -> tuple[str, str]:
    """Write the tracer into ws; return (its PYTHONPATH entry in the sandbox, the marker)."""
    marker = f"AUTOSP-TRACE-{secrets.token_hex(8)}"
    d = ws / TRACE_DIR
    d.mkdir(parents=True, exist_ok=True)
    source = _TRACER.format(file=f"{CONTAINER_ROOT}/{target}", lines=sorted(lines), marker=marker)
    (d / "sitecustomize.py").write_text(source, "utf-8")
    return f"{CONTAINER_ROOT}/{TRACE_DIR}", marker


def remove(ws: Path) -> None:
    shutil.rmtree(ws / TRACE_DIR, ignore_errors=True)


def executed(output: str, marker: str) -> str:
    """yes | no | unknown. A subprocess has its own tracer: any 'yes' counts."""
    seen = set(re.findall(re.escape(marker) + r" executed=([01])\b", output))
    return "yes" if "1" in seen else "no" if seen else "unknown"
