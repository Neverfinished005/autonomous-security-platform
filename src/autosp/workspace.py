"""Disposable repo copies and content snapshots (Task 006).

A disposable copy never contains VCS history (`.git`) or RED scratch output, and is deleted
afterwards even on failure. Snapshots let callers prove the source repo was not modified.
"""

from __future__ import annotations

import contextlib
import difflib
import hashlib
import os
import shutil
from collections.abc import Iterator
from pathlib import Path

from autosp.sandbox import job_workspace

EXCLUDED = (".git", "autosp_red", "__pycache__", ".venv", "node_modules")


@contextlib.contextmanager
def disposable_copy(repo: Path, prefix: str = "autosp-blue-") -> Iterator[Path]:
    with job_workspace(prefix=prefix) as ws:
        shutil.copytree(repo, ws, dirs_exist_ok=True, ignore=shutil.ignore_patterns(*EXCLUDED))
        yield ws


def snapshot(root: Path) -> dict[str, str]:
    """Map of relative posix path -> sha256 for every file under root (excluded dirs skipped)."""
    out: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if any(part in EXCLUDED for part in rel.parts) or not path.is_file():
            continue
        out[rel.as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return out


def repo_paths(root: Path) -> frozenset[str]:
    """Relative posix path of every regular file under root, excluded folders and symlinks skipped.
    Reads no file contents: ingest uses it to make scanners' absolute paths relative (Task 307)."""
    found: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        here = Path(dirpath)
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED and not (here / d).is_symlink()]
        for name in filenames:
            path = here / name
            if not path.is_symlink() and path.is_file():
                found.add(path.relative_to(root).as_posix())
    return frozenset(found)


def changed_files(before: dict[str, str], after: dict[str, str]) -> list[str]:
    keys = set(before) | set(after)
    return sorted(k for k in keys if before.get(k) != after.get(k))


def unified_diff(original: Path, modified: Path, files: list[str]) -> str:
    chunks: list[str] = []
    for rel in files:
        a = original / rel
        b = modified / rel
        a_lines = a.read_text("utf-8", errors="replace").splitlines(True) if a.is_file() else []
        b_lines = b.read_text("utf-8", errors="replace").splitlines(True) if b.is_file() else []
        chunks.extend(difflib.unified_diff(a_lines, b_lines, f"a/{rel}", f"b/{rel}"))
    return "".join(chunks)
