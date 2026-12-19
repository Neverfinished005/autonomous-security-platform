"""Read-only repository tools shared by RED and BLUE (Task 063): list files, search text, summarize.

They work on any language: they look at file names and text only. Everything stays inside the job
workspace, symlinks are never followed, every result has a size cap, and search is a plain
substring match (never a regular expression, so a hostile query cannot hang the process).
What they return is repository content, so callers wrap it as untrusted data like read_file.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from autosp.workspace import EXCLUDED

SKIP_DIRS = frozenset(EXCLUDED) | frozenset(
    {"venv", "env", "dist", "build", ".tox", ".mypy_cache", ".pytest_cache", ".idea", "vendor"}
)
TOOLS = ("list_files", "search")
REJECTED = "folder or query not usable"  # fixed text: never echoes the arguments
MAX_LIST = 200
MAX_MATCHES = 40
MAX_LINE = 200
MAX_FILE_BYTES = 200_000
MAX_SCAN_FILES = 2_000
SUMMARY_FILES = 80
MIN_QUERY = 2
MAX_QUERY = 100


def resolve_dir(ws: Path, rel: str) -> Path | None:
    """The directory `rel` inside the workspace, or None if it is missing, outside or a file."""
    rel = (rel or "").strip()
    if rel in ("", "."):
        return ws.resolve()
    if rel.startswith(("/", "\\")) or (len(rel) > 1 and rel[1] == ":"):
        return None
    candidate = (ws / rel).resolve()
    root = ws.resolve()
    if candidate != root and root not in candidate.parents:
        return None
    return candidate if candidate.is_dir() else None


def _files(base: Path, root: Path) -> list[str]:
    """Relative paths of regular files under `base`, sorted, skipping excluded folders and links."""
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d not in SKIP_DIRS and not (Path(dirpath) / d).is_symlink()
        )
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.is_symlink():
                continue
            found.append(path.relative_to(root).as_posix())
            if len(found) >= MAX_SCAN_FILES:
                return found
    return found


def list_files(ws: Path, rel: str = "") -> str | None:
    """Files under a directory of the workspace. None if the directory is not usable."""
    base = resolve_dir(ws, rel)
    if base is None:
        return None
    files = _files(base, ws.resolve())
    shown = files[:MAX_LIST]
    text = "\n".join(shown) if shown else "(no files)"
    if len(files) > len(shown):
        text += f"\n... {len(files) - len(shown)} more not shown; list a subfolder"
    return text


def search(ws: Path, query: str, rel: str = "") -> str | None:
    """Lines containing `query` (case-insensitive, literal). None if the request is not usable."""
    query = (query or "").strip()
    base = resolve_dir(ws, rel)
    if base is None or not (MIN_QUERY <= len(query) <= MAX_QUERY):
        return None
    needle = query.lower()
    hits: list[str] = []
    for path_rel in _files(base, ws.resolve()):
        path = ws.resolve() / path_rel
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        if b"\0" in data[:1024]:
            continue  # binary
        for number, line in enumerate(data.decode("utf-8", errors="replace").splitlines(), 1):
            if needle in line.lower():
                hits.append(f"{path_rel}:{number}: {line.strip()[:MAX_LINE]}")
                if len(hits) >= MAX_MATCHES:
                    return "\n".join(hits) + f"\n... stopped at {MAX_MATCHES} matches; narrow it"
    return "\n".join(hits) if hits else "(no matches)"


def call(ws: Path, name: str, args: dict[str, Any]) -> tuple[str, str | None]:
    """Run one of TOOLS for an agent: (source label, text), with text None if it was refused."""
    folder = str(args.get("path", "") or "")
    if name == "list_files":
        return "repo:list", list_files(ws, folder)
    return "repo:search", search(ws, str(args.get("query", "") or ""), folder)


def summary(ws: Path) -> str:
    """A short file-name overview for the first message: names only, never contents."""
    files = _files(ws.resolve(), ws.resolve())
    shown = files[:SUMMARY_FILES]
    head = f"Repository files ({len(shown)} of {len(files)} shown, names only):"
    text = head + "\n" + "\n".join(shown)
    if len(files) > len(shown):
        text += "\n... use list_files and search to find the rest"
    return text
