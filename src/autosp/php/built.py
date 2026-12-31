"""Built front-end files for a PHP suite (Task 119, D-131).

Many suites render pages that need files a front-end build makes (a Vite manifest, an import map's
packages). autosp doesn't run that build for PHP. The operator builds them and names the folder,
outside the repo, with a pinned hash; its layout is the repo's. Every test run gets them read-only
and copied in beside the source. Only by suffix: no PHP file, nothing Composer or a test loads.
"""

from __future__ import annotations

import hashlib
import re
import shutil
from pathlib import Path

from autosp.deps import DepsError

TARGET = "/autosp-built"
MAX_FILES = 5000
MAX_BYTES = 50 * 2**20
SUFFIXES = frozenset(
    ".js .mjs .css .json .map .svg .png .jpg .jpeg .gif .webp .avif .ico .woff .woff2 .ttf .otf "
    ".eot .txt .webmanifest".split()
)
_RESERVED = re.compile(r"^(?:vendor|autosp[^/]*|\.[^/]*|tests?|tst)(?:/|$)|(?:^|/)composer\.", re.I)


def _fix(message: str) -> DepsError:
    return DepsError(message, "see built_files in config/tenant_policies.toml")


def files_of(folder: Path) -> tuple[list[Path], str]:
    """The folder's files and their hash; refused if anything but plain front-end files."""
    if not folder.is_absolute() or not folder.is_dir() or folder.is_symlink():
        raise _fix(f"built_files {str(folder)[:200]!r} is not a folder with a full path")
    found, size, h = [], 0, hashlib.sha256()
    for path in sorted(folder.rglob("*"), key=lambda p: p.relative_to(folder).as_posix()):
        rel = path.relative_to(folder).as_posix()
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise _fix(f"built_files: {rel} is a link or special file")
        if path.is_dir():
            continue
        if path.suffix.lower() not in SUFFIXES or _RESERVED.search(rel) or not rel.isprintable():
            raise _fix(f"built_files: {rel} is not a front-end file autosp takes")
        size += path.stat().st_size
        found.append(path)
        if len(found) > MAX_FILES or size > MAX_BYTES:
            raise _fix(f"built_files: more than {MAX_FILES} files or {MAX_BYTES // 2**20} MiB")
        data = path.read_bytes()
        h.update(f"{rel}\0{hashlib.sha256(data).hexdigest()}\n".encode())
    if not found:
        raise _fix("built_files: the folder is empty")
    return found, h.hexdigest()


def stage(folder: Path, pinned: str, repo: Path, dest: Path) -> list[str]:
    """Copy the pinned files to `dest`; the paths they get in the repo."""
    source = folder.resolve()
    if source == repo.resolve() or repo.resolve() in source.parents:
        raise _fix("built_files must be outside the repo: a fix or the repo could change it")
    files, _ = files_of(folder)
    names = []
    for path in files:
        rel = path.relative_to(folder)
        if (repo / rel).exists() or (repo / rel).is_symlink():
            raise _fix(f"built_files: the repo already has {rel.as_posix()}")
        (dest / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, dest / rel)
        names.append(rel.as_posix())
    # what was copied, not what was read first
    if (actual := files_of(dest)[1]) != pinned:
        raise _fix(f"built_files: the files' hash is {actual}, not built_files_sha256")
    for path in (dest, *dest.rglob("*")):
        path.chmod(0o755 if path.is_dir() else 0o644)
    return names
