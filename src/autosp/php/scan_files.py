"""Which files of a PHP repo `--scan` checks, and why not the rest (Task 119, D-133).

As for JavaScript (node/scan_files.py): test code, installed packages and generated files are left
out, counted and named. A folder's name is never enough: the file's own text, or Composer's own
files beside it, must show what it is. Mixed evidence: the file is checked. Runs nothing.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from autosp.workspace import EXCLUDED

PHP_SUFFIXES = (".php", ".phtml", ".inc", ".php5", ".module", ".twig")
OTHER_SUFFIXES = (".latte", ".tpl", ".mustache", ".volt", ".phar", ".ctp")
TEST, PACKAGE, GENERATED = "test", "installed package", "generated or minified"
OTHER, LINK = "another template language or an archive", "symbolic link"
REASONS = (TEST, PACKAGE, GENERATED, OTHER, LINK)
MAX_BYTES = 1_000_000
EXAMPLES = 20

_TEST_CLASS = re.compile(
    r"^\s*(?:(?:abstract|final|readonly)\s+)*class\s+\w+\s+extends\s+[\w\\]*TestCase\b", re.M
)
_TEST_CODE = re.compile(  # weaker: not enough for a file that reads a request
    r"^\s*use\s+PHPUnit\\Framework\\|^\s*(?:it|test|describe|dataset|beforeEach)\s*\(\s*['\"]"
    r"|^\s*(?:pest\(\)|uses\()|^\s*class\s+\w+\s+extends\s+[\w\\]*(?:Factory|Seeder|Cest)\b",
    re.M,
)
_SERVES = re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|^\s*namespace\s+App\\Http\\", re.M)
_GENERATED = re.compile(
    r"/\*\*PATH .*ENDPATH\*\*/|class\s+__TwigTemplate_[0-9a-f]{32}|class\s+ComposerAutoloaderInit"
    r"|^\s*(?://|\*|#)\s*@generated\b",
    re.M,
)


@dataclass
class Selection:
    checked: list[str] = field(default_factory=list)
    skipped: dict[str, list[str]] = field(default_factory=dict)

    def skip(self, reason: str, path: str) -> None:
        self.skipped.setdefault(reason, []).append(path)

    def note(self) -> str:
        counts = ", ".join(f"{len(self.skipped.get(r, []))} {r}" for r in REASONS)
        return f"checked {len(self.checked)} PHP file(s) and templates; not checked: {counts}"

    def record(self) -> dict[str, Any]:
        return {
            "checked": len(self.checked),
            "skipped": {
                r: {"count": len(p), "examples": p[:EXAMPLES]}
                for r, p in sorted(self.skipped.items())
            },
        }


def _files(repo: Path) -> Iterator[tuple[str, Path]]:
    for folder, dirs, names in os.walk(repo, followlinks=False):
        here = Path(folder)
        links = [d for d in dirs if d not in EXCLUDED and (here / d).is_symlink()]
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDED and d not in links)
        for name in sorted([*names, *links]):
            yield (here / name).relative_to(repo).as_posix(), here / name


def _installed(folder: Path) -> bool:
    """Composer wrote this folder: its list of packages and its loader are both there."""
    return (folder / "composer" / "installed.json").is_file() and (
        folder / "autoload.php"
    ).is_file()


def reason_to_skip(text: str) -> str | None:
    if len(text) > MAX_BYTES or _GENERATED.search(text):
        return GENERATED
    if _TEST_CLASS.search(text) or (_TEST_CODE.search(text) and not _SERVES.search(text)):
        return TEST
    code = "".join(text.split())
    long = sum(len(line) for line in text.splitlines() if len(line) > 5000)
    return GENERATED if long > len(code) / 2 else None


def select(repo: Path) -> Selection:
    out = Selection()
    installed: dict[Path, bool] = {}

    def package(path: Path) -> bool:
        for folder in path.parents:
            if folder == repo or repo not in folder.parents:
                return False
            if folder not in installed:
                installed[folder] = _installed(folder)
            if installed[folder]:
                return True
        return False

    for rel, path in _files(repo):
        suffix = path.suffix.lower()
        ours = suffix in PHP_SUFFIXES
        if path.is_symlink():
            if ours or path.is_dir():
                out.skip(LINK, rel)  # never followed: it can point outside the repository
        elif not path.is_file() or not (ours or suffix in OTHER_SUFFIXES):
            continue
        elif package(path):
            out.skip(PACKAGE, rel)
        elif not ours:
            out.skip(OTHER, rel)
        elif reason := reason_to_skip(path.read_text("utf-8", "replace")):
            out.skip(reason, rel)
        else:
            out.checked.append(rel)
    return out
