"""Can RED's tests load this repo's code? (Task 100, D-101). Read by check-repo before any run.

RED's tests are CommonJS files run with `node --test`, so code that only loads through a build
step or the repo's own runner (JSX, Vue or Svelte files, path aliases, Babel transforms) can't
be reached. Findings there close INCONCLUSIVE with the reason stated; this warns about it early.
Static checks on file names and config keys only: nothing from the repo runs here.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from autosp.workspace import EXCLUDED

MAX_FILES = 20000
BUILD_ONLY = {
    ".jsx": "JSX",
    ".vue": "Vue",
    ".svelte": "Svelte",
}
BABEL = ("babel.config.js", "babel.config.cjs", "babel.config.mjs", "babel.config.json", ".babelrc")
ALIAS_CONFIGS = ("jest.config.js", "jest.config.cjs", "jest.config.mjs", "vite.config.js",
                 "vite.config.mjs", "vitest.config.js", "vitest.config.mjs")  # fmt: skip


def _files(repo: Path) -> list[Path]:
    found: list[Path] = []
    for root, dirs, files in os.walk(repo):
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDED and not d.startswith("."))
        found += [Path(root) / f for f in sorted(files)]
        if len(found) >= MAX_FILES:
            break
    return found


def repo_warnings(repo: Path) -> list[str]:
    """What RED's node --test files can't load, one line each; [] when nothing was seen."""
    warnings = []
    counts: dict[str, int] = {}
    for f in _files(repo):
        kind = BUILD_ONLY.get(f.suffix.lower())
        if kind:
            counts[kind] = counts.get(kind, 0) + 1
    for kind, n in sorted(counts.items()):
        warnings.append(f"{n} {kind} file(s): node --test can't load them without a build step")
    if any((repo / name).is_file() for name in BABEL):
        warnings.append(
            "a Babel config: the repo's runner transforms code that node --test runs as is"
        )
    try:
        pkg = json.loads((repo / "package.json").read_text("utf-8"))
    except (OSError, ValueError):
        pkg = {}
    jest = pkg.get("jest") if isinstance(pkg, dict) else None
    mapped = isinstance(jest, dict) and "moduleNameMapper" in jest
    for name in ALIAS_CONFIGS:
        path = repo / name
        if path.is_file() and any(
            key in path.read_text("utf-8", "replace") for key in ("moduleNameMapper", "alias")
        ):
            mapped = True
    if mapped:
        warnings.append(
            "module path aliases (jest moduleNameMapper or vite alias): node --test doesn't "
            "use them"
        )
    return warnings
