"""Unpack npm tarballs into a node_modules tree (Task 100, D-102): autosp's own extractor.

Runs inside the autosp-python image with network none (`python -c` with this file's text), so
archives from the registry are parsed in a container, as D-048's unpack step is. Standard library
only; imports nothing from autosp. No npm runs, so no lifecycle script can run. Every member is
checked before anything is written: regular files and folders only (no links, devices or FIFOs),
no absolute paths, no `..`, size caps. Then each package's own package.json is read for install
scripts, which autosp never runs; the host refuses the ones the operator did not list.

Input /workspace/plan.json: [{"path": "node_modules/a", "tarball": "_tarballs/<hex>.tgz",
"spec": "a@1.0.0"}, ...], parents before children. Output: the tree under /workspace, and one JSON
line on stdout: {"scripts": [{"spec": ..., "script": ...}], "bytes": N}.
"""

from __future__ import annotations

import json
import shutil
import sys
import tarfile
from pathlib import Path, PurePosixPath

MAX_FILE = 256 << 20
MAX_TOTAL = 1 << 30
SCRIPTS = ("preinstall", "install", "postinstall")


class ExtractError(Exception):
    pass


def extract(tgz: Path, dest: Path, budget: list[int], only: frozenset[str] | None = None) -> None:
    """One package tarball into dest; npm drops each member's first folder (usually package/).
    Task 106: a native binary's archive (`only` set) keeps its paths and must hold exactly the
    files autosp's binary list names."""
    written = set()
    with tarfile.open(tgz, "r:gz") as tar:
        for member in tar:
            name = member.name
            parts = PurePosixPath(name).parts
            if name.startswith("/") or "\\" in name or any(p in ("..", ".") for p in parts):
                raise ExtractError(f"{name!r}: path outside the package")
            rel = parts[1:] if only is None else parts
            if not rel:
                continue  # the top folder itself
            if only is not None and not member.isdir():
                if name not in only:
                    raise ExtractError(f"{name!r}: not a file autosp's binary list names")
                written.add(name)
            target = dest.joinpath(*rel)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if not member.isreg():
                raise ExtractError(f"{name!r}: not a regular file (link, device or FIFO)")
            if member.size > MAX_FILE or member.size > budget[0]:
                raise ExtractError(f"{name!r}: over the size limit")
            budget[0] -= member.size
            target.parent.mkdir(parents=True, exist_ok=True)
            source = tar.extractfile(member)
            if source is None:
                raise ExtractError(f"{name!r}: unreadable")
            if target.is_symlink():
                raise ExtractError(f"{name!r}: would write through a link")
            with source, open(target, "wb") as out:
                shutil.copyfileobj(source, out)
            target.chmod(0o755 if member.mode & 0o111 else 0o644)
    if only is not None and written != only:
        raise ExtractError(f"missing from the binary archive: {sorted(only - written)}")


def install_script(package_dir: Path) -> str | None:
    """What npm would run at install time: a lifecycle script, or node-gyp for a binding.gyp."""
    try:
        data = json.loads((package_dir / "package.json").read_text("utf-8"))
    except (OSError, ValueError):
        data = {}
    scripts = data.get("scripts") if isinstance(data, dict) else None
    for key in SCRIPTS:
        if isinstance(scripts, dict) and scripts.get(key):
            return f"{key}: {str(scripts[key])[:120]}"
    if (package_dir / "binding.gyp").is_file() and data.get("gypfile") is not False:
        return "binding.gyp (npm runs node-gyp rebuild)"
    return None


def main(root: Path) -> dict[str, object]:
    plan = json.loads((root / "plan.json").read_text("utf-8"))
    budget = [MAX_TOTAL]
    found = []
    for item in plan:
        path = PurePosixPath(item["path"])
        if path.is_absolute() or ".." in path.parts or path.parts[0] != "node_modules":
            raise ExtractError(f"{item['path']!r}: not a node_modules path")
        dest = root.joinpath(*path.parts)
        if "binary" in item:  # Task 106: a listed binary, written into its unpacked package
            into = PurePosixPath(item["into"])
            if into.is_absolute() or ".." in into.parts or not dest.is_dir():
                raise ExtractError(f"{item['spec']}: bad binary target {item['into']!r}")
            try:
                extract(root / item["binary"], dest.joinpath(*into.parts), budget,
                        frozenset(item["files"]))  # fmt: skip
            except (ExtractError, tarfile.TarError, OSError) as exc:
                raise ExtractError(f"{item['spec']} binary: {exc}") from exc
            continue
        try:
            extract(root / item["tarball"], dest, budget)
        except (ExtractError, tarfile.TarError, OSError) as exc:
            raise ExtractError(f"{item['spec']}: {exc}") from exc
        script = install_script(dest)
        if script:
            found.append({"spec": item["spec"], "script": script})
    return {"scripts": found, "bytes": MAX_TOTAL - budget[0]}


if __name__ == "__main__":
    try:
        print(json.dumps(main(Path("/workspace"))))
    except ExtractError as exc:
        print(f"autosp-extract: {exc}", file=sys.stderr)
        sys.exit(3)
