"""npm, pnpm and yarn 1 workspaces (Task 116 part 3, D-125; follows D-102 and D-110).

The operator picks the package (`workspace_package`); its suite runs in its own folder. Everything
installs from the repo's one root lock with the same checks as before (registry tarballs, sha512,
no install scripts), but only what the picked package, the root and the packages whose tests also
run need. Nothing else of the monorepo is fetched.

Layout: one read-only node_modules, as always. A package's own copies sit inside it, at
node_modules/.autosp/ws/<package>/node_modules, and the test container links them to
<package>/node_modules. A workspace package that another one uses is a link from node_modules to
its folder in the repo copy; a target that isn't a real folder inside the repo is refused.

A fix to a package that others use also runs their suites (dependents, autosp.testing). One the
operator gave no suite for goes to a human.
"""

from __future__ import annotations

import json
import os
import re
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any

from autosp.deps import DepsError
from autosp.sandbox.docker_runner import PROTECTED_DIRS

if TYPE_CHECKING:
    from autosp.node import npm

OWN = "node_modules/.autosp"
WS = f"{OWN}/ws"
ROOT = "."
MAX_MEMBERS = 500
_PATH = re.compile(r"(?:[A-Za-z0-9_][\w.-]*)(?:/[A-Za-z0-9_][\w.-]*)*")
_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")


@dataclass(frozen=True)
class Member:
    path: str  # packages/a
    name: str
    uses: frozenset[str]  # the paths of the workspace packages it declares, any section


def plain(path: object) -> bool:
    """A folder path autosp accepts from an operator or a lock."""
    return (
        isinstance(path, str)
        and bool(_PATH.fullmatch(path))
        and path.split("/")[0] not in PROTECTED_DIRS
        and "node_modules" not in path.split("/")
    )


def folder(repo: Path, path: str, found: str) -> str:
    """path, if it is a real folder inside the repo: no link anywhere on the way."""
    at = repo
    if not plain(path):
        raise DepsError(f"{found}: workspace folder {path[:80]!r} is not a plain path in the repo")
    for part in path.split("/"):
        at = at / part
        if at.is_symlink():
            raise DepsError(f"{found}: workspace folder {path!r} is a link")
    if not at.is_dir():
        raise DepsError(f"{found}: workspace folder {path!r} is not in the repo")
    return path


def _dict(value: object) -> dict[str, Any]:
    return {str(k): v for k, v in value.items()} if isinstance(value, dict) else {}


def manifest(repo: Path, path: str) -> dict[str, Any]:
    file = repo / path / "package.json"
    if file.is_symlink() or not file.is_file():
        raise DepsError(f"workspace package {path!r} has no package.json")
    try:
        data = json.loads(file.read_bytes())
    except (ValueError, UnicodeDecodeError) as exc:
        raise DepsError(f"{path}/package.json can't be read: {exc}") from exc
    if not isinstance(data, dict):
        raise DepsError(f"{path}/package.json is not a JSON object")
    return data


def _yarn_folders(repo: Path) -> list[str]:
    """package.json's workspaces, with `*` for one folder name. Anything else is refused."""
    listed = manifest(repo, ROOT).get("workspaces")
    if isinstance(listed, dict):
        if listed.get("nohoist"):
            raise DepsError("package.json workspaces.nohoist; autosp lays out hoisted trees only")
        listed = listed.get("packages")
    out: set[str] = set()
    for pattern in listed if isinstance(listed, list) else []:
        parts = str(pattern).removeprefix("./").rstrip("/").split("/")
        if any(p in ("", "..", ".") or not re.fullmatch(r"[\w.@*-]+", p) or "**" in p
               for p in parts):  # fmt: skip
            raise DepsError(f"package.json workspaces: {str(pattern)[:80]!r} is not understood")
        found = [repo]
        for part in parts:
            found = [
                d
                for at in found
                for d in sorted(at.glob(part) if "*" in part else [at / part])
                if d.is_dir() and not d.is_symlink() and d.name != "node_modules"
            ]
        out |= {d.relative_to(repo).as_posix() for d in found if (d / "package.json").is_file()}
    return sorted(out)


def paths(repo: Path) -> list[str]:
    """Every workspace package's folder, as the repo's lock (npm, pnpm) or package.json (yarn 1)
    names it."""
    from autosp.node import locks

    chosen = locks.choose(repo)
    if chosen.manager == "yarn":
        found = _yarn_folders(repo)
    elif chosen.manager == "pnpm":
        data = locks.load_yaml((repo / chosen.lock).read_bytes(), chosen.lock)
        found = [p for p in _dict(_dict(data).get("importers")) if p != ROOT]
    else:
        entries = _npm_entries((repo / chosen.lock).read_bytes(), chosen.lock)
        found = sorted({str(e.get("resolved")) for e in entries.values() if _dict(e).get("link")})
    if len(found) > MAX_MEMBERS:
        raise DepsError(f"{len(found)} workspace packages; autosp reads at most {MAX_MEMBERS}")
    return found


def members(repo: Path) -> dict[str, Member]:
    """Every workspace package and which others it declares."""
    data = {p: manifest(repo, folder(repo, p, "workspaces")) for p in paths(repo)}
    by_name = {str(d.get("name")): p for p, d in data.items() if d.get("name")}
    return {
        p: Member(
            p,
            str(d.get("name") or ""),
            frozenset(
                by_name[k] for s in _SECTIONS for k in _dict(d.get(s)) if by_name.get(k, p) != p
            ),
        )
        for p, d in data.items()
    }


def owner(found: Iterable[str], file: str) -> str | None:
    """The workspace package that holds a file: the longest folder above it."""
    above = [p for p in found if PurePosixPath(file).is_relative_to(p)]
    return max(above, key=len, default=None)


def dependents(repo: Path, changed: Iterable[str], picked: str) -> tuple[list[str], list[str]]:
    """(the packages that use a changed one, directly or not, except the picked one; the changed
    files in no package, whose users autosp can't tell)."""
    all_ = members(repo)
    outside, queue = [], deque[str]()
    for file in sorted(changed):
        at = owner(all_, file)
        if at is None:
            outside.append(file)
        else:
            queue.append(at)
    touched = set(queue)
    seen = set(queue)
    while queue:
        at = queue.popleft()
        for p, m in all_.items():
            if at in m.uses and p not in seen:
                seen.add(p)
                queue.append(p)
    users = {p for p in seen if p not in touched or any(t in all_[p].uses for t in seen)}
    # a changed package that isn't the picked one has a suite of its own to run too
    return sorted((users | touched) - {picked}), outside


# ---------- package-lock.json ----------


def _npm_entries(raw: bytes, found: str) -> dict[str, Any]:
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise DepsError(f"{found} can't be read: {exc}") from exc
    return _dict(_dict(data).get("packages"))


def _find(entries: dict[str, Any], at: str, key: str) -> str | None:
    """The entry Node loads `key` from, for code in folder `at` of the lock ("" is the root)."""
    parts = at.split("/") if at else []
    while True:
        if not parts or parts[-1] != "node_modules":
            path = "/".join([*parts, "node_modules", key])
            if path in entries:
                return path
        if not parts:
            return None
        parts.pop()


def read_npm(
    repo: Path, found: str, raw: bytes, platform: npm.Platform, tested: tuple[str, ...]
) -> npm.Lock:
    """The part of a package-lock.json that the root and the tested packages need, checked by the
    same code as any other lock, with the layout the lock itself gives."""
    from autosp.node import npm

    entries = _npm_entries(raw, found)
    problems: list[str] = []
    queue: deque[tuple[str, bool]] = deque([("", True), *((p, True) for p in tested)])
    seen: dict[str, bool] = {}
    links: dict[str, str] = {}
    keep: dict[str, Any] = {}
    while queue:
        at, dev = queue.popleft()
        if seen.get(at, False) or (at in seen and not dev):
            continue
        seen[at] = dev
        entry = _dict(entries.get(at))
        if not entry and at:
            problems.append(f"{at}: not in {found}")
            continue
        optional = _dict(entry.get("optionalDependencies"))
        peers, meta = _dict(entry.get("peerDependencies")), _dict(entry.get("peerDependenciesMeta"))
        required = _dict(entry.get("dependencies"))
        if dev and "node_modules" not in at.split("/"):
            required = {**required, **_dict(entry.get("devDependencies"))}
        for key in {**required, **optional, **peers}:
            hit = _find(entries, at, key)
            if hit is None:
                if key in required and key not in optional:
                    problems.append(f"{key} (needed by {at or 'the root'}) is not in {found}")
                elif key in peers and not _dict(meta.get(key)).get("optional"):
                    continue  # npm says so at install time; the tests show whether it matters
                continue
            target = _dict(entries[hit])
            if target.get("link"):
                path = folder(repo, str(target.get("resolved")), found)
                links[_moved(hit)] = path
                queue.append((path, False))
                continue
            keep[_moved(hit)] = target
            queue.append((hit, False))
    if problems:
        raise DepsError(
            f"{found}: {len(problems)} problem(s):\n  " + "\n  ".join(sorted(problems)),
            npm.LOCK_FIX,
        )
    version = _dict(json.loads(raw)).get("lockfileVersion")
    checked = npm.check_lock(
        found, json.dumps({"lockfileVersion": version, "packages": keep}).encode(), platform
    )
    import hashlib

    return replace(
        checked, sha256=hashlib.sha256(raw).hexdigest(), links=tuple(sorted(links.items()))
    )


def _moved(path: str) -> str:
    """Where an entry goes in the one tree: packages/a/node_modules/x under WS."""
    return path if path.startswith("node_modules/") else f"{WS}/{path}"


# ---------- after unpacking ----------


def shared_folders(lock: npm.Lock) -> list[str]:
    """The folders place() writes into, parents first. autosp makes them before unpacking: one that
    the sandbox user makes can't be written by the user autosp runs as (only root could)."""
    paths = [path for path, _ in lock.links]
    if any(p.startswith(f"{WS}/") for p in (*paths, *(p.path for p in lock.packages))):
        paths.append(f"{OWN}/own")
    parents = {str(parent) for path in paths for parent in PurePosixPath(path).parents}
    return sorted(parents - {".", "node_modules"}, key=lambda p: (p.count("/"), p))


def place(repo: Path, tree: Path, lock: npm.Lock) -> None:
    """The links in an unpacked tree, made here and not by any package manager: node_modules/<name>
    to the repo copy beside it, and the list the test container makes its own links from."""
    for path, target in lock.links:
        folder(repo, target, lock.path)
        at = tree / path
        if at.is_symlink() or at.exists():
            raise DepsError(f"{lock.path}: {path} is both a package and a workspace link")
        at.parent.mkdir(parents=True, exist_ok=True)
        # the tree is mounted at <repo copy>/node_modules
        at.symlink_to(os.path.relpath(target, PurePosixPath(path).parent))
    own = sorted(
        {p.path[len(WS) + 1 :].split("/node_modules/")[0] for p in lock.packages
         if p.path.startswith(f"{WS}/")}
        | {p[len(WS) + 1 :].split("/node_modules/")[0] for p, _ in lock.links
           if p.startswith(f"{WS}/")}
    )  # fmt: skip
    listing = tree / OWN / "own"
    if own:
        for path in own:
            folder(repo, path, lock.path)
        listing.parent.mkdir(parents=True, exist_ok=True)
        listing.write_text("".join(f"{p}\n" for p in own), "utf-8")


def modules_of(package: str) -> tuple[str, ...]:
    """Where a package's test runner may be, nearest first, relative to node_modules."""
    return (f".autosp/ws/{package}/node_modules/", "") if package not in ("", ROOT) else ("",)
