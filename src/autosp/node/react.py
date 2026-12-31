"""Which `javascript:` links React blocks by itself (Task 117, D-128): `--scan` doesn't report them.

React 19 replaces a `javascript:` address on an HTML element with one that throws. autosp leaves
such a link out only when all of this is shown, and reports it otherwise:

- the lock file the code installs from has react and react-dom, every copy 19.0.0 or later, from the
  npm registry under their own names (a prerelease, an alias, a patch or a local copy is unknown);
- the code's own package.json is that lock's root or one of its workspace packages, and names react;
- neither package.json nor the file itself names another JSX library or a JSX setting of its own;
- the value is an address on a plain HTML element in JSX (rules/javascript/react/links.yml).

Reads files, runs nothing. Gate 3 doesn't use this: a fix can't clear a finding by editing the lock.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

from autosp.deps import DepsError
from autosp.node import locks, npm, workspaces

LINK_RULE = "autosp.browser.link-from-value"
PLACE_RULE = "autosp.react.element-address"
FIRST_BLOCKING = 19
_WANTED = ("react", "react-dom")
_SECTIONS = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")
_RELEASE = re.compile(r"(\d+)\.\d+\.\d+")
_PEERS = re.compile(r"(?:\((?:react|react-dom)@\d+\.\d+\.\d+\))*")
# They also turn JSX into elements, and block nothing. A name here can only cause a report.
_OTHER = (
    r"@preact/[\w-]+|preact|solid-js|inferno|hono|vhtml|nano-jsx|@kitajs/html|@builder\.io/qwik"
)
_OTHER_PACKAGE = re.compile(rf"(?:{_OTHER})")
_OTHER_IN_FILE = re.compile(
    rf"@jsx|(?:\brequire\s*\(|\bfrom|\bimport\s*\(|\bimport)\s*[\"'](?:{_OTHER})(?:/[^\"']*)?[\"']"
)


class _Unknown(Exception):
    """The lock doesn't show it."""


def _npm(raw: bytes) -> list[tuple[str, str]]:
    data = json.loads(raw)
    if data.get("lockfileVersion") not in (2, 3):
        raise _Unknown
    out = []
    for path, entry in data["packages"].items():
        at = path.rsplit("node_modules/", 1)[-1] if "node_modules/" in path else ""
        name = entry.get("name") or at
        if at not in _WANTED and name not in _WANTED:
            continue
        version = str(entry.get("version"))
        # an alias, a link, a copy inside another package, or one from somewhere else
        if (at in _WANTED and name != at) or entry.get("resolved") != npm.tarball_url(
            name, version
        ):
            raise _Unknown
        out.append((name, version))
    return out


def _pnpm(raw: bytes) -> list[tuple[str, str]]:
    data = locks.load_yaml(raw, locks.PNPM)
    if data.get("lockfileVersion") != "9.0":
        raise _Unknown
    out = []
    for key, entry in data["packages"].items():
        name, version = locks._split(key)
        if name in _WANTED:
            if set(entry["resolution"]) != {"integrity"}:
                raise _Unknown
            out.append((name, version))
    # who uses them, and under that name: an alias or a patched copy has another form
    used = [
        (name, want["version"] if isinstance(want, dict) else want)
        for user in (*data["importers"].values(), *data["snapshots"].values())
        for section in _SECTIONS
        for name, want in ((user or {}).get(section) or {}).items()
        if name in _WANTED
    ]
    for name, version in used:
        head = str(version).split("(", 1)[0]
        if not _PEERS.fullmatch(str(version)[len(head) :]) or (name, head) not in out:
            raise _Unknown
    return out


def _yarn(raw: bytes) -> list[tuple[str, str]]:
    out = []
    for spec, entry in locks._yarn_entries(raw.decode("utf-8")).items():
        name, version = locks._split(spec)[0], str(entry.get("version"))
        url = str(entry.get("resolved")).split("#", 1)[0].replace(locks.YARN_REGISTRY, npm.REGISTRY)
        real = [n for n in _WANTED if url == npm.tarball_url(n, version)]
        if name in _WANTED and real != [name]:
            raise _Unknown
        out += [(n, version) for n in real]
    return out


_READ = {"npm": _npm, "pnpm": _pnpm, "yarn": _yarn}


def _names(package: dict[str, Any]) -> set[str]:
    return {name for s in _SECTIONS for name in (package.get(s) or {})}


def _plain(folder: Path, name: str) -> bool:
    return (folder / name).is_file() and not (folder / name).is_symlink()


def blocks_script_links(repo: Path, file: str) -> bool:
    """True only if the lock shows that `file`'s HTML elements are written by React 19 or later."""
    above = [d for d in (repo / file).parents if d == repo or repo in d.parents]
    package = next((d for d in above if _plain(d, "package.json")), None)
    home = next((d for d in above if any((d / n).exists() for n in locks.LOCK_FILES)), None)
    if package is None or home is None or (package != home and home not in package.parents):
        return False
    try:
        chosen = locks.choose(home)
        if not _plain(home, chosen.lock) or not _plain(home, "package.json"):
            return False
        if package != home:
            if package.relative_to(home).as_posix() not in workspaces.paths(home):
                return False
        names = _names(locks.package_json(package)) | _names(locks.package_json(home))
        if "react" not in names or any(_OTHER_PACKAGE.fullmatch(n) for n in names):
            return False
        if _OTHER_IN_FILE.search((repo / file).read_text("utf-8", "replace")):
            return False
        found = _READ[chosen.manager]((home / chosen.lock).read_bytes())
    except (_Unknown, DepsError, yaml.YAMLError, OSError, ValueError, KeyError, TypeError,
            AttributeError, RecursionError):  # fmt: skip
        return False  # not a lock autosp understands: unknown, so report
    majors = [int(m[1]) if (m := _RELEASE.fullmatch(v)) else 0 for _, v in found]
    return {n for n, _ in found} == set(_WANTED) and min(majors) >= FIRST_BLOCKING


def leave_out_blocked(sarif: bytes, repo: Path) -> tuple[bytes, list[str]]:
    """The report without the links React blocks, and where those are. The helper rule's own
    results are always removed."""
    doc = json.loads(sarif)
    left_out: set[str] = set()
    blocks: dict[str, bool] = {}

    def place(result: dict[str, Any]) -> tuple[str, tuple[int, ...]]:
        at = result["locations"][0]["physicalLocation"]
        r = at["region"]
        where = (r["startLine"], r["startColumn"], r["endLine"], r["endColumn"])
        return at["artifactLocation"]["uri"], where

    for run in doc["runs"]:
        results = run["results"]
        by_react = {place(r) for r in results if r["ruleId"].endswith(PLACE_RULE)}
        kept = []
        for r in results:
            if r["ruleId"].endswith(PLACE_RULE):
                continue
            if r["ruleId"].endswith(LINK_RULE) and place(r) in by_react:
                file, where = place(r)
                if file not in blocks:
                    blocks[file] = blocks_script_links(repo, file)
                if blocks[file]:
                    left_out.add(f"{file}:{where[0]}")
                    continue
            kept.append(r)
        run["results"] = kept
        driver = run["tool"]["driver"]
        rules = driver.get("rules") or []
        driver["rules"] = [r for r in rules if not r["id"].endswith(PLACE_RULE)]
    return json.dumps(doc, sort_keys=True).encode(), sorted(left_out)
