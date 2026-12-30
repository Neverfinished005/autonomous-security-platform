"""pnpm and yarn locks for tests (Task 104, D-110; follows D-102 and D-048). No manager runs here.

pnpm-lock.yaml (lockfileVersion 9.0, written by pnpm 9, 10 and 11) and yarn.lock (yarn classic,
v1) are read into the Lock that package-lock.json gives (autosp.node.npm), so fetch, unpack and the
tests are unchanged. Neither lock records a node_modules layout, so autosp builds a hoisted one
from the lock's dependency graph (hoist): one copy of each name at the top, the others nested
under the package that needs them, as npm does. Every package's requires are checked against the
layout before it is used.

Trust as D-102: npm registry tarballs only (registry.yarnpkg.com, yarn's proxy of it, is accepted;
the tarball is fetched from registry.npmjs.org), a sha512 integrity on every package, checked on
every fetched file. Refused by name: yarn 2 or later (berry), other lock versions, bun, git, URL
and local-path dependencies, workspaces, and more than one lock with no packageManager to choose.

A hoisted tree is laxer than pnpm's own: a package can load something it doesn't declare. So for a
pnpm repo, a RED test or BLUE patch that imports a package package.json doesn't declare goes to a
human, named (undeclared, used by the verifier).
"""

from __future__ import annotations

import base64
import hashlib
import json
import posixpath
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from autosp.deps import DepsError
from autosp.node import npm, workspaces

PNPM, YARN = "pnpm-lock.yaml", "yarn.lock"
LOCK_FILES = {
    **{n: "npm" for n in npm.LOCKS},
    PNPM: "pnpm",
    YARN: "yarn",
    "bun.lock": "bun",
    "bun.lockb": "bun",
}
# The majors autosp carries a pinned copy of (docker/node-test/managers.json); with no
# packageManager, the lock's own: 9.0 is pnpm 9's, v1 is yarn 1's.
CARRIED = {"pnpm": ("9", "10", "11"), "yarn": ("1",)}
LOCK_MAJOR = {"pnpm": "9", "yarn": "1"}
YARN_REGISTRY = "https://registry.yarnpkg.com/"
ROOT_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies")
PNPM_FIX = "regenerate the lock with pnpm 9 to 11: pnpm install --lockfile-only"
YARN_FIX = "refresh the lock with yarn 1.22: delete yarn.lock and run yarn install"
# Task 105: yarn 1.22 keeps an entry's sha1 integrity on install; a removed entry is fetched
# again with the registry's sha512 (tested on a real lock: 104 entries).
YARN_STALE_FIX = npm.REFRESH_FIX + (
    "delete the entries named above from yarn.lock, then run yarn install with yarn 1.22 (yarn "
    "keeps what an entry already has; versions may move within their ranges, so review the diff)"
)
WORKSPACE_FIX = (
    'for a monorepo, set workspace_package = "packages/<name>" for this repo in '
    "tenant_policies.toml (Task 116)"
)
_PM = re.compile(r"(npm|pnpm|yarn|bun)@(\d+)\.\d+\.\d+(?:[-+][\w.+=/-]*)?")
_SHA512 = re.compile(r"(?:^|\s)sha512-([A-Za-z0-9+/]{86}==)(?:\s|$)")
_YARN_TOKEN = r'"(?:[^"\\]|\\.)*"|[^\s"]+'
_YARN_PAIR = re.compile(rf"({_YARN_TOKEN}) +({_YARN_TOKEN})")
_YARN_KEY = re.compile(r'"(?:[^"\\]|\\.)*"|[^,\s"][^,]*')


@dataclass(frozen=True)
class Chosen:
    lock: str  # the lock file at the repo root
    manager: str  # npm, pnpm or yarn
    major: str  # the manager's major autosp re-locks with ("" for npm: the image's own npm)


@dataclass(frozen=True)
class Node:
    name: str  # the real package name (an alias installs under its own key)
    version: str
    sha512: str  # hex
    deps: dict[str, str] = field(default_factory=dict)  # key in node_modules -> node id
    install_script: bool = False  # pnpm's requiresBuild, when the lock records it


@dataclass(frozen=True)
class Graph:
    root: dict[str, str]  # the project's dependencies: key -> node id
    nodes: dict[str, Node]
    skipped: tuple[str, ...]  # optional packages for another platform
    # Task 116 (D-125): each workspace package's own dependencies; one that is itself a workspace
    # package has the id LINK + its folder
    members: dict[str, dict[str, str]] = field(default_factory=dict)


LINK = "link:"


def package_json(repo: Path) -> dict[str, Any]:
    path = repo / "package.json"
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_bytes())
    except (ValueError, UnicodeDecodeError) as exc:
        raise DepsError(f"package.json can't be read: {exc}") from exc
    if not isinstance(data, dict):
        raise DepsError("package.json is not a JSON object")
    return data


def choose(repo: Path) -> Chosen:
    """The repo's lock: packageManager's, else the only kind present. Refused by name otherwise."""
    present = [n for n in LOCK_FILES if (repo / n).is_file()]
    field_ = package_json(repo).get("packageManager")
    if field_ is not None:
        m = _PM.fullmatch(str(field_))
        if m is None:
            raise DepsError(
                f"package.json packageManager {str(field_)[:80]!r} is not understood",
                'write it as "<npm|pnpm|yarn>@<version>"',
            )
        manager, major = m[1], m[2]
        mine = [n for n in present if LOCK_FILES[n] == manager]
        if not mine:
            want = {"npm": "package-lock.json", "pnpm": PNPM, "yarn": YARN}.get(manager, "bun.lock")
            raise DepsError(f"packageManager is {field_}, but there is no {want} at the repo root")
        what = f"packageManager {field_}"
    else:
        kinds = {LOCK_FILES[n] for n in present}
        if len(kinds) > 1:
            raise DepsError(
                f"more than one lock file ({', '.join(present)}) and no packageManager in "
                "package.json, so autosp can't tell which one the repo uses",
                "set packageManager in package.json, or delete the locks the repo doesn't use",
            )
        if not kinds:
            raise DepsError(
                "no lock file; autosp installs from package-lock.json, pnpm-lock.yaml or yarn.lock",
                npm.LOCK_FIX,
            )
        mine, manager = present, kinds.pop()
        major, what = LOCK_MAJOR.get(manager, ""), mine[0]
    if manager == "bun":
        raise DepsError(f"{what}: bun; autosp installs from npm, pnpm (9 to 11) and yarn 1 locks")
    if manager == "yarn" and major != "1":
        raise DepsError(f"{what}: yarn {major} (berry); autosp reads yarn classic (1.x) locks only")
    if manager == "pnpm" and major not in CARRIED["pnpm"]:
        raise DepsError(f"{what}: autosp carries pnpm {', '.join(CARRIED['pnpm'])} only")
    return Chosen(mine[0], manager, "" if manager == "npm" else major)


def read(repo: Path, chosen: Chosen, platform: npm.Platform | None) -> npm.Lock:
    raw = (repo / chosen.lock).read_bytes()
    return to_lock(chosen.lock, raw, graph(chosen.lock, raw, package_json(repo), platform))


def read_workspace(
    repo: Path, chosen: Chosen, platform: npm.Platform, tested: tuple[str, ...]
) -> npm.Lock:
    """Task 116 (D-125): what the root and the tested workspace packages need, nothing else."""
    raw = (repo / chosen.lock).read_bytes()
    known = workspaces.paths(repo)
    for path in tested:
        if path not in known:
            raise DepsError(
                f"{path!r} is not a workspace package of this repo "
                f"({', '.join(known[:8]) or 'it has none'})",
                "set workspace_package and workspace_tests to folders the repo lists",
            )
    if chosen.manager == "npm":
        return workspaces.read_npm(repo, chosen.lock, raw, platform, tested)
    if chosen.manager == "pnpm":
        return to_lock(chosen.lock, raw, _pnpm(raw, platform, (repo, tested)))
    folders = {p: workspaces.manifest(repo, workspaces.folder(repo, p, YARN)) for p in known}
    return to_lock(chosen.lock, raw, _yarn(raw, package_json(repo), platform, (folders, tested)))


def graph(
    found: str, raw: bytes, pkg: dict[str, Any] | None, platform: npm.Platform | None
) -> Graph:
    """The lock's packages and edges, every entry checked. pkg None: no root (a lock read alone).
    platform None: every package counts (a re-lock checks packages for every platform)."""
    if found == PNPM:
        return _pnpm(raw, platform)
    return _yarn(raw, pkg, platform)


def to_lock(found: str, raw: bytes, g: Graph) -> npm.Lock:
    tree = hoist(g.root, g.nodes, g.members)
    links = tuple((p, i[len(LINK) :]) for p, i in sorted(tree.items()) if i.startswith(LINK))
    packages = tuple(
        npm.NpmPackage(p, g.nodes[i].name, g.nodes[i].version, g.nodes[i].sha512,
                       g.nodes[i].install_script)
        for p, i in sorted(tree.items()) if not i.startswith(LINK)
    )  # fmt: skip
    if len(packages) > npm.MAX_PACKAGES:
        raise DepsError(
            f"{found}: {len(packages)} packages; autosp installs at most {npm.MAX_PACKAGES}"
        )
    return npm.Lock(found, hashlib.sha256(raw).hexdigest(), packages, g.skipped, links)


def copies(text: str, package: str, found: str) -> dict[str, str]:
    """lock entry -> version for every copy of package ({} if unreadable)."""
    try:
        g = graph(found, text.encode("utf-8"), None, None)
    except DepsError:
        return {}
    return {i: n.version for i, n in g.nodes.items() if n.name == package}


# ---------- pnpm-lock.yaml 9.0 ----------


def load_yaml(raw: bytes, found: str) -> Any:
    """PyYAML's safe loader. Aliases are refused first: pnpm never writes them, and they are how
    a small YAML file expands into a huge one."""
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    try:
        if any(isinstance(e, yaml.AliasEvent) for e in yaml.parse(raw, Loader=loader)):
            raise DepsError(f"{found}: YAML aliases, which pnpm never writes", PNPM_FIX)
        return yaml.load(raw, Loader=loader)  # noqa: S506 (a safe loader)
    except yaml.YAMLError as exc:
        raise DepsError(f"{found} can't be read: {str(exc)[:200]}", PNPM_FIX) from exc


def _dict(value: object) -> dict[str, Any]:
    return {str(k): v for k, v in value.items()} if isinstance(value, dict) else {}


def _ref(key: str, ref: str) -> str:
    """A pnpm dependency value -> its snapshot id: `1.2.5(peer@1.0.0)` under key, or an alias
    `other@1.2.5`."""
    return ref if npm.SPEC.fullmatch(ref.split("(", 1)[0]) else f"{key}@{ref}"


def _sha(value: object) -> str | None:
    m = _SHA512.search(str(value or ""))
    return base64.b64decode(m[1]).hex() if m else None


def _importer(repo: Path, path: str, ref: str) -> str:
    """`link:../b` in packages/a -> LINK + packages/b, if that is a real folder in the repo."""
    target = posixpath.normpath(posixpath.join(path, ref[len("link:") :]))
    return LINK + workspaces.folder(repo, target, PNPM)


def _pnpm_workspace(
    repo: Path, tested: tuple[str, ...], importers: dict[str, Any], snapshots: dict[str, Any]
) -> tuple[dict[str, dict[str, str]], set[str]]:
    """({importer: its dependencies}, the snapshots they reach). The root and the tested packages
    with their dev dependencies, a package they use without."""
    problems: list[str] = []
    out: dict[str, dict[str, str]] = {}
    queue = deque([(".", True), *((p, True) for p in tested)])
    while queue:
        path, dev = queue.popleft()
        if path in out:
            continue
        deps: dict[str, str] = {}
        for section in ROOT_SECTIONS if dev else ("dependencies", "optionalDependencies"):
            for key, value in _dict(_dict(importers.get(path)).get(section)).items():
                ref = str(_dict(value).get("version"))
                if not npm.NAME.fullmatch(key) or ref.startswith("file:"):
                    problems.append(f"{key}: {ref[:80]}; registry and workspace packages only")
                elif ref.startswith("link:"):
                    deps[key] = _importer(repo, path, ref)
                    queue.append((deps[key][len(LINK) :], False))
                else:
                    deps[key] = _ref(key, ref)
        out[path] = deps
    reached: set[str] = set()
    todo = [i for deps in out.values() for i in deps.values()]
    while todo:
        sid = todo.pop()
        if sid in reached or sid.startswith(LINK):
            continue
        reached.add(sid)
        for section in ("dependencies", "optionalDependencies"):
            for key, value in _dict(_dict(snapshots.get(sid)).get(section)).items():
                if str(value).startswith("link:"):  # a workspace package as a peer
                    problems.append(f"{sid}: its {key} is a workspace package ({value})")
                else:
                    todo.append(_ref(key, str(value)))
    if problems:
        raise DepsError(f"{PNPM}: {len(problems)} problem(s):\n  " + "\n  ".join(problems))
    return out, reached


def _pnpm(
    raw: bytes,
    platform: npm.Platform | None,
    ws: tuple[Path, tuple[str, ...]] | None = None,
) -> Graph:
    data = load_yaml(raw, PNPM)
    version = data.get("lockfileVersion") if isinstance(data, dict) else None
    if version != "9.0":
        raise DepsError(
            f"{PNPM}: lockfileVersion {version!r}; autosp reads 9.0 (pnpm 9 to 11)", PNPM_FIX
        )
    importers = _dict(data.get("importers"))
    if ws is None and set(importers) - {"."}:
        raise DepsError(
            f"{PNPM}: a workspace ({', '.join(sorted(importers)[:5])}); autosp reads "
            "single-package repos only, unless workspace_package picks one",
            WORKSPACE_FIX,
        )
    packages, snapshots = _dict(data.get("packages")), _dict(data.get("snapshots"))
    projects: dict[str, dict[str, str]] = {}
    if ws is not None:
        projects, reached = _pnpm_workspace(*ws, importers, snapshots)
        snapshots = {k: v for k, v in snapshots.items() if k in reached}
    problems: list[str] = []
    nodes: dict[str, Node] = {}
    skipped: set[str] = set()
    for sid, snap in snapshots.items():
        base = sid.split("(", 1)[0]
        m, info = npm.SPEC.fullmatch(base), packages.get(base)
        if m is None or len(m[1]) > 214 or not isinstance(info, dict):
            problems.append(f"{sid!r}: not a registry package entry")
            continue
        res = info.get("resolution")
        if not isinstance(res, dict) or set(res) != {"integrity"}:
            problems.append(f"{base}: from {res!r}; autosp fetches from the npm registry only")
            continue
        sha = _sha(res["integrity"])
        if sha is None:
            problems.append(f"{base}: no sha512 integrity")
            continue
        if platform is not None and not platform.allows(info):
            if _dict(snap).get("optional"):
                skipped.add(base)
            else:
                problems.append(f"{base}: not for {platform.os} {platform.cpu} {platform.libc}")
            continue
        deps = {
            k: _ref(k, str(v))
            for s in ("dependencies", "optionalDependencies")
            for k, v in _dict(_dict(snap).get(s)).items()
        }
        nodes[sid] = Node(m[1], m[2], sha, deps, bool(info.get("requiresBuild")))
    if ws is not None:
        root = projects.pop(".")
        return _finish(PNPM, root, nodes, skipped, problems, PNPM_FIX, projects)
    root = {}
    project = _dict(importers.get("."))
    for section in ROOT_SECTIONS:
        for key, value in _dict(project.get(section)).items():
            ref = str(_dict(value).get("version"))
            if ref.startswith(("link:", "file:")) or not npm.NAME.fullmatch(key):
                problems.append(f"{key}: {ref[:80]}; autosp installs registry packages only")
                continue
            root[key] = _ref(key, ref)
    return _finish(PNPM, root, nodes, skipped, problems, PNPM_FIX)


# ---------- yarn.lock v1 (yarn classic) ----------


def _unquote(token: str) -> str:
    return str(json.loads(token)) if token.startswith('"') else token


def _yarn_entries(text: str) -> dict[str, dict[str, Any]]:
    """yarn's v1 format: `"a@^1", a@^2:` blocks of `key value` lines and one level of nested
    `name range` blocks. Anything else is refused, never guessed."""
    entries: dict[str, dict[str, Any]] = {}
    cur: dict[str, Any] | None = None
    sub: dict[str, str] | None = None
    for n, line in enumerate(text.splitlines(), 1):
        body = line.strip()
        if not body or body.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        pair = _YARN_PAIR.fullmatch(body)
        if indent == 0 and body.endswith(":"):
            cur, sub = {}, None
            for spec in (_unquote(k.strip()) for k in _YARN_KEY.findall(body[:-1])):
                if spec in entries:
                    raise DepsError(f"{YARN}: {spec} is listed twice", YARN_FIX)
                entries[spec] = cur
        elif indent == 2 and cur is not None and body.endswith(":") and " " not in body:
            sub = cur[_unquote(body[:-1])] = {}
        elif indent == 2 and cur is not None and pair:
            cur[_unquote(pair[1])], sub = _unquote(pair[2]), None
        elif indent == 4 and sub is not None and pair:
            sub[_unquote(pair[1])] = _unquote(pair[2])
        else:
            raise DepsError(f"{YARN} line {n} is not yarn 1's lock format: {body[:80]!r}", YARN_FIX)
    return entries


def _split(spec: str) -> tuple[str, str]:
    """`@scope/a@^1` -> (`@scope/a`, `^1`)."""
    at = spec.find("@", 1)
    return (spec, "") if at < 0 else (spec[:at], spec[at + 1 :])


def _yarn_workspace(
    pkg: dict[str, Any],
    folders: dict[str, dict[str, Any]],
    tested: tuple[str, ...],
    entries: dict[str, dict[str, Any]],
) -> tuple[dict[str, dict[str, str]], dict[str, dict[str, Any]], dict[str, str]]:
    """({package folder: key -> spec or LINK}, the entries they reach, the workspace names). yarn 1
    leaves a dependency out of the lock when a workspace package satisfies it, so one that is not
    in the lock but has a workspace package's name is that package."""
    names = {str(d["name"]): p for p, d in folders.items() if d.get("name")}
    problems: list[str] = []
    out: dict[str, dict[str, str]] = {}
    queue = deque([(".", True), *((p, True) for p in tested)])
    while queue:
        path, dev = queue.popleft()
        if path in out:
            continue
        data = pkg if path == "." else folders[path]
        deps: dict[str, str] = {}
        for section in ROOT_SECTIONS if dev else ("dependencies", "optionalDependencies"):
            for key, want in _dict(data.get(section)).items():
                if f"{key}@{want}" in entries:
                    deps[key] = f"{key}@{want}"
                elif key in names:
                    deps[key] = LINK + names[key]
                    queue.append((names[key], False))
                else:
                    problems.append(f"{key}@{want} ({path}/package.json) is not in {YARN}")
        out[path] = deps
    reached: dict[str, dict[str, Any]] = {}
    todo = [s for deps in out.values() for s in deps.values()]
    while todo:
        spec = todo.pop()
        if spec in reached or spec.startswith(LINK):
            continue
        entry = entries.get(spec)
        if entry is None:
            continue  # named below, where every entry's needs are checked
        reached[spec] = entry
        for section in ("dependencies", "optionalDependencies"):
            for key, want in _dict(entry.get(section)).items():
                if f"{key}@{want}" not in entries and key in names:
                    problems.append(f"{spec}: its {key} is the workspace package {names[key]}")
                todo.append(f"{key}@{want}")
    if problems:
        raise DepsError(
            f"{YARN}: {len(problems)} problem(s):\n  " + "\n  ".join(problems), YARN_FIX
        )
    return out, reached, names


def _yarn(
    raw: bytes,
    pkg: dict[str, Any] | None,
    platform: npm.Platform | None,
    ws: tuple[dict[str, dict[str, Any]], tuple[str, ...]] | None = None,
) -> Graph:
    del platform  # yarn 1's lock records no os or cpu: every package is fetched
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DepsError(f"{YARN} can't be read: {exc}", YARN_FIX) from exc
    if re.search(r"^__metadata:", text, re.M):
        raise DepsError(f"{YARN} is from yarn 2 or later (berry); autosp reads yarn 1 locks only")
    if not re.search(r"^# yarn lockfile v1\s*$", text[:300], re.M):
        raise DepsError(
            f"{YARN} has no '# yarn lockfile v1' header; autosp reads yarn 1 locks only"
        )
    entries = _yarn_entries(text)
    projects: dict[str, dict[str, str]] = {}
    if ws is not None:
        projects, entries, _ = _yarn_workspace(pkg or {}, *ws, entries)
    problems: list[str] = []
    stale = 0  # entries yarn keeps as they are on install (YARN_STALE_FIX)
    ids: dict[int, str] = {}  # one node per block: its first spec
    for spec, e in entries.items():
        ids.setdefault(id(e), spec)
    nodes: dict[str, Node] = {}
    for spec, e in entries.items():
        if ids[id(e)] != spec:
            continue
        key, rng = _split(spec)
        name = _split(rng[4:])[0] if rng.startswith("npm:") else key  # an alias: npm:real@range
        version = e.get("version")
        if not npm.NAME.fullmatch(name) or len(name) > 214 or not isinstance(version, str):
            problems.append(f"{spec}: not a registry package entry")
            continue
        if not npm.VERSION.fullmatch(version):
            problems.append(f"{spec}: invalid version {version!r}")
            continue
        url = str(e.get("resolved") or "").split("#", 1)[0]
        if url.startswith(YARN_REGISTRY):
            url = npm.REGISTRY + url[len(YARN_REGISTRY) :]
        if url != npm.tarball_url(name, version):
            problems.append(
                f"{name}@{version}: from {str(e.get('resolved'))[:120]!r}; autosp fetches from the "
                "npm registry only"
            )
            continue
        sha = _sha(e.get("integrity"))
        if sha is None:
            stale += 1
            problems.append(f"{name}@{version}: {npm.no_sha512(e.get('integrity'))}")
            continue
        deps: dict[str, str] = {}
        for section in ("dependencies", "optionalDependencies"):
            for dep, want in _dict(e.get(section)).items():
                target = entries.get(f"{dep}@{want}")
                if target is None:
                    problems.append(f"{dep}@{want} (needed by {name}@{version}) is not in {YARN}")
                else:
                    deps[dep] = ids[id(target)]
        nodes[spec] = Node(name, version, sha, deps)
    root: dict[str, str] = {}
    if ws is not None:  # a spec's node is its block's first spec
        projects = {
            p: {k: s if s.startswith(LINK) else ids[id(entries[s])] for k, s in deps.items()}
            for p, deps in projects.items()
        }
        root = projects.pop(".")
    elif pkg is not None:
        if pkg.get("workspaces"):
            raise DepsError(
                "package.json has workspaces; autosp reads single-package repos only, unless "
                "workspace_package picks one",
                WORKSPACE_FIX,
            )
        for section in ROOT_SECTIONS:
            for dep, want in _dict(pkg.get(section)).items():
                target = entries.get(f"{dep}@{want}")
                if target is None:
                    problems.append(
                        f"{dep}@{want} (package.json) is not in {YARN}: run yarn install"
                    )
                else:
                    root[dep] = ids[id(target)]
    fix = (
        YARN_STALE_FIX
        if stale == len(problems)
        else YARN_FIX + f"; or {YARN_STALE_FIX}" * bool(stale)
    )
    return _finish(YARN, root, nodes, set(), problems, fix, projects)


def _finish(
    found: str,
    root: dict[str, str],
    nodes: dict[str, Node],
    skipped: set[str],
    problems: list[str],
    fix: str,
    members: dict[str, dict[str, str]] | None = None,
) -> Graph:
    """Edges to optional packages for another platform are dropped; any other missing one is a
    problem. Every problem is named at once, as package-lock.json's are."""
    refused = bool(problems)  # an edge to a refused entry is not a second problem

    def keep(deps: dict[str, str], who: str) -> dict[str, str]:
        out = {}
        for key, nid in deps.items():
            if nid in nodes or nid.startswith(LINK):
                out[key] = nid
            elif nid.split("(", 1)[0] not in skipped and not refused:
                problems.append(f"{nid} (needed by {who}) is not in {found}")
        return out

    root = keep(root, "the project")
    members = {p: keep(deps, p) for p, deps in (members or {}).items()}
    nodes = {i: Node(n.name, n.version, n.sha512, keep(n.deps, i), n.install_script)
             for i, n in nodes.items()}  # fmt: skip
    if problems:
        raise DepsError(f"{found}: {len(problems)} problem(s):\n  " + "\n  ".join(problems), fix)
    return Graph(root, nodes, tuple(sorted(skipped)), members)


# ---------- the hoisted layout ----------


def _at(folder: str, key: str) -> str:
    return f"{folder}/node_modules/{key}" if folder else f"node_modules/{key}"


def _chain(path: str) -> list[str]:
    """The folders Node searches from the package at path, nearest first, ending at the root."""
    out = [path]
    while path:
        path = path.rsplit("/node_modules/", 1)[0] if "/node_modules/" in path else ""
        out.append(path)
    return out


def _lookup(tree: dict[str, str], path: str, key: str) -> tuple[str, str] | None:
    """(folder, path) of the copy of key Node loads from the package at path."""
    for folder in _chain(path):
        if (p := _at(folder, key)) in tree:
            return folder, p
    return None


def hoist(
    root: dict[str, str],
    nodes: dict[str, Node],
    members: dict[str, dict[str, str]] | None = None,
) -> dict[str, str]:
    """node_modules path -> node id. Breadth first, as npm: each package goes to the highest folder
    from which its parent finds it and no package already placed loses the copy it needs; else
    under its parent. Checked at the end: every package finds exactly what the lock says.

    Workspace packages (Task 116) are fixed points: their dependencies are placed as if the package
    were at WS/<folder>, one level below the root. A link has no dependencies of its own here."""
    fixed = {f"{workspaces.WS}/{p}": f"member:{p}" for p in sorted(members or {})}
    nodes = {
        **nodes,
        **{f"member:{p}": Node(p, "", "", deps) for p, deps in (members or {}).items()},
        **{i: Node(i, "", "") for deps in (root, *(members or {}).values())
           for i in deps.values() if i.startswith(LINK)},
    }  # fmt: skip
    tree: dict[str, str] = dict(fixed)
    users: dict[str, set[str]] = defaultdict(set)  # key -> placed paths whose package needs it
    for path, i in fixed.items():
        for k in nodes[i].deps:
            users[k].add(path)

    def needs(path: str) -> dict[str, str]:
        return root if path == "" else nodes[tree[path]].deps

    def broken(folder: str, key: str, nid: str) -> list[tuple[str, str, str]]:
        """Who would lose their copy of key if nid were placed in folder."""
        p, out = _at(folder, key), []
        for q in sorted(users[key] | ({""} if folder == "" else set())):
            need = needs(q).get(key)
            if need is None or need == nid or q == p or q.startswith(p + "/"):
                continue
            chain = _chain(q)
            if folder not in chain or (hit := _lookup(tree, q, key)) is None:
                continue  # can't see folder, or still waiting in the queue
            if chain.index(hit[0]) >= chain.index(folder):
                out.append((q, key, need))
        return out

    queue = deque(("", k, i) for k, i in sorted(root.items()))
    queue.extend((p, k, c) for p, i in fixed.items() for k, c in sorted(nodes[i].deps.items()))
    budget = 50 * (len(nodes) + len(root)) + 1000
    while queue:
        budget -= 1
        if budget < 0:
            raise DepsError("could not lay out node_modules from the lock (too many conflicts)")
        parent, key, nid = queue.popleft()
        if parent and (parent not in tree or needs(parent).get(key) != nid):
            continue  # its parent was replaced since
        hit = _lookup(tree, parent, key)
        if hit is not None and tree[hit[1]] == nid:
            continue
        chain = _chain(parent)
        below = chain[: chain.index(hit[0])] if hit else chain
        folder = next((f for f in reversed(below) if not broken(f, key, nid)), parent)
        lost = broken(folder, key, nid)
        p = _at(folder, key)
        for q in [q for q in tree if q == p or q.startswith(p + "/")]:
            for k in nodes[tree.pop(q)].deps:
                users[k].discard(q)
        tree[p] = nid
        for k in nodes[nid].deps:
            users[k].add(p)
        queue.extend(lost)
        queue.extend((p, k, c) for k, c in sorted(nodes[nid].deps.items()))
    seen, stack = {"", *fixed}, ["", *fixed]
    while stack:
        q = stack.pop()
        for key, need in needs(q).items():
            hit = _lookup(tree, q, key)
            if hit is None or tree[hit[1]] != need:
                raise DepsError(f"could not lay out node_modules: {key} for {q or 'the project'}")
            if hit[1] not in seen:
                seen.add(hit[1])
                stack.append(hit[1])
    return {p: i for p, i in tree.items() if p in seen and p not in fixed}


# ---------- pnpm's strictness, for the verifier ----------

BUILTINS = frozenset(
    "assert async_hooks buffer child_process cluster console constants crypto dgram "
    "diagnostics_channel dns domain events fs http http2 https inspector module net os path "
    "perf_hooks process punycode querystring readline repl stream string_decoder sys timers tls "
    "trace_events tty url util v8 vm wasi worker_threads zlib".split()
)  # Node 24's builtinModules; node:-prefixed ones (node:test, node:sqlite) are skipped by prefix
_IMPORT = re.compile(
    r"""(?:\brequire\s*\(\s*|\bimport\s*\(\s*|\bfrom\s+|\bimport\s+)(['"])([^'"\s]+)\1"""
)


def imported(source: str) -> set[str]:
    """Package names a JavaScript source loads by bare specifier (not relative, absolute or
    node:)."""
    out = set()
    for spec in (m[2] for m in _IMPORT.finditer(source)):
        if spec.startswith((".", "/", "node:")) or ":" in spec:
            continue
        parts = spec.split("/")
        name = "/".join(parts[:2]) if spec.startswith("@") else parts[0]
        if name not in BUILTINS and npm.NAME.fullmatch(name):
            out.add(name)
    return out


def undeclared(repo: Path, sources: dict[str, tuple[str, str]]) -> list[str]:
    """For a pnpm repo only: one line per package that a source ({label: (before, after)}) newly
    imports and package.json doesn't declare. Under autosp's hoisted tree it loads; under the repo's
    own pnpm it fails, so it is never passed (D-110)."""
    try:
        if choose(repo).manager != "pnpm":
            return []
        pkg = package_json(repo)
    except DepsError:
        return []

    def names(data: dict[str, Any]) -> set[str]:
        sections = (*ROOT_SECTIONS, "peerDependencies")
        return {str(data.get("name") or "")} | {k for s in sections for k in _dict(data.get(s))}

    out = []
    for label, (before, after) in sorted(sources.items()):
        declared = names(pkg)
        for up in PurePosixPath(label).parents:  # Task 116: a workspace package's own list
            file = repo / up / "package.json"
            if up != PurePosixPath(".") and ".." not in up.parts and file.is_file():
                try:
                    declared = names(package_json(repo / up))
                except DepsError:
                    declared = set()
                break
        for name in sorted(imported(after) - imported(before) - declared):
            out.append(
                f"{label} imports {name}, which package.json doesn't declare: it loads under "
                "autosp's hoisted node_modules but not under the repo's pnpm (D-110)"
            )
    return out
