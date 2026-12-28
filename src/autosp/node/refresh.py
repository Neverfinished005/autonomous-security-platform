"""Refresh old hashes in a package-lock.json or yarn.lock (Task 107, D-113). No model is called.

autosp installs only packages whose lock entry has a registry URL and a sha512 (D-102). Old locks
hold entries with a sha1 only, or (npm) with neither, and npm and yarn keep those on a plain
install. Here only those entries' hashes are upgraded, in place: no package manager runs, no
version changes, and the file keeps its own format.

  1. In code: the old entries are found, and the lock with them filled in must pass the unchanged
     D-102 / D-110 checks, so any other problem is refused by name before a download.
  2. Fetch (the Node image, network, given only registry.npmjs.org URLs autosp rendered): the
     registry's record of each version, and its tarball. Nothing is unpacked or run.
  3. On the host: each tarball must match every hash the old lock had for it, and the sha512 the
     registry publishes. One mismatch refuses everything.
  4. The new lock passes the same checks, and only those fields of those entries changed.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from autosp.deps import DepsError
from autosp.node import locks, npm
from autosp.node.images import load_node_images, node_image_tag
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace, readable_by_sandbox
from autosp.sandbox.docker_runner import run_fetch
from autosp.testplan import DEFAULT_NODE, image_present

Runner = Callable[[SandboxSpec], SandboxResult]
Key = tuple[str, str]  # package name, exact version

NPM_LOCK = "package-lock.json"
ALGORITHMS = ("sha1", "sha256", "sha384", "sha512")
MAX_RECORD_BYTES = 4096
PLACEHOLDER = "sha512-" + "A" * 86 + "=="  # step 1 only; never written to a result
# The networked run. Input: "<n> <record url> <tarball url>" lines; output: n.tgz and n.json (only
# the record's integrity).
_FETCH = """
const { readFileSync, writeFileSync } = require('node:fs');
const R = 'https://registry.npmjs.org/';
const jobs = readFileSync('/workspace/jobs.txt', 'utf8').split('\\n').filter(Boolean)
  .map((l) => l.split(' '));
async function get(url) {
  if (!url.startsWith(R) || url.includes('/../')) throw new Error(`refused: ${url}`);
  for (let attempt = 1; ; attempt += 1) {
    try {
      const res = await fetch(url, { redirect: 'error' });
      if (!res.ok) throw new Error(`HTTP ${res.status} for ${url}`);
      return Buffer.from(await res.arrayBuffer());
    } catch (err) {
      if (attempt >= 3) throw err;
    }
  }
}
async function one([n, record, tarball]) {
  const dist = JSON.parse((await get(record)).toString('utf8')).dist || {};
  writeFileSync(`/workspace/out/${n}.json`, JSON.stringify(String(dist.integrity || '')));
  writeFileSync(`/workspace/out/${n}.tgz`, await get(tarball));
}
let next = 0;
const worker = async () => { while (next < jobs.length) await one(jobs[next++]); };
Promise.all(Array.from({ length: 8 }, worker))
  .catch((err) => { console.error(String(err && err.message || err)); process.exit(1); });
"""


@dataclass(frozen=True)
class Refreshed:
    name: str
    version: str
    integrity: str  # the new sha512
    matched: tuple[str, ...]  # the old lock's hash types the tarball matched; empty: it had none

    @property
    def spec(self) -> str:
        return f"{self.name}@{self.version}"


@dataclass(frozen=True)
class Refresh:
    lock: str
    old: bytes
    new: bytes
    entries: int  # lock entries changed (one package can be listed more than once)
    packages: tuple[Refreshed, ...]

    @property
    def old_sha256(self) -> str:
        return hashlib.sha256(self.old).hexdigest()

    @property
    def new_sha256(self) -> str:
        return hashlib.sha256(self.new).hexdigest()

    @property
    def unmatched(self) -> tuple[Refreshed, ...]:
        """Packages the old lock had no hash for: nothing to compare the registry's file with."""
        return tuple(p for p in self.packages if not p.matched)


def refresh(repo: Path, *, fetcher: Runner = run_fetch) -> Refresh | None:
    """The repo's lock with its old entries' hashes upgraded; None when there are none. The repo is
    only read. DepsError, with nothing produced, for anything that can't be checked."""
    chosen = locks.choose(repo)
    lock = chosen.lock
    if lock not in (NPM_LOCK, locks.YARN):
        raise DepsError(f"{lock}: autosp refreshes package-lock.json and yarn.lock (v1) only")
    path = repo / lock
    if path.is_symlink():
        raise DepsError(f"{lock} is a symbolic link; not refreshed")
    raw = path.read_bytes()
    if lock == NPM_LOCK:
        find, fill, check = _npm_stale, _npm_fill, _npm_check
    else:
        pkg = locks.package_json(repo)
        find, fill = _yarn_stale, _yarn_fill

        def check(raw: bytes) -> None:
            locks.graph(locks.YARN, raw, pkg, None)

    stale = find(raw)
    if not stale:
        check(raw)  # nothing old: any other problem is still named
        return None
    check(fill(raw, dict.fromkeys(stale, PLACEHOLDER))[0])
    hashes = _download(stale, fetcher)
    new, entries = fill(raw, hashes)
    check(new)
    packages = tuple(
        Refreshed(n, v, hashes[n, v], tuple(sorted({h.split("-", 1)[0] for h in old})))
        for (n, v), old in sorted(stale.items())
    )
    return Refresh(lock, raw, new, entries, packages)


# ---------- package-lock.json ----------


def _npm_check(raw: bytes) -> None:
    npm.check_lock(NPM_LOCK, raw, None)


def _npm_doc(raw: bytes) -> dict[str, Any]:
    try:
        doc = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise DepsError(f"{NPM_LOCK} can't be read: {exc}", npm.LOCK_FIX) from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("packages"), dict):
        _npm_check(raw)  # names the reason (lockfileVersion 1, no packages section)
        raise DepsError(f"{NPM_LOCK}: no packages section", npm.LOCK_FIX)
    return doc


def _npm_old_entries(doc: dict[str, Any]) -> Iterator[tuple[str, Key, dict[str, Any]]]:
    """(path, package, entry) for each entry npm.check_lock refuses only for its hash or URL."""
    for path, e in doc["packages"].items():
        if not path.startswith("node_modules/") or not isinstance(e, dict):
            continue
        if e.get("link") or e.get("inBundle"):
            continue
        name = e.get("name") or path.rsplit("node_modules/", 1)[-1]
        if not npm.SPEC.fullmatch(f"{name}@{e.get('version')}"):
            continue
        key = (str(name), str(e["version"]))
        url = e.get("resolved")
        if url is None or (url == npm.tarball_url(*key) and not _has_sha512(e.get("integrity"))):
            yield path, key, e


def _npm_stale(raw: bytes) -> dict[Key, tuple[str, ...]]:
    found: dict[Key, set[str]] = {}
    for _, key, e in _npm_old_entries(_npm_doc(raw)):
        found.setdefault(key, set()).update(_hashes(e.get("integrity"), key))
    return {k: tuple(sorted(v)) for k, v in found.items()}


def _npm_fill(raw: bytes, hashes: Mapping[Key, str]) -> tuple[bytes, int]:
    text = raw.decode("utf-8")
    m = re.match(r"\{(\r?\n)([ \t]+)\"", text)
    end = m[1] if m else "\n"
    tail = text[len(text.rstrip()) :]

    def dump(doc: dict[str, Any]) -> str:
        body = json.dumps(doc, indent=m[2] if m else None, ensure_ascii=False)
        return body.replace("\n", end) + tail

    old, doc = _npm_doc(raw), _npm_doc(raw)
    if dump(old) != text:
        raise DepsError(
            f"{NPM_LOCK} is not in npm's own format, so a refresh would reformat all of it",
            "run npm install --package-lock-only (it rewrites the file), commit that, then retry",
        )
    allowed: set[tuple[str, ...]] = set()
    paths = [(p, k) for p, k, _ in _npm_old_entries(old)]
    for path, key in paths:
        doc["packages"][path] = _with_hash(doc["packages"][path], key, hashes[key])
        allowed.add(("packages", path))
        legacy = _legacy_at(path)
        parent = doc
        for step in legacy[:-1]:
            parent = parent.get(step) if isinstance(parent, dict) else None  # type: ignore[assignment]
        entry = parent.get(legacy[-1]) if isinstance(parent, dict) else None
        if entry is None:
            continue  # lockfileVersion 3 has no second section
        if entry.get("version") not in (key[1], f"npm:{key[0]}@{key[1]}"):
            raise DepsError(
                f"{NPM_LOCK}: its two sections disagree on {path} ({key[1]} and "
                f"{str(entry.get('version'))[:60]})",
                npm.LOCK_FIX,
            )
        parent[legacy[-1]] = _with_hash(entry, key, hashes[key])
        allowed.add(legacy)
    changed = {at[:-1] for at in _diff(old, doc) if at[-1] in ("resolved", "integrity")}
    if len(changed) != len({at[:-1] for at in _diff(old, doc)}) or not changed <= allowed:
        raise DepsError(f"{NPM_LOCK}: the refresh changed more than old hashes; refused (D-113)")
    return dump(doc).encode("utf-8"), len(paths)


def _with_hash(entry: dict[str, Any], key: Key, sha512: str) -> dict[str, Any]:
    new = {"resolved": npm.tarball_url(*key), "integrity": sha512}
    if new.keys() <= entry.keys():
        return {**entry, **new}  # in place
    out: dict[str, Any] = {}
    for k, v in entry.items():  # npm's order: version, resolved, integrity
        if k not in new:
            out[k] = v
        if k == "version":
            out |= new
    return out


def _legacy_at(path: str) -> tuple[str, ...]:
    """node_modules/a/node_modules/b -> where lockfileVersion 2's npm 6 section has it."""
    names = path.removeprefix("node_modules/").split("/node_modules/")
    return tuple(x for n in names for x in ("dependencies", n))


def _diff(a: object, b: object, at: tuple[str, ...] = ()) -> Iterator[tuple[str, ...]]:
    """Where two JSON values differ."""
    if isinstance(a, dict) and isinstance(b, dict):
        for k in a.keys() | b.keys():
            if k not in a or k not in b:
                yield (*at, k)
            else:
                yield from _diff(a[k], b[k], (*at, k))
    elif a != b:
        yield at


# ---------- yarn.lock v1 ----------


def _yarn_text(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DepsError(f"{locks.YARN} can't be read: {exc}", locks.YARN_FIX) from exc


def _yarn_old_entries(text: str) -> dict[str, tuple[Key, dict[str, Any]]]:
    """A block's first spec -> (package, entry), for each block refused only for its hash."""
    if re.search(r"^__metadata:", text, re.M):
        return {}  # berry: refused by name in the check
    out: dict[str, tuple[Key, dict[str, Any]]] = {}
    seen: set[int] = set()
    for spec, e in locks._yarn_entries(text).items():
        if id(e) in seen:
            continue
        seen.add(id(e))
        key_, rng = locks._split(spec)
        name = locks._split(rng[4:])[0] if rng.startswith("npm:") else key_
        if not npm.SPEC.fullmatch(f"{name}@{e.get('version')}"):
            continue
        key = (name, str(e["version"]))
        url = str(e.get("resolved") or "").split("#", 1)[0]
        url = url.replace(locks.YARN_REGISTRY, npm.REGISTRY, 1)
        if url == npm.tarball_url(*key) and not _has_sha512(e.get("integrity")):
            out[spec] = (key, e)
    return out


def _yarn_stale(raw: bytes) -> dict[Key, tuple[str, ...]]:
    found: dict[Key, set[str]] = {}
    for key, e in _yarn_old_entries(_yarn_text(raw)).values():
        old = _hashes(e.get("integrity"), key)
        if m := re.search(r"#([0-9a-f]{40})$", str(e["resolved"])):  # yarn's own sha1
            old.add("sha1-" + base64.b64encode(bytes.fromhex(m[1])).decode())
        found.setdefault(key, set()).update(old)
    return {k: tuple(sorted(v)) for k, v in found.items()}


def _yarn_fill(raw: bytes, hashes: Mapping[Key, str]) -> tuple[bytes, int]:
    text = _yarn_text(raw)
    old = _yarn_old_entries(text)
    out: list[str] = []
    want = ""  # the current block's new hash, if it is an old one
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        if body and body[0] not in " #":
            specs = [locks._unquote(k.strip()) for k in locks._YARN_KEY.findall(body[:-1])]
            want = hashes[old[specs[0]][0]] if specs and specs[0] in old else ""
        if want and body.startswith("  integrity "):
            continue  # written after `resolved`, where yarn puts it
        out.append(line)
        if want and body.startswith("  resolved "):
            out.append(f"  integrity {want}{line[len(body) :] or chr(10)}")
    new = "".join(out)
    before, after = locks._yarn_entries(text), locks._yarn_entries(new)
    for key, e in old.values():
        e["integrity"] = hashes[key]
    for spec, (_, e) in old.items():
        before[spec].update(e)
    if list(before.items()) != list(after.items()):
        raise DepsError(f"{locks.YARN}: the refresh changed more than old hashes; refused (D-113)")
    return new.encode("utf-8"), len(old)


# ---------- hashes ----------


def _has_sha512(integrity: object) -> bool:
    return npm._SHA512.search(str(integrity or "")) is not None


def _hashes(integrity: object, key: Key) -> set[str]:
    """An integrity value's hashes. One autosp can't check is refused, never dropped."""
    out = set()
    for token in str(integrity or "").split():
        algorithm, _, value = token.partition("-")
        try:
            size = len(base64.b64decode(value, validate=True))
        except (binascii.Error, ValueError):
            size = -1
        if algorithm not in ALGORITHMS or size != hashlib.new(algorithm).digest_size:
            raise DepsError(f"{key[0]}@{key[1]}: its old integrity {token[:80]!r} can't be checked")
        out.add(token)
    return out


def _sri(algorithm: str, path: Path) -> str:
    with path.open("rb") as f:
        return (
            f"{algorithm}-{base64.b64encode(hashlib.file_digest(f, algorithm).digest()).decode()}"
        )


def _download(stale: Mapping[Key, tuple[str, ...]], fetcher: Runner) -> dict[Key, str]:
    """Each package's sha512, from its tarball, checked against the old lock and the registry."""
    if len(stale) > npm.MAX_PACKAGES:
        raise DepsError(f"{len(stale)} old packages; autosp reads at most {npm.MAX_PACKAGES}")
    image = node_image_tag(load_node_images()[DEFAULT_NODE])
    if fetcher is run_fetch and not image_present(image):
        raise DepsError(
            f"the Node {DEFAULT_NODE} image ({image}) is not built",
            f"run: bash scripts/setup-test-images.sh node {DEFAULT_NODE}",
        )
    keys = sorted(stale)
    with job_workspace(prefix="autosp-refresh-") as ws:
        jobs = [f"{i} {npm.REGISTRY}{n}/{v} {npm.tarball_url(n, v)}\n"
                for i, (n, v) in enumerate(keys)]  # fmt: skip
        (ws / "jobs.txt").write_text("".join(jobs), "utf-8", newline="\n")
        (ws / "out").mkdir()
        readable_by_sandbox(ws)
        (ws / "out").chmod(0o777)  # the sandbox user writes here
        result = fetcher(
            SandboxSpec(
                image=image,
                command=("node", "-e", _FETCH),
                workspace=ws,
                workspace_writable=True,
                env=(("HOME", "/tmp"),),
                memory="1g",
                tmpfs_size="64m",
                timeout_s=npm.FETCH_TIMEOUT_S,
            )
        )
        if result.timed_out or result.exit_code != 0:
            why = "timed out" if result.timed_out else (result.stderr or "").strip()[-400:]
            raise DepsError(f"npm registry download failed: {why}")
        out: dict[Key, str] = {}
        problems: list[str] = []
        total = 0
        for i, key in enumerate(keys):
            spec, tarball, record = f"{key[0]}@{key[1]}", ws / f"out/{i}.tgz", ws / f"out/{i}.json"
            if any(p.is_symlink() or not p.is_file() for p in (tarball, record)):
                raise DepsError(f"{spec}: the download gave no file")
            total += tarball.stat().st_size
            if total > npm.MAX_BYTES:
                raise DepsError("more than 1 GiB of npm packages")
            try:
                published = str(json.loads(record.read_bytes()[:MAX_RECORD_BYTES]))
            except (ValueError, UnicodeDecodeError):
                published = ""
            sha512 = _sri("sha512", tarball)
            if not _has_sha512(published):
                problems.append(f"{spec}: the npm registry publishes no sha512 for it")
            elif sha512 not in published.split():
                problems.append(f"{spec}: the tarball doesn't match the registry's own sha512")
            problems += [
                f"{spec}: the registry's tarball doesn't match the lock's {h.split('-', 1)[0]}: "
                "it is not the file this repo locked"
                for h in stale[key]
                if _sri(h.split("-", 1)[0], tarball) != h
            ]
            out[key] = sha512
    if problems:
        raise DepsError(
            f"{len(problems)} package(s) could not be verified, so nothing was refreshed:\n  "
            + "\n  ".join(problems),
            "a human must look at these packages before the lock is trusted",
        )
    return out
