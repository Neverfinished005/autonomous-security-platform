"""Native modules from autosp's own list of prebuilt binaries (Task 106, D-112; extends D-104).

A native package (sqlite3, bcrypt) builds or downloads its .node file in an install script, which
autosp never runs. autosp supplies the binary instead, from config/node_binaries.toml: the exact
name@version, platform, N-API version (or Node ABI), the official URL, its sha256, where the archive
goes in the package and the exact files it holds. A person reviews and commits each entry (`autosp
node-binary NAME@VERSION` prints one); nothing in the customer's repo can add or change an entry.
The fetch sandbox downloads the file, autosp re-hashes it, and the unpack step (network none) writes
only the listed files. Nothing is compiled.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import tarfile
import tomllib
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from autosp.deps import DepsError, WheelCache
from autosp.testplan import ROOT

BINARIES_PATH = ROOT / "config" / "node_binaries.toml"
PLATFORMS = ("linux-x64-glibc", "linux-arm64-glibc")  # autosp's Node images (Debian)
REGISTRY = "https://registry.npmjs.org/"
_SPEC = re.compile(r"((?:@[a-z0-9][\w.~-]*/)?[a-z0-9][\w.~-]*)@(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_GLIBC = re.compile(r"\d+\.\d+(?:\.\d+)?")
MAX_BINARY = 64 << 20


def command_for(spec: str) -> str:
    return f"uv run python -m autosp node-binary {spec}"


def fix_for(specs: Iterable[str]) -> str:
    runs = "; ".join(f"`{command_for(s)}`" for s in specs)
    return (
        f"run {runs}, review the entry it prints and add it to config/node_binaries.toml "
        "(autosp never runs install scripts and doesn't compile)"
    )


@dataclass(frozen=True)
class Binary:
    spec: str
    platform: str
    url: str
    sha256: str
    into: str  # folder in the package the archive's files go to, "." for the package itself
    files: tuple[str, ...]  # exactly the archive's files
    napi: int = 0  # loads on any Node whose N-API version is at least this
    abi: int = 0  # or: built for exactly this Node ABI (process.versions.modules)
    glibc: str = ""  # the oldest glibc it loads on (its .node files' GLIBC_ version needs)

    def as_record(self) -> dict[str, Any]:
        need = {"napi": self.napi} if self.napi else {"abi": self.abi}
        return {"spec": self.spec, "platform": self.platform, **need, "glibc": self.glibc,
                "url": self.url, "sha256": self.sha256, "files": list(self.files)}  # fmt: skip


def version(text: str) -> tuple[int, ...]:
    return tuple(int(x) for x in text.split(".")) if _GLIBC.fullmatch(text) else ()


def _relative(path: object) -> bool:
    if not isinstance(path, str) or not path or "\\" in path:
        return False
    parts = PurePosixPath(path).parts
    return not PurePosixPath(path).is_absolute() and ".." not in parts


def load(path: Path = BINARIES_PATH) -> dict[str, tuple[Binary, ...]]:
    """spec -> its binaries, one per platform. A bad entry stops autosp, naming it."""
    data = tomllib.loads(path.read_text("utf-8")) if path.is_file() else {}
    out: dict[str, list[Binary]] = {}
    for i, e in enumerate(data.get("binary", [])):
        where = f"{path.name} binary {i + 1}"
        napi, abi = e.get("napi", 0), e.get("abi", 0)
        files = e.get("files")
        problems = [
            "package must be name@version" if not _SPEC.fullmatch(str(e.get("package"))) else "",
            f"platform must be one of {', '.join(PLATFORMS)}"
            if e.get("platform") not in PLATFORMS
            else "",
            "url must be https" if not str(e.get("url", "")).startswith("https://") else "",
            "sha256 must be 64 hex" if not _SHA256.fullmatch(str(e.get("sha256"))) else "",
            "set exactly one of napi and abi (a positive integer)"
            if not (isinstance(napi, int) and isinstance(abi, int) and (napi > 0) != (abi > 0))
            else "",
            "into must be a relative path" if not _relative(e.get("into")) else "",
            "glibc must be the oldest glibc it loads on, e.g. 2.17"
            if not _GLIBC.fullmatch(str(e.get("glibc")))
            else "",
            "files must list the archive's files, one of them a .node file"
            if not (
                isinstance(files, list)
                and files
                and all(_relative(f) for f in files)
                and any(str(f).endswith(".node") for f in files)
            )
            else "",
        ]
        bad = [p for p in problems if p]
        if bad:
            raise DepsError(f"{where}: {'; '.join(bad)}")
        b = Binary(e["package"], e["platform"], e["url"], e["sha256"], e["into"],
                   tuple(files), napi, abi, e["glibc"])  # fmt: skip
        if any(x.platform == b.platform for x in out.get(b.spec, [])):
            raise DepsError(f"{where}: a second {b.platform} entry for {b.spec}")
        out.setdefault(b.spec, []).append(b)
    return {s: tuple(bs) for s, bs in out.items()}


def select(
    specs: Iterable[tuple[str, str]],
    platform: str,
    napi: int,
    abi: int,
    glibc: str,
    node: str,
    listed: Mapping[str, tuple[Binary, ...]],
) -> dict[str, Binary]:
    """The binaries this lock needs, from (name, spec) pairs. A version of a listed package that
    isn't listed, or a binary this platform or Node line can't load, is refused by name."""
    names = {s.rsplit("@", 1)[0] for s in listed}
    chosen: dict[str, Binary] = {}
    unlisted: set[str] = set()
    problems: set[str] = set()
    for name, spec in specs:
        if spec not in listed:
            if name in names:
                unlisted.add(spec)
            continue
        b = next((x for x in listed[spec] if x.platform == platform), None)
        if b is None:
            problems.add(f"{spec}: autosp's binary list has no {platform} binary for it")
        elif b.napi and napi < b.napi:
            problems.add(f"{spec}: its binary needs N-API {b.napi}; Node {node} has N-API {napi}")
        elif b.abi and abi != b.abi:
            problems.add(f"{spec}: its binary is for Node ABI {b.abi}; Node {node} has ABI {abi}")
        elif not version(glibc) or version(glibc) < version(b.glibc):
            problems.add(
                f"{spec}: its binary needs glibc {b.glibc}; autosp's Node {node} image has glibc "
                f"{glibc or 'unknown'}"
            )
        else:
            chosen[spec] = b
    if unlisted or problems:
        why = sorted(problems) + [
            f"{s}: a native module whose version is not on autosp's binary list"
            for s in sorted(unlisted)
        ]
        raise DepsError(
            "native modules autosp can't supply: " + "; ".join(why),
            fix_for(sorted(unlisted))
            if unlisted
            else f"every autosp Node image has glibc {glibc or 'unknown'}: use a version of the "
            "package whose listed binary loads on it (config/node_binaries.toml has each "
            "binary's glibc)"
            if any("needs glibc" in p for p in problems)
            else "use a Node line the binary supports (node_version), or a version of the "
            "package autosp has a binary for",
        )
    return chosen


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def binary_cache(root: Path | None = None) -> WheelCache:
    """~/.cache/autosp/node-binaries (or $AUTOSP_NODE_BINARY_CACHE), keyed by sha256."""
    return WheelCache(root, suffix=".tar.gz", env="AUTOSP_NODE_BINARY_CACHE", name="node-binaries")


# ---------- the operator command: find a package's official binary and print its entry ----------

Get = Callable[[str], bytes]


def _get(url: str) -> bytes:
    if not url.startswith("https://"):
        raise DepsError(f"refused a non-https URL: {url}")
    with urllib.request.urlopen(url, timeout=60) as res:  # noqa: S310 (https only, checked)
        data: bytes = res.read(MAX_BINARY + 1)
    if len(data) > MAX_BINARY:
        raise DepsError(f"{url}: over {MAX_BINARY >> 20} MiB")
    return data


def _github(manifest: dict[str, Any]) -> str | None:
    repo = manifest.get("repository")
    url = repo.get("url") if isinstance(repo, dict) else repo
    m = re.search(r"github\.com[/:]([\w.-]+/[\w.-]+?)(?:\.git)?/?$", str(url or ""))
    return m.group(1) if m else None


def candidates(manifest: dict[str, Any], platform: str) -> tuple[str, str, int, str]:
    """(url, into, napi, scheme) for the package's official binary, from its own manifest."""
    name, version = manifest["name"], manifest["version"]
    raw = manifest.get("binary")
    binary: dict[str, Any] = raw if isinstance(raw, dict) else {}
    install = str((manifest.get("scripts") or {}).get("install") or "")
    napis = [n for n in binary.get("napi_versions", []) if isinstance(n, int) and n > 0]
    _, arch, libc = platform.split("-")
    if install.startswith("node-gyp-build"):
        raise DepsError(
            f"{name}@{version} ships its binaries in the npm package (node-gyp-build); none to "
            "download",
            f'add "{name}@{version}" to npm_skip_install_scripts: it loads prebuilds/ at run time '
            "(check the folder has linux-x64 and linux-arm64)",
        )
    if not install and not binary and not manifest.get("gypfile"):
        raise DepsError(
            f"{name}@{version} has no install script: not a native module, it needs no binary"
        )
    if not napis:
        raise DepsError(
            f"{name}@{version}: no N-API binary declared (binary.napi_versions); a binary per Node "
            "ABI is not supported by this command",
            "it would need compiling, which autosp doesn't do",
        )
    napi = max(napis)  # what node-pre-gyp and prebuild-install pick on a current Node
    if "node-pre-gyp" in install and binary.get("host") and binary.get("package_name"):
        values = {"name": name, "version": version, "module_name": binary.get("module_name", ""),
                  "napi_build_version": str(napi), "platform": "linux", "arch": arch,
                  "libc": libc, "configuration": "Release"}  # fmt: skip

        def render(t: str) -> str:
            return re.sub(r"\{(\w+)\}", lambda m: values.get(m.group(1), m.group(0)), t)

        parts = [binary["host"], binary.get("remote_path", ""), binary["package_name"]]
        url = "/".join(render(str(p)).strip("/") for p in parts if p)
        into = str(PurePosixPath(render(str(binary.get("module_path", "")))).parent)
        if "{" in url or not url.startswith("https://"):
            raise DepsError(f"{name}@{version}: could not build its binary URL ({url})")
        return url, into, napi, "node-pre-gyp"
    repo = _github(manifest)
    if "prebuild-install" in install and repo:
        osname = "linux" if libc == "glibc" else "linuxmusl"
        url = (
            f"https://github.com/{repo}/releases/download/v{version}/"
            f"{name.rsplit('/', 1)[-1]}-v{version}-napi-v{napi}-{osname}-{arch}.tar.gz"
        )
        return url, ".", napi, "prebuild-install"
    raise DepsError(
        f"{name}@{version} has no official prebuilt binary autosp can find (install script: "
        f"{install[:80] or 'none'})",
        "it would need compiling, which autosp doesn't do",
    )


def archive_files(data: bytes) -> list[str]:
    """The archive's file names, checked without extracting: regular files only, relative paths."""
    names = []
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for m in tar:
            if m.isdir():
                continue
            if not m.isreg() or not _relative(m.name) or m.name.startswith("./"):
                raise DepsError(f"archive member {m.name!r}: not a plain relative file")
            names.append(m.name)
    if not any(n.endswith(".node") for n in names):
        raise DepsError("the archive holds no .node file")
    return sorted(names)


def glibc_needed(data: bytes) -> str:
    """The newest GLIBC_x.y symbol version the archive's .node files ask for (read, never run)."""
    need: set[tuple[int, ...]] = set()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for m in tar:
            f = tar.extractfile(m) if m.isreg() and m.name.endswith(".node") else None
            if f is not None:
                found = re.findall(rb"GLIBC_(\d+\.\d+(?:\.\d+)?)(?![\d.])", f.read())
                need |= {version(v.decode()) for v in found}
    if not need:
        raise DepsError("its .node files name no GLIBC version; check the binary by hand")
    return ".".join(map(str, max(need)))


def find(spec: str, platforms: Iterable[str] = PLATFORMS, get: Get = _get) -> str:
    """The TOML entries for spec's official binaries, downloaded and checked, never run."""
    m = _SPEC.fullmatch(spec)
    if not m:
        raise DepsError(f"{spec!r}: expected name@version, e.g. sqlite3@6.0.1")
    manifest = json.loads(get(f"{REGISTRY}{m.group(1)}/{m.group(2)}"))
    entries, missing = [], []
    for platform in platforms:
        url, into, napi, scheme = candidates(manifest, platform)
        try:
            data = get(url)
        except Exception as exc:  # a platform the project doesn't publish: noted, not fatal
            missing.append(f"# no {platform} binary: {url} ({exc})\n")
            continue
        files = archive_files(data)
        entries.append(
            f"[[binary]]  # {scheme}, from the package's own manifest\n"
            f'package = "{spec}"\nplatform = "{platform}"\nnapi = {napi}\nurl = "{url}"\n'
            f'sha256 = "{hashlib.sha256(data).hexdigest()}"\nglibc = "{glibc_needed(data)}"\n'
            f'into = "{into}"\n'
            f"files = {json.dumps(files)}\n"
        )
    if not entries:
        raise DepsError(
            f"{spec}: none of its official binaries could be downloaded: "
            + " ".join(m.strip("# \n") for m in missing),
            "it would need compiling, which autosp doesn't do",
        )
    return "\n".join(missing + entries)
