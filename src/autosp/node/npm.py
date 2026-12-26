"""npm dependencies through a hash-checked tarball cache (Task 100 push 2, D-102; follows D-048).

The lock (npm-shrinkwrap.json or package-lock.json, v2/v3) is checked here, entry by entry, before
anything is fetched: npm registry URLs only (rendered by autosp from name and version), sha512
integrity, no links. Three steps, as in D-048: fetch (the node image, network, given only the URL
list), unpack (autosp's extractor in the autosp-python image, network none; npm never runs, so no
install script can) and the tests (the tree read-only at /workspace/node_modules, network none).

Install scripts never run. A package that has one is refused by name, from the lock's
hasInstallScript and again from its own package.json after unpacking, unless the operator lists its
exact name@version in npm_skip_install_scripts (tenant policy, never repo files): then it is only
unpacked, and the record says so.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import shutil
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from autosp.deps import DepsError, WheelCache
from autosp.node import extract
from autosp.node.images import AUTOSP_DIR
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace, readable_by_sandbox
from autosp.sandbox import run as sandbox_run
from autosp.sandbox.docker_runner import DEPS_PREFIX, run_fetch
from autosp.testplan import DEFAULT_PYTHON, TestPlan, image_tag, load_images

Runner = Callable[[SandboxSpec], SandboxResult]

REGISTRY = "https://registry.npmjs.org/"
LOCKS = ("npm-shrinkwrap.json", "package-lock.json")  # npm prefers the shrinkwrap
MAX_PACKAGES = 3000
MAX_BYTES = 1 << 30
FETCH_TIMEOUT_S = 600.0
SKIP_SETTING = "npm_skip_install_scripts"
# D-104: packages refused even when listed, because they can't work without their script.
UNSUPPORTED = {
    "sqlite3": "it needs its install script (a native build), which autosp never runs; "
    "better-sqlite3 13 or later ships its binary in the package",
}
LOCK_FIX = "regenerate the lock with npm 9 or later: npm install --package-lock-only"
# Task 105: npm 11 keeps an entry's sha1 or missing integrity when it regenerates; removing the
# entries makes it fetch them again (tested on two real locks, same versions).
STALE_FIX = (
    "delete the entries named above from package-lock.json, then run npm install "
    "--package-lock-only (npm keeps what an entry already has, so regenerating alone doesn't help)"
)


def no_sha512(integrity: object) -> str:
    """Why an entry's integrity isn't a sha512 one, in the customer's terms."""
    text = str(integrity or "")
    return (
        "sha1 integrity only"
        if text.startswith("sha1-")
        else "no integrity"
        if not text
        else ("no sha512 integrity")
    )


NAME = re.compile(r"(?:@[A-Za-z0-9][\w.~-]*/)?[A-Za-z0-9][\w.~-]*")
VERSION = re.compile(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?")
SPEC = re.compile(
    r"((?:@[A-Za-z0-9][\w.~-]*/)?[A-Za-z0-9][\w.~-]*)@(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)"
)
_SHA512 = re.compile(r"(?:^|\s)sha512-([A-Za-z0-9+/]{86}==)(?:\s|$)")


def tarball_url(name: str, version: str) -> str:
    return f"{REGISTRY}{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz"


@dataclass(frozen=True)
class NpmPackage:
    path: str  # where it unpacks: node_modules/a/node_modules/b
    name: str
    version: str
    sha512: str  # hex
    install_script: bool  # the lock's hasInstallScript

    @property
    def spec(self) -> str:
        return f"{self.name}@{self.version}"


@dataclass(frozen=True)
class Platform:
    os: str = "linux"
    cpu: str = "x64"
    libc: str = "glibc"

    def allows(self, entry: dict[str, Any]) -> bool:
        """npm's os/cpu/libc fields: a list of allowed values, "!x" excludes x."""
        for field, value in (("os", self.os), ("cpu", self.cpu), ("libc", self.libc)):
            listed = entry.get(field)
            if not isinstance(listed, list) or not listed:
                continue
            allowed = [v for v in listed if isinstance(v, str) and not v.startswith("!")]
            if f"!{value}" in listed or (allowed and value not in allowed):
                return False
        return True


@dataclass(frozen=True)
class Lock:
    path: str
    sha256: str
    packages: tuple[NpmPackage, ...]
    skipped: tuple[str, ...]  # optional packages for another platform


def read_lock(repo: Path, platform: Platform) -> Lock:
    """Every entry checked before anything is fetched; every problem named, not just the first.
    pnpm and yarn locks (Task 104, D-110) give the same Lock, with a layout autosp builds."""
    from autosp.node import locks  # here: it imports this module

    chosen = locks.choose(repo)
    if chosen.manager != "npm":
        return locks.read(repo, chosen, platform)
    return check_lock(chosen.lock, (repo / chosen.lock).read_bytes(), platform)


def check_lock(found: str, raw: bytes, platform: Platform | None) -> Lock:
    """Task 100's checks on one lock's bytes. platform None: every package counts (a re-lock,
    Task 102, checks packages for every platform)."""
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise DepsError(f"{found} can't be read: {exc}", LOCK_FIX) from exc
    if not isinstance(data, dict) or data.get("lockfileVersion") not in (2, 3):
        version = data.get("lockfileVersion") if isinstance(data, dict) else None
        raise DepsError(f"{found}: lockfileVersion {version!r}; autosp reads 2 and 3", LOCK_FIX)
    entries = data.get("packages")
    if not isinstance(entries, dict):
        raise DepsError(f"{found}: no packages section", LOCK_FIX)
    problems: list[str] = []
    stale = 0  # entries the manager keeps as they are when it regenerates (STALE_FIX)
    packages: list[NpmPackage] = []
    skipped: list[str] = []
    for path, entry in entries.items():
        if path == "":
            continue
        if not isinstance(entry, dict) or not isinstance(path, str):
            problems.append(f"{path!r}: not a package entry")
            continue
        segments = path.split("/")
        if segments[0] != "node_modules" or ".." in segments or "" in segments:
            problems.append(f"{path!r}: outside node_modules (a workspace or local folder)")
            continue
        if entry.get("link"):
            problems.append(f"{path}: a link to {entry.get('resolved')!r}; registry packages only")
            continue
        if entry.get("inBundle"):
            continue  # arrives inside its parent's tarball
        name = entry.get("name") or path.rsplit("node_modules/", 1)[-1]  # name: an npm: alias
        version = entry.get("version")
        if not isinstance(name, str) or not NAME.fullmatch(name) or len(name) > 214:
            problems.append(f"{path}: invalid package name {name!r}")
            continue
        if not isinstance(version, str) or not VERSION.fullmatch(version):
            problems.append(f"{name}: invalid version {version!r}")
            continue
        spec = f"{name}@{version}"
        if platform is not None and not platform.allows(entry):
            if entry.get("optional"):
                skipped.append(spec)
            else:
                problems.append(f"{spec}: not for {platform.os} {platform.cpu} {platform.libc}")
            continue
        if entry.get("resolved") is None:
            stale += 1  # an npm quirk: some entries lose both resolved and integrity
            problems.append(f"{spec}: no resolved URL in the lock")
            continue
        if entry.get("resolved") != tarball_url(name, version):
            problems.append(
                f"{spec}: from {entry.get('resolved')!r}; autosp fetches from the npm registry only"
            )
            continue
        m = _SHA512.search(str(entry.get("integrity") or ""))
        if m is None:
            stale += 1
            problems.append(f"{spec}: {no_sha512(entry.get('integrity'))}")
            continue
        sha = base64.b64decode(m[1]).hex()
        packages.append(NpmPackage(path, name, version, sha, bool(entry.get("hasInstallScript"))))
    if len(packages) > MAX_PACKAGES:
        problems.append(f"{len(packages)} packages; autosp installs at most {MAX_PACKAGES}")
    if problems:
        raise DepsError(
            f"{found}: {len(problems)} problem(s):\n  " + "\n  ".join(problems),
            STALE_FIX
            if stale == len(problems)
            else LOCK_FIX + (f"; then {STALE_FIX}" * bool(stale)),
        )
    sha256 = hashlib.sha256(raw).hexdigest()
    return Lock(found, sha256, tuple(packages), tuple(skipped))


def refuse_scripts(specs: list[tuple[str, str]], allowed: tuple[str, ...]) -> list[str]:
    """(spec, why) pairs not on the operator's list raise, naming every one and the setting to add.
    Returns the listed ones, which are unpacked with their scripts not run."""
    bad = sorted({(s, why) for s, why in specs if s not in allowed})
    if bad:
        names = ", ".join(f'"{s}"' for s, _ in bad)
        raise DepsError(
            "install scripts, which autosp never runs: "
            + "; ".join(f"{s} ({why})" for s, why in bad),
            f"if these packages work without their scripts, add to the repo's entry in "
            f"tenant_policies.toml: {SKIP_SETTING} = [{names}] (the scripts still never run)",
        )
    return sorted({s for s, _ in specs})


def _sha512(path: Path) -> str:
    h = hashlib.sha512()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def npm_cache(root: Path | None = None) -> WheelCache:
    """The tarball cache: ~/.cache/autosp/npm (or $AUTOSP_NPM_CACHE), keyed by sha512."""
    return WheelCache(root, algorithm="sha512", suffix=".tgz", env="AUTOSP_NPM_CACHE", name="npm")


def fetch(lock: Lock, plan: TestPlan, cache: WheelCache, fetcher: Runner = run_fetch) -> None:
    """Download the tarballs the cache doesn't hold; every file is re-hashed here before keeping."""
    with job_workspace(prefix="autosp-fetch-") as ws:
        have = ws / "have"
        have.mkdir()
        wanted = {p.sha512: p for p in lock.packages}
        missing = [p for sha, p in sorted(wanted.items()) if not cache.copy_out(sha, have)]
        if not missing:
            return
        lines = [f"{p.sha512} {tarball_url(p.name, p.version)}" for p in missing]
        (ws / "urls.txt").write_text("\n".join(lines) + "\n", "utf-8", newline="\n")
        (ws / "out").mkdir()
        readable_by_sandbox(ws)
        (ws / "out").chmod(0o777)  # the sandbox user writes here
        result = fetcher(
            SandboxSpec(
                image=plan.image,
                command=("node", f"{AUTOSP_DIR}/fetch.mjs"),
                workspace=ws,
                workspace_writable=True,
                env=(("HOME", "/tmp"),),
                memory="1g",
                tmpfs_size="64m",
                timeout_s=FETCH_TIMEOUT_S,
            )
        )
        if result.timed_out or result.exit_code != 0:
            output = (result.stderr or "") + (result.stdout or "")
            raise DepsError(f"npm download failed: {output[-400:]}")
        total = 0
        for p in missing:
            f = ws / "out" / f"{p.sha512}.tgz"
            if not f.is_file() or _sha512(f) != p.sha512:
                raise DepsError(f"{p.spec}: downloaded file does not match the lock's integrity")
            total += f.stat().st_size
            if total > MAX_BYTES:
                raise DepsError("more than 1 GiB of npm packages")
            cache.put(f, p.sha512)


def unpack(lock: Lock, cache: WheelCache, dest: Path, runner: Runner) -> list[dict[str, str]]:
    """Unpack every tarball into dest/node_modules, network none. Returns the packages whose own
    package.json has an install script (the lock may not have said so)."""
    tarballs = dest / "_tarballs"
    tarballs.mkdir()
    plan = []
    for p in sorted(lock.packages, key=lambda p: (p.path.count("/node_modules/"), p.path)):
        if cache.copy_out(p.sha512, tarballs) is None:
            raise DepsError(
                f"{p.spec}: cached tarball failed its hash check; run again to re-fetch"
            )
        plan.append({"path": p.path, "tarball": f"_tarballs/{p.sha512}.tgz", "spec": p.spec})
    (dest / "plan.json").write_text(json.dumps(plan), "utf-8")
    (dest / "node_modules").mkdir()
    readable_by_sandbox(dest)
    (dest / "node_modules").chmod(0o777)
    result = runner(
        SandboxSpec(
            image=image_tag(load_images()[DEFAULT_PYTHON]),
            command=("python", "-I", "-c", Path(extract.__file__).read_text("utf-8")),
            workspace=dest,
            workspace_writable=True,
            env=(("HOME", "/tmp"), ("PYTHONDONTWRITEBYTECODE", "1")),
            memory="1g",
            timeout_s=FETCH_TIMEOUT_S,
        )
    )
    shutil.rmtree(tarballs, ignore_errors=True)
    if result.timed_out or result.exit_code != 0:
        how = "timed out" if result.timed_out else f"exit {result.exit_code}"  # 137: out of memory
        if result.timed_out:  # Task 105: repo A, 1179 packages on Windows Docker
            how = f"over {FETCH_TIMEOUT_S:.0f} s for {len(plan)} packages"
        tail = (result.stderr or "").strip()[-400:]
        raise DepsError(
            f"unpacking the npm packages failed ({how})" + (f": {tail}" if tail else "")
        )
    try:
        report = json.loads((result.stdout or "").strip().splitlines()[-1])
    except (ValueError, IndexError) as exc:
        raise DepsError("unpacking the npm packages gave no report") from exc
    found = report.get("scripts", [])
    return [s for s in found if isinstance(s, dict)]


def probe_platform(plan: TestPlan, runner: Runner) -> Platform:
    """The image's CPU, as npm names it (x64, arm64). The Node images are Debian, so glibc."""
    with job_workspace(prefix="autosp-probe-") as ws:
        readable_by_sandbox(ws)
        out = runner(
            SandboxSpec(
                image=plan.image,
                command=("node", "-p", "process.platform + ' ' + process.arch"),
                workspace=ws,
                timeout_s=60.0,
            )
        )
    found = (out.stdout or "").strip()
    if out.exit_code != 0 or found not in ("linux x64", "linux arm64"):
        raise DepsError(f"could not read the Node image's platform: {found[:80]!r}")
    return Platform(cpu=found.split()[1])


@contextmanager
def prepared(
    repo: Path,
    plan: TestPlan,
    *,
    runner: Runner = sandbox_run,
    fetcher: Runner = run_fetch,
    cache: WheelCache | None = None,
    platform: Platform | None = None,
) -> Iterator[tuple[TestPlan, dict[str, Any] | None]]:
    """The plan with its node_modules tree for the length of the block (none when off)."""
    if not plan.dependencies:
        yield plan, None
        return
    platform = platform or probe_platform(plan, runner)
    lock = read_lock(repo, platform)
    if plan.runner != "node" and not any(
        p.path == f"node_modules/{plan.runner}" for p in lock.packages
    ):
        raise DepsError(
            f"test runner {plan.runner}, but {plan.runner} is not in {lock.path}",
            f'add {plan.runner} to the repo\'s devDependencies, or set test_runner = "node"',
        )
    unsupported = sorted({p.spec for p in lock.packages if p.name in UNSUPPORTED})
    if unsupported:
        why = "; ".join(f"{s}: {UNSUPPORTED[s.rsplit('@', 1)[0]]}" for s in unsupported)
        raise DepsError(
            f"autosp can't test repos that use {why}", "see docs/product-gaps-and-roadmap.md L5"
        )
    from_lock = [
        (p.spec, "hasInstallScript in the lock") for p in lock.packages if p.install_script
    ]
    refuse_scripts(from_lock, plan.npm_skip_scripts)
    cache = cache or npm_cache()
    fetch(lock, plan, cache, fetcher)
    with job_workspace(prefix=DEPS_PREFIX) as dest:
        found = unpack(lock, cache, dest, runner)
        skipped_scripts = refuse_scripts(
            from_lock + [(s["spec"], s["script"]) for s in found], plan.npm_skip_scripts
        )
        record = {
            "sources": [{"path": lock.path, "sha256": lock.sha256}],
            "node": plan.node,
            "platform": f"{platform.os}-{platform.cpu}-{platform.libc}",
            "packages": [
                {"name": p.name, "version": p.version, "sha512": p.sha512} for p in lock.packages
            ],
            "skipped_optional": list(lock.skipped),
            "install_scripts_skipped": skipped_scripts,
        }
        yield replace(plan, deps_dir=str(dest / "node_modules")), record
