"""Composer packages, fetched by commit and installed without running any of their code
(Task 118, D-129; follows D-048).

composer.lock carries no usable file hash for GitHub packages (`shasum` is empty), but it names
each one's git commit, which is itself a hash of everything in the package. So:

1. fetch, the one step with internet (docker_runner.run_fetch, the pinned Composer image, which
   has git): `git fetch` of exactly that commit from github.com, kept as a pack. It never sees the
   repo, only a list autosp rendered.
2. check, network none: git rebuilds every object from the pack and names it by its own hash. The
   lock's commit exists there only if the content is the locked content; then it is archived.
3. install, network none: Composer with --no-scripts and --no-plugins, from a composer.json and a
   lock autosp rendered: no repositories, no scripts, no plugins, each package a local archive.

A package with no 40-digit commit, or not from github.com, is refused by name. The tests see the
result read-only at /workspace/vendor.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from autosp.deps import DepsError
from autosp.php import built
from autosp.php.images import AUTOSP_DIR, composer_image, read_json
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace, readable_by_sandbox
from autosp.sandbox import run as sandbox_run
from autosp.sandbox.docker_runner import DEPS_PREFIX, run_fetch
from autosp.testplan import TestPlan

Runner = Callable[[SandboxSpec], SandboxResult]

LOCK = "composer.lock"
MAX_LOCK = 16 << 20
MAX_PACKAGES = 600
MAX_BYTES = 1 << 30
FETCH_TIMEOUT_S = 600.0
# Runner name -> its package and that package's own repository: the runner's results are only as
# good as the runner, so a lock that takes it from a fork is refused.
RUNNER_PACKAGES = {
    "phpunit": ("phpunit/phpunit", "sebastianbergmann/phpunit"),
    "pest": ("pestphp/pest", "pestphp/pest"),
}
_NAME = re.compile(r"[a-z0-9](?:[_.-]?[a-z0-9]+)*/[a-z0-9](?:(?:[_.]|-{1,2})?[a-z0-9]+)*")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_REPO = r"([A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+?)"
_DIST = re.compile(rf"https://api\.github\.com/repos/{_REPO}/zipball/([0-9a-f]{{40}})")
_SOURCE = re.compile(rf"https://github\.com/{_REPO}(?:\.git)?")
_KEEP = (
    "name", "version", "require", "conflict", "replace", "provide", "type", "autoload", "extra",
    "bin", "include-path", "target-dir",
)  # fmt: skip
_ROOT = ("require", "require-dev", "autoload", "autoload-dev", "replace", "provide", "conflict")
# Not platform-overrides: Composer must check the packages against the PHP that really runs.
_LOCK_KEEP = (
    "content-hash", "aliases", "minimum-stability", "stability-flags", "prefer-stable",
    "prefer-lowest", "platform", "platform-dev", "plugin-api-version",
)  # fmt: skip
_UMASK = 'umask 000 && exec "$@"'
_ENV = (
    ("HOME", "/tmp"), ("COMPOSER_HOME", "/tmp/composer"), ("COMPOSER_CACHE_DIR", "/dev/null"),
    ("COMPOSER_ROOT_VERSION", "1.0.0"), ("COMPOSER_NO_INTERACTION", "1"),
    ("COMPOSER_DISABLE_NETWORK", "1"),
)  # fmt: skip
_GIT_ENV = (("HOME", "/tmp"), ("GIT_CONFIG_NOSYSTEM", "1"), ("GIT_TERMINAL_PROMPT", "0"))
# jobs.txt: "<commit> <owner/name>" per line, both checked by the patterns above.
FETCH = r"""
umask 000; cd /workspace || exit 1
one() {
  g=/workspace/git/$1; git init -q --bare "$g" || exit 1
  for try in 1 2 3; do
    if git -C "$g" -c protocol.allow=never -c protocol.https.allow=always \
        -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=60 \
        -c fetch.unpackLimit=1 -c transfer.unpackLimit=1 \
        fetch -q --depth 1 --no-tags "https://github.com/$2.git" "$1" \
      && mv "$g"/objects/pack/*.pack "/workspace/out/$1.pack"; then rm -rf "$g"; return 0; fi
    sleep $((try * 2))
  done
  echo "FAILED $1"
}
case "$1" in one) one "$2" "$3";; *) xargs -P 8 -n 2 sh /workspace/run.sh one < jobs.txt;; esac
"""
ARCHIVE = r"""
umask 000; cd /workspace || exit 1
one() {
  g=/workspace/git/$1; git init -q --bare "$g" || exit 1
  git -C "$g" index-pack --stdin < "/workspace/packs/$1.pack" > /dev/null 2>&1 \
    && git -C "$g" fsck --no-dangling > /dev/null 2>&1 \
    && git -C "$g" archive --format=zip --prefix=p/ -1 -o "/workspace/zips/$1.zip" "$1" \
    || { rm -f "/workspace/zips/$1.zip"; echo "BAD $1"; }
  rm -rf "$g"
}
case "$1" in one) one "$2";; *) xargs -P 2 -n 2 sh /workspace/run.sh one < jobs.txt;; esac
"""


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    repo: str  # owner/name on github.com; "" for a metapackage, which has no files
    commit: str
    kind: str


@dataclass(frozen=True)
class ComposerLock:
    sha256: str
    data: dict[str, Any]
    packages: tuple[Package, ...]

    def find(self, name: str) -> Package | None:
        return next((p for p in self.packages if p.name == name), None)


def _origin(entry: dict[str, Any]) -> tuple[str, str] | str:
    """(owner/name, commit), or why this package can't be fetched and checked."""
    dist, source = entry.get("dist") or {}, entry.get("source") or {}
    if not isinstance(dist, dict) or not isinstance(source, dict):
        return "an entry autosp can't read"
    if m := _DIST.fullmatch(str(dist.get("url", ""))):
        if dist.get("reference") != m[2]:
            return "its download and its commit disagree"
        return m[1], m[2]
    ref = str(source.get("reference", ""))
    if source.get("type") == "git" and (m := _SOURCE.fullmatch(str(source.get("url", "")))):
        return (m[1], ref) if _COMMIT.fullmatch(ref) else "no commit to check it against"
    if dist.get("type") == "path":
        return "a folder on somebody's machine or in the repo (a path repository)"
    return f"not on github.com ({str(dist.get('url') or source.get('url') or 'no address')[:80]})"


def read_lock(repo: Path) -> ComposerLock:
    data = read_json(repo, LOCK, MAX_LOCK)
    if not data:
        raise DepsError(
            f"the repo has no {LOCK}",
            "commit composer.lock (composer update makes it): autosp installs only locked packages",
        )
    found: list[Package] = []
    problems: list[str] = []
    for section in ("packages", "packages-dev"):
        entries = data.get(section) or []
        if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
            raise DepsError(f"{LOCK}: {section} is not a list of packages")
        for entry in entries:
            name, version = str(entry.get("name", "")), str(entry.get("version", ""))
            if not _NAME.fullmatch(name) or not version or len(version) > 100:
                raise DepsError(f"{LOCK}: not a package name and version: {name[:60]!r}")
            kind = str(entry.get("type", "library"))
            if kind == "metapackage":
                found.append(Package(name, version, "", "", kind))
            elif isinstance(got := _origin(entry), str):
                problems.append(f"{name}: {got}")
            else:
                found.append(Package(name, version, *got, kind))
    if problems:
        more = f" and {len(problems) - 8} more" if len(problems) > 8 else ""
        raise DepsError(
            f"{LOCK}: packages autosp can't check: {'; '.join(problems[:8])}{more}",
            "not supported yet: autosp takes a package only from github.com, by the commit in the "
            "lock, because Composer's lock has no hash for its files",
        )
    if len(found) > MAX_PACKAGES or len({p.name for p in found}) != len(found):
        raise DepsError(f"{LOCK}: over {MAX_PACKAGES} packages, or one listed twice")
    raw = (repo / LOCK).read_bytes()
    return ComposerLock(hashlib.sha256(raw).hexdigest(), data, tuple(found))


def check_runner(lock: ComposerLock, runner: str) -> None:
    """The runner is in the lock, from its own repository, at a version autosp can read."""
    for key in dict.fromkeys((runner, "phpunit")):  # Pest runs on PHPUnit
        name, home = RUNNER_PACKAGES[key]
        package = lock.find(name)
        if package is None:
            other = next((r for r, (n, _) in RUNNER_PACKAGES.items() if lock.find(n)), None)
            raise DepsError(
                f"test runner {runner}, but {name} is not in {LOCK}",
                f'set test_runner = "{other}" for this repo'
                if other and other != runner
                else f"add {name} to the repo's require-dev",
            )
        if package.repo.lower() != home:
            raise DepsError(f"{LOCK}: {name} comes from {package.repo}, not from {home}")
    version = lock.find("phpunit/phpunit")
    m = re.match(r"v?(\d+)\.(\d+)", version.version if version else "")
    if m is None or (int(m[1]), int(m[2])) < (9, 6):
        raise DepsError(
            f"PHPUnit {version.version if version else '?'} is too old: autosp reads results from "
            "PHPUnit 9.6 and later"
        )


# ---------- the cache: one git pack per commit, checked by git on every use ----------


class PackCache:
    """~/.cache/autosp/composer (or $AUTOSP_COMPOSER_CACHE). An entry is never trusted: the check
    step names every object by its hash again each time."""

    def __init__(self, root: Path | None = None) -> None:
        default = Path.home() / ".cache" / "autosp" / "composer"
        self.root = root or Path(os.environ.get("AUTOSP_COMPOSER_CACHE") or default)

    def path(self, commit: str) -> Path:
        return self.root / f"{commit}.pack"

    def put(self, commit: str, src: Path) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        tmp = self.root / f".{uuid.uuid4().hex}.tmp"
        shutil.copyfile(src, tmp)
        os.replace(tmp, self.path(commit))


def _jobs(packages: list[Package]) -> str:
    return "".join(f"{p.commit} {p.repo}\n" for p in packages)


def _shell(ws: Path, script: str) -> tuple[str, ...]:
    (ws / "run.sh").write_text(script, "utf-8", newline="\n")
    return ("sh", "/workspace/run.sh", "all")


def fetch(lock: ComposerLock, cache: PackCache, fetcher: Runner = run_fetch) -> None:
    """Fetch the commits the cache doesn't hold. Nothing here is trusted until `archives`."""
    by_commit = {p.commit: p for p in lock.packages if p.commit}
    missing = [p for c, p in sorted(by_commit.items()) if not cache.path(c).is_file()]
    if not missing:
        return
    with job_workspace(prefix="autosp-fetch-") as ws:
        (ws / "jobs.txt").write_text(_jobs(missing), "utf-8", newline="\n")
        command = _shell(ws, FETCH)
        readable_by_sandbox(ws)
        for name in ("git", "out"):
            (ws / name).mkdir()
            (ws / name).chmod(0o777)  # the sandbox user writes here
        result = fetcher(
            SandboxSpec(
                image=composer_image(), command=command, workspace=ws, workspace_writable=True,
                env=_GIT_ENV, memory="2g", timeout_s=FETCH_TIMEOUT_S,
            )
        )  # fmt: skip
        got = {p.commit: ws / "out" / f"{p.commit}.pack" for p in missing}
        failed = [p for p in missing if got[p.commit].is_symlink() or not got[p.commit].is_file()]
        if sum(f.lstat().st_size for f in (ws / "out").iterdir()) > MAX_BYTES:
            raise DepsError("more than 1 GiB of Composer packages")
        for p in missing:
            if p not in failed:
                cache.put(p.commit, got[p.commit])
        if failed or result.timed_out:
            names = ", ".join(f"{p.name} {p.version}" for p in failed[:8])
            why = "timed out" if result.timed_out else (result.stderr or "").strip()[-300:]
            raise DepsError(f"could not fetch {names or 'the packages'} from github.com: {why}")


def archives(lock: ComposerLock, cache: PackCache, dest: Path, runner: Runner) -> None:
    """dest/zips/<commit>.zip for every package: only what git proves is the locked commit."""
    wanted = list({p.commit: p for p in lock.packages if p.commit}.values())
    with job_workspace(prefix="autosp-packs-") as ws:
        (ws / "packs").mkdir()
        for p in wanted:
            shutil.copyfile(cache.path(p.commit), ws / "packs" / f"{p.commit}.pack")
        (ws / "jobs.txt").write_text(_jobs(wanted), "utf-8", newline="\n")
        command = _shell(ws, ARCHIVE)
        readable_by_sandbox(ws)
        for name in ("git", "zips"):
            (ws / name).mkdir()
            (ws / name).chmod(0o777)
        result = runner(
            SandboxSpec(
                image=composer_image(), command=command, workspace=ws, workspace_writable=True,
                env=_GIT_ENV, memory="2g", timeout_s=FETCH_TIMEOUT_S,
            )
        )  # fmt: skip
        (dest / "zips").mkdir()
        bad = []
        for p in wanted:
            zipped = ws / "zips" / f"{p.commit}.zip"
            if zipped.is_symlink() or not zipped.is_file():
                bad.append(p)
            else:
                shutil.copyfile(zipped, dest / "zips" / zipped.name)
    if bad:
        for p in bad:
            cache.path(p.commit).unlink(missing_ok=True)
        names = ", ".join(f"{p.name} {p.version}" for p in bad[:8])
        why = "" if result.exit_code == 0 else f" ({(result.stderr or '').strip()[-200:]})"
        raise DepsError(
            f"{names}: the files are not the commit {LOCK} names{why}",
            "nothing was installed. Run again to fetch afresh; if it repeats, stop and report it",
        )


def render(repo: Path, lock: ComposerLock, zips: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """(composer.json, composer.lock) for the install: the repo's package lists and autoload
    settings, and nothing that runs code, names a repository or moves a folder."""
    root = read_json(repo, "composer.json")
    config = root.get("config")
    moved = config.get("vendor-dir") if isinstance(config, dict) else None
    if moved not in (None, "vendor", "vendor/"):
        raise DepsError(f"composer.json moves the vendor folder to {str(moved)[:60]!r}")
    manifest: dict[str, Any] = {k: root[k] for k in _ROOT if k in root}
    manifest.update(
        name="autosp/root",
        type="project",
        config={"allow-plugins": False, "lock": True},
        repositories=[{"packagist.org": False}],
    )
    by_name = {p.name: p for p in lock.packages}
    out: dict[str, Any] = {k: lock.data[k] for k in _LOCK_KEEP if k in lock.data}
    for section in ("packages", "packages-dev"):
        out[section] = []
        for entry in lock.data.get(section) or []:
            kept = {k: entry[k] for k in _KEEP if k in entry}
            if commit := by_name[entry["name"]].commit:
                path = zips / f"{commit}.zip"
                with path.open("rb") as f:
                    sha1 = hashlib.file_digest(f, "sha1").hexdigest()
                kept["dist"] = {
                    "type": "zip", "url": f"/workspace/zips/{commit}.zip", "reference": commit,
                    "shasum": sha1,
                }  # fmt: skip
            out[section].append(kept)
    return manifest, out


def _refusal(output: str) -> tuple[str, str]:
    """Composer's reason, in words check-repo can show."""
    exts = sorted(set(re.findall(r"requires (?:PHP extension )?ext-(\w+)", output)))
    missing = sorted(set(re.findall(r"requires ext-(\w+) .{0,40}-> it is missing", output)) or exts)
    if missing:
        return (
            f"the packages need PHP extensions autosp's image doesn't have: {', '.join(missing)}",
            "not supported yet: autosp's PHP image has a fixed list of extensions",
        )
    if m := re.search(r"requires php (.{1,60}?) ?->", output):
        return (
            f"a locked package needs another PHP ({m[1].strip()})",
            "set php for this repo to a version the lock was made for",
        )
    return f"composer install failed: {output.strip()[-500:]}", ""


def _readable(root: Path) -> None:
    """readable_by_sandbox for a tree that may hold links: a link's target is never touched."""
    root.chmod(0o755)
    for folder, dirs, files in os.walk(root):
        for name in (*dirs, *files):
            path = Path(folder) / name
            if not path.is_symlink():
                path.chmod(0o755 if name in dirs else 0o644)


def install(
    repo: Path, plan: TestPlan, lock: ComposerLock, cache: PackCache, dest: Path, runner: Runner
) -> Path:
    """dest/app/vendor: installed by Composer with network none and no package code run."""
    archives(lock, cache, dest, runner)
    app = dest / "app"

    def skip(folder: str, names: list[str]) -> list[str]:
        top = Path(folder) == repo
        return [n for n in names if n == ".git" or (top and n in ("vendor", "node_modules"))]

    manifest, locked = render(repo, lock, dest / "zips")
    shutil.copytree(repo, app, symlinks=True, ignore=skip)  # classmap autoloading reads the code
    (app / "composer.json").write_text(json.dumps(manifest), "utf-8")
    (app / LOCK).write_text(json.dumps(locked), "utf-8")
    _readable(dest)
    (app / "vendor").mkdir()
    (app / "vendor").chmod(0o777)
    result = runner(
        SandboxSpec(
            image=plan.image,
            command=(
                "sh", "-c", _UMASK, "autosp-composer", "php", "-d", "memory_limit=-1",
                f"{AUTOSP_DIR}/composer.phar", "install", "--no-scripts", "--no-plugins",
                "--no-interaction", "--no-progress", "--no-ansi", "--working-dir=/workspace/app",
            ),
            workspace=dest, workspace_writable=True, env=_ENV, memory="1g", tmpfs_size="256m",
            timeout_s=FETCH_TIMEOUT_S,
        )
    )  # fmt: skip
    vendor = app / "vendor"
    if result.timed_out or result.exit_code != 0:
        raise DepsError(*_refusal((result.stdout or "") + (result.stderr or "")))
    if vendor.is_symlink() or not (vendor / "autoload.php").is_file():
        raise DepsError("composer install left no vendor folder")
    return vendor


def pest_plugins(lock: ComposerLock) -> list[str]:
    """What Pest's own Composer plugin would have written: the classes its packages register."""
    found: list[str] = []
    for entry in [*(lock.data.get("packages") or []), *(lock.data.get("packages-dev") or [])]:
        extra = entry.get("extra")
        pest = extra.get("pest") if isinstance(extra, dict) else None
        plugins = pest.get("plugins") if isinstance(pest, dict) else None
        found += (
            [str(c) for c in plugins if isinstance(c, str)] if isinstance(plugins, list) else []
        )
    return found


@contextmanager
def prepared(
    repo: Path,
    plan: TestPlan,
    *,
    runner: Runner = sandbox_run,
    fetcher: Runner = run_fetch,
    cache: PackCache | None = None,
) -> Iterator[tuple[TestPlan, dict[str, Any] | None]]:
    """The plan with its vendor folder for the length of the block."""
    lock = read_lock(repo)
    check_runner(lock, plan.runner)
    cache = cache or PackCache()
    fetch(lock, cache, fetcher)
    with job_workspace(prefix=DEPS_PREFIX) as dest:
        vendor = install(repo, plan, lock, cache, dest, runner)
        shutil.rmtree(dest / "zips", ignore_errors=True)
        if plan.runner == "pest":
            with (vendor / "pest-plugins.json").open("x", encoding="utf-8") as f:
                json.dump(pest_plugins(lock), f)
        record: dict[str, Any] = {
            "sources": [{"path": LOCK, "sha256": lock.sha256}],
            "php": plan.php,
            "composer": [
                {"name": p.name, "version": p.version, "commit": p.commit} for p in lock.packages
            ],
            "plugins_not_run": [p.name for p in lock.packages if p.kind == "composer-plugin"],
        }
        ready = replace(plan, deps_dir=str(vendor))
        if plan.built_files:  # Task 119 (D-131)
            (dest / "built").mkdir()
            paths = built.stage(Path(plan.built_files), plan.built_sha256, repo, dest / "built")
            ready = replace(ready, built_dir=str(dest / "built"), built_paths=tuple(paths))
            record["built_files"] = {"sha256": plan.built_sha256, "files": len(paths)}
        yield ready, record
