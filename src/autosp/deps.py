"""Customer dependencies through a hash-checked wheel cache (Task 054, D-048).

Three steps, three containers: fetch (wheels only, from PyPI only, never sees the repo; the one
sandbox run with a network), unpack (network `none`, installs wheels into a directory; installing a
wheel runs no package code) and the tests, which mount that directory read-only at /deps.

The requirements pip reads are rendered here from parsed fields, never copied from the repo, and
pip's own flags are constants in this module.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tomllib
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace, readable_by_sandbox
from autosp.sandbox import run as sandbox_run
from autosp.sandbox.docker_runner import DEPS_PREFIX, run_fetch
from autosp.testplan import TestPlan, TestSetupError, tool_image

Runner = Callable[[SandboxSpec], SandboxResult]

PYPI = "https://pypi.org/simple"
# D-048 / founder 2026-12-10: fixed in code. --isolated ignores PIP_* variables and config files.
FETCH_FLAGS = (
    "--isolated", "--no-deps", "--only-binary=:all:", "--require-hashes", "--index-url", PYPI,
    "--no-cache-dir", "--disable-pip-version-check", "--progress-bar", "off",
)  # fmt: skip
CACHED_FLAGS = (  # pip prefers the index over --find-links, so the cache is tried on its own first
    "--isolated", "--no-deps", "--only-binary=:all:", "--require-hashes", "--no-index",
    "--find-links", "/workspace/have", "--no-cache-dir", "--disable-pip-version-check",
    "--progress-bar", "off",
)  # fmt: skip
UNPACK_FLAGS = (
    "--isolated", "--no-index", "--no-deps", "--require-hashes", "--no-compile",
    "--disable-pip-version-check",
)  # fmt: skip
UMASK = ("sh", "-c", 'umask 000 && exec "$@"', "sh")  # host must be able to read and delete output
UNPACK_COMMAND = (
    *UMASK, "python", "-m", "pip", "install", *UNPACK_FLAGS, "--find-links", "/workspace/wheels",
    "--target", "/workspace/site", "-r", "/workspace/req.txt",
)  # fmt: skip
# Task 057: groups and extras only as the operator names them (uv_export_command), never the repo.
UV_EXPORT = (
    "uv", "export", "--frozen", "--no-config", "--offline", "--no-emit-project",
    "--no-emit-workspace", "--no-default-groups", "--format", "requirements-txt", "--no-header",
    "--no-annotate",
)  # fmt: skip
# Task 061 (D-052): poetry always runs through autosp's entry point, which switches source builds
# off (docker/poetry/autosp_poetry.py). The export needs no network and runs with none.
POETRY = ("python", "/opt/autosp/autosp_poetry.py")
POETRY_ENV = (
    ("HOME", "/tmp"), ("POETRY_CACHE_DIR", "/tmp/poetry"), ("POETRY_VIRTUALENVS_CREATE", "false"),
    ("POETRY_KEYRING_ENABLED", "false"), ("POETRY_NO_INTERACTION", "1"),
)  # fmt: skip
POETRY_EXPORT = (*POETRY, "export", "--format", "requirements.txt", "--no-interaction", "--no-ansi")
AUTO_LOCKS = ("uv.lock", "requirements.txt", "poetry.lock")  # `dependencies = auto`, in order
MAX_REQUIREMENTS = 400
MAX_WHEELS = 400
MAX_BYTES = 1 << 30
FETCH_TIMEOUT_S = 600.0
FIX_HINT = "regenerate with `pip-compile --generate-hashes` or `uv pip compile --generate-hashes`"

_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
_REQ = re.compile(
    rf"(?P<name>{_NAME})(?P<extras>\[{_NAME}(?:\s*,\s*{_NAME})*\])?\s*==\s*"
    r"(?P<version>[0-9][0-9A-Za-z.+!_]*)\s*(?:;\s*(?P<marker>.+?))?"
)
_HASH = re.compile(r"--hash=sha256:([0-9a-f]{64})")
_MARKER_VARS = (
    "python_version|python_full_version|os_name|sys_platform|platform_release|platform_system|"
    "platform_version|platform_machine|platform_python_implementation|implementation_name|"
    "implementation_version|extra"
)
# No whitespace, '#' or quotes inside strings: pip splits requirement lines on whitespace before
# options, so a string like ' --index-url x' must never get through.
_MARKER_TOKEN = re.compile(
    rf"\s*(?:(?:{_MARKER_VARS})\b|'[A-Za-z0-9._*+!~<>=-]*'|\"[A-Za-z0-9._*+!~<>=-]*\"|"
    r"===|==|!=|<=|>=|~=|<|>|\(|\)|(?:and|or|not|in)\b)"
)
_TAG = re.compile(r"[A-Za-z0-9_.]+")
_COMMENT = re.compile(r"(^|\s+)#.*$")


class DepsError(TestSetupError):
    """Dependencies autosp refuses to fetch or install; the message says why and how to fix it."""


@dataclass(frozen=True)
class Requirement:
    name: str
    extras: str
    version: str
    marker: str
    hashes: tuple[str, ...]

    def render(self) -> str:
        marker = f" ; {self.marker}" if self.marker else ""
        hashes = " ".join(f"--hash=sha256:{h}" for h in self.hashes)
        return f"{self.name}{self.extras}=={self.version}{marker} {hashes}"


@dataclass(frozen=True)
class Target:
    """Wheel tags of the test image the run will use (never the host's)."""

    version: str
    implementation: str
    abis: tuple[str, ...]
    platforms: tuple[str, ...]

    def flags(self) -> tuple[str, ...]:
        out = ["--python-version", self.version, "--implementation", self.implementation]
        for abi in self.abis:
            out += ["--abi", abi]
        for platform in self.platforms:
            out += ["--platform", platform]
        return tuple(out)


def _valid_marker(text: str) -> bool:
    pos = 0
    while pos < len(text):
        m = _MARKER_TOKEN.match(text, pos)
        if m is None or m.end() == pos:
            return text[pos:].strip() == ""
        pos = m.end()
    return True


def parse_requirements(text: str, source: str) -> list[Requirement]:
    """Strict hashed-requirements parser. Refuses options, URLs, paths, ranges and unhashed pins."""
    lines: list[tuple[int, str]] = []
    pending, start = "", 0
    for i, raw in enumerate(text.splitlines(), 1):
        if not pending:
            start = i
        stripped = raw.rstrip()
        if stripped.endswith("\\"):
            pending += stripped[:-1] + " "
            continue
        lines.append((start, pending + stripped))
        pending = ""
    if pending:
        lines.append((start, pending))

    reqs: list[Requirement] = []
    problems: list[str] = []
    unhashed: list[str] = []
    for no, line in lines:
        line = _COMMENT.sub("", line).strip()
        if not line:
            continue
        spec, sep, rest = line.partition(" --hash=")
        spec = spec.strip()
        hashes = _HASH.findall(sep.strip() + rest) if sep else []
        leftover = _HASH.sub("", sep.strip() + rest).strip() if sep else ""
        m = _REQ.fullmatch(spec)
        where = f"line {no}: {line[:80]}"
        if spec.startswith("-"):
            problems.append(f"{where} (pip options are not accepted; autosp uses PyPI only)")
        elif "://" in spec or " @ " in spec or spec.startswith(("git+", ".", "/")):
            problems.append(f"{where} (URLs, VCS and local paths are not accepted)")
        elif m is None:
            problems.append(f"{where} (not an exact `name==version` pin)")
        elif leftover:
            problems.append(f"{where} (only sha256 --hash options may follow a pin)")
        elif m["marker"] and not _valid_marker(m["marker"]):
            problems.append(f"{where} (environment marker not accepted)")
        elif not hashes:
            unhashed.append(f"line {no}: {spec}")
        else:
            reqs.append(
                Requirement(
                    m["name"], m["extras"] or "", m["version"], m["marker"] or "", tuple(hashes)
                )
            )
    if unhashed:
        problems.append(
            f"{len(unhashed)} pin(s) without --hash ({'; '.join(unhashed[:20])}); {FIX_HINT}"
        )
    if len(reqs) > MAX_REQUIREMENTS:
        problems.append(f"more than {MAX_REQUIREMENTS} requirements")
    if problems:
        raise DepsError(f"{source}: " + " | ".join(problems), FIX_HINT if unhashed else "")
    return reqs


# ---------- reading the repo's lock ----------


def _inside(repo: Path, rel: str) -> Path:
    path = (repo / rel).resolve()
    if repo.resolve() not in path.parents or not path.is_file():
        raise DepsError(f"dependencies: {rel!r} is not a file inside the repository")
    return path


def _uv_lock_registries(lock: str) -> None:
    """Refuse a uv.lock that takes packages from anywhere but PyPI (private indexes, URLs, git)."""
    try:
        data = tomllib.loads(lock)
    except tomllib.TOMLDecodeError as exc:
        raise DepsError(f"uv.lock can't be read: {exc}") from exc
    bad = []
    for pkg in data.get("package", []):
        source = pkg.get("source", {})
        if source.get("virtual") or source.get("editable"):
            continue  # the project itself or a workspace member: not installed (--no-emit-*)
        if source.get("registry") != PYPI:
            bad.append(f"{pkg.get('name')} ({json.dumps(source)[:80]})")
    if bad:
        raise DepsError(f"uv.lock: packages not from PyPI are not supported: {', '.join(bad[:10])}")


def uv_export_command(plan: TestPlan) -> tuple[str, ...]:
    picks = [("--extra", e) for e in plan.extras] + [("--group", g) for g in plan.groups]
    return UV_EXPORT + tuple(part for pick in picks for part in pick)


def uv_export(repo: Path, runner: Runner, plan: TestPlan) -> str:
    """uv.lock to hashed requirements, in the uv image with no network; sees only the two files."""
    lock = _inside(repo, "uv.lock").read_text("utf-8")
    _uv_lock_registries(lock)
    env = (("UV_CACHE_DIR", "/tmp/uv"), ("HOME", "/tmp"))
    return _export(repo, runner, "uv.lock", lock, tool_image("uv"), uv_export_command(plan), env)


def poetry_export(repo: Path, runner: Runner, plan: TestPlan) -> str:
    """poetry.lock to hashed requirements (Task 061), in the poetry image with no network; sees
    only the two files. Groups and extras only as the operator names them (Task 057)."""
    lock = _inside(repo, "poetry.lock").read_text("utf-8")
    try:
        other = [p.get("name") for p in tomllib.loads(lock).get("package", []) if "source" in p]
    except tomllib.TOMLDecodeError as exc:
        raise DepsError(f"poetry.lock can't be read: {exc}") from exc
    if other:
        raise DepsError(f"poetry.lock: packages not from PyPI are not supported: {other[:10]}")
    picks = [("--extras", e) for e in plan.extras] + [("--with", g) for g in plan.groups]
    command = POETRY_EXPORT + tuple(part for pick in picks for part in pick)
    return _export(repo, runner, "poetry.lock", lock, tool_image("poetry"), command, POETRY_ENV)


def _export(
    repo: Path,
    runner: Runner,
    name: str,
    lock: str,
    image: str,
    command: tuple[str, ...],
    env: tuple[tuple[str, str], ...],
) -> str:
    with job_workspace(prefix="autosp-export-") as ws:
        shutil.copyfile(_inside(repo, "pyproject.toml"), ws / "pyproject.toml")
        (ws / name).write_text(lock, "utf-8")
        readable_by_sandbox(ws)
        result = runner(
            SandboxSpec(image=image, command=command, workspace=ws, env=env, timeout_s=120.0)
        )
    if result.exit_code != 0:
        raise DepsError(f"{name}: `{' '.join(command[:3])}` failed: {result.stderr[-300:]}")
    return result.stdout


def read_requirements(repo: Path, plan: TestPlan, runner: Runner) -> tuple[
    list[Requirement], list[dict[str, str]]
]:  # fmt: skip
    """(requirements, sources with sha256) for the repo's `dependencies` setting."""
    files = list(plan.dependencies)
    if files == ["auto"]:
        found = [f for f in AUTO_LOCKS if (repo / f).is_file()]
        if not found:
            raise DepsError(f"dependencies = auto: the repo has none of {', '.join(AUTO_LOCKS)}")
        files = found[:1]
    exports = {"uv.lock": uv_export, "poetry.lock": poetry_export}
    if (plan.extras or plan.groups) and not any(Path(f).name in exports for f in files):
        raise DepsError("dependency_extras and dependency_groups apply to uv.lock and poetry.lock")
    reqs: list[Requirement] = []
    sources = []
    for rel in files:
        raw = _inside(repo, rel).read_bytes()
        sources.append({"path": rel, "sha256": hashlib.sha256(raw).hexdigest()})
        if export := exports.get(Path(rel).name):
            label = f"{rel} (via {Path(rel).stem} export)"
            reqs += parse_requirements(export(repo, runner, plan), label)
        else:
            reqs += parse_requirements(raw.decode("utf-8", "replace"), rel)
    return reqs, sources


# ---------- the image's wheel tags ----------

_PROBE = (
    "import json, sys\n"
    "from pip._vendor.packaging import tags\n"
    "ts = list(tags.sys_tags())\n"
    "print(json.dumps({'version': '%d.%d' % sys.version_info[:2],"
    " 'implementation': tags.interpreter_name(),"
    " 'abis': list(dict.fromkeys(t.abi for t in ts)),"
    " 'platforms': [p for p in dict.fromkeys(t.platform for t in ts) if p != 'any']}))"
)


def target_from_probe(output: str) -> Target:
    data = json.loads(output.strip().splitlines()[-1])
    values = [data["version"], data["implementation"], *data["abis"], *data["platforms"]]
    if not data["abis"] or not data["platforms"] or not all(_TAG.fullmatch(v) for v in values):
        raise DepsError(f"test image reported unexpected wheel tags: {output[:200]}")
    return Target(
        data["version"], data["implementation"], tuple(data["abis"]), tuple(data["platforms"])
    )


def probe_target(plan: TestPlan, runner: Runner) -> Target:
    with job_workspace(prefix="autosp-probe-") as ws:
        readable_by_sandbox(ws)
        result = runner(
            SandboxSpec(image=plan.image, command=("python", "-c", _PROBE), workspace=ws)
        )
    if result.exit_code != 0:
        raise DepsError(f"could not read wheel tags from {plan.image}: {result.stderr[-200:]}")
    return target_from_probe(result.stdout)


# ---------- the shared wheel cache ----------


def _sha256(path: Path, algorithm: str = "sha256") -> str:
    h = hashlib.new(algorithm)
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class WheelCache:
    """One cache for all tenants, keyed by sha256 (D-048). Written atomically, re-hashed on read.
    Task 100 (D-102): npm tarballs use the same cache code, keyed by sha512 in their own folder."""

    def __init__(
        self,
        root: Path | None = None,
        *,
        algorithm: str = "sha256",
        suffix: str = ".whl",
        env: str = "AUTOSP_WHEEL_CACHE",
        name: str = "wheels",
    ) -> None:
        self.algorithm, self.suffix = algorithm, suffix
        default = Path.home() / ".cache" / "autosp" / name
        self.root = root or Path(os.environ.get(env) or default)
        if os.name == "nt":  # <root>/<64-char sha>/<long wheel name> can pass Windows' 260 limit
            self.root = Path("\\\\?\\" + str(self.root.resolve()))

    def put(self, src: Path, sha: str) -> None:
        if _sha256(src, self.algorithm) != sha:
            raise DepsError(f"{src.name}: hash does not match the lock")
        entry = self.root / sha
        entry.mkdir(parents=True, exist_ok=True)
        final = entry / src.name
        tmp = entry / f".{uuid.uuid4().hex}.tmp"  # short: Windows paths stop at 260 characters
        with src.open("rb") as r, tmp.open("wb") as w:
            shutil.copyfileobj(r, w)
            w.flush()
            os.fsync(w.fileno())
        try:
            os.replace(tmp, final)
        except PermissionError:
            # Windows: another run is reading or writing the same wheel. Content is keyed by its
            # hash, so an existing copy with the right hash is this one; anything else is an error.
            tmp.unlink(missing_ok=True)
            if not (final.is_file() and _sha256(final, self.algorithm) == sha):
                raise

    def copy_out(self, sha: str, dest_dir: Path) -> Path | None:
        """Copy a cached wheel into dest_dir and re-hash the copy; a bad entry is deleted."""
        entry = self.root / sha
        wheels = sorted(p for p in entry.glob(f"*{self.suffix}") if not p.name.startswith("."))
        if not wheels:
            return None
        dest = dest_dir / wheels[0].name
        shutil.copyfile(wheels[0], dest)
        if _sha256(dest, self.algorithm) != sha:
            dest.unlink()
            shutil.rmtree(entry, ignore_errors=True)
            return None
        return dest


# ---------- fetch and unpack ----------


def fetch_command(target: Target, cached: bool = False) -> tuple[str, ...]:
    """pip download for the image's tags. cached: from /workspace/have only, no index at all."""
    flags = CACHED_FLAGS if cached else FETCH_FLAGS
    return (
        *UMASK, "python", "-m", "pip", "download", *flags, *target.flags(),
        "-r", "/workspace/req.txt", "-d", "/workspace/out",
    )  # fmt: skip


def _no_wheel(output: str) -> str | None:
    m = re.search(r"(?:No matching distribution found for|satisfies the requirement) (\S+)", output)
    return m.group(1) if m else None


def fetch(
    reqs: list[Requirement],
    plan: TestPlan,
    target: Target,
    cache: WheelCache,
    fetcher: Runner = run_fetch,
    runner: Runner = sandbox_run,
) -> list[tuple[str, str]]:
    """The wheels pip chose for the image, from the cache when it holds them all (network none),
    else from PyPI. Returns (file name, sha256) for each; every file is re-hashed here."""
    allowed = {h for r in reqs for h in r.hashes}
    with job_workspace(prefix="autosp-fetch-") as ws:
        (ws / "req.txt").write_text("\n".join(r.render() for r in reqs) + "\n", "utf-8")
        (ws / "have").mkdir()
        (ws / "out").mkdir()
        hits = [sha for sha in sorted(allowed) if cache.copy_out(sha, ws / "have")]
        readable_by_sandbox(ws)
        (ws / "out").chmod(0o777)  # the sandbox user writes here (Linux enforces ownership)

        def download(run: Runner, cached: bool) -> SandboxResult:
            return run(
                SandboxSpec(
                    image=plan.image,
                    command=fetch_command(target, cached),
                    workspace=ws,
                    workspace_writable=True,
                    env=(("HOME", "/tmp"), ("PYTHONDONTWRITEBYTECODE", "1")),
                    memory="2g",
                    tmpfs_size="1200m",
                    timeout_s=FETCH_TIMEOUT_S,
                )
            )

        # shortcut: a lock the cache holds only part of is downloaded whole; fetch per package if
        # partial hits become common.
        result = download(runner, True) if hits else None
        if result is None or result.exit_code != 0:
            for f in (ws / "out").iterdir():
                f.unlink()
            result = download(fetcher, False)
        output = (result.stdout or "") + (result.stderr or "")
        if result.timed_out or result.exit_code != 0:
            missing = _no_wheel(output)
            if missing:
                name = missing.split("==")[0]
                raise DepsError(
                    f"no wheel for {missing} for Python {target.version} on "
                    f"{target.platforms[0]}; autosp does not build packages",
                    f"pin {name} to a version that publishes a wheel for Python {target.version} "
                    f"on Linux x86_64 (https://pypi.org/project/{name}/#files) and regenerate "
                    "the lock with hashes; autosp does not build sdists (D-048)",
                )
            raise DepsError(f"dependency download failed: {output[-400:]}")
        files = sorted((ws / "out").iterdir())
        if len(files) > MAX_WHEELS or sum(f.stat().st_size for f in files) > MAX_BYTES:
            raise DepsError(f"more than {MAX_WHEELS} wheels or 1 GiB of dependencies")
        chosen = []
        for f in files:
            sha = _sha256(f)
            if sha not in allowed or not f.name.endswith(".whl"):
                raise DepsError(f"{f.name}: downloaded file does not match any hash in the lock")
            cache.put(f, sha)
            chosen.append((f.name, sha))
    return chosen


def unpack(
    reqs: list[Requirement],
    plan: TestPlan,
    chosen: list[tuple[str, str]],
    cache: WheelCache,
    dest: Path,
    runner: Runner,
) -> None:
    """Install the chosen wheels into dest/site, network `none`. Wheels are re-hashed from cache."""
    (dest / "req.txt").write_text("\n".join(r.render() for r in reqs) + "\n", "utf-8")
    (dest / "wheels").mkdir()
    (dest / "site").mkdir()
    for name, sha in chosen:
        if cache.copy_out(sha, dest / "wheels") is None:
            raise DepsError(f"{name}: cached wheel failed its hash check; run again to re-fetch")
    readable_by_sandbox(dest)
    (dest / "site").chmod(0o777)
    result = runner(
        SandboxSpec(
            image=plan.image,
            command=UNPACK_COMMAND,
            workspace=dest,
            workspace_writable=True,
            env=(("HOME", "/tmp"), ("PYTHONDONTWRITEBYTECODE", "1")),
            memory="1g",
            tmpfs_size="1200m",
            timeout_s=FETCH_TIMEOUT_S,
        )
    )
    shutil.rmtree(dest / "wheels", ignore_errors=True)
    if result.exit_code != 0:
        raise DepsError(f"installing the wheels failed: {(result.stderr or '')[-400:]}")


@contextmanager
def prepared(
    repo: Path,
    plan: TestPlan,
    *,
    runner: Runner = sandbox_run,
    fetcher: Runner = run_fetch,
    cache: WheelCache | None = None,
) -> Iterator[tuple[TestPlan, dict[str, Any] | None]]:
    """The plan with its dependency directory for the length of the block (none when off)."""
    if not plan.dependencies:
        yield plan, None
        return
    if plan.on_node:  # Task 100 (D-102): npm locks, the same three steps
        from autosp.node import npm

        with npm.prepared(repo, plan, runner=runner, fetcher=fetcher, cache=cache) as ready:
            yield ready
        return
    if plan.on_java:  # Task 303 (D-302): autosp-java.lock, jars copied as they are
        from autosp.java import maven

        with maven.prepared(repo, plan, runner=runner, fetcher=fetcher, cache=cache) as ready:
            yield ready
        return
    if plan.on_php:  # Task 118 (D-129): composer.lock, by commit; its cache is its own kind
        from autosp.php import composer

        with composer.prepared(repo, plan, runner=runner, fetcher=fetcher) as ready:
            yield ready
        return
    cache = cache or WheelCache()
    reqs, sources = read_requirements(repo, plan, runner)
    target = probe_target(plan, runner)
    chosen = fetch(reqs, plan, target, cache, fetcher, runner)
    with job_workspace(prefix=DEPS_PREFIX) as dest:
        unpack(reqs, plan, chosen, cache, dest, runner)
        record = {
            "sources": sources,
            "extras": list(plan.extras),
            "groups": list(plan.groups),
            "python": target.version,
            "platform": target.platforms[0],
            "wheels": [{"file": n, "sha256": s} for n, s in chosen],
        }
        yield replace(plan, deps_dir=str(dest / "site")), record
