"""Lock upgrades with the project's own tool (Task 061, D-052). No model is ever called.

The tool resolves in run_relock, the only sandbox run besides the wheel fetch that has internet.
That run holds only the lock inputs autosp copies in (never the source) and the tool runs with
source builds off, so no package code runs. Its new lock is untrusted: autosp parses the old and
the new lock and refuses the upgrade unless every package comes from PyPI, every file is hashed
and only the package and what its new version needs changed. A target outside the project's own
range goes to a human (NEEDS_HUMAN_REVIEW); autosp never widens a range.
"""

from __future__ import annotations

import hashlib
import json
import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from autosp.deps import POETRY, POETRY_ENV, PYPI, _inside
from autosp.remediate_deps import NeedsHumanChoice, UpgradeRefused, norm_name, version_key
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace, readable_by_sandbox
from autosp.sandbox import run as sandbox_run
from autosp.sandbox.docker_runner import run_relock
from autosp.testplan import DEFAULT_PYTHON, ROOT, image_present, tool_image

Runner = Callable[[SandboxSpec], SandboxResult]
Packages = dict[str, list[dict[str, Any]]]

FILE_HOST = "https://files.pythonhosted.org/"  # where PyPI serves every file it lists
RELOCK_TIMEOUT_S = 300.0
# D-052: fixed in code. --no-build: uv refuses any package it would have to build from source.
UV_LOCK = ("uv", "lock", "--no-config", "--no-build", "--default-index", PYPI)
UV_ENV = (("UV_CACHE_DIR", "/tmp/uv"), ("HOME", "/tmp"), ("UV_PYTHON_DOWNLOADS", "never"))
# poetry has no no-build option: POETRY is autosp's entry point that switches builds off
# (docker/poetry/autosp_poetry.py), and every package must publish a wheel (_poetry_lock).
POETRY_UPDATE = (*POETRY, "update", "--lock", "--no-interaction", "--no-ansi", "--no-plugins")
# The tools' own range semantics, run in the tool's image with no network. Ranges are passed as
# "pep440:", "poetry:" or "pep508:" plus the text (all prefixes 7 characters).
_IN_RANGE = (
    "import json, sys\n"
    "def allows(kind, text, v):\n"
    "    if kind == 'pep440:':\n"
    "        from pip._vendor.packaging.specifiers import SpecifierSet\n"
    "        return SpecifierSet(text).contains(v)\n"
    "    from poetry.core.constraints.version import Version, parse_constraint\n"
    "    from poetry.core.packages.dependency import Dependency\n"
    "    c = Dependency.create_from_pep_508(text).constraint if kind == 'pep508:' else "
    "parse_constraint(text)\n"
    "    return c.allows(Version.parse(v))\n"
    "print(json.dumps([allows(s[:7], s[7:], sys.argv[1]) for s in sys.argv[2:]]))"
)
_SHA256 = re.compile(r"sha256:[0-9a-f]{64}")
_REQ_NAME = re.compile(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


@dataclass(frozen=True)
class Relock:
    text: str  # the new lock, checked
    record: dict[str, Any]  # tool, image, command, both locks' sha256 and every change (D-052)
    version: str  # what the new lock pins for the package (poetry: at least the target)


def is_lock(manifest: str) -> bool:
    return PurePosixPath(manifest).name in ("uv.lock", "poetry.lock")


def locked_version(text: str, package: str) -> str | None:
    """The one version a uv.lock or poetry.lock pins for package, else None."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return None
    name = norm_name(package)
    found = {
        str(p.get("version"))
        for p in data.get("package", [])
        if norm_name(str(p.get("name"))) == name
    }
    return found.pop() if len(found) == 1 else None


def relock(repo: Path, manifest: str, package: str, current: str, target: str, **kw: Any) -> Relock:
    poetry = PurePosixPath(manifest).name == "poetry.lock"
    return (relock_poetry if poetry else relock_uv)(repo, manifest, package, current, target, **kw)


def require_tool_image(python: str, manifest: str = "uv.lock") -> None:
    """Refuse, in words, before any run: the lock tool's image for `python` is not built."""
    tool = "poetry" if PurePosixPath(manifest).name == "poetry.lock" else "uv"
    image = tool_image(tool, python)
    if not image_present(image):
        raise UpgradeRefused(
            f"the {tool} image for Python {python} ({image}) is not built; run: "
            f"bash scripts/setup-test-images.sh {python}"
        )


# ---------- uv ----------


def relock_uv(
    repo: Path,
    manifest: str,
    package: str,
    current: str,
    target: str,
    *,
    python: str = DEFAULT_PYTHON,
    runner: Runner = sandbox_run,
    relocker: Runner = run_relock,
) -> Relock:
    """`python`: the version the repo's tests run on. `uv lock` needs an interpreter inside the
    project's requires-python and never downloads one, so it runs in that version's uv image."""
    old_text = _inside(repo, manifest).read_bytes().decode("utf-8")  # sha256 of the file as is
    old_top, old = _uv_lock(old_text, manifest)
    name = norm_name(package)
    _locked_at(old, name, current, manifest)
    ranges: list[str] = []  # the project's own ranges for name, as uv recorded pyproject.toml
    for root in (e for entries in old.values() for e in entries if not _uv_from_pypi([e])):
        meta = root.get("metadata", {})
        for reqs in [meta.get("requires-dist", []), *meta.get("requires-dev", {}).values()]:
            ranges += [
                f"pep440:{r['specifier']}"
                for r in reqs
                if norm_name(r["name"]) == name and "specifier" in r
            ]
    image = tool_image("uv", python)
    check_range(ranges, name, target, image, runner)
    command = (*UV_LOCK, "--upgrade-package", f"{name}=={target}")
    files = {"pyproject.toml": _pyproject(repo, manifest), "uv.lock": old_text.encode()}
    new_text = resolve(image, command, files, "uv.lock", UV_ENV, relocker)
    new_top, new = _uv_lock(new_text, f"the new {manifest}")
    if new_top != old_top:
        raise UpgradeRefused(f"the new {manifest} changes lock settings; refused (D-052)")
    changes = compare(old, new, name, target, _uv_needs(new, name), _uv_from_pypi)
    return Relock(
        new_text, record("uv", image, manifest, old_text, new_text, command, changes), target
    )


def _uv_lock(text: str, label: str) -> tuple[dict[str, Any], Packages]:
    """(settings, packages by name). Refuses a package not from PyPI or with an unhashed file."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise UpgradeRefused(f"{label} can't be read: {exc}") from exc
    packages: Packages = {}
    bad = []
    for pkg in data.get("package", []):
        packages.setdefault(norm_name(pkg["name"]), []).append(pkg)
        source = pkg.get("source", {})
        if source.get("virtual") or source.get("editable"):
            continue  # the project itself: never installed, and it must not change (compare)
        files = [pkg["sdist"]] if "sdist" in pkg else []
        files += pkg.get("wheels", [])
        if source != {"registry": PYPI}:
            bad.append(f"{pkg['name']} (not from PyPI: {json.dumps(source)[:80]})")
        elif not files or not all(_pypi_file(f.get("url"), f.get("hash")) for f in files):
            bad.append(f"{pkg['name']} (a file without a sha256 hash, or not on PyPI)")
    if bad:
        raise UpgradeRefused(f"{label}: {', '.join(bad[:10])}; refused (D-052)")
    return {k: v for k, v in data.items() if k not in ("package", "version", "revision")}, packages


def _uv_from_pypi(entries: list[dict[str, Any]]) -> bool:
    return all(e.get("source") == {"registry": PYPI} for e in entries)


def _uv_needs(packages: Packages, start: str) -> set[str]:
    """start and everything it needs in this lock, extras included."""
    seen: set[str] = set()
    todo = [start]
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        for pkg in packages.get(name, []):
            for dep in pkg.get("dependencies", []):
                dep_name = norm_name(dep["name"])
                todo.append(dep_name)
                for target in packages.get(dep_name, []):
                    for extra in dep.get("extra", []):
                        optional = target.get("optional-dependencies", {}).get(extra, [])
                        todo += [norm_name(d["name"]) for d in optional]
    return seen


# ---------- poetry ----------


def relock_poetry(
    repo: Path,
    manifest: str,
    package: str,
    current: str,
    target: str,
    *,
    python: str = DEFAULT_PYTHON,
    runner: Runner = sandbox_run,
    relocker: Runner = run_relock,
) -> Relock:
    """poetry takes the newest version the project's ranges allow; accepted when it is at least
    target (the caller checks it against every advisory). `python`: as for relock_uv; poetry
    resolves with the image's own interpreter (no virtualenv), so it too needs the tests' one."""
    old_text = _inside(repo, manifest).read_bytes().decode("utf-8")
    old_meta, old = _poetry_lock(old_text, manifest)
    name = norm_name(package)
    _locked_at(old, name, current, manifest)
    pyproject = _pyproject(repo, manifest)
    image = tool_image("poetry", python)
    check_range(_poetry_ranges(pyproject, name), name, target, image, runner)
    command = (*POETRY_UPDATE, name)
    files = {"pyproject.toml": pyproject, "poetry.lock": old_text.encode()}
    new_text = resolve(image, command, files, "poetry.lock", POETRY_ENV, relocker)
    new_meta, new = _poetry_lock(new_text, f"the new {manifest}")
    if new_meta != old_meta:
        raise UpgradeRefused(f"the new {manifest} changes lock settings; refused (D-052)")
    got = _versions(new.get(name)) or "nothing"
    if "," in got or got == "nothing" or version_key(got) < version_key(target):
        raise NeedsHumanChoice(
            f"poetry locked {name} at {got}, not at least {target}: the project's ranges or "
            "another package hold it back, so a human chooses (D-052)"
        )
    changes = compare(old, new, name, got, _poetry_needs(new, name), lambda e: True)
    return Relock(
        new_text, record("poetry", image, manifest, old_text, new_text, command, changes), got
    )


def _poetry_lock(text: str, label: str) -> tuple[dict[str, Any], Packages]:
    """(settings, packages by name). Refuses a package not from PyPI (poetry writes a `source`
    only for other sources), an unhashed file, or a package without a wheel."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise UpgradeRefused(f"{label} can't be read: {exc}") from exc
    packages: Packages = {}
    bad = []
    for pkg in data.get("package", []):
        packages.setdefault(norm_name(pkg["name"]), []).append(pkg)
        files = pkg.get("files", [])
        if "source" in pkg:
            bad.append(f"{pkg['name']} (not from PyPI: {json.dumps(pkg['source'])[:80]})")
        elif not files or not all(_SHA256.fullmatch(str(f.get("hash"))) for f in files):
            bad.append(f"{pkg['name']} (a file without a sha256 hash)")
        elif not any(str(f.get("file")).endswith(".whl") for f in files):
            bad.append(f"{pkg['name']} (no wheel: autosp's poetry path needs wheels, D-052)")
    if bad:
        raise UpgradeRefused(f"{label}: {', '.join(bad[:10])}; refused (D-052)")
    return {k: v for k, v in data.items() if k != "package"}, packages


def _poetry_needs(packages: Packages, start: str) -> set[str]:
    """start and everything it lists as a dependency in this lock, followed transitively."""
    # shortcut: optional dependencies count as needed (poetry.lock doesn't say which extras are
    # requested); follow the referrers' extras if that lets an unrelated change through.
    seen: set[str] = set()
    todo = [start]
    while todo:
        name = todo.pop()
        if name not in seen:
            seen.add(name)
            for pkg in packages.get(name, []):
                todo += [norm_name(d) for d in pkg.get("dependencies", {})]
    return seen


def _poetry_ranges(pyproject: bytes, name: str) -> list[str]:
    """The project's own ranges for name. Refuses other sources, git/path/url dependencies and
    plugins before any network run: the resolver run may reach PyPI only."""
    try:
        data = tomllib.loads(pyproject.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise UpgradeRefused(f"pyproject.toml can't be read: {exc}") from exc
    poetry = data.get("tool", {}).get("poetry", {})
    if poetry.get("source") or poetry.get("requires-plugins"):
        raise UpgradeRefused("pyproject.toml names package sources or plugins; refused (D-052)")
    tables = [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {})]
    tables += [g.get("dependencies", {}) for g in poetry.get("group", {}).values()]
    project = data.get("project", {})
    pep508 = [*project.get("dependencies", [])]
    pep508 += [r for reqs in project.get("optional-dependencies", {}).values() for r in reqs]
    ranges = []
    for key, value in ((k, v) for t in tables for k, v in t.items()):
        for spec in value if isinstance(value, list) else [value]:
            if isinstance(spec, dict) and {"git", "path", "url", "file", "source"} & spec.keys():
                raise UpgradeRefused(f"pyproject.toml: {key} is not from PyPI; refused (D-052)")
            version = spec if isinstance(spec, str) else spec.get("version")
            if norm_name(key) == name and version:
                ranges.append(f"poetry:{version}")
    for req in pep508:
        if "@" in req:
            raise UpgradeRefused(f"pyproject.toml: {req[:60]!r} is not from PyPI; refused (D-052)")
        m = _REQ_NAME.match(req)
        if m and norm_name(m.group(1)) == name:
            ranges.append(f"pep508:{req}")
    return ranges


# ---------- shared ----------


def _locked_at(packages: Packages, name: str, current: str, manifest: str) -> None:
    # shortcut: a package locked at two versions (a forked resolution) is refused; support it if
    # real locks need it.
    if [e.get("version") for e in packages.get(name, [])] != [current]:
        raise UpgradeRefused(
            f"{manifest} locks {name} at {_versions(packages.get(name)) or 'no version'} (one "
            f"entry needed), the finding says {current}"
        )


def _pyproject(repo: Path, manifest: str) -> bytes:
    return _inside(repo, str(PurePosixPath(manifest).parent / "pyproject.toml")).read_bytes()


def check_range(
    specs: list[str],
    name: str,
    target: str,
    image: str,
    runner: Runner,
    where: str = "pyproject.toml",
) -> None:
    """NEEDS_HUMAN_REVIEW when the project's own range for name excludes target (never widened).
    specs are "pep440:", "poetry:" or "pep508:" plus the range (see _IN_RANGE)."""
    if not specs:
        return
    with job_workspace(prefix="autosp-range-") as ws:
        readable_by_sandbox(ws)
        result = runner(
            SandboxSpec(
                image=image, command=("python", "-c", _IN_RANGE, target, *specs), workspace=ws
            )
        )
    try:
        inside = json.loads((result.stdout or "").strip().splitlines()[-1])
    except (ValueError, IndexError):
        inside = None
    if result.exit_code != 0 or not isinstance(inside, list) or len(inside) != len(specs):
        raise UpgradeRefused(
            f"can't read the range for {name} in {where}: {result.stderr[-200:]!r}"
        )
    outside = [s[7:] for s, ok in zip(specs, inside, strict=True) if ok is not True]
    if outside:
        raise NeedsHumanChoice(
            f"{name} {target} is outside the range {' and '.join(outside)} in {where}; autosp "
            "never widens a range, so a human chooses (D-052)"
        )


def resolve(
    image: str,
    command: tuple[str, ...],
    files: dict[str, bytes],
    out: str,
    env: tuple[tuple[str, str], ...],
    relocker: Runner,
) -> str:
    """Run the lock tool with internet on exactly `files`; its failure is an error, never a pass."""
    with job_workspace(prefix="autosp-relock-") as ws:
        for name, data in files.items():
            (ws / name).write_bytes(data)
        readable_by_sandbox(ws)
        ws.chmod(0o777)  # the tool rewrites the lock as the sandbox user (Linux checks ownership)
        for path in ws.iterdir():
            path.chmod(0o666)
        result = relocker(
            SandboxSpec(
                image=image,
                command=command,
                workspace=ws,
                workspace_writable=True,
                env=env,
                memory="1g",
                tmpfs_size="512m",
                timeout_s=RELOCK_TIMEOUT_S,
            )
        )
        if result.timed_out or result.exit_code != 0:
            output = ((result.stderr or "") + (result.stdout or "")).strip()
            raise UpgradeRefused(f"`{' '.join(command[:2])}` failed: {output[-400:]}")
        return (ws / out).read_text("utf-8")


def compare(
    old: Packages,
    new: Packages,
    name: str,
    target: str,
    needs: set[str],
    from_pypi: Callable[[list[dict[str, Any]]], bool],
) -> list[dict[str, Any]]:
    """Every change between the locks; refuses one that target's own needs don't explain."""
    if [e.get("version") for e in new.get(name, [])] != [target]:
        raise UpgradeRefused(f"the new lock has {name} at {_versions(new.get(name))}, not {target}")
    changes, refused = [], []
    for pkg in sorted(old.keys() | new.keys()):
        before, after = old.get(pkg), new.get(pkg)
        if before == after:
            continue
        changes.append({"package": pkg, "from": _versions(before), "to": _versions(after)})
        if after is None or pkg not in needs or not from_pypi(after):
            refused.append(f"{pkg} {_versions(before) or '-'} -> {_versions(after) or 'removed'}")
    if refused:
        raise UpgradeRefused(
            f"the new lock changes what {name} {target} does not need: {'; '.join(refused[:10])}; "
            "refused (D-052)"
        )
    return changes


def record(
    tool: str,
    image: str,
    manifest: str,
    old_text: str,
    new_text: str,
    command: tuple[str, ...],
    changes: list[dict[str, Any]],
) -> dict[str, Any]:
    pins = (ROOT / "docker" / tool / "requirements.txt").read_text("utf-8")
    version = re.search(rf"(?m)^{tool}==(\S+)", pins)
    return {
        "tool": f"{tool} {version.group(1) if version else '?'}",
        "image": image,
        "command": list(command),
        "lock": manifest,
        "old_sha256": hashlib.sha256(old_text.encode()).hexdigest(),
        "new_sha256": hashlib.sha256(new_text.encode()).hexdigest(),
        "changes": changes,
    }


def _versions(entries: list[dict[str, Any]] | None) -> str | None:
    return ", ".join(str(e.get("version")) for e in entries) if entries else None


def _pypi_file(url: object, digest: object) -> bool:
    return (
        isinstance(url, str)
        and url.startswith(FILE_HOST)
        and isinstance(digest, str)
        and _SHA256.fullmatch(digest) is not None
    )
