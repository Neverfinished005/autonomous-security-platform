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
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

from autosp.deps import (
    POETRY,
    POETRY_ENV,
    PYPI,
    DepsError,
    Requirement,
    _inside,
    parse_requirements,
)
from autosp.remediate_deps import NeedsHumanChoice, UpgradeRefused, norm_name, version_key
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace, readable_by_sandbox
from autosp.sandbox import run as sandbox_run
from autosp.sandbox.docker_runner import run_relock
from autosp.testplan import DEFAULT_PYTHON, ROOT, image_present, load_images, tool_image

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
    tool = {"poetry.lock": "poetry", "uv.lock": "uv"}.get(PurePosixPath(manifest).name, "pip-tools")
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


# ---------- pip-tools (requirements.in -> hashed requirements.txt) ----------

# D-052: fixed in code. --pip-args only-binary: pip never builds a package; --no-emit-options keeps
# that option (and any index) out of the new file; the old header comes back through
# CUSTOM_COMPILE_COMMAND (pip-compile 7.7 has no flag for it).
PIP_COMPILE = (
    "pip-compile", "--no-config", "--no-emit-options", "--quiet", "--pip-args",
    "--only-binary=:all:", "--index-url", PYPI,
)  # fmt: skip
PIP_TOOLS_ENV = (("HOME", "/tmp"), ("PIP_CONFIG_FILE", "/dev/null"))
# The header flags autosp passes on; anything else in the old command is refused.
_PIP_FLAGS = {"--generate-hashes", "--allow-unsafe", "--strip-extras", "--no-strip-extras",
              "--resolver=backtracking"}  # fmt: skip
_HEADER = re.compile(
    r"(?m)^# This file is autogenerated by pip-compile with Python (\d+\.\d+)\r?\n"
    r"# by the following command:\r?\n#\r?\n#    (pip-compile [^\r\n]+)\r?\n"
)
_IN_LINE = re.compile(
    r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[A-Za-z0-9_.,\s-]*\])?\s*([<>=!~][^;]*)?(;.*)?"
)
PYPI_JSON = "https://pypi.org/pypi/{name}/{version}/json"
_SAFE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
GetJson = Callable[[str], Any]


def pip_tools_input(repo: Path, manifest: str) -> str | None:
    """X.in when manifest is an X.txt that pip-compile made from it, else None."""
    path = PurePosixPath(manifest)
    src = str(path.with_suffix(".in"))
    if path.suffix != ".txt" or not (repo / src).is_file():
        return None
    return src if _HEADER.search(_inside(repo, manifest).read_text("utf-8")) else None


def relock_pip_tools(
    repo: Path,
    manifest: str,
    package: str,
    current: str,
    target: str,
    *,
    runner: Runner = sandbox_run,
    relocker: Runner = run_relock,
    get_json: GetJson | None = None,
    **_: Any,
) -> Relock:
    """pip-compile resolves on the Python its header names. Unchanged packages keep their old
    hashes (pip-compile's must be among them); changed ones get every file PyPI lists."""
    old_text = _inside(repo, manifest).read_bytes().decode("utf-8")
    src = str(PurePosixPath(manifest).with_suffix(".in"))
    out_name, src_name = PurePosixPath(manifest).name, PurePosixPath(src).name
    python, header_cmd, flags = _pip_header(old_text, manifest, src_name, out_name)
    require_tool_image(python, manifest)
    old = _pins(old_text, manifest)
    name = norm_name(package)
    if [r.version for r in old.get(name, [])] != [current]:
        raise UpgradeRefused(f"{manifest} pins {package} at {_req_versions(old.get(name))}, "
                             f"finding says {current}")  # fmt: skip
    src_bytes = _inside(repo, src).read_bytes()
    image = tool_image("pip-tools", python)
    check_range(_in_ranges(src_bytes.decode("utf-8"), src, name), name, target, image, runner, src)
    command = (*PIP_COMPILE, *flags, "--upgrade-package", f"{name}=={target}",
               "--output-file", out_name, src_name)  # fmt: skip
    env = (*PIP_TOOLS_ENV, ("CUSTOM_COMPILE_COMMAND", header_cmd))
    files = {out_name: old_text.encode(), src_name: src_bytes}
    tool_text = resolve(image, command, files, out_name, env, relocker)
    if _HEADER.search(tool_text) is None or _pip_header(
        tool_text, manifest, src_name, out_name
    ) != (python, header_cmd, flags):
        raise UpgradeRefused(f"pip-compile changed the header of {manifest}; refused (D-052)")
    tool = _pins(tool_text, f"the new {manifest}")
    # Versions first: a change target doesn't need is refused before anything is fetched.
    changes = compare(_as_packages(old), _as_packages(tool), name, target,
                      _pip_needs(tool_text, name), lambda e: True)  # fmt: skip
    get = get_json or _get_json
    hashes: dict[str, tuple[str, ...]] = {}
    fetched: list[str] = []
    for pkg, reqs in tool.items():
        (req,) = reqs
        before = old.get(pkg)
        if before and before[0].version == req.version:
            if not set(req.hashes) <= set(before[0].hashes):
                raise UpgradeRefused(f"pip-compile hashed {pkg} {req.version} with files the old "
                                     f"{manifest} doesn't list; refused (D-052)")  # fmt: skip
            hashes[pkg] = before[0].hashes
        else:
            pypi = pypi_hashes(pkg, req.version, get)
            if not set(req.hashes) <= set(pypi):
                raise UpgradeRefused(f"pip-compile hashed {pkg} {req.version} with files PyPI "
                                     "doesn't list; refused (D-052)")  # fmt: skip
            hashes[pkg] = pypi
            fetched.append(f"{pkg} {req.version}")
    new_text = _rehash(tool_text, hashes)
    if "\r\n" in old_text:  # the tool writes \n; keep the repo's line endings
        new_text = new_text.replace("\r\n", "\n").replace("\n", "\r\n")
    if _as_packages(_pins(new_text, f"the new {manifest}")) != _as_packages(tool):
        raise UpgradeRefused(f"re-hashing changed a pin in {manifest}; refused")  # never expected
    rec = record("pip-tools", image, manifest, old_text, new_text, command, changes)
    return Relock(new_text, {**rec, "hashes_from": _hashes_from(fetched)}, target)


def rehash_from_pypi(
    repo: Path, manifest: str, package: str, current: str, target: str,
    get_json: GetJson | None = None, *, runner: Runner = sandbox_run,
) -> Relock:  # fmt: skip
    """Hashed requirements with no .in (D-052): package's pin and hashes are replaced, the hashes
    being every file PyPI lists for target. Nothing else changes, so target's own requirements
    must already be pinned in the file, inside their ranges; else a human regenerates it."""
    old_text = _inside(repo, manifest).read_bytes().decode("utf-8")
    old = _pins(old_text, manifest)
    name = norm_name(package)
    if [r.version for r in old.get(name, [])] != [current]:
        raise UpgradeRefused(f"{manifest} pins {package} at {_req_versions(old.get(name))}, "
                             f"finding says {current}")  # fmt: skip
    get = get_json or _get_json
    release = _release(name, target, get)
    _requirements_pinned(release, name, target, old, manifest, runner)
    new_text = _rehash(old_text, {name: pypi_hashes(name, target, get, release)}, {name: target})
    new = _pins(new_text, f"the new {manifest}")
    changes = compare(_as_packages(old), _as_packages(new), name, target, {name}, lambda e: True)
    command = ("GET", PYPI_JSON.format(name=name, version=target))
    return Relock(
        new_text,
        {
            "tool": "PyPI's JSON API",
            "image": None,
            "command": list(command),
            "lock": manifest,
            "old_sha256": hashlib.sha256(old_text.encode()).hexdigest(),
            "new_sha256": hashlib.sha256(new_text.encode()).hexdigest(),
            "changes": changes,
            "hashes_from": _hashes_from([f"{name} {target}"]),
        },
        target,
    )


def _pip_header(text: str, manifest: str, src: str, out: str) -> tuple[str, str, tuple[str, ...]]:
    """(Python, the old command line, the flags autosp passes on). Only known flags are accepted."""
    m = _HEADER.search(text)
    if m is None:
        raise UpgradeRefused(f"{manifest} has no pip-compile header")
    python, cmd = m.groups()
    if python not in load_images():
        raise UpgradeRefused(f"{manifest} was compiled with Python {python}, which autosp has no "
                             "image for")  # fmt: skip
    words = cmd.split()
    flags: list[str] = []
    rest = iter(words[1:])
    for word in rest:
        if word in _PIP_FLAGS:
            flags.append(word)
        elif word in ("-o", "--output-file"):
            if next(rest, None) != out:
                raise UpgradeRefused(f"{manifest}: pip-compile wrote another output file: {cmd!r}")
        elif word != src and word != f"--output-file={out}":
            raise UpgradeRefused(f"{manifest}: pip-compile option autosp doesn't pass on: {word!r} "
                                 "(D-052)")  # fmt: skip
    if words[0] != "pip-compile" or "--generate-hashes" not in flags:
        raise UpgradeRefused(f"{manifest}: not `pip-compile --generate-hashes`: {cmd!r}")
    return python, cmd, tuple(flags)


def _pins(text: str, label: str) -> dict[str, list[Requirement]]:
    """Every pin, by normalised name; the strict parser refuses options, URLs and unhashed pins."""
    try:
        reqs = parse_requirements(text, label)
    except DepsError as exc:
        raise UpgradeRefused(str(exc)) from exc
    pins: dict[str, list[Requirement]] = {}
    for req in reqs:
        pins.setdefault(norm_name(req.name), []).append(req)
    if twice := [n for n, rs in pins.items() if len(rs) > 1]:
        raise UpgradeRefused(f"{label} pins {twice[:5]} more than once; not supported")
    return pins


def _req_versions(reqs: list[Requirement] | None) -> str | None:
    return ", ".join(r.version for r in reqs) if reqs else None


def _as_packages(pins: dict[str, list[Requirement]]) -> Packages:
    """What a pin says, hashes aside (they are checked on their own, against the old file or
    PyPI)."""
    return {
        n: [{"version": r.version, "extras": r.extras, "marker": r.marker} for r in rs]
        for n, rs in pins.items()
    }


def _in_ranges(text: str, src: str, name: str) -> list[str]:
    """name's ranges in requirements.in. Only plain requirements: no options, files or URLs."""
    specs = []
    for no, raw in enumerate(text.splitlines(), 1):
        line = re.sub(r"(^|\s)#.*", "", raw).strip()
        if not line:
            continue
        m = _IN_LINE.fullmatch(line)
        if line.startswith("-") or "@" in line or "://" in line or m is None:
            raise UpgradeRefused(f"{src} line {no}: only plain requirements are supported: "
                                 f"{line[:80]!r}")  # fmt: skip
        if norm_name(m[1]) == name and m[3]:
            specs.append(f"pep440:{m[3].strip()}")
    return specs


def _pip_needs(text: str, start: str) -> set[str]:
    """start and everything its `# via` annotations say it pulls in, transitively."""
    children: dict[str, set[str]] = {}
    current, in_via = None, False

    def parent(token: str) -> None:
        if current and (m := _REQ_NAME.match(token)) and not token.startswith("-"):
            children.setdefault(norm_name(m[1]), set()).add(current)

    for line in text.splitlines():
        s = line.strip()
        if line[:1] not in ("", " ", "#"):
            m = _REQ_NAME.match(line)
            current, in_via = (norm_name(m[1]) if m else None), False
        elif s.startswith("# via"):
            in_via = True
            parent(s[5:].strip())
        elif in_via and s.startswith("#   "):
            parent(s[1:].strip())
        elif not s.startswith("--hash"):
            in_via = False
    needs, todo = {start}, [start]
    while todo:
        for child in children.get(todo.pop(), ()):
            if child not in needs:
                needs.add(child)
                todo.append(child)
    return needs


def _rehash(
    text: str, hashes: dict[str, tuple[str, ...]], versions: dict[str, str] | None = None
) -> str:
    """text with each named package's hash list replaced (pip-compile's layout), and its version
    where versions names one. Every other line is kept as it is."""
    nl = "\r\n" if "\r\n" in text else "\n"
    lines = text.splitlines()
    out: list[str] = []
    i = 0
    while i < len(lines):
        m = _REQ_NAME.match(lines[i]) if lines[i][:1] not in ("", " ", "#", "-") else None
        if not m or norm_name(m[1]) not in hashes:
            out.append(lines[i])
            i += 1
            continue
        name, j = norm_name(m[1]), i
        while lines[j].rstrip().endswith("\\") and j + 1 < len(lines):
            j += 1
        joined = " ".join(line.rstrip().rstrip("\\").strip() for line in lines[i : j + 1])
        spec = joined.split(" --hash=")[0].strip()
        if versions and name in versions:
            spec = re.sub(r"==\s*[^\s;]+", f"=={versions[name]}", spec, count=1)
        out.append(
            f" \\{nl}".join([spec, *(f"    --hash=sha256:{h}" for h in sorted(hashes[name]))])
        )
        i = j + 1
    return nl.join(out) + (nl if text.endswith(("\n", "\r\n")) else "")


def _get_json(url: str) -> Any:
    request = urllib.request.Request(
        url, headers={"Accept": "application/json", "User-Agent": "autosp"}
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as resp:  # noqa: S310 (a fixed https URL)
            return json.loads(resp.read(20 << 20))
    except (OSError, ValueError) as exc:
        raise UpgradeRefused(f"PyPI's JSON API failed for {url}: {exc}") from exc


def _release(name: str, version: str, get: GetJson) -> dict[str, Any]:
    if not (_SAFE.fullmatch(name) and _SAFE.fullmatch(version)):
        raise UpgradeRefused(f"not a PyPI name and version: {name!r} {version!r}")
    data = get(PYPI_JSON.format(name=name, version=version))
    info = data.get("info") if isinstance(data, dict) else None
    if not isinstance(info, dict) or not isinstance(data.get("urls"), list):
        raise UpgradeRefused(f"PyPI's JSON API gave no release for {name} {version}")
    if version_key(str(info.get("version"))) != version_key(version):
        raise UpgradeRefused(f"PyPI's JSON API answered {info.get('version')} for {name} {version}")
    if info.get("yanked"):
        raise UpgradeRefused(f"{name} {version} is yanked on PyPI; refused")
    return dict(data)


def pypi_hashes(
    name: str, version: str, get: GetJson, release: dict[str, Any] | None = None
) -> tuple[str, ...]:
    """sha256 of every file PyPI lists for the release (all platforms, sdist included)."""
    files = (release or _release(name, version, get))["urls"]
    hashes = []
    for f in files:
        digest = (f.get("digests") or {}).get("sha256") if isinstance(f, dict) else None
        if not _pypi_file(f.get("url") if isinstance(f, dict) else None, f"sha256:{digest}"):
            raise UpgradeRefused(
                f"PyPI lists a file for {name} {version} off {FILE_HOST} or unhashed"
            )
        hashes.append(str(digest))
    if not hashes:
        raise UpgradeRefused(f"PyPI lists no files for {name} {version}")
    return tuple(sorted(set(hashes)))


def _hashes_from(fetched: list[str]) -> dict[str, Any]:
    """D-052: where the new hashes came from, and when."""
    return {
        "api": PYPI_JSON.format(name="<name>", version="<version>"),
        "packages": fetched,
        "at": datetime.now(UTC).isoformat(timespec="seconds"),
    }


def _requirements_pinned(
    release: dict[str, Any], name: str, target: str, old: dict[str, list[Requirement]],
    manifest: str, runner: Runner,
) -> None:  # fmt: skip
    """With no .in nothing can be re-resolved: target's own requirements must already be pinned,
    inside their ranges. shortcut: requirements with a marker (extras, platforms) aren't checked;
    the regression run catches a missing one if the tests use it."""
    for spec in release["info"].get("requires_dist") or []:
        head, _, marker = str(spec).partition(";")
        if marker.strip():
            continue
        m = _IN_LINE.fullmatch(head.replace("(", "").replace(")", "").strip())
        if m is None:
            raise UpgradeRefused(f"can't read {name} {target}'s requirement {spec!r}")
        dep = norm_name(m[1])
        if dep not in old:
            raise NeedsHumanChoice(
                f"{name} {target} needs {dep}, which {manifest} doesn't pin; it has no .in to "
                "re-resolve, so a human regenerates it (D-052)"
            )
        if m[3]:
            where = f"{name} {target}'s requirements"
            image = tool_image("pip-tools")
            check_range([f"pep440:{m[3].strip()}"], dep, old[dep][0].version, image, runner, where)
