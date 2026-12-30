"""A repo's build step before every test run (Task 116 part 2, D-124; JavaScript only).

The operator names the build's commands and the folders it writes; nothing is read from the repo.
The build runs in a sandbox container of its own: a fresh copy, no network, no service, the tests'
limits. Its output comes back as bytes, is checked here, outside any container, and is laid over a
new copy that the tests then run in. So a build can't be skipped, reused or left over.

Source maps say which built line a source line became. They come from the repo's own tools, so each
is checked: it must hold exactly the current source. One that holds other source is stale and the
whole run is an error. A source that no single built file maps is "unmapped": the tests still run,
but nothing can be shown to have run its lines, so there is no proof (E2) for it and a human looks.
"""

from __future__ import annotations

import base64
import binascii
import io
import json
import re
import secrets
import shutil
import tarfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
from typing import Any

from autosp.sandbox.docker_runner import (
    PROTECTED_DIRS,
    SandboxPolicyError,
    SandboxResult,
    SandboxSpec,
    check_setup,
    job_workspace,
    readable_by_sandbox,
)
from autosp.sandbox.docker_runner import shell_steps as shell_steps

BUILD_FAILED = "autosp: the build before the tests did not succeed:"
BUILD_TIMEOUT_S = 180
MAX_FOLDERS = 10
MAX_BUILT_FILES = 20_000
MAX_BUILT_BYTES = 128 << 20
JS = (".js", ".cjs", ".mjs", ".jsx")
_FOLDER = re.compile(r"[A-Za-z0-9_][\w.-]*(?:/[A-Za-z0-9_][\w.-]*)*")
_MAP_LINE = re.compile(r"(?m)^\s*//[#@]\s*sourceMappingURL=(\S+)\s*$")
_CONFIG = re.compile(
    r"\.babelrc.*|babel\.config\..*|\.browserslistrc|\.swcrc|(?:webpack|rollup|esbuild|vite)[\w.-]*"
    r"\.config\..*|(?:rollup|webpack|gulpfile|gruntfile)[\w.-]*\.[cm]?js|package\.json",
    re.I,
)
_B64 = {c: i for i, c in enumerate(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")}  # fmt: skip


class BuildError(ValueError):
    """The build can't be used; the text says why."""


@dataclass(frozen=True)
class Build:
    """Operator settings (tenant_policies.toml): commands, and the folders they write. `output` is
    deleted before each build; `in_place` folders hold sources that the build overwrites."""

    commands: tuple[tuple[str, ...], ...]
    output: tuple[str, ...] = ()
    in_place: tuple[str, ...] = ()

    @property
    def folders(self) -> tuple[str, ...]:
        return (*self.output, *self.in_place)


def check_build(build: Build) -> None:
    if not build.commands:
        raise SandboxPolicyError("test_build: at least one command")
    check_setup(build.commands)
    folders = build.folders
    if not folders or len(folders) > MAX_FOLDERS or len(set(folders)) != len(folders):
        raise SandboxPolicyError(
            f"a build needs build_output or build_in_place: 1 to {MAX_FOLDERS} different folders"
        )
    for folder in folders:
        parts = folder.split("/")
        if not _FOLDER.fullmatch(folder) or ".." in parts or parts[0] == "node_modules":
            raise SandboxPolicyError(f"build folder {folder[:60]!r}: a plain path inside the repo")
        if parts[0] in PROTECTED_DIRS:
            raise SandboxPolicyError(f"build folder {folder[:60]!r} is autosp's own")
    for a in folders:
        if any(b != a and f"{b}/".startswith(f"{a}/") for b in folders):
            raise SandboxPolicyError(f"build folder {a!r} holds another build folder")


# ---------- the build's own container ----------


def _command(build: Build, marker: str) -> tuple[str, ...]:
    """Delete the output folders, build, then print the folders as one base64 tar between two
    lines only this run knows. The build's own output goes to a file, never to stdout."""
    from shlex import join

    drop = f"rm -rf -- {join(build.output)}\n" if build.output else ""
    limit = MAX_BUILT_BYTES * 2
    script = (
        f"{drop}{shell_steps(build.commands, BUILD_TIMEOUT_S, 'autosp-build', marker)}"
        f'for d in {join(build.folders)}; do [ -d "$d" ] || {{ echo "{marker} missing $d" >&2; '
        "exit 125; }; done\n"
        f"echo {marker}\n"
        f"tar -c --owner=0 --group=0 {join(build.folders)} | head -c {limit} | base64 -w0\n"
        f"echo; echo {marker}"
    )
    return ("sh", "-c", script, "autosp-build")


def _why_failed(build: Build, stderr: str, marker: str) -> str:
    _, found, rest = stderr.partition(marker)
    if not found:
        return "the build container failed: " + stderr.strip()[-600:]
    line, _, tail = rest.partition("\n")
    words = line.split()
    if words[:1] == ["missing"]:
        return f"the build did not write {' '.join(words[1:])[:100]!r}"
    if len(words) == 3 and words[2].isdigit():
        number = int(words[2])
        name = " ".join(build.commands[number - 1])[:200] if number <= len(build.commands) else "?"
        return f"command {number} ({name}) failed with exit code {words[1]}\n{tail}"
    return f"not finished within {BUILD_TIMEOUT_S} s\n{tail}"


def _files(raw: bytes, build: Build) -> dict[str, bytes]:
    """The tar's regular files, each inside a named folder. Links and anything else are refused."""
    out: dict[str, bytes] = {}
    total = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
            for member in tar:
                path = PurePosixPath(member.name)
                inside = any(path.is_relative_to(f) for f in build.folders)
                if path.is_absolute() or ".." in path.parts or not inside:
                    raise BuildError(f"the build's output has a path outside it: {path}")
                if member.isdir():
                    continue
                if not member.isfile():
                    raise BuildError(f"the build wrote a link or special file: {path}")
                total += member.size
                if total > MAX_BUILT_BYTES or len(out) >= MAX_BUILT_FILES:
                    raise BuildError("the build's output is too big")
                data = tar.extractfile(member)
                out[path.as_posix()] = data.read() if data else b""
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise BuildError(f"the build's output can't be read: {exc}") from exc
    return out


# ---------- source maps, read here and nowhere else ----------

# generated line -> [(first column, end column or None, source index, source line)], from 1 / 0
Segments = dict[int, list[tuple[int, int | None, int, int]]]


def _vlq(text: str) -> list[int]:
    values, value, shift = [], 0, 0
    for char in text:
        digit = _B64[char]
        value |= (digit & 31) << shift
        if digit & 32:
            shift += 5
            continue
        values.append(-(value >> 1) if value & 1 else value >> 1)
        value, shift = 0, 0
    if shift:
        raise ValueError("cut off")
    return values


def decode(mappings: str) -> Segments:
    """Source map v3's `mappings`. Raises ValueError or KeyError on anything malformed."""
    out: Segments = {}
    source = line = 0
    for number, group in enumerate(mappings.split(";"), 1):
        column = 0
        raw: list[tuple[int, int, int]] = []
        for part in filter(None, group.split(",")):
            fields = _vlq(part)
            if len(fields) not in (1, 4, 5):
                raise ValueError("a segment of the wrong size")
            column += fields[0]
            if len(fields) == 1:
                raw.append((column, -1, 0))
                continue
            source += fields[1]
            line += fields[2]
            if column < 0 or source < 0 or line < 0:
                raise ValueError("a negative position")
            raw.append((column, source, line + 1))
        ends = [c for c, _, _ in raw[1:]]
        out[number] = [
            (c, ends[i] if i < len(ends) else None, s, n)
            for i, (c, s, n) in enumerate(raw)
            if s >= 0
        ]
    return out


@dataclass
class Mapped:
    """What the build made of each source: source path -> built path and its segments."""

    built: dict[str, tuple[str, Segments, int]] = field(default_factory=dict)
    unmapped: set[str] = field(default_factory=set)  # more than one built file, or a doubt
    count: int = 0


def _map_text(rel: str, text: str, files: dict[str, bytes]) -> tuple[str, str] | None:
    """(folder the map's paths start from, the map's JSON) of one built file."""
    found = _MAP_LINE.findall(text)
    if not found:
        return None
    url, base = found[-1], PurePosixPath(rel).parent
    if url.startswith("data:"):
        head, _, body = url.partition(",")
        if not head.endswith(";base64"):
            return None
        try:
            return str(base), base64.b64decode(body, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            return None
    target = _normal(base, url)
    if target is None or target not in files:
        return None
    return str(PurePosixPath(target).parent), files[target].decode("utf-8", "replace")


def _normal(base: PurePosixPath, rel: str) -> str | None:
    """base/rel inside the repo, or None."""
    if "://" in rel or rel.startswith("/") or "\\" in rel:
        return None
    parts: list[str] = []
    for part in (base / rel).parts:
        if part == "..":
            if not parts:
                return None
            parts.pop()
        elif part != ".":
            parts.append(part)
    return "/".join(parts) or None


def _source(repo: Path, rel: str) -> str | None:
    path = repo / rel
    if not path.resolve().is_relative_to(repo.resolve()) or not path.is_file():
        return None
    try:
        return path.read_text("utf-8")
    except UnicodeDecodeError:
        return None


def read_maps(repo: Path, files: dict[str, bytes], build: Build) -> Mapped:
    """Every built file's map, checked against the current source in `repo`. Raises BuildError for a
    stale map: one whose copy of a source isn't that source as it is now."""
    out = Mapped()
    for rel, data in sorted(files.items()):
        if not rel.endswith(JS):
            continue
        text = data.decode("utf-8", "replace")
        found = _map_text(rel, text, files)
        if found is None:
            continue
        base, raw = found
        try:
            data_ = json.loads(raw)
            sources, texts = data_["sources"], data_.get("sourcesContent") or []
            root = str(data_.get("sourceRoot") or "")
            segments = decode(data_["mappings"])
        except (ValueError, KeyError, TypeError, AttributeError):
            continue  # not a map autosp can read: its sources stay unmapped
        if not isinstance(sources, list) or not isinstance(texts, list):
            continue
        for index, name in enumerate(sources):
            if not isinstance(name, str):
                continue
            where = _normal(PurePosixPath(base), f"{root.rstrip('/')}/{name}" if root else name)
            now = _source(repo, where) if where else None
            if where is None or now is None or index >= len(texts):
                continue
            if texts[index] is None:
                continue
            if texts[index] != now:
                raise BuildError(f"stale: {rel} was not built from the current {where}")
            if "sourceMappingURL" in now or where in out.built:
                out.unmapped.add(where)  # a map inside the source, or two built files: a doubt
                continue
            out.built[where] = (rel, segments, index)
            out.count += 1
    for where in out.unmapped:
        out.built.pop(where, None)
    return out


def built_ranges(mapped: Mapped, source: str, lines: Iterable[int]) -> list[list[int | None]]:
    """[built line, first column, end column or None] of every piece made from those lines."""
    if source not in mapped.built:
        return []
    _, segments, index = mapped.built[source]
    wanted = set(lines)
    return [
        [number, start, end]
        for number, pieces in sorted(segments.items())
        for start, end, which, line in pieces
        if which == index and line in wanted and (end is None or end > start)
    ]


# ---------- one test run with a build ----------

_TRACE = ("AUTOSP_TRACE_FILE", "AUTOSP_TRACE_LINES", "AUTOSP_TRACE_RANGES")
_ROOT = "/workspace/"


def _trace_env(
    env: tuple[tuple[str, str], ...], mapped: Mapped, repo: Path, files: dict[str, bytes]
) -> tuple[tuple[str, str], ...]:
    """The tracer's variables moved to the built file. A source with no built file keeps its own
    only if the build left it exactly as it was; otherwise they go, and the trace is "unknown"."""
    values = dict(env)
    target = values.get(_TRACE[0], "")
    if not target.startswith(_ROOT) or _TRACE[1] not in values:
        return env
    rel = target.removeprefix(_ROOT)
    own = repo / rel
    if rel not in mapped.built and rel not in mapped.unmapped:
        same = rel not in files or (own.is_file() and own.read_bytes() == files[rel])
        if same:
            return env  # loaded as written, e.g. a CommonJS file the build doesn't touch
    ranges = built_ranges(mapped, rel, json.loads(values[_TRACE[1]]))
    rest = tuple((k, v) for k, v in env if k not in _TRACE)
    if not ranges:
        return rest
    return (
        *rest,
        (_TRACE[0], _ROOT + mapped.built[rel][0]),
        (_TRACE[1], values[_TRACE[1]]),
        (_TRACE[2], json.dumps(ranges)),
    )


def _error(why: str, result: SandboxResult) -> SandboxResult:
    text = f"{BUILD_FAILED} {why}"
    return replace(result, exit_code=125, stdout="", stderr=text, setup_error=text)


def run_with_build(spec: SandboxSpec, run: Callable[[SandboxSpec], SandboxResult]) -> SandboxResult:
    """The build, then the tests on a copy that has its output. Anything wrong with the build is
    `setup_error`: no test ran, never a pass and never a reproduction."""
    build = spec.build
    assert isinstance(build, Build)
    check_build(build)
    for folder in build.in_place:
        if not (spec.workspace / folder).is_dir():
            raise SandboxPolicyError(f"build_in_place {folder!r} is not a folder in the repo")
    marker = f"autosp-build-{secrets.token_hex(8)}"
    own = dict(spec.setup_env)  # the plan's variables: a build never sees the tracer's
    made = run(
        replace(
            spec, command=_command(build, marker), build=None, setup=(), setup_env=(),
            env=tuple(own.items()), service=None, service_env="", service_login=None,
            extra_services=(), timeout_s=BUILD_TIMEOUT_S + 60.0,
        )
    )  # fmt: skip
    if made.timed_out:
        return replace(_error("the build container ran out of time", made), timed_out=False)
    lines = made.stdout.split("\n")
    if made.exit_code != 0 or lines.count(marker) != 2 or lines[0] != marker:
        return _error(_why_failed(build, made.stderr, marker), made)
    try:
        files = _files(base64.b64decode(lines[1], validate=True), build)
        mapped = read_maps(spec.workspace, files, build)
        if not mapped.count and not mapped.unmapped:
            raise BuildError(
                "no built file has a source map that holds its source: add the build tool's source "
                "map option (Babel: --source-maps inline)"
            )
    except (BuildError, binascii.Error) as exc:
        return _error(str(exc), made)
    with job_workspace(prefix="autosp-built-") as ws:
        shutil.copytree(spec.workspace, ws, symlinks=True, dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns(".git"))  # fmt: skip
        for folder in build.output:  # never a file that was there before the build
            shutil.rmtree(ws / folder, ignore_errors=True)
        for rel, data in files.items():
            path = ws / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.is_symlink():
                path.unlink()
            path.write_bytes(data)
        readable_by_sandbox(ws)
        result = run(
            replace(
                spec, workspace=ws, build=None,
                env=_trace_env(spec.env, mapped, spec.workspace, files),
            )
        )  # fmt: skip
    return replace(result, wall_seconds=result.wall_seconds + made.wall_seconds)


def build_note(build: Build) -> str:
    """For RED: where the code it must load is."""
    note = " The repo's build runs before every test run; your own test file is not built."
    if build.in_place:
        note += (
            f" It rewrites {', '.join(build.in_place)} in place: load those files at their own "
            "paths (a .jsx source is built as .js beside it)."
        )
    if build.output:
        note += (
            f" It writes {', '.join(build.output)}: load the built files there, never the sources "
            "they were built from."
        )
    return note


# ---------- what the verifier asks ----------


def touches_build(build: Build, repo: Path, changed: Iterable[str]) -> list[str]:
    """The changed files that decide how the build works, or that it overwrites: a fix could pass by
    changing the build instead of the code, so a person looks. Too many rather than too few."""
    named: set[PurePosixPath] = set()
    for arg in (a for command in build.commands for a in command):
        path = PurePosixPath(arg.rpartition("=")[2])
        if path.suffix and not path.is_absolute() and ".." not in path.parts:
            named.add(path)
    folders = {p.parent for p in named if p.parent != PurePosixPath(".")}
    configs = "\n".join(
        p.read_text("utf-8", "replace")
        for p in sorted(repo.iterdir())
        if p.is_file() and _CONFIG.fullmatch(p.name) and p.stat().st_size < 1 << 20
    )
    out = []
    for rel in changed:
        path = PurePosixPath(rel)
        stem = path.with_suffix("").as_posix()
        if (
            _CONFIG.fullmatch(path.name)
            or path in named
            or folders & set(path.parents)
            or any(path.is_relative_to(f) for f in build.output)
            or re.search(rf"['\"](?:\./)?{re.escape(stem)}(?:\.\w+)?['\"]", configs)
        ):
            out.append(rel)
    return sorted(out)


def as_settings(value: Any, output: Any, in_place: Any) -> Build | None:
    """tenant_policies.toml's test_build, build_output and build_in_place; None when not set."""
    if value is None and output is None and in_place is None:
        return None
    lists = (output or [], in_place or [])
    if (
        not isinstance(value, list)
        or not all(isinstance(c, list) and all(isinstance(a, str) for a in c) for c in value)
        or not all(isinstance(x, list) and all(isinstance(f, str) for f in x) for x in lists)
    ):
        raise SandboxPolicyError(
            "test_build is a list of commands, each a list of strings; build_output and "
            'build_in_place are lists of folders (build_output = ["dist"])'
        )
    build = Build(tuple(tuple(c) for c in value), tuple(lists[0]), tuple(lists[1]))
    check_build(build)
    return build
