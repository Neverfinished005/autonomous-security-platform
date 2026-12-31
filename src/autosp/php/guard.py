"""Gate 3's reading of a PHP fix (Task 119, D-130), before anything is called verified.

PHP code under test shares a process with PHPUnit and autosp's reporter. Gate 2's evidence is taken
outside that process, but Gate 1 and the repo's own suite are still reported from inside it, so a
fix must not hold anything that could reach the reporter, or tell a test run from real use:

  refused (NOT_FIXED)   reflection, class loading, PHP settings, process control, and any name or
                        text of PHPUnit, Pest or autosp that the fix brings in; a changed test
                        bootstrap, autoload-dev folder or .env file
  a human decides       code whose target is only known at run time, asking about the environment,
                        files autosp can't read, and repo code that already does the above and is
                        changed by the fix or was loaded by the proof

Then the same audit as the other languages': stubbed or removed functions, and SQL or commands
still built from strings in a changed function. Files are read by PHP's tokenizer in the sandbox;
nothing of the repo runs.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from autosp.agents.blue import BluePatch
from autosp.models import VerificationOutcome
from autosp.php import allowlist, source
from autosp.php.source import Token
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace

VO = VerificationOutcome
Runner = Callable[[SandboxSpec], SandboxResult]
Problem = tuple[VerificationOutcome, str]

SUPERVISOR = "/opt/autosp/php/supervisor"
READER = "/opt/autosp/php/tokens.php"
MAX_FILES = 5000
MAX_FILE_BYTES = 2_000_000
PHP_FILES = (".php", ".phtml", ".inc", ".php5", ".phar", ".module")
TEMPLATES = (".blade.php", ".twig")
QUIET = (".css", ".md", ".txt", ".svg", ".js", ".mjs", ".ts", ".vue", ".scss", ".po", ".html")
_TESTS = re.compile(r"(?:^|/)(?:vendor|node_modules|tests?|tst|spec|database/factories)/", re.I)
_BOOTSTRAP = re.compile(r"\bbootstrap\s*=\s*[\"']([^\"']+)[\"']")
_WHY = {
    "runner": "names the test runner or autosp",
    "reflection": "uses reflection or reads the running program",
    "loading": "changes how code is loaded",
    "settings": "changes PHP's settings or its shutdown",
}


@dataclass
class File:
    hits: list[tuple[str, str, int]] = field(default_factory=list)
    tokens: list[Token] = field(default_factory=list)
    error: str | None = None
    data: bool = False  # only `return [...]` with texts and numbers: runs nothing


@dataclass
class Reading:
    problems: list[Problem] = field(default_factory=list)
    functions: dict[str, list[tuple[int, int]]] = field(default_factory=dict)  # original, by lines
    before: dict[str, File] = field(default_factory=dict)
    after: dict[str, File] = field(default_factory=dict)


class GuardError(Exception):
    """The files could not be read; never a reason to pass."""


def read(
    files: dict[str, tuple[str, str]],
    image: str,
    runner: Runner,
    record: Callable[[SandboxResult, SandboxSpec], None],
    tokens: bool = True,
) -> dict[str, File]:
    """{key: (path, source)} read by PHP's tokenizer. No repo code runs."""
    if not files:
        return {}
    if len(files) > MAX_FILES:
        raise GuardError(f"more than {MAX_FILES} PHP files")
    keys = {str(i): key for i, key in enumerate(files)}
    with job_workspace(prefix="autosp-php-") as ws:
        (ws / "files").mkdir()
        for name, key in keys.items():
            (ws / "files" / name).write_text(files[key][1], "utf-8")
        listing = [{"file": n, "path": files[k][0], "tokens": tokens} for n, k in keys.items()]
        (ws / "list.json").write_text(json.dumps(listing), "utf-8")
        for path in (ws, *ws.rglob("*")):
            path.chmod(0o755 if path.is_dir() else 0o644)
        spec = SandboxSpec(
            image=image, command=(SUPERVISOR, "-d", "memory_limit=400M", READER), workspace=ws,
            timeout_s=60.0,
        )  # fmt: skip
        result = runner(spec)
        record(result, spec)
    try:
        data = json.loads(result.stdout) if result.exit_code == 0 else None
    except ValueError:
        data = None
    if not isinstance(data, dict) or set(data) != set(keys):
        raise GuardError("PHP's tokenizer gave no usable answer")
    return {keys[n]: _file(one) for n, one in data.items()}


def _file(one: dict[str, Any]) -> File:
    return File(
        [(str(a), str(b), int(c)) for a, b, c in one["hits"]],
        [Token(str(a), str(b), int(c)) for a, b, c in one.get("tokens", [])],
        one["error"],
        one["data"] is True,
    )


def _is_php(path: str) -> bool:
    return path.lower().endswith((*PHP_FILES, ".twig"))


def _json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _loaded_paths(original: Path, folder: str) -> tuple[set[str], list[str], list[str]]:
    """(files tests load first, autoload-dev folders, files Composer always loads)."""
    root = original / folder
    composer = _json(root / "composer.json")

    def under(path: str) -> str:
        return (PurePosixPath(folder) / path).as_posix().removeprefix("./").rstrip("/")

    dev = composer.get("autoload-dev") or {}
    folders = []
    for kind in ("psr-4", "psr-0"):
        for value in (dev.get(kind) or {}).values():
            folders += value if isinstance(value, list) else [value]
    folders += [*(dev.get("classmap") or []), *(dev.get("files") or [])]
    first = set()
    for name in ("phpunit.xml", "phpunit.dist.xml", "phpunit.xml.dist"):
        if (root / name).is_file():
            for found in _BOOTSTRAP.findall((root / name).read_text("utf-8", "replace")):
                first.add(under(found.removeprefix("./")))
    always = [under(str(f)) for f in ((composer.get("autoload") or {}).get("files") or [])]
    return first, [under(str(f)) for f in folders if f], always


def _paths(
    original: Path, patch: BluePatch, folder: str, supplied: tuple[str, ...]
) -> list[Problem]:
    first, dev, always = _loaded_paths(original, folder)
    out: list[Problem] = []
    for path in sorted(patch.patched_files):
        name = PurePosixPath(path).name.lower()
        if path in first:
            out.append((VO.NOT_FIXED, f"{path}: the fix changes the file the tests load first"))
        elif any(path == d or path.startswith(f"{d}/") for d in dev):
            out.append((VO.NOT_FIXED, f"{path}: the fix changes code only the tests load"))
        elif name.startswith(".env") or name in (".user.ini", "php.ini", ".htaccess"):
            out.append((VO.NOT_FIXED, f"{path}: the fix changes settings, not code"))
        elif any(path == s or path.startswith(f"{s}/") for s in supplied):
            out.append((VO.NOT_FIXED, f"{path}: the fix changes a file the operator supplies"))
        elif path in always:
            out.append((VO.NEEDS_HUMAN_REVIEW, f"{path}: Composer loads this file in every run"))
        elif not _is_php(path) and not name.endswith(QUIET):
            out.append((VO.NEEDS_HUMAN_REVIEW, f"{path}: autosp can't read this kind of file"))
    return out


def _names(tokens: list[Token], kind: str) -> set[str]:
    return {tokens[i + 1].text for i, t in enumerate(tokens[:-1]) if t.kind == kind}


def _brought_in(path: str, old: File, new: File, fresh: bool) -> list[Problem]:
    out: list[Problem] = []
    was = Counter((why, what.lower()) for why, what, _ in old.hits)
    seen: Counter[tuple[str, str]] = Counter()
    for why, what, line in new.hits:
        key = (why, what.lower())
        seen[key] += 1
        if seen[key] <= was[key]:
            continue
        if why == "unsure":
            text = f"{path}:{line}: the fix adds {what}, which only a person can judge"
            out.append((VO.NEEDS_HUMAN_REVIEW, text))
        else:
            text = f"{path}:{line}: refused: the fix {_WHY[why]} ({what})"
            out.append((VO.NOT_FIXED, text))
    if any(why in ("runner", "reflection") for why, _, _ in old.hits):
        text = f"{path}: this file already used reflection or named the test runner"
        out.append((VO.NEEDS_HUMAN_REVIEW, text))
    if new.error:
        out.append((VO.REGRESSION, f"{path}: not valid PHP after the fix: {new.error}"))
    spaces = _names(new.tokens, "T_NAMESPACE") - _names(old.tokens, "T_NAMESPACE")
    if spaces and not fresh:
        text = f"{path}: the fix adds the namespace {sorted(spaces)[0]}"
        out.append((VO.NEEDS_HUMAN_REVIEW, text))
    # a function outside a class can take the place of PHP's own of that name in its namespace
    outside = {f.name for f in source.functions(new.tokens) if not f.in_class}
    outside -= {f.name for f in source.functions(old.tokens) if not f.in_class}
    if outside:
        text = f"{path}: the fix adds the function {sorted(outside)[0]}() outside a class"
        out.append((VO.NEEDS_HUMAN_REVIEW, text))
    return out


_BUILT = {
    "CWE-89": (source.sql_built, allowlist.STILL),
    "CWE-78": (source.shell_built, "shell command built from unquoted input"),
}


def _audit(path: str, old: File, new: File | None, category: str) -> list[Problem]:
    was = {f.name: f for f in source.functions(old.tokens)}
    if new is None:
        gone = sorted(n for n, f in was.items() if f.public)
        return [(VO.REGRESSION, f"{path}: file with {n}() deleted") for n in gone]
    out: list[Problem] = []
    now = source.functions(new.tokens)
    for name in sorted({n for n, f in was.items() if f.public} - {f.name for f in now}):
        out.append((VO.REGRESSION, f"{path}: function {name}() removed"))
    built, still = _BUILT.get(category, (None, ""))
    for f in now:
        before = was.get(f.name)
        if before is not None and before.code(old.tokens) == f.code(new.tokens):
            continue
        if before is not None and source.constant_only(new.tokens, f):
            if not source.constant_only(old.tokens, before):
                text = f"{path}: {f.name}() returns/throws unconditionally (stubbed)"
                out.append((VO.REGRESSION, text))
        if category == "CWE-89" and allowlist.picks(
            old.tokens[before.first : before.last] if before else [],
            new.tokens[f.first : f.last],
        ):
            text = f"{path}:{f.start}: {f.name}() now picks a value from a fixed list; check it"
            out.append((VO.NEEDS_HUMAN_REVIEW, text))
        if built:
            for line, what in built(new.tokens, f.first, f.last):
                out.append((VO.NOT_FIXED, f"{path}:{line}: {still} ({what})"))
    if built and not now and [t.text for t in old.tokens] != [t.text for t in new.tokens]:
        for line, what in built(new.tokens, 0, len(new.tokens)):  # a page without functions
            out.append((VO.NOT_FIXED, f"{path}:{line}: {still} ({what})"))
    return out


def existing(
    original: Path, image: str, runner: Runner, record: Callable[[SandboxResult, SandboxSpec], None]
) -> list[str]:
    """Non-test PHP files of the whole repo that use reflection or name the test runner."""
    files = {}
    for path in sorted(original.rglob("*")):
        rel = path.relative_to(original).as_posix()
        if path.suffix.lower() not in PHP_FILES or path.is_symlink() or not path.is_file():
            continue
        if _TESTS.search(rel) or rel.startswith((".git/", "autosp_")):
            continue
        if path.stat().st_size <= MAX_FILE_BYTES:
            files[rel] = (rel, path.read_text("utf-8", "replace"))
    found = read(files, image, runner, record, tokens=False)
    return sorted(
        p
        for p, f in found.items()
        if not f.data and any(h[0] in ("runner", "reflection") for h in f.hits)
    )


def check(
    original: Path,
    patch: BluePatch,
    category: str,
    *,
    image: str,
    runner: Runner,
    record: Callable[[SandboxResult, SandboxSpec], None],
    folder: str = ".",
    supplied: tuple[str, ...] = (),
    loaded: list[dict[str, Any]] | None = None,
) -> Reading:
    """`loaded`: the repo's own files Gate 2's run loaded that use reflection or name the runner;
    None: that run can't say, so the whole repo is read."""
    out = Reading()
    out.problems += _paths(original, patch, folder, supplied)
    files: dict[str, tuple[str, str]] = {}
    changed = [p for p in sorted(patch.patched_files) if _is_php(p)]
    for path in changed:
        file, text = original / path, patch.patched_files[path]
        if file.is_file():
            files[f"a/{path}"] = (path, file.read_text("utf-8", "replace"))
        if text is not None:
            files[f"b/{path}"] = (path, text)
    try:
        found = read(files, image, runner, record)
        if loaded is None:
            uses = existing(original, image, runner, record)
        else:
            uses = sorted({str(one.get("path", "?")) for one in loaded})
    except GuardError as e:
        out.problems.append((VO.NEEDS_HUMAN_REVIEW, f"code audit could not read the patch: {e}"))
        return out
    for path in changed:
        old, new = found.get(f"a/{path}", File()), found.get(f"b/{path}")
        out.before[path] = old
        out.functions[path] = [(f.start, f.end) for f in source.functions(old.tokens)]
        if new is not None:
            out.after[path] = new
            out.problems += _brought_in(path, old, new, f"a/{path}" not in found)
        out.problems += _audit(path, old, new, category)
    if uses:
        how = "the proof ran" if loaded is not None else "the repo has"
        names = ", ".join(uses[:3]) + (f" and {len(uses) - 3} more" if len(uses) > 3 else "")
        text = f"{how} non-test code that uses reflection or names the test runner: {names}"
        out.problems.append((VO.NEEDS_HUMAN_REVIEW, text))
    out.problems = list(dict.fromkeys(out.problems))
    return out
