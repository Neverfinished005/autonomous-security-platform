"""Composer lock upgrades (Task 120, D-136; D-052's shape for Composer). No model is ever called.

Composer resolves in run_relock, given only a cleaned composer.json and composer.lock (never the
source, a token, or the repo's Composer settings), against packagist.org, with --no-install
--no-scripts --no-plugins: nothing is installed and no package code runs. Before that run, in code:
every package must be one autosp can check (from github.com, by commit), and repositories of the
repo's own are refused by name. Composer itself refuses a version another package's range excludes;
a human chooses then, autosp never widens a range. After the run the new lock is untrusted: the same
checks again, the same settings, and only the package and what it now needs may have changed.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import Any

from autosp.deps import DepsError
from autosp.ingest.sca import ScaFinding
from autosp.php.composer import _KEEP, _NAME, LOCK, ComposerLock, read_lock
from autosp.php.images import AUTOSP_DIR
from autosp.remediate_deps import (
    NeedsHumanChoice,
    UpgradePlan,
    UpgradeRefused,
    _plan,
    choose_version,
    composer_key,
    is_affected,
    major_jump,
)
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace, readable_by_sandbox
from autosp.sandbox.docker_runner import run_relock
from autosp.testplan import TestPlan, image_present

Runner = Callable[[SandboxSpec], SandboxResult]
Entries = dict[str, dict[str, Any]]

RELOCK_TIMEOUT_S = 300.0
SECTIONS = ("packages", "packages-dev")
# Composer writes its own version here; everything else at the top of the lock must stay.
OWN_SETTINGS = (*SECTIONS, "_readme", "plugin-api-version")
# The rest of composer.json goes in as it is, so the lock's content-hash stays the repo's own.
DROPPED = ("scripts", "scripts-descriptions", "scripts-aliases", "config")
FLAGS = (
    "--with-dependencies", "--minimal-changes", "--no-install", "--no-scripts", "--no-plugins",
    "--no-audit", "--no-progress", "--no-ansi", "--no-interaction",
)  # fmt: skip
ENV = (
    ("HOME", "/tmp"), ("COMPOSER_HOME", "/tmp/composer"), ("COMPOSER_CACHE_DIR", "/dev/null"),
    ("COMPOSER_ROOT_VERSION", "1.0.0"), ("COMPOSER_NO_INTERACTION", "1"),
)  # fmt: skip
_BLOCKED = "Your requirements could not be resolved"
_LISTED = "affected by security advisories"  # Composer also asks packagist.org for the newest ones


def plan_composer(
    sca: ScaFinding,
    repo: Path,
    *,
    major_jumps: str,
    tests: TestPlan,
    relocker: Runner = run_relock,
) -> UpgradePlan:
    if PurePosixPath(sca.manifest).as_posix() != LOCK:
        raise UpgradeRefused(
            f"{sca.manifest}: autosp upgrades the repo's root {LOCK} only (where its tests "
            "install from)"
        )
    if not _NAME.fullmatch(sca.package):
        raise UpgradeRefused(f"invalid Composer package name {sca.package[:60]!r}")
    old = _checked(repo, LOCK)
    package = old.find(sca.package)
    if package is None or package.version != sca.current_version:
        raise UpgradeRefused(
            f"{LOCK} has {sca.package} at {package.version if package else 'no version'}, the "
            f"finding says {sca.current_version}"
        )
    target = choose_version(sca)
    _major(sca, target, major_jumps, "")
    manifest = clean_manifest(repo)
    if not image_present(tests.image):
        raise UpgradeRefused(
            f"the PHP {tests.php} image ({tests.image}) is not built; run: "
            "bash scripts/setup-test-images.sh"
        )
    old_raw = (repo / LOCK).read_bytes()

    def update(constraint: str, *more: str) -> tuple[tuple[str, ...], ComposerLock] | str:
        """One run: (command, the new lock), or Composer's reason why there is none."""
        return _update(sca.package, constraint, more, manifest, old_raw, tests.image, relocker)

    skipped = ""
    got_it = update(target.removeprefix("v"))
    if isinstance(got_it, str) and _LISTED in got_it:
        # Packagist lists a newer advisory for that version than the finding does: the next lowest
        # one of the same major that it doesn't list. This run's lock is only read for the version.
        major = composer_key(target)[0]
        asked = update(f">={target.removeprefix('v')},<{major + 1}", "--prefer-lowest")
        lowest = None if isinstance(asked, str) else asked[1].find(sca.package)
        if lowest is not None and composer_key(lowest.version) > composer_key(target):
            skipped, target = target, lowest.version
            got_it = update(target.removeprefix("v"))
    if isinstance(got_it, str):
        raise NeedsHumanChoice(
            f"Composer can't take {sca.package} {target} without a change autosp doesn't make (it "
            f"never widens a range): {got_it[:700]}"
        )
    command, new = got_it
    changes = compare(old, new, sca.package)
    new_text = _merged(old, new)
    got = new.find(sca.package)
    if got is None:
        raise UpgradeRefused(f"the new {LOCK} has no {sca.package}; refused (D-136)")
    if still := [a.label for a in sca.advisories if is_affected(got.version, a, sca.ecosystem)]:
        raise NeedsHumanChoice(f"Composer chose {got.version}, still affected by {still}")
    _major(sca, got.version, major_jumps, "Composer chose ")
    record = {
        "tool": "Composer, pinned in autosp's PHP image",
        "image": tests.image,
        "command": list(command),
        "lock": LOCK,
        "old_sha256": hashlib.sha256(old_raw).hexdigest(),
        "new_sha256": hashlib.sha256(new_text.encode()).hexdigest(),
        "changes": changes,
        **({"skipped": f"{skipped}: packagist.org lists it as affected"} if skipped else {}),
    }
    jump = major_jump(sca.current_version, got.version, sca.ecosystem)
    return _plan(sca, got.version, jump, new_text, record)


def _update(
    package: str,
    constraint: str,
    more: tuple[str, ...],
    manifest: dict[str, Any],
    old_raw: bytes,
    image: str,
    relocker: Runner,
) -> tuple[tuple[str, ...], ComposerLock] | str:
    command = (
        "php", "-d", "memory_limit=-1", f"{AUTOSP_DIR}/composer.phar", "update", package,
        "--with", f"{package}:{constraint}", *FLAGS, *more,
    )  # fmt: skip
    with job_workspace(prefix="autosp-relock-") as ws:
        (ws / "composer.json").write_text(json.dumps(manifest), "utf-8")
        (ws / LOCK).write_bytes(old_raw)
        readable_by_sandbox(ws)
        ws.chmod(0o777)  # Composer rewrites the lock as the sandbox user
        for path in ws.iterdir():
            path.chmod(0o666)
        result = relocker(
            SandboxSpec(
                image=image, command=command, workspace=ws, workspace_writable=True, env=ENV,
                memory="2g", tmpfs_size="256m", timeout_s=RELOCK_TIMEOUT_S,
            )
        )  # fmt: skip
        if result.timed_out or result.exit_code != 0:
            said = " ".join(((result.stderr or "") + "\n" + (result.stdout or "")).split())
            if _BLOCKED in said and not result.timed_out:
                return said[said.index(_BLOCKED) :]
            why = "it timed out" if result.timed_out else said[-400:]
            raise UpgradeRefused(f"`composer update` failed: {why}")
        return command, _checked(ws, f"the new {LOCK}")


def _checked(folder: Path, label: str) -> ComposerLock:
    """Every package from github.com, by commit (Task 118's checks)."""
    if (folder / LOCK).is_symlink():
        raise UpgradeRefused(f"{label} is a link")
    try:
        return read_lock(folder)
    except DepsError as exc:
        raise UpgradeRefused(f"{label}: {exc}; not upgraded (D-136)") from exc


def clean_manifest(repo: Path) -> dict[str, Any]:
    """composer.json without what runs code or changes how Composer works."""
    path = repo / "composer.json"
    if path.is_symlink() or not path.is_file():
        raise UpgradeRefused("composer.json not found at the repo root")
    try:
        root = json.loads(path.read_text("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise UpgradeRefused(f"composer.json can't be read: {exc}") from exc
    if not isinstance(root, dict):
        raise UpgradeRefused("composer.json is not a JSON object")
    if own := root.get("repositories"):
        found = own.values() if isinstance(own, dict) else own if isinstance(own, list) else [own]
        named = [str(r.get("url") or r) if isinstance(r, dict) else str(r) for r in found]
        raise UpgradeRefused(
            "composer.json takes packages from places of its own, autosp only from packagist.org: "
            + ", ".join(n[:80] for n in named[:5])
            + "; refused (D-136)"
        )
    config = root.get("config")
    platform = config.get("platform") if isinstance(config, dict) else None
    out = {k: v for k, v in root.items() if k not in DROPPED}
    if isinstance(platform, dict):  # part of the content-hash, and what the lock was made for
        out["config"] = {"platform": platform}
    return out


def _major(sca: ScaFinding, version: str, policy: str, how: str) -> None:
    jump = major_jump(sca.current_version, version, sca.ecosystem)
    if jump and policy == "review":
        raise NeedsHumanChoice(
            f"{how}{sca.package} {sca.current_version} -> {version} ({jump} majors) needs review "
            "under this tenant's policy"
        )


def _entries(lock: ComposerLock) -> dict[str, tuple[str, dict[str, Any]]]:
    return {e["name"]: (s, e) for s in SECTIONS for e in lock.data.get(s) or []}


def _needs(entries: dict[str, tuple[str, dict[str, Any]]], name: str) -> set[str]:
    """The package and everything it requires, all the way down, also through `replace` and
    `provide`."""
    offers: dict[str, set[str]] = {}
    for own, (_, entry) in entries.items():
        for key in (own, *(entry.get("replace") or {}), *(entry.get("provide") or {})):
            offers.setdefault(str(key).lower(), set()).add(own)
    seen, todo = {name}, [name]
    while todo:
        _, entry = entries.get(todo.pop(), ("", {}))
        for wanted in entry.get("require") or {}:
            for found in offers.get(str(wanted).lower(), set()) - seen:
                seen.add(found)
                todo.append(found)
    return seen


def _same_content(before: dict[str, Any], after: dict[str, Any]) -> bool:
    return all(_same(before, after, k) for k in _KEEP)


def _merged(old: ComposerLock, new: ComposerLock) -> str:
    """The repo's own lock with only the changed packages' entries new, as Composer writes it."""
    before = _entries(old)
    doc = dict(old.data)
    for section in SECTIONS:
        doc[section] = [
            before[e["name"]][1]
            if e["name"] in before and old.find(e["name"]) == new.find(e["name"])
            else e
            for e in new.data.get(section) or []
        ]
    return json.dumps(doc, indent=4, ensure_ascii=False) + "\n"


def _same(a: dict[str, Any], b: dict[str, Any], key: str) -> bool:
    """Older Composers write an empty setting as [], newer ones as {}."""
    return a.get(key) == b.get(key) or (a.get(key) in ([], {}) and b.get(key) in ([], {}))


def compare(old: ComposerLock, new: ComposerLock, name: str) -> list[dict[str, Any]]:
    """Every change between the locks; refuses one the package's new version doesn't need."""
    a, b = old.data, new.data
    if a.get("content-hash") != b.get("content-hash"):
        raise UpgradeRefused(
            f"{LOCK} is out of date with composer.json (its content-hash); run `composer update "
            "--lock` first; refused (D-136)"
        )
    if moved := [k for k in a.keys() | b.keys() if k not in OWN_SETTINGS and not _same(a, b, k)]:
        raise UpgradeRefused(f"the new {LOCK} changes {', '.join(sorted(moved))}; refused (D-136)")
    before, after = _entries(old), _entries(new)
    needed, was_needed = _needs(after, name), _needs(before, name)
    changes: list[dict[str, Any]] = []
    refused: list[str] = []
    people: list[str] = []
    for pkg in sorted(before.keys() | after.keys()):
        section, entry = before.get(pkg, ("", {}))
        new_section, now = after.get(pkg, ("", {}))
        x, y = old.find(pkg), new.find(pkg)
        if x == y and section == new_section and _same_content(entry, now):
            continue  # Composer refreshes descriptions, dates and links: `_merged` keeps the old
        changes.append(
            {
                "package": pkg,
                "from": x.version if x else None,
                "to": y.version if y else None,
                "commit": y.commit if y else None,
            }
        )
        what = f"{pkg} {x.version if x else '-'} -> {y.version if y else 'removed'}"
        if y is None:
            if pkg not in was_needed:
                refused.append(what)
            continue
        if pkg not in needed:
            refused.append(what)
        if y.kind == "composer-plugin" and (x is None or x.kind != y.kind):
            refused.append(f"{what} (a new Composer plugin)")
        if x is None:
            continue
        if section != new_section:
            refused.append(f"{what} (moved to {new_section})")
        if x.repo.lower() != y.repo.lower():
            refused.append(f"{what} (now from {y.repo or 'nowhere'}, was {x.repo or 'nowhere'})")
        if x.version == y.version:
            refused.append(f"{what} (same version, other content)")
        elif composer_key(y.version) < composer_key(x.version):
            refused.append(f"{what} (a downgrade)")
        elif pkg != name and major_jump(x.version, y.version, "Packagist"):
            people.append(what)
    if refused:
        raise UpgradeRefused(
            f"the new {LOCK} changes what {name} does not need: {'; '.join(refused[:10])}; "
            "refused (D-136)"
        )
    if people:
        raise NeedsHumanChoice(
            f"{name} would also take a new major version of: {'; '.join(people[:10])}"
        )
    return changes


# ---------- which tests use the package (D-012a) ----------

_COMMENT = re.compile(r"/\*.*?\*/|(?m:(?://|\#(?!\[)).*$)", re.S)


def namespaces(repo: Path, package: str) -> list[str]:
    """The package's own namespaces, from its autoload entry in the lock. None: only classes
    without one, or files; then no test can be shown to use it, and a person decides."""
    try:
        _, entry = _entries(read_lock(repo)).get(package, ("", {}))
    except DepsError:
        return []
    autoload = entry.get("autoload")
    found: set[str] = set()
    for kind in ("psr-4", "psr-0"):
        rules = autoload.get(kind) if isinstance(autoload, dict) else None
        found |= {str(k).rstrip("\\") for k in rules} if isinstance(rules, dict) else set()
    return sorted(n for n in found if re.fullmatch(r"\w+(\\\w+)*", n))


def tests_using(repo: Path, package: str) -> list[str]:
    """Test files that name a class of the package in code: `use Ns\\X` or `\\Ns\\X`."""
    from autosp.policy import is_protected
    from autosp.workspace import EXCLUDED

    if not (names := namespaces(repo, package)):
        return []
    alt = "|".join(re.escape(n) for n in names)
    used = re.compile(rf"(?mi)(?:^\s*use\s+(?:function\s+|const\s+)?\\?|\\)(?:{alt})\\[\w{{]")
    skip = {*EXCLUDED, "vendor", "node_modules"}
    hits = []
    for path in sorted(p for p in repo.rglob("*.php") if p.is_file() and not p.is_symlink()):
        rel = path.relative_to(repo)
        if skip & set(rel.parts) or not is_protected(rel.as_posix()):
            continue
        if used.search(_COMMENT.sub(" ", path.read_text("utf-8", errors="replace"))):
            hits.append(rel.as_posix())
    return hits
