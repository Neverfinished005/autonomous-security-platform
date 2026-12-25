"""npm lock upgrades (Task 102, D-108; D-052's shape for npm). No model is ever called.

npm resolves in run_relock, given only package.json and package-lock.json (never the source, the
repo's .npmrc or any token), against registry.npmjs.org, with --package-lock-only --ignore-scripts:
nothing is installed and no package code runs. Before that run, in code: the old lock passes Task
100's checks, git/URL/local-path dependencies and workspaces are refused by name, and every parent
of every affected copy must allow its fix (else a human chooses, naming the parent; autosp never
widens a range or adds overrides). After it, the new lock is untrusted: Task 100's checks again,
the same settings and root entry, and only copies of the package and what they now need changed.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path, PurePosixPath
from typing import Any

from autosp.deps import DepsError
from autosp.ingest.sca import ScaFinding
from autosp.node import npm
from autosp.remediate_deps import (
    NeedsHumanChoice,
    UpgradePlan,
    UpgradeRefused,
    _plan,
    choose_version,
    is_affected,
    major_jump,
    semver_key,
)
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace, readable_by_sandbox
from autosp.sandbox import run as sandbox_run
from autosp.sandbox.docker_runner import run_relock
from autosp.testplan import TestPlan, image_present

Runner = Callable[[SandboxSpec], SandboxResult]
Entries = dict[str, dict[str, Any]]

LOCK = "package-lock.json"
RELOCK_TIMEOUT_S = 300.0
# D-108: fixed in code. NAME is the only argument, checked against npm's name pattern.
FLAGS = (
    "--package-lock-only",
    "--ignore-scripts",
    "--no-audit",
    "--no-fund",
    f"--registry={npm.REGISTRY}",
)
# Two different missing files: npm refuses one file loaded as both user and global config.
NPM_ENV = (
    ("HOME", "/tmp"),
    ("NPM_CONFIG_USERCONFIG", "/nonexistent/autosp-user-npmrc"),
    ("NPM_CONFIG_GLOBALCONFIG", "/nonexistent/autosp-global-npmrc"),
    ("NPM_CONFIG_CACHE", "/tmp/npm-cache"),
    ("NPM_CONFIG_UPDATE_NOTIFIER", "false"),
)
SECTIONS = ("dependencies", "optionalDependencies", "peerDependencies")
ROOT_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
# npm's own semver (bundled with npm in the Node image), network none: {npm, in: [bool|null]}.
_IN_RANGE = (
    "const s = require('/usr/local/lib/node_modules/npm/node_modules/semver');"
    "const v = process.argv[1];"
    "const r = process.argv.slice(2).map(x => s.validRange(x) === null ? null : s.satisfies(v, x));"
    "console.log(JSON.stringify({npm: require('/usr/local/lib/node_modules/npm/package.json')"
    ".version, in: r}));"
)
_EXACT = re.compile(r"=?v?" + npm.VERSION.pattern)
_REGISTRY_SPEC = re.compile(r"[\w.*^~<>=| -]*")  # a semver range or a dist-tag, nothing else


def plan_npm(
    sca: ScaFinding,
    repo: Path,
    *,
    major_jumps: str,
    tests: TestPlan,
    runner: Runner = sandbox_run,
    relocker: Runner = run_relock,
) -> UpgradePlan:
    """One npm run that clears every copy of the package the finding's advisories affect. A pnpm or
    yarn repo (Task 104, D-110) is re-locked by its own manager (autosp.node.relock_pm)."""
    from autosp.node import locks, relock_pm  # here: they import this module

    try:
        chosen = locks.choose(repo)
    except DepsError as exc:
        raise UpgradeRefused(f"{exc}; not upgraded") from exc
    if chosen.manager != "npm":
        return relock_pm.plan_pm(
            sca,
            repo,
            chosen,
            major_jumps=major_jumps,
            tests=tests,
            runner=runner,
            relocker=relocker,
        )
    if PurePosixPath(sca.manifest).as_posix() != LOCK:
        raise UpgradeRefused(
            f"{sca.manifest}: autosp upgrades the repo's root package-lock.json only (where its "
            "tests install from)"
        )
    if (repo / "npm-shrinkwrap.json").is_file():
        raise UpgradeRefused("npm-shrinkwrap.json overrides package-lock.json; not upgraded")
    if not npm.NAME.fullmatch(sca.package):
        raise UpgradeRefused(f"invalid npm package name {sca.package!r}")
    pkg_raw = _read(repo, "package.json")
    pkg = _json(pkg_raw, "package.json")
    _refuse_non_registry(pkg)
    old_raw = _read(repo, LOCK)
    _check(old_raw, LOCK)
    old_doc = _json(old_raw, LOCK)
    old: Entries = old_doc["packages"]

    copies = {p: e["version"] for p, e in old.items() if p and _name(p, e) == sca.package}
    if sca.current_version not in copies.values():
        raise UpgradeRefused(
            f"{LOCK} has {sca.package} at {', '.join(sorted(set(copies.values()))) or 'no version'}"
            f", the finding says {sca.current_version}"
        )
    affected = {p: v for p, v in copies.items() if _affected(sca, v)}
    targets = {p: v for p, v in affected.items() if not old[p].get("inBundle")}
    if not targets:
        raise NeedsHumanChoice(
            f"every affected copy of {sca.package} ships inside another package "
            f"({', '.join(sorted(affected))}); npm can't upgrade it"
        )
    fixes = {p: choose_version(replace(sca, current_version=v)) for p, v in targets.items()}
    if bad := sorted(f for f in fixes.values() if not npm.VERSION.fullmatch(f)):
        raise UpgradeRefused(f"advisory fixed versions that aren't npm versions: {bad[:5]}")
    _major(sca, targets, fixes, major_jumps, "")

    root_specs = {s: dict(pkg.get(s) or {}) for s in ROOT_SECTIONS}
    new_pkg = dict(pkg)
    checks: list[tuple[str, str, str]] = []  # (who requires it, range, the fix it must allow)
    for parent, section, key, spec in _edges(old, root_specs):
        path = _resolve(old, parent, key)
        if path not in targets:
            continue
        want = spec.rsplit("@", 1)[-1] if spec.startswith("npm:") else spec
        if parent == "" and not spec.startswith("npm:") and _EXACT.fullmatch(spec.strip()):
            new_pkg[section] = {**new_pkg[section], key: fixes[path]}  # direct exact pin (D-108)
            continue
        who = "package.json" if parent == "" else f"{_name(parent, old[parent])}@"
        who += "" if parent == "" else f"{old[parent].get('version')} ({parent})"
        checks.append((who, want, fixes[path]))
    if not image_present(tests.image):
        raise UpgradeRefused(
            f"the Node {tests.node} image ({tests.image}) is not built; run: "
            "bash scripts/setup-test-images.sh"
        )
    npm_version = _check_ranges(sca.package, checks, tests.image, runner)

    pkg_text = pkg_raw.decode("utf-8")
    if new_pkg != pkg:
        pkg_text = _edit_package_json(pkg_text, sca.package, pkg, new_pkg)
    command = ("npm", "update", sca.package, *FLAGS)
    got_pkg, new_raw = _resolve_npm(tests.image, command, pkg_text.encode(), old_raw, relocker)
    if got_pkg != pkg_text.encode():
        raise UpgradeRefused("npm changed package.json; refused (D-108)")
    _check(new_raw, f"the new {LOCK}")
    new_doc = _json(new_raw, f"the new {LOCK}")
    changes = _compare(old_doc, new_doc, sca.package, new_pkg, tests.npm_skip_scripts)

    new_copies = {p: e["version"] for p, e in new_doc["packages"].items() if _is(p, e, sca)}
    if not new_copies:
        raise UpgradeRefused(f"the new {LOCK} has no {sca.package}; refused (D-108)")
    after = {p: new_copies[p] for p in targets if p in new_copies}  # a moved copy: Gate 1 reads it
    _major(sca, targets, after, major_jumps, "npm chose ")
    top = f"node_modules/{sca.package}"
    to = after.get(top) or max((after or new_copies).values(), key=semver_key)
    jump = max((major_jump(targets[p], v, "npm") for p, v in after.items()), default=0)
    record = {
        "tool": f"npm {npm_version}",
        "image": tests.image,
        "command": list(command),
        "lock": LOCK,
        "old_sha256": hashlib.sha256(old_raw).hexdigest(),
        "new_sha256": hashlib.sha256(new_raw).hexdigest(),
        "changes": changes,
        "package_json_changed": new_pkg != pkg,
    }
    also = {"package.json": pkg_text} if new_pkg != pkg else None
    return _plan(sca, to, jump, new_raw.decode("utf-8"), record, also)


def npm_copies(text: str, package: str, lock: str = LOCK) -> dict[str, str]:
    """path -> version for every copy of package in a package-lock.json text ({} if unreadable).
    pnpm-lock.yaml and yarn.lock: lock entry -> version (Task 104)."""
    from autosp.node import locks  # here: it imports this module

    if lock in (locks.PNPM, locks.YARN):
        return locks.copies(text, package, lock)
    try:
        entries = json.loads(text).get("packages") or {}
    except (ValueError, AttributeError):
        return {}
    return {
        p: str(e.get("version"))
        for p, e in entries.items()
        if p and isinstance(e, dict) and _name(p, e) == package
    }


def _read(repo: Path, name: str) -> bytes:
    path = repo / name
    if not path.is_file() or path.is_symlink():
        raise UpgradeRefused(f"{name} not found at the repo root")
    return path.read_bytes()


def _json(raw: bytes, label: str) -> dict[str, Any]:
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise UpgradeRefused(f"{label} can't be read: {exc}") from exc
    if not isinstance(data, dict):
        raise UpgradeRefused(f"{label} is not a JSON object")
    return data


def _check(raw: bytes, label: str) -> None:
    """Task 100's lock checks (registry tarballs, sha512, no links or local folders)."""
    try:
        npm.check_lock(LOCK, raw, None)
    except DepsError as exc:
        raise UpgradeRefused(f"{label}: {exc}; refused (D-108)") from exc


def _refuse_non_registry(pkg: dict[str, Any]) -> None:
    """git, URL and local-path dependencies, and workspaces, named before any run (D-108)."""
    bad = [f"workspaces {json.dumps(pkg['workspaces'])[:80]}"] if pkg.get("workspaces") else []
    for section in ROOT_SECTIONS:
        deps = pkg.get(section) or {}
        if not isinstance(deps, dict):
            bad.append(f"{section} is not an object")
            continue
        for name, spec in deps.items():
            text = str(spec)
            alias = text.startswith("npm:") and npm.NAME.fullmatch(text[4:].rsplit("@", 1)[0])
            if not isinstance(spec, str) or not (alias or _REGISTRY_SPEC.fullmatch(text)):
                bad.append(f"{name} ({text[:80]})")
    if bad:
        raise UpgradeRefused(
            "package.json has dependencies autosp only takes from the npm registry: "
            + ", ".join(bad[:10])
            + "; refused (D-108)"
        )


def _name(path: str, entry: dict[str, Any]) -> str:
    return str(entry.get("name") or path.rsplit("node_modules/", 1)[-1])


def _is(path: str, entry: dict[str, Any], sca: ScaFinding) -> bool:
    return bool(path) and _name(path, entry) == sca.package


def _affected(sca: ScaFinding, version: str) -> bool:
    if not sca.advisories:
        return version == sca.current_version
    return any(is_affected(version, a, "npm") for a in sca.advisories)


def _major(
    sca: ScaFinding, before: dict[str, str], after: dict[str, str], policy: str, how: str
) -> None:
    if policy != "review":
        return
    for path, version in after.items():
        if jump := major_jump(before[path], version, "npm"):
            raise NeedsHumanChoice(
                f"{how}{sca.package} {before[path]} -> {version} at {path} ({jump} majors) "
                "needs review under this tenant's policy"
            )


def _edges(
    entries: Entries, root_specs: dict[str, dict[str, Any]]
) -> list[tuple[str, str, str, str]]:
    """(parent path, section, dependency key, spec) for every declared dependency."""
    out = [(("", s, k, str(v))) for s, deps in root_specs.items() for k, v in deps.items()]
    for path, entry in entries.items():
        if path:
            for s in SECTIONS:
                out += [(path, s, k, str(v)) for k, v in (entry.get(s) or {}).items()]
    return out


def _resolve(entries: Entries, parent: str, key: str) -> str | None:
    """Where Node finds `key` from `parent`: the nearest node_modules/key walking up."""
    here: str | None = parent
    while here is not None:
        candidate = f"{here}/node_modules/{key}" if here else f"node_modules/{key}"
        if candidate in entries:
            return candidate
        if "/node_modules/" in here:
            here = here.rsplit("/node_modules/", 1)[0]
        else:
            here = "" if here else None
    return None


def _check_ranges(name: str, checks: list[tuple[str, str, str]], image: str, run: Runner) -> str:
    """NEEDS_HUMAN_REVIEW, naming the parent, when a range excludes the fix. Returns npm's
    version. One node run per fix version, in the Node image with no network."""
    npm_version = ""
    by_fix: dict[str, list[tuple[str, str]]] = {}
    for who, spec, fix in checks:
        by_fix.setdefault(fix, []).append((who, spec))
    for fix, pairs in sorted(by_fix.items()) or [("0.0.0", [])]:
        with job_workspace(prefix="autosp-range-") as ws:
            readable_by_sandbox(ws)
            result = run(
                SandboxSpec(
                    image=image,
                    command=("node", "-e", _IN_RANGE, fix, *(s for _, s in pairs)),
                    workspace=ws,
                    timeout_s=60.0,
                )
            )
        try:
            out = json.loads((result.stdout or "").strip().splitlines()[-1])
            inside, npm_version = out["in"], str(out["npm"])
        except (ValueError, IndexError, KeyError, TypeError):
            inside = None
        if result.exit_code != 0 or not isinstance(inside, list) or len(inside) != len(pairs):
            tail = (result.stderr or "")[-200:]
            raise UpgradeRefused(f"can't read the ranges for {name}: {tail!r}")
        blocked = [
            f"{who} requires {spec}"
            for (who, spec), ok in zip(pairs, inside, strict=True)
            if ok is not True
        ]
        if blocked:
            raise NeedsHumanChoice(
                f"{name} {fix} is outside the range: {'; '.join(blocked)}. autosp never widens a "
                "range or adds overrides, so a human chooses (D-108)"
            )
    return npm_version


def _edit_package_json(text: str, name: str, old: dict[str, Any], new: dict[str, Any]) -> str:
    """Rewrite only the direct pins that change, keeping the file's own formatting."""
    out = text
    for section in ROOT_SECTIONS:
        before, after = (old.get(section) or {}).get(name), (new.get(section) or {}).get(name)
        if before == after:
            continue
        pattern = re.compile(
            rf'("{re.escape(section)}"\s*:\s*\{{[^{{}}]*?"{re.escape(name)}"\s*:\s*")'
            rf'{re.escape(str(before))}"'
        )
        out, hits = pattern.subn(rf'\g<1>{after}"', out)  # after: a checked version
        if hits != 1:
            raise UpgradeRefused(f"can't rewrite {name} in package.json's {section}")
    if json.loads(out) != new:
        raise UpgradeRefused("package.json rewrite changed more than the pin; refused")
    return out


def _resolve_npm(
    image: str, command: tuple[str, ...], pkg: bytes, lock: bytes, relocker: Runner
) -> tuple[bytes, bytes]:
    """npm with internet on exactly the two files; its failure is an error, never a pass."""
    with job_workspace(prefix="autosp-relock-") as ws:
        (ws / "package.json").write_bytes(pkg)
        (ws / LOCK).write_bytes(lock)
        readable_by_sandbox(ws)
        ws.chmod(0o777)  # npm rewrites the lock as the sandbox user
        for path in ws.iterdir():
            path.chmod(0o666)
        result = relocker(
            SandboxSpec(
                image=image,
                command=command,
                workspace=ws,
                workspace_writable=True,
                env=NPM_ENV,
                memory="1g",
                tmpfs_size="512m",
                timeout_s=RELOCK_TIMEOUT_S,
            )
        )
        if result.timed_out or result.exit_code != 0:
            output = ((result.stderr or "") + (result.stdout or "")).strip()
            raise UpgradeRefused(f"`npm update` failed: {output[-400:]}")
        return (ws / "package.json").read_bytes(), (ws / LOCK).read_bytes()


def _compare(
    old_doc: dict[str, Any],
    new_doc: dict[str, Any],
    name: str,
    new_pkg: dict[str, Any],
    allowed_scripts: tuple[str, ...],
) -> list[dict[str, Any]]:
    """Every change between the locks; refuses one the package's new copies don't need."""
    settings = [k for k in old_doc.keys() | new_doc.keys() if k not in ("packages", "dependencies")]
    if any(old_doc.get(k) != new_doc.get(k) for k in settings):
        raise UpgradeRefused(f"the new {LOCK} changes lock settings; refused (D-108)")
    if "dependencies" in new_doc and not _legacy_ok(new_doc["dependencies"]):
        raise UpgradeRefused(f"the new {LOCK}'s v1 section names a non-registry source; refused")
    old, new = old_doc["packages"], new_doc["packages"]
    root = dict(old.get("", {}))
    for section in ROOT_SECTIONS:
        if name in (root.get(section) or {}):
            root[section] = {**root[section], name: (new_pkg.get(section) or {}).get(name)}
    if new.get("") != root:
        raise UpgradeRefused(f"the new {LOCK} changes the project's own entry; refused (D-108)")
    copies = {p for p, e in new.items() if p and _name(p, e) == name and new[p] != old.get(p)}
    needs, todo = set(copies), list(copies)
    while todo:
        path = todo.pop()
        for key in (k for s in SECTIONS for k in (new[path].get(s) or {})):
            found = _resolve(new, path, key)
            if found is not None and found not in needs:
                needs.add(found)
                todo.append(found)
    changes, refused = [], []
    for path in sorted(old.keys() | new.keys()):
        before, after = old.get(path), new.get(path)
        if not path or before == after:
            continue
        entry = after or before or {}
        pkg = _name(path, entry)
        change = {"package": pkg, "path": path}
        change |= {"from": (before or {}).get("version"), "to": (after or {}).get("version")}
        changes.append(change)
        what = f"{path} {change['from'] or '-'} -> {change['to'] or 'removed'}"
        if pkg == name:
            if before and after and semver_key(after["version"]) < semver_key(before["version"]):
                refused.append(f"{what} (a downgrade)")
        elif after is None or path not in needs:
            refused.append(what)
        if after and after.get("hasInstallScript") and not (before or {}).get("hasInstallScript"):
            spec = f"{pkg}@{after.get('version')}"
            if spec not in allowed_scripts:
                refused.append(f"{spec} (a new install script, not in {npm.SKIP_SETTING})")
    if refused:
        raise UpgradeRefused(
            f"the new {LOCK} changes what {name} does not need: {'; '.join(refused[:10])}; "
            "refused (D-108)"
        )
    return changes


def _legacy_ok(deps: object) -> bool:
    """lockfileVersion 2's v1 section (npm 6 reads it): registry tarballs only, all the way down."""
    if not isinstance(deps, dict):
        return False
    for entry in deps.values():
        if not isinstance(entry, dict):
            return False
        resolved = entry.get("resolved")
        if resolved is not None and not str(resolved).startswith(npm.REGISTRY):
            return False
        if "dependencies" in entry and not _legacy_ok(entry["dependencies"]):
            return False
    return True
