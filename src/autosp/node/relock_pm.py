"""pnpm and yarn 1 lock upgrades (Task 104, D-110, under D-108's conditions). No model is called.

The repo's own manager re-locks, at the major packageManager names (else the lock's own: pnpm 9,
yarn 1), from autosp's pinned copy in the Node image (docker/node-test/managers.json; no
corepack). It runs in run_relock's throwaway networked sandbox, given only package.json (without
packageManager and devEngines, which make pnpm fetch and run another pnpm) and the lock, against
registry.npmjs.org, scripts off. Only the lock (and package.json for a direct exact pin, rewritten
by autosp) is kept.

  pnpm: `pnpm update NAME --lockfile-only --ignore-scripts --no-save`.
  yarn 1: `yarn upgrade NAME` leaves an indirect copy where it was (checked, yarn 1.22.22), so
        the package's entries are removed from the lock copy and `yarn install --ignore-scripts`
        resolves them again within the ranges that asked for them.

Before the run: the old lock passes Task 104's checks, git/URL/path dependencies and workspaces are
refused, and every range that asks for an affected copy must allow its fix (package.json's, and
yarn's parents', which yarn.lock records), else a human chooses, naming who asks. pnpm's lock
records no parent ranges: a copy still affected after pnpm ran goes to a human, naming its parents.
After the run the new lock is untrusted: the same checks, the same settings and project entry, and
only the package's copies and what they now need may change or be added; nothing else changes or
is removed.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from itertools import zip_longest
from pathlib import Path, PurePosixPath
from typing import Any

from autosp.deps import DepsError
from autosp.ingest.sca import ScaFinding
from autosp.node import locks, npm, relock
from autosp.node.images import BUILD_DIR
from autosp.remediate_deps import (
    NeedsHumanChoice,
    UpgradePlan,
    UpgradeRefused,
    _plan,
    choose_version,
    major_jump,
    semver_key,
)
from autosp.sandbox import SandboxSpec, job_workspace, readable_by_sandbox
from autosp.sandbox import run as sandbox_run
from autosp.sandbox.docker_runner import run_relock
from autosp.testplan import TestPlan, image_present

PM_DIR = "/opt/autosp/pm"
MANAGERS: dict[str, dict[str, str]] = {
    k: v
    for k, v in json.loads((BUILD_DIR / "managers.json").read_text("utf-8")).items()
    if not k.startswith("_")
}
ENV = (
    *relock.NPM_ENV,
    ("YARN_CACHE_FOLDER", "/workspace/.yarn-cache"),
    ("YARN_ENABLE_TELEMETRY", "0"),
)
NOT_GIVEN = ("packageManager", "devEngines")  # pnpm 10 and 11 fetch and run the version named
# Fixed in code; NAME (checked against npm's name pattern) is the only other argument.
PNPM_FLAGS = ("--lockfile-only", "--ignore-scripts", "--no-save", f"--registry={npm.REGISTRY}")
YARN_FLAGS = ("--ignore-scripts", "--non-interactive", "--no-progress", "--no-default-rc",
              "--registry", npm.REGISTRY)  # fmt: skip


def plan_pm(
    sca: ScaFinding,
    repo: Path,
    chosen: locks.Chosen,
    *,
    major_jumps: str,
    tests: TestPlan,
    runner: relock.Runner = sandbox_run,
    relocker: relock.Runner = run_relock,
) -> UpgradePlan:
    """One manager run that clears every copy of the package the finding's advisories affect."""
    lock, pm = chosen.lock, chosen.manager
    if PurePosixPath(sca.manifest).as_posix() != lock:
        raise UpgradeRefused(
            f"{sca.manifest}: autosp upgrades the repo's root {lock} only (where its tests "
            "install from)"
        )
    if not npm.NAME.fullmatch(sca.package):
        raise UpgradeRefused(f"invalid npm package name {sca.package!r}")
    for name in ("pnpm-workspace.yaml", ".pnpmfile.cjs") if pm == "pnpm" else (".yarnrc",):
        if (repo / name).exists():
            raise UpgradeRefused(f"{name}: its settings would not reach {pm} here; refused (D-110)")
    pkg_raw = relock._read(repo, "package.json")
    pkg = relock._json(pkg_raw, "package.json")
    relock._refuse_non_registry(pkg)
    old_raw = relock._read(repo, lock)
    old = _graph(lock, old_raw, pkg, "")

    copies = {i: n.version for i, n in old.nodes.items() if n.name == sca.package}
    if sca.current_version not in copies.values():
        raise UpgradeRefused(
            f"{lock} has {sca.package} at {', '.join(sorted(set(copies.values()))) or 'no version'}"
            f", the finding says {sca.current_version}"
        )
    targets = {i: v for i, v in copies.items() if relock._affected(sca, v)}
    fixes = {i: choose_version(replace(sca, current_version=v)) for i, v in targets.items()}
    if bad := sorted(f for f in fixes.values() if not npm.VERSION.fullmatch(f)):
        raise UpgradeRefused(f"advisory fixed versions that aren't npm versions: {bad[:5]}")
    relock._major(sca, targets, fixes, major_jumps, "")

    new_pkg = dict(pkg)
    checks: list[tuple[str, str, str]] = []  # (who asks for it, range, the fix it must allow)
    for section in relock.ROOT_SECTIONS:
        spec = (pkg.get(section) or {}).get(sca.package)
        nid = old.root.get(sca.package)
        if spec is None or nid not in targets:
            continue
        if relock._EXACT.fullmatch(str(spec).strip()):
            new_pkg[section] = {**new_pkg[section], sca.package: fixes[nid]}  # D-108's direct pin
        else:
            checks.append(("package.json", str(spec), fixes[nid]))
    if pm == "yarn":
        checks += _yarn_parents(old_raw, old, sca.package, fixes)
    if not image_present(tests.image):
        raise UpgradeRefused(
            f"the Node {tests.node} image ({tests.image}) is not built; run: "
            "bash scripts/setup-test-images.sh"
        )
    if checks:
        relock._check_ranges(sca.package, checks, tests.image, runner)

    pkg_text = pkg_raw.decode("utf-8")
    if new_pkg != pkg:
        pkg_text = relock._edit_package_json(pkg_text, sca.package, pkg, new_pkg)
    given = (
        json.dumps({k: v for k, v in new_pkg.items() if k not in NOT_GIVEN}, indent=2) + "\n"
    ).encode()
    tool = MANAGERS[f"{pm}-{chosen.major}"]
    start = ("node", f"{PM_DIR}/{pm}-{chosen.major}/{tool['bin']}")
    if pm == "pnpm":
        lock_in = old_raw
        command: tuple[str, ...] = (*start, "update", sca.package, *PNPM_FLAGS)
    else:
        lock_in = _drop_entries(old_raw, set(targets))
        command = (*start, "install", *YARN_FLAGS)
    label = f"{pm} {tool['version']} {command[2]}"
    got_pkg, new_raw = _run(tests.image, command, label, given, lock, lock_in, relocker)
    if got_pkg != given:
        raise UpgradeRefused(f"{pm} changed package.json; refused (D-110)")
    new = _graph(lock, new_raw, new_pkg, "the new ")
    if pm == "pnpm":
        _same_pnpm_settings(old_raw, new_raw, sca.package)
    changes = _compare(old, new, sca.package, lock, tests.npm_skip_scripts)

    after = {i: n.version for i, n in new.nodes.items() if n.name == sca.package}
    if not after:
        raise UpgradeRefused(f"the new {lock} has no {sca.package}; refused (D-110)")
    if left := sorted(i for i, v in after.items() if relock._affected(sca, v)):
        who = sorted(
            {
                f"{n.name}@{n.version}"
                for n in new.nodes.values()
                if any(c in left for c in n.deps.values())
            }
            | ({"package.json"} if new.root.get(sca.package) in left else set())
        )
        raise NeedsHumanChoice(
            f"{pm} kept {', '.join(f'{sca.package}@{after[i]}' for i in left)} for "
            f"{', '.join(who) or 'nothing'}: its range must exclude the fix. autosp never widens a "
            "range or adds overrides, so a human chooses (D-110)"
        )
    # the version each old copy became: the project's copy is the project's; others, the highest
    top = after.get(new.root.get(sca.package, ""))
    highest = max(after.values(), key=semver_key)
    pairs = {i: top if top and i == old.root.get(sca.package) else highest for i in targets}
    relock._major(sca, targets, pairs, major_jumps, f"{pm} chose ")
    to = top or highest
    jump = max((major_jump(targets[i], v, "npm") for i, v in pairs.items()), default=0)
    record = {
        "tool": f"{pm} {tool['version']}",
        "image": tests.image,
        "command": list(command),
        "lock": lock,
        "old_sha256": hashlib.sha256(old_raw).hexdigest(),
        "new_sha256": hashlib.sha256(new_raw).hexdigest(),
        "changes": changes,
        "package_json_changed": new_pkg != pkg,
    }
    also = {"package.json": pkg_text} if new_pkg != pkg else None
    return _plan(sca, to, jump, new_raw.decode("utf-8"), record, also)


def _graph(lock: str, raw: bytes, pkg: dict[str, Any], label: str) -> locks.Graph:
    try:
        return locks.graph(lock, raw, pkg, None)
    except DepsError as exc:
        raise UpgradeRefused(f"{label}{lock}: {exc}; refused (D-110)") from exc


def _yarn_parents(
    raw: bytes, g: locks.Graph, name: str, fixes: dict[str, str]
) -> list[tuple[str, str, str]]:
    """yarn.lock records each parent's range: (parent, range, fix) for every affected copy."""
    entries = locks._yarn_entries(raw.decode("utf-8"))
    out = []
    for pid, parent in sorted(g.nodes.items()):
        for section in ("dependencies", "optionalDependencies"):
            want = (entries[pid].get(section) or {}).get(name)
            target = parent.deps.get(name)
            if want is not None and target in fixes:
                out.append((f"{parent.name}@{parent.version}", str(want), fixes[target]))
    return out


def _drop_entries(raw: bytes, ids: set[str]) -> bytes:
    """yarn.lock without the blocks of these entries (a block is named by its first spec)."""
    out, dropping = [], False
    for line in raw.decode("utf-8").splitlines(keepends=True):
        if line[:1] not in ("", " ", "#", "\n", "\r"):
            specs = [locks._unquote(k.strip()) for k in locks._YARN_KEY.findall(line.rstrip()[:-1])]
            dropping = bool(specs) and specs[0] in ids
        if not dropping:
            out.append(line)
    return "".join(out).encode("utf-8")


def _run(
    image: str,
    command: tuple[str, ...],
    label: str,
    pkg: bytes,
    lock: str,
    lock_raw: bytes,
    relocker: relock.Runner,
) -> tuple[bytes, bytes]:
    """The manager with internet on exactly the two files; its failure is an error, never a pass."""
    with job_workspace(prefix="autosp-relock-") as ws:
        (ws / "package.json").write_bytes(pkg)
        (ws / lock).write_bytes(lock_raw)
        readable_by_sandbox(ws)
        ws.chmod(0o777)  # the manager rewrites the lock as the sandbox user
        for path in ws.iterdir():
            path.chmod(0o666)
        result = relocker(
            SandboxSpec(
                image=image,
                command=command,
                workspace=ws,
                workspace_writable=True,
                env=ENV,
                memory="1g",
                tmpfs_size="512m",
                timeout_s=relock.RELOCK_TIMEOUT_S,
            )
        )
        if result.timed_out or result.exit_code != 0:
            output = ((result.stderr or "") + (result.stdout or "")).strip()
            raise UpgradeRefused(f"`{label}` failed: {output[-400:]}")
        return (ws / "package.json").read_bytes(), (ws / lock).read_bytes()


def _same_pnpm_settings(old_raw: bytes, new_raw: bytes, name: str) -> None:
    """Every top-level setting unchanged, and the project's entry except the package's own."""
    old, new = locks.load_yaml(old_raw, locks.PNPM), locks.load_yaml(new_raw, locks.PNPM)
    graphs = ("importers", "packages", "snapshots")
    if {k: v for k, v in old.items() if k not in graphs} != {
        k: v for k, v in new.items() if k not in graphs
    }:
        raise UpgradeRefused(f"the new {locks.PNPM} changes lock settings; refused (D-110)")

    def project(doc: dict[str, Any]) -> dict[str, Any]:
        """The entry with the package's own value blanked (its version may change; not added)."""
        entry = locks._dict(locks._dict(doc.get("importers")).get("."))
        return {
            s: {k: None if k == name else v for k, v in d.items()} if isinstance(d, dict) else d
            for s, d in entry.items()
        }

    if project(old) != project(new):
        raise UpgradeRefused(
            f"the new {locks.PNPM} changes the project's own entry; refused (D-110)"
        )


def _compare(
    old: locks.Graph, new: locks.Graph, name: str, lock: str, allowed_scripts: tuple[str, ...]
) -> list[dict[str, Any]]:
    """Package by package (name@version): what changed, refusing what the new copies don't need.
    Edges are compared too, except which version of the package itself they point at."""

    def specs(g: locks.Graph) -> dict[str, list[locks.Node]]:
        out: dict[str, list[locks.Node]] = {}
        for n in g.nodes.values():
            out.setdefault(f"{n.name}@{n.version}", []).append(n)
        return out

    def edges(g: locks.Graph, ns: list[locks.Node]) -> set[tuple[str, str]]:
        out = set()
        for n in ns:
            for key, nid in n.deps.items():
                t = g.nodes[nid]
                out.add((key, t.name if t.name == name else f"{t.name}@{t.version}"))
        return out

    before, after = specs(old), specs(new)
    needed, todo = set(), [i for i, n in new.nodes.items() if n.name == name]
    while todo:
        nid = todo.pop()
        if nid not in needed:
            needed.add(nid)
            todo += new.nodes[nid].deps.values()
    needed_specs = {f"{new.nodes[i].name}@{new.nodes[i].version}" for i in needed}
    refused: list[str] = []
    changes: list[dict[str, Any]] = []
    for spec in sorted(before.keys() | after.keys()):
        a, b = before.get(spec), after.get(spec)
        pkg = (a or b or [])[0].name
        if a and b:
            if {n.sha512 for n in a} != {n.sha512 for n in b}:
                refused.append(f"{spec} (its integrity changed)")
            elif edges(old, a) != edges(new, b) and pkg != name:
                refused.append(f"{spec} (its dependencies changed)")
        elif b and pkg != name:
            if spec not in needed_specs:
                refused.append(f"{spec} added")
            else:
                changes.append({"package": pkg, "path": lock, "from": None, "to": b[0].version})
        elif a and pkg != name:
            refused.append(f"{spec} removed")
        if b and any(n.install_script for n in b) and not (a and any(n.install_script for n in a)):
            if spec not in allowed_scripts:
                refused.append(f"{spec} (a new install script, not in {npm.SKIP_SETTING})")
    was = {n.version for n in old.nodes.values() if n.name == name}
    now = sorted({n.version for n in new.nodes.values() if n.name == name}, key=semver_key)
    gone = sorted(was - set(now), key=semver_key)
    came = [v for v in now if v not in was]
    for f, t in zip_longest(gone, came):  # old copies pair with new ones, lowest first
        if f and t and semver_key(t) < semver_key(f):
            refused.append(f"{name} {f} -> {t} (a downgrade)")
        changes.insert(0, {"package": name, "path": lock, "from": f, "to": t or now[-1]})
    if refused:
        raise UpgradeRefused(
            f"the new {lock} changes what {name} does not need: {'; '.join(refused[:10])}; "
            "refused (D-110)"
        )
    return changes
