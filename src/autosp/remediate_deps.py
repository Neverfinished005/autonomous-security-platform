"""Deterministic dependency upgrade (Task 017). No LLM involved.

Upgrades an exact pin (`name==X`) in a requirements file to the smallest listed fixed version
above X that clears EVERY advisory reported for the package (Task 030: one PR per package). Never
downgrades, never writes a range, and refuses anything it cannot compare safely (ranges, markers it
does not understand, non-numeric versions). When no single version clears every advisory, or a
major-version jump needs review under the tenant's policy, it raises NeedsHumanChoice: the pipeline
escalates with NEEDS_HUMAN_REVIEW and opens no PR.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from autosp.agents.blue import BluePatch
from autosp.ingest.sca import Advisory, ScaFinding

if TYPE_CHECKING:
    from autosp.testplan import TestPlan

_PIN = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*==\s*([0-9][0-9.]*)\s*(#.*)?$")


class UpgradeRefused(Exception):
    pass


class NeedsHumanChoice(UpgradeRefused):
    """No automatic upgrade is acceptable; a human must choose (NEEDS_HUMAN_REVIEW, no PR)."""


def norm_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def version_key(v: str) -> tuple[int, ...]:
    if not re.fullmatch(r"[0-9]+(\.[0-9]+)*", v):
        raise UpgradeRefused(f"cannot compare non-numeric version {v!r}")
    parts = [int(p) for p in v.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


_SEMVER = re.compile(r"v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?")


def semver_key(v: str) -> tuple[Any, ...]:
    """npm's order (SemVer 2.0 precedence): a pre-release sorts below its release; numeric
    pre-release parts below text ones; build metadata ignored (Task 102)."""
    m = _SEMVER.fullmatch(v)
    if m is None:
        raise UpgradeRefused(f"cannot compare version {v!r} as semver")
    pre = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in (m[4] or "").split(".") if p)
    return (int(m[1]), int(m[2]), int(m[3]), 0 if pre else 1, pre)


_COMPOSER = re.compile(
    r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?"
    r"(?:[._-]?(stable|alpha|a|beta|b|rc|patch|pl|p)[.-]?(\d+)?)?",
    re.I,
)
_STABILITY = {"a": -3, "alpha": -3, "b": -2, "beta": -2, "rc": -1, "p": 1, "pl": 1, "patch": 1}


def composer_key(v: str) -> tuple[Any, ...]:
    """Composer's order for released versions; a branch (dev-main, 1.x-dev) has none (Task 120)."""
    m = _COMPOSER.fullmatch(v)
    if m is None:
        raise UpgradeRefused(f"cannot compare version {v[:60]!r} as a Composer release")
    numbers = tuple(int(m[i] or 0) for i in range(1, 5))
    return (*numbers, _STABILITY.get((m[5] or "").lower(), 0), int(m[6] or 0))


_KEYS: dict[str, Callable[[str], tuple[Any, ...]]] = {
    "npm": semver_key,
    "Packagist": composer_key,
}


def key_for(ecosystem: str) -> Callable[[str], tuple[Any, ...]]:
    return _KEYS.get(ecosystem, version_key)


@dataclass(frozen=True)
class UpgradePlan:
    package: str
    from_version: str
    to_version: str
    manifest: str
    patch: BluePatch
    major_jump: int = 0  # how many major versions the upgrade crosses (0 = same major)
    lock: dict[str, Any] | None = None  # D-052: the lock tool's run and every change it made


def is_affected(version: str, advisory: Advisory, ecosystem: str = "PyPI") -> bool:
    """True if `version` falls in any of the advisory's affected ranges."""
    key = key_for(ecosystem)
    v = key(version)
    for r in advisory.ranges:
        if r.introduced not in (None, "0") and v < key(r.introduced):
            continue
        if r.fixed is not None and v >= key(r.fixed):
            continue
        if r.last_affected is not None and v > key(r.last_affected):
            continue
        return True
    return False


def major_jump(from_version: str, to_version: str, ecosystem: str = "PyPI") -> int:
    key = key_for(ecosystem)
    return max(0, int(key(to_version)[0]) - int(key(from_version)[0]))


def choose_version(sca: ScaFinding) -> str:
    """The smallest listed fixed version above the pin that no advisory's ranges include."""
    key = key_for(sca.ecosystem)
    current = key(sca.current_version)
    candidates = sorted((v for v in sca.fixed_versions if key(v) > current), key=key)
    if not candidates:
        if sca.advisories:
            raise NeedsHumanChoice(
                "no listed fixed version above the current pin for: "
                + ", ".join(a.label for a in sca.advisories)
            )
        raise UpgradeRefused("no advisory-listed fixed version above the current pin")
    for candidate in candidates:
        if not any(is_affected(candidate, a, sca.ecosystem) for a in sca.advisories):
            return candidate
    reasons = []
    for a in sca.advisories:
        if is_affected(candidates[-1], a, sca.ecosystem):
            reasons.append(f"{a.label} still affects {candidates[-1]}")
    raise NeedsHumanChoice("no single version clears every advisory (" + "; ".join(reasons) + ")")


def plan_upgrade(
    sca: ScaFinding,
    repo: Path,
    *,
    major_jumps: str = "allow",
    python: str | None = None,
    tests: TestPlan | None = None,
) -> UpgradePlan:
    """`python`: the version the repo's tests run on; a lock is re-resolved on it (Task 061).
    None: autosp's default version. `tests`: the repo's test plan; an npm lock is re-resolved
    with its Node image's npm (Task 102)."""
    if sca.ecosystem == "npm":
        from autosp.node import relock as npm_relock  # here: it imports this module
        from autosp.testplan import TestPlan

        return npm_relock.plan_npm(
            sca, repo, major_jumps=major_jumps, tests=tests or TestPlan(language="javascript")
        )
    if sca.ecosystem == "Packagist":  # Task 120 (D-136)
        from autosp.php import relock as composer_relock
        from autosp.testplan import TestPlan

        plan = tests or TestPlan("phpunit", language="php", dependencies=("auto",))
        return composer_relock.plan_composer(sca, repo, major_jumps=major_jumps, tests=plan)
    manifest = repo / sca.manifest
    if not sca.manifest or not manifest.is_file():
        raise UpgradeRefused(f"manifest {sca.manifest!r} not found")
    lines = manifest.read_text("utf-8").splitlines(keepends=True)
    current = version_key(sca.current_version)
    target = choose_version(sca)
    jump = major_jump(sca.current_version, target)
    if jump and major_jumps == "review":
        raise NeedsHumanChoice(
            f"major version jump {sca.current_version} -> {target} ({jump} majors) needs review "
            "under this tenant's policy"
        )
    from autosp import relock  # here: relock imports this module
    from autosp.testplan import DEFAULT_PYTHON

    if relock.is_lock(sca.manifest):
        tool_python = python or DEFAULT_PYTHON
        relock.require_tool_image(tool_python, sca.manifest)
        new = relock.relock(
            repo, sca.manifest, sca.package, sca.current_version, target, python=tool_python
        )
        if new.version != target:  # poetry takes the newest version its ranges allow
            if still := [a.label for a in sca.advisories if is_affected(new.version, a)]:
                raise NeedsHumanChoice(f"poetry chose {new.version}, affected by {still}")
            jump = major_jump(sca.current_version, new.version)
            if jump and major_jumps == "review":
                raise NeedsHumanChoice(
                    f"poetry chose {new.version}, a major version jump that needs review under "
                    "this tenant's policy"
                )
        return _plan(sca, new.version, jump, new.text, new.record)
    if "--hash=" in "".join(lines):  # D-052: pip-compile from the .in, else PyPI's own hashes
        pip = relock.pip_tools_input(repo, sca.manifest)
        rewrite = relock.relock_pip_tools if pip else relock.rehash_from_pypi
        new = rewrite(repo, sca.manifest, sca.package, sca.current_version, target)
        return _plan(sca, target, jump, new.text, new.record)

    hits = 0
    new_lines: list[str] = []
    for line in lines:
        body = line.rstrip("\r\n")
        newline = line[len(body) :]
        stripped = body.split("#", 1)[0].strip()
        name_match = re.match(r"^([A-Za-z0-9_.\-]+)", stripped)
        if name_match and norm_name(name_match.group(1)) == norm_name(sca.package):
            m = _PIN.match(body)
            if not m:
                raise UpgradeRefused(f"{sca.package} is not an exact '==' pin: {stripped!r}")
            if version_key(m.group(2)) != current:
                raise UpgradeRefused(
                    f"manifest pins {m.group(2)}, finding says {sca.current_version}"
                )
            comment = f"  {m.group(3)}" if m.group(3) else ""
            new_lines.append(f"{m.group(1)}=={target}{comment}{newline}")
            hits += 1
        else:
            new_lines.append(line)
    if hits != 1:
        raise UpgradeRefused(f"expected exactly one pin for {sca.package}, found {hits}")

    return _plan(sca, target, jump, "".join(new_lines))


def _plan(
    sca: ScaFinding,
    target: str,
    jump: int,
    new_text: str,
    lock: dict[str, Any] | None = None,
    also: dict[str, str] | None = None,
) -> UpgradePlan:
    """also: other files the upgrade rewrites (npm: package.json for a direct pin, D-108)."""
    restore = "the previous lock file" if lock else f"{sca.package}=={sca.current_version}"
    if also:
        restore += " and " + ", ".join(sorted(also))
    patch = BluePatch(
        diff="",
        root_cause_analysis=f"{sca.package}=={sca.current_version} is affected by "
        f"{', '.join(a.label for a in sca.advisories) or ', '.join(sca.advisory_ids)}; {target} "
        + (
            f"clears every one of them (lock rewritten by {lock['tool']})."
            if lock
            else "is the smallest listed fixed version that clears every one of them."
        ),
        affected_files=[sca.manifest, *sorted(also or {})],
        test_additions=[],
        patched_files={sca.manifest: new_text, **(also or {})},
        test_commands=[],
        test_results="",
        residual_concerns="Installing the new version is validated by the customer's CI on the "
        "pull request; the autosp sandbox is offline.",
        rollback_instructions=f"Restore {restore} in {sca.manifest}.",
    )
    return UpgradePlan(sca.package, sca.current_version, target, sca.manifest, patch, jump, lock)
