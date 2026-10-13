"""Deterministic dependency upgrade (Task 017). No LLM involved.

Upgrades an exact pin (`name==X`) in a requirements file to the smallest advisory-listed fixed
version above X. Never downgrades, never writes a range, and refuses anything it cannot compare
safely (ranges, markers it does not understand, non-numeric versions).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from autosp.agents.blue import BluePatch
from autosp.ingest.sca import ScaFinding

_PIN = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*==\s*([0-9][0-9.]*)\s*(#.*)?$")


class UpgradeRefused(Exception):
    pass


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def version_key(v: str) -> tuple[int, ...]:
    if not re.fullmatch(r"[0-9]+(\.[0-9]+)*", v):
        raise UpgradeRefused(f"cannot compare non-numeric version {v!r}")
    parts = [int(p) for p in v.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


@dataclass(frozen=True)
class UpgradePlan:
    package: str
    from_version: str
    to_version: str
    manifest: str
    patch: BluePatch


def plan_upgrade(sca: ScaFinding, repo: Path) -> UpgradePlan:
    manifest = repo / sca.manifest
    if not sca.manifest or not manifest.is_file():
        raise UpgradeRefused(f"manifest {sca.manifest!r} not found")
    lines = manifest.read_text("utf-8").splitlines(keepends=True)
    current = version_key(sca.current_version)
    candidates = sorted(
        (v for v in sca.fixed_versions if version_key(v) > current), key=version_key
    )
    if not candidates:
        raise UpgradeRefused("no advisory-listed fixed version above the current pin")
    target = candidates[0]

    hits = 0
    new_lines: list[str] = []
    for line in lines:
        body = line.rstrip("\r\n")
        newline = line[len(body) :]
        stripped = body.split("#", 1)[0].strip()
        name_match = re.match(r"^([A-Za-z0-9_.\-]+)", stripped)
        if name_match and _norm(name_match.group(1)) == _norm(sca.package):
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

    new_text = "".join(new_lines)
    patch = BluePatch(
        diff="",
        root_cause_analysis=f"{sca.package}=={sca.current_version} is affected by "
        f"{', '.join(sca.advisory_ids)}; {target} is the smallest listed fixed version.",
        affected_files=[sca.manifest],
        test_additions=[],
        patched_files={sca.manifest: new_text},
        test_commands=[],
        test_results="",
        residual_concerns="Installing the new version is validated by the customer's CI on the "
        "pull request; the autosp sandbox is offline.",
        rollback_instructions=f"Restore {sca.package}=={sca.current_version} in {sca.manifest}.",
    )
    return UpgradePlan(sca.package, sca.current_version, target, sca.manifest, patch)
