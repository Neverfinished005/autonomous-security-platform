"""Dependency-upgrade verification profile (Task 017, decision D-012a amending D-012).

Gate 2 (mutation re-probe) does not apply to version upgrades and is recorded as "n/a", never as a
pass. VERIFIED_FIXED requires ALL of:
  Gate 1  the manifest no longer pins the vulnerable version and pins an advisory-listed fixed one,
          and the osv-scanner re-scan passes or is explicitly "n/a" (osv_rescan.py, D-040);
  Gate 3  the regression suite passed (Task 009) AND at least one test imports the package.
If no test exercises the package, the outcome falls back to NEEDS_HUMAN_REVIEW (report and
escalation, no pull request). The sandbox is offline, so regression runs against the installed
environment; the upgraded version itself is validated by the customer's CI on the pull request.
"""

from __future__ import annotations

import ast
import json
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from autosp.agents.blue import BluePatch
from autosp.ingest.sca import ScaFinding
from autosp.models import Finding, VerificationOutcome
from autosp.node.relock import npm_copies
from autosp.php.relock import tests_using
from autosp.policy import is_protected
from autosp.relock import is_lock, locked_version
from autosp.remediate_deps import (
    UpgradeRefused,
    composer_key,
    is_affected,
    major_jump,
    semver_key,
    version_key,
)
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.sandbox import run as sandbox_run
from autosp.state_machine import Job, State, transition
from autosp.testing import RegressionOutcome, RegressionReport
from autosp.usage import UsageLog
from autosp.verifier.osv_rescan import OsvConfig, osv_rescan
from autosp.verifier.trigate import GateResult, VerificationResult, record_json
from autosp.workspace import EXCLUDED

VO = VerificationOutcome
PROFILE = "dependency-upgrade"
NOT_APPLICABLE = "Mutation check (Gate 2) does not apply to dependency upgrades (D-012a)."


_JS_TEST = {".js", ".cjs", ".mjs"}


def exercising_tests(repo: Path, import_names: tuple[str, ...], npm: bool = False) -> list[str]:
    """Test files (protected test paths) that import any of `import_names` (npm: JavaScript
    tests that require or import the package, Task 102)."""
    if npm:
        return _js_tests(repo, import_names)
    hits: list[str] = []
    for path in sorted(repo.rglob("*.py")):
        rel = path.relative_to(repo).as_posix()
        if any(part in EXCLUDED for part in path.relative_to(repo).parts):
            continue
        if not is_protected(rel):  # only real test files count
            continue
        try:
            tree = ast.parse(path.read_text("utf-8"))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                names = [node.module.split(".")[0]]
            if any(n in import_names for n in names):
                hits.append(rel)
                break
    return hits


def _js_tests(repo: Path, names: tuple[str, ...]) -> list[str]:
    alt = "|".join(re.escape(n) for n in names)
    used = re.compile(
        rf"""(?:require\s*\(|import\s*\(|\bfrom\s|\bimport\s)\s*['"](?:{alt})(?:/[^'"]*)?['"]"""
    )
    hits = []
    for path in sorted(p for p in repo.rglob("*") if p.suffix in _JS_TEST and p.is_file()):
        rel = path.relative_to(repo)
        if any(part in EXCLUDED for part in rel.parts) or not is_protected(rel.as_posix()):
            continue
        if used.search(path.read_text("utf-8", errors="replace")):
            hits.append(rel.as_posix())
    return hits


def _top(copies: dict[str, str], package: str) -> str | None:
    """The version shown for an npm package: its top-level copy, else its highest."""
    if not copies:
        return None
    return copies.get(f"node_modules/{package}") or max(copies.values(), key=semver_key)


def _pinned_version(text: str, package: str) -> str | None:
    norm = package.lower().replace("_", "-")
    for line in text.splitlines():
        body = line.split("#", 1)[0].strip()
        if "==" in body and body.split("==")[0].strip().lower().replace("_", "-") == norm:
            return re.split(r"[\s;\\]", body.split("==", 1)[1].strip(), maxsplit=1)[0]
    return None


def _composer_version(text: str, package: str) -> str | None:
    """The one version a composer.lock text has of the package."""
    try:
        doc = json.loads(text)
        found = [e for s in ("packages", "packages-dev") for e in doc.get(s) or []]
        (version,) = {str(e["version"]) for e in found if e["name"] == package}
    except (ValueError, KeyError, TypeError, AttributeError):
        return None
    return version


def verify_dependency_upgrade(
    finding: Finding,
    sca: ScaFinding,
    job: Job,
    original: Path,
    patch: BluePatch,
    regression: RegressionReport,
    *,
    runner: Callable[[SandboxSpec], SandboxResult] = sandbox_run,
    usage: UsageLog | None = None,
    osv: OsvConfig | None = None,
    now: datetime | None = None,
    lock: dict[str, Any] | None = None,
    installed: dict[str, Any] | None = None,
    tests_left_out: tuple[str, ...] = (),
) -> VerificationResult:
    """lock: the lock tool's record (D-052); installed: the wheels the regression ran with when
    dependencies are on (autosp.deps.prepared on the patched tree), else None."""
    if job.state is not State.RETEST:
        raise ValueError(f"job must be in RETEST, not {job.state}")
    transition(job, State.VERIFICATION)
    gates: list[GateResult] = []

    new_text = patch.patched_files.get(sca.manifest)
    npm, composer = sca.ecosystem == "npm", sca.ecosystem == "Packagist"
    read = locked_version if is_lock(sca.manifest) else _pinned_version
    pinned = read(new_text, sca.package) if new_text is not None and not npm else None
    key = composer_key if composer else version_key
    if composer:
        pinned = _composer_version(new_text or "", sca.package)
    still_affected: list[str] = []
    left: list[str] = []  # D-108: every copy of an npm package still affected, by path
    try:
        if npm:
            copies = npm_copies(new_text or "", sca.package, sca.manifest)
            pinned = _top(copies, sca.package)
            hit = {
                p: [a.label for a in sca.advisories if is_affected(v, a, "npm")]
                for p, v in copies.items()
            }
            if not sca.advisories:
                hit = {p: ["the finding"] for p, v in copies.items() if v == sca.current_version}
            left = [f"{p} ({copies[p]})" for p, labels in sorted(hit.items()) if labels]
            still_affected = sorted({label for labels in hit.values() for label in labels})
            ok_gone = bool(copies) and sca.current_version not in copies.values()
            ok_fixed = bool(copies) and not left
        else:
            ok_gone = pinned is not None and key(pinned) != key(sca.current_version)
            if sca.advisories:  # Task 030: the pin must clear every advisory for the package
                still_affected = [
                    a.label
                    for a in sca.advisories
                    if pinned and is_affected(pinned, a, sca.ecosystem)
                ]
                ok_fixed = pinned is not None and not still_affected
            else:
                ok_fixed = pinned is not None and any(
                    key(pinned) == key(f) for f in sca.fixed_versions
                )
    except UpgradeRefused:
        ok_fixed = ok_gone = False
    eco = sca.ecosystem
    jump = major_jump(sca.current_version, pinned, eco) if pinned and ok_gone else 0
    upgrade = {
        "package": sca.package,
        "from": sca.current_version,
        "to": pinned,
        "major_jump": jump,
        "advisories": [a.label for a in sca.advisories],
        **({"lock": lock} if lock else {}),
        **({"installed": installed} if installed else {}),
    }
    g1_detail = [f"{sca.package}: {sca.current_version} -> {pinned or 'not pinned'}"]
    if still_affected:
        g1_detail.append("pinned version is still affected by: " + ", ".join(still_affected))
    if left:
        g1_detail.append("copies still affected (NOT_FIXED, D-108): " + ", ".join(left))
    scan = osv_rescan(
        sca,
        original,
        patch,
        runner=runner,
        usage=usage or UsageLog(),
        job_id=job.job_id,
        finding_id=finding.finding_id,
        cfg=osv,
        now=now,
    )
    g1_detail += scan.details
    if not (ok_fixed and ok_gone):
        gates.append(GateResult("gate1", "fail", VO.NOT_FIXED, g1_detail))
    elif scan.outcome is not VO.VERIFIED_FIXED:
        status = "fail" if scan.outcome is VO.NOT_FIXED else "inconclusive"
        gates.append(GateResult("gate1", status, scan.outcome, g1_detail))
    else:
        gates.append(GateResult("gate1", "pass", VO.VERIFIED_FIXED, g1_detail))

    gates.append(GateResult("gate2", "n/a", VO.VERIFIED_FIXED, [NOT_APPLICABLE]))

    exercising = (
        tests_using(original, sca.package)
        if composer
        else exercising_tests(original, sca.import_names, npm)
    )
    g3_detail = [
        f"regression={regression.outcome.value}",
        *regression.reasons,
        "tests importing the package: " + (", ".join(exercising) or "none"),
        f"regression installed and ran {sca.package} {pinned} ("
        + (
            "npm packages fetched again from the patched lock, D-108)"
            if npm
            else "Composer packages fetched again by commit from the patched lock, D-136)"
            if composer
            else "wheels fetched again from the patched lock, D-052)"
        )
        if installed
        else "regression ran against the installed environment (offline sandbox); the upgraded "
        "version is validated by the customer's CI on the pull request",
    ]
    if regression.outcome is RegressionOutcome.FAIL:
        gates.append(GateResult("gate3", "fail", VO.REGRESSION, g3_detail))
    elif regression.outcome is RegressionOutcome.INCONCLUSIVE:
        gates.append(GateResult("gate3", "inconclusive", VO.INCONCLUSIVE, g3_detail))
    elif not exercising:
        g3_detail.append("no test exercises the package: falls back to report + escalation")
        gates.append(GateResult("gate3", "insufficient", VO.NEEDS_HUMAN_REVIEW, g3_detail))
    else:
        gates.append(GateResult("gate3", "pass", VO.VERIFIED_FIXED, g3_detail))

    order = [VO.NOT_FIXED, VO.REGRESSION, VO.INCONCLUSIVE, VO.NEEDS_HUMAN_REVIEW, VO.VERIFIED_FIXED]
    outcome = min((g.outcome for g in gates), key=order.index)
    result = VerificationResult(
        outcome=outcome,
        gates=gates,
        corpus_version="n/a",
        red_test_sha256=None,
        patch_sha256=patch.digest(),
        at=datetime.now(UTC).isoformat(),
        profile=PROFILE,
        rescan=scan.record,
        upgrade=upgrade,
        tests_left_out=tests_left_out,  # Task 106: a narrowed regression suite says so
    )
    job.verification = outcome
    finding.verification_record = record_json(result)
    transition(job, State.MERGE_REVIEW if outcome is VO.VERIFIED_FIXED else State.ESCALATED)
    return result
