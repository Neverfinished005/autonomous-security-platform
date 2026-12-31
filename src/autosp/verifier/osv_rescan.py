"""Gate 1 osv-scanner re-scan for dependency upgrades (Task 026, D-040).

osv-scanner (pinned image) scans the original and the upgraded manifest offline, inside the
sandbox, against a local copy of the OSV database (downloaded separately, never next to customer
code). Advisories are compared as alias groups, so GHSA, CVE and PYSEC ids for one issue count once.

  finding's advisory still reported on the upgraded manifest   -> NOT_FIXED
  the upgraded manifest has an advisory the original did not   -> NEEDS_HUMAN_REVIEW (no PR; a
                                                                  human picks the version)
  database missing or stale, scanner error, unparsable output  -> NEEDS_HUMAN_REVIEW, never a pass
  osv-scanner does not report the finding's advisory at all    -> "n/a": not re-checked (stated)
No model is involved.
"""

from __future__ import annotations

import json
import os
import shutil
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from autosp.agents.blue import BluePatch
from autosp.ingest.sca import ScaFinding
from autosp.models import VerificationOutcome
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace, readable_by_sandbox
from autosp.usage import SandboxUsage, UsageLog
from autosp.verifier.rescan import SCANNERS

STAGE = "verifier"
DB_META = "autosp-db.json"  # written by scripts/update-osv-db.sh: {"downloaded_at": ISO-8601}
VO = VerificationOutcome
Runner = Callable[[SandboxSpec], SandboxResult]
NOT_RECHECKED = "n/a: osv-scanner did not report this finding's advisory, so it was not re-checked"


@dataclass(frozen=True)
class OsvConfig:
    image: str
    version: str
    timeout_s: float
    memory: str
    db_dir: Path
    max_db_age_days: float


def load_osv(path: Path = SCANNERS) -> OsvConfig:
    s = tomllib.loads(path.read_text("utf-8"))["osv"]
    if "@sha256:" not in s["image"]:
        raise ValueError("scanners.toml: the osv-scanner image must be pinned by digest")
    db = os.environ.get("AUTOSP_OSV_DB_DIR") or s["db_dir"]
    return OsvConfig(
        s["image"],
        s["version"],
        float(s["timeout_s"]),
        s["memory"],
        Path(db).expanduser(),
        float(s["max_db_age_days"]),
    )


def db_status(cfg: OsvConfig, now: datetime | None = None) -> tuple[str | None, str]:
    """(download date, error). An empty error means the database is present and fresh enough."""
    meta = cfg.db_dir / DB_META
    if not (cfg.db_dir / "osv-scalibr").is_dir() or not meta.is_file():
        return None, f"OSV database missing at {cfg.db_dir} (run scripts/update-osv-db.sh)"
    try:
        downloaded = datetime.fromisoformat(json.loads(meta.read_text("utf-8"))["downloaded_at"])
    except (ValueError, KeyError, json.JSONDecodeError):
        return None, "OSV database metadata unreadable"
    age_days = ((now or datetime.now(UTC)) - downloaded).total_seconds() / 86400
    if age_days > cfg.max_db_age_days:
        return downloaded.isoformat(), (
            f"OSV database is {age_days:.1f} days old (max {cfg.max_db_age_days:g}); "
            "run scripts/update-osv-db.sh"
        )
    return downloaded.isoformat(), ""


Group = frozenset[str]


@dataclass
class OsvScan:
    ok: bool
    groups: dict[str, list[Group]]  # package name (lower) -> advisory alias groups
    error: str = ""


def _merge(groups: list[set[str]]) -> list[Group]:
    merged: list[set[str]] = []
    for g in groups:
        overlapping = [m for m in merged if m & g]
        for m in overlapping:
            g |= m
            merged.remove(m)
        merged.append(g)
    return [frozenset(m) for m in merged]


def parse_osv_output(result: SandboxResult) -> OsvScan:
    """osv-scanner exits 0 (nothing found) or 1 (found); anything else is an error."""
    if result.timed_out:
        return OsvScan(False, {}, "osv-scanner timed out")
    if result.exit_code not in (0, 1):
        tail = " ".join(result.stderr.split())[-300:]
        return OsvScan(False, {}, f"osv-scanner exited with code {result.exit_code}: {tail}")
    try:
        data = json.loads(result.stdout) if result.stdout.strip() else {"results": []}
    except json.JSONDecodeError:
        return OsvScan(False, {}, "osv-scanner output was not JSON")
    raw: dict[str, list[set[str]]] = {}
    for res in data.get("results") or []:
        for pkg in res.get("packages") or []:
            name = str(pkg["package"]["name"]).lower().replace("_", "-")
            for v in pkg.get("vulnerabilities") or []:
                raw.setdefault(name, []).append({str(v["id"]), *map(str, v.get("aliases") or [])})
    return OsvScan(True, {name: _merge(gs) for name, gs in raw.items()})


def label(group: Group) -> str:
    """A readable name for an alias group: prefer CVE, then GHSA, then anything else."""
    for prefix in ("CVE-", "GHSA-"):
        hits = sorted(i for i in group if i.startswith(prefix))
        if hits:
            return hits[0]
    return sorted(group)[0]


def scan_manifest(
    manifest_name: str,
    manifest_text: str,
    *,
    runner: Runner,
    usage: UsageLog,
    job_id: str,
    finding_id: str,
    cfg: OsvConfig,
) -> OsvScan:
    with job_workspace(prefix="autosp-osv-") as ws:
        target = ws / "src" / manifest_name
        target.parent.mkdir(parents=True)
        target.write_text(manifest_text, "utf-8")
        # A copy per scan, of the lock's ecosystem only (D-108: npm's is 226 MB, PyPI's 39 MB).
        npm_locks = ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock")
        eco = "npm" if manifest_name in npm_locks else "PyPI"  # pnpm and yarn: Task 104
        eco = "Packagist" if manifest_name == "composer.lock" else eco  # Task 120
        part = Path("osv-scalibr") / eco
        if (cfg.db_dir / part).is_dir():
            shutil.copytree(cfg.db_dir / part, ws / "db" / part)
            shutil.copy2(cfg.db_dir / DB_META, ws / "db" / DB_META)
        else:
            shutil.copytree(cfg.db_dir, ws / "db")
        readable_by_sandbox(ws)
        spec = SandboxSpec(
            image=cfg.image,
            command=(
                "scan",
                "source",
                "--offline",
                "--offline-vulnerabilities",
                "--format",
                "json",
                "-L",
                f"/workspace/src/{manifest_name}",
            ),
            workspace=ws,
            env=(("HOME", "/tmp"), ("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY", "/workspace/db")),
            memory=cfg.memory,
            timeout_s=cfg.timeout_s,
        )
        try:
            result = runner(spec)
        except OSError:
            return OsvScan(False, {}, "osv-scanner could not be started (is Docker running?)")
        usage.record(SandboxUsage(job_id, finding_id, STAGE, result.wall_seconds, float(spec.cpus)))
        return parse_osv_output(result)


@dataclass
class OsvRescan:
    status: str  # "pass" | "fail" | "n/a" | "error"
    outcome: VerificationOutcome
    details: list[str]
    record: dict[str, Any]


def compare(
    sca: ScaFinding, before: OsvScan, after: OsvScan, cfg: OsvConfig, db_date: str | None
) -> OsvRescan:
    record: dict[str, Any] = {
        "kind": "osv",
        "scanner": f"osv-scanner {cfg.version}",
        "image": cfg.image,
        "db_downloaded_at": db_date,
    }
    if not before.ok or not after.ok:
        error = before.error or after.error
        record.update(status="error", error=error)
        return OsvRescan(
            "error", VO.NEEDS_HUMAN_REVIEW, [f"osv re-scan: error ({error}); not a pass"], record
        )
    pkg = sca.package.lower().replace("_", "-")
    finding_ids = set(sca.advisory_ids)
    before_all = {g for gs in before.groups.values() for g in gs}
    finding_groups = [g for g in before.groups.get(pkg, []) if g & finding_ids]
    still = [g for g in after.groups.get(pkg, []) if g & finding_ids]
    new = [
        (name, g)
        for name, gs in after.groups.items()
        for g in gs
        if not any(g & b for b in before_all)
    ]
    remaining = [
        g
        for g in after.groups.get(pkg, [])
        if not g & finding_ids and any(g & b for b in before_all)
    ]
    record.update(
        finding_rechecked=bool(finding_groups),
        advisories_before=sorted(label(g) for g in before_all),
        advisories_after=sorted(label(g) for gs in after.groups.values() for g in gs),
        finding_still_reported=sorted(label(g) for g in still),
        new_advisories=sorted(f"{name}: {label(g)}" for name, g in new),
        preexisting_remaining=sorted(label(g) for g in remaining),
    )
    details: list[str] = []
    if not finding_groups:
        details.append(f"osv re-scan: {NOT_RECHECKED}")
    elif still:
        details.append(
            "osv re-scan: finding's advisory still reported: " + ", ".join(map(label, still))
        )
    else:
        details.append("osv re-scan: finding's advisory no longer reported")
    if new:
        details.append(
            "osv re-scan: the upgraded manifest has new advisories: "
            + "; ".join(f"{n}: {label(g)}" for n, g in new)
            + " (a human picks the version)"
        )
    if remaining:
        details.append(
            "osv re-scan: advisories already present before the upgrade remain: "
            + ", ".join(map(label, remaining))
        )

    if finding_groups and still:
        status, outcome = "fail", VO.NOT_FIXED
    elif new:
        status, outcome = "fail", VO.NEEDS_HUMAN_REVIEW
    elif not finding_groups:
        status, outcome = "n/a", VO.VERIFIED_FIXED  # manifest check decides; stated explicitly
    else:
        status, outcome = "pass", VO.VERIFIED_FIXED
    record["status"] = status
    return OsvRescan(status, outcome, details, record)


def osv_rescan(
    sca: ScaFinding,
    original: Path,
    patch: BluePatch,
    *,
    runner: Runner,
    usage: UsageLog,
    job_id: str,
    finding_id: str,
    cfg: OsvConfig | None = None,
    now: datetime | None = None,
) -> OsvRescan:
    osv = cfg or load_osv()
    db_date, db_error = db_status(osv, now)
    if db_error:
        failed = OsvScan(False, {}, db_error)
        return compare(sca, failed, failed, osv, db_date)
    original_text = (original / sca.manifest).read_text("utf-8")
    patched_text = patch.patched_files.get(sca.manifest) or original_text
    common: dict[str, Any] = {
        "runner": runner,
        "usage": usage,
        "job_id": job_id,
        "finding_id": finding_id,
        "cfg": osv,
    }
    name = Path(sca.manifest).name
    before = scan_manifest(name, original_text, **common)
    after = scan_manifest(name, patched_text, **common) if before.ok else before
    return compare(sca, before, after, osv, db_date)
