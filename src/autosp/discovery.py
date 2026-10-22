"""Built-in scanning (Task 038, Phase D0.1, D-044): autosp runs Semgrep and osv-scanner itself.

Both scanners run on a copy of the repository already in scope, in the existing sandbox (no network,
read-only, non-root), with the same pinned images as the Gate 3 re-scans and autosp's own committed
Semgrep rules. Their output goes into the existing ingest path unchanged. No model is involved.

Honesty rules (D-044): a scan with no findings is NO_FINDINGS (report.py), never
"clean" or "secure"; a scanner that could not run is an error, never zero findings; the coverage
statement accompanies every discovery record.
"""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from autosp.ingest import parse_sarif
from autosp.ingest.sca import parse_osv
from autosp.models import Finding
from autosp.report import scanner_summary
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace
from autosp.sandbox import run as sandbox_run
from autosp.usage import SandboxUsage, UsageLog
from autosp.verifier.osv_rescan import OsvConfig, db_status, load_osv
from autosp.verifier.rescan import (
    RULES_DIR,
    ScannerConfig,
    load_scanner,
    readable_by_sandbox,
    rules_hash,
)
from autosp.workspace import EXCLUDED

STAGE = "discovery"
OSV_NO_PACKAGES = 128  # osv-scanner: no manifest or lock file it recognises
DEFAULT_SCAN_CWES = ("CWE-89", "CWE-79", "SCA")  # what the built-in scanners can find

Runner = Callable[[SandboxSpec], SandboxResult]


def coverage_statement(osv_db_date: str | None) -> str:
    """The fixed coverage line printed with every discovery record (founder, 2026-10-22)."""
    db = osv_db_date[:10] if osv_db_date else "unknown (database unavailable)"
    return (
        "Built-in coverage is narrow. Semgrep runs 2 autosp rules for Python only: SQL built from "
        "strings reaching execute() (CWE-89) and HTML built from unescaped input (CWE-79). No "
        "built-in rule detects IDOR or any other class. osv-scanner checks dependencies in "
        "manifest and lock files it recognises, against an offline database dated "
        f"{db}. These rules have been validated only on autosp's test apps. No findings does not "
        "mean the code is secure."
    )


@dataclass
class ScannerRun:
    name: str  # "semgrep" | "osv-scanner"
    version: str
    image: str
    ruleset: str  # Semgrep rules hash, or the OSV database date
    status: str  # "ok" | "error: <reason>"
    findings: int = 0
    note: str = ""

    def summary(self) -> str:
        return scanner_summary(asdict(self))


@dataclass
class Discovery:
    scanners: list[ScannerRun]
    coverage: str
    sarif: bytes | None = None  # Semgrep output, paths made repo-relative; None on error
    osv: bytes | None = None  # osv-scanner JSON; None on error or nothing to scan
    code_findings: list[Finding] = field(default_factory=list)
    dependency_findings: list[Finding] = field(default_factory=list)

    @property
    def any_error(self) -> bool:
        return any(not s.status.startswith("ok") for s in self.scanners)

    def record(self) -> dict[str, Any]:
        return {"scanners": [asdict(s) for s in self.scanners], "coverage": self.coverage}

    def lines(self) -> list[str]:
        return [*(s.summary() for s in self.scanners), self.coverage]


def _copy_repo(repo: Path, dest: Path) -> None:
    shutil.copytree(repo, dest, ignore=shutil.ignore_patterns(*EXCLUDED))


def _relative_sarif(raw: str) -> bytes:
    """Semgrep reports paths under the sandbox's `src/`; make them repo-relative, as a customer's
    own run from the repository root would, so finding ids match uploaded SARIF."""
    doc = json.loads(raw)
    for run in doc.get("runs") or []:
        for result in run.get("results") or []:
            for loc in result.get("locations") or []:
                art = (loc.get("physicalLocation") or {}).get("artifactLocation") or {}
                uri = str(art.get("uri", ""))
                for prefix in ("/workspace/src/", "src/"):
                    if uri.startswith(prefix):
                        art["uri"] = uri[len(prefix) :]
                        break
    return json.dumps(doc, sort_keys=True).encode()


def run_semgrep(
    repo: Path, *, runner: Runner, usage: UsageLog, job_id: str, scanner: ScannerConfig
) -> tuple[ScannerRun, bytes | None]:
    run = ScannerRun("semgrep", scanner.version, scanner.image, rules_hash(), "ok")
    with job_workspace(prefix="autosp-discover-") as ws:
        _copy_repo(repo, ws / "src")
        shutil.copytree(RULES_DIR, ws / "rules", ignore=shutil.ignore_patterns("*.md"))
        readable_by_sandbox(ws)
        spec = SandboxSpec(
            image=scanner.image,
            command=("semgrep", "scan", "--config", "rules", "--sarif", "--metrics=off",
                     "--disable-version-check", "--no-git-ignore", "--quiet", "src"),
            workspace=ws,
            env=(("HOME", "/tmp"),),
            memory=scanner.memory,
            tmpfs_size="256m",
            timeout_s=scanner.timeout_s,
        )  # fmt: skip
        try:
            result = runner(spec)
        except OSError:
            run.status = "error: scanner could not be started (is Docker running?)"
            return run, None
    usage.record(SandboxUsage(job_id, "-", STAGE, result.wall_seconds, float(spec.cpus)))
    if result.timed_out:
        run.status = "error: scanner timed out"
        return run, None
    if result.exit_code != 0:
        tail = " ".join(result.stderr.split())[-300:]
        run.status = f"error: scanner exited with code {result.exit_code}: {tail}".rstrip(": ")
        return run, None
    try:
        sarif = _relative_sarif(result.stdout)
        invocations = [
            i for r in json.loads(sarif).get("runs") or [] for i in r.get("invocations") or []
        ]
    except (json.JSONDecodeError, AttributeError):
        run.status = "error: scanner output was not SARIF"
        return run, None
    if any(i.get("executionSuccessful") is False for i in invocations):
        run.status = "error: scanner reported an unsuccessful run"
        return run, None
    return run, sarif


def run_osv(
    repo: Path, *, runner: Runner, usage: UsageLog, job_id: str, cfg: OsvConfig
) -> tuple[ScannerRun, bytes | None]:
    downloaded, problem = db_status(cfg)
    run = ScannerRun(
        "osv-scanner", cfg.version, cfg.image, f"database {downloaded or 'missing'}", "ok"
    )
    if problem:
        run.status = f"error: {problem}"
        return run, None
    with job_workspace(prefix="autosp-discover-osv-") as ws:
        _copy_repo(repo, ws / "src")
        shutil.copytree(cfg.db_dir, ws / "db")
        readable_by_sandbox(ws)
        spec = SandboxSpec(
            image=cfg.image,
            command=("scan", "source", "--offline", "--offline-vulnerabilities", "--format",
                     "json", "-r", "/workspace/src"),
            workspace=ws,
            env=(("HOME", "/tmp"), ("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY", "/workspace/db")),
            memory=cfg.memory,
            timeout_s=cfg.timeout_s,
        )  # fmt: skip
        try:
            result = runner(spec)
        except OSError:
            run.status = "error: osv-scanner could not be started (is Docker running?)"
            return run, None
    usage.record(SandboxUsage(job_id, "-", STAGE, result.wall_seconds, float(spec.cpus)))
    if result.timed_out:
        run.status = "error: osv-scanner timed out"
        return run, None
    if result.exit_code == OSV_NO_PACKAGES:
        run.note = "no manifest or lock file it recognises"
        return run, None
    if result.exit_code not in (0, 1):
        tail = " ".join(result.stderr.split())[-300:]
        run.status = f"error: osv-scanner exited with code {result.exit_code}: {tail}".rstrip(": ")
        return run, None
    try:
        json.loads(result.stdout or "{}")
    except json.JSONDecodeError:
        run.status = "error: osv-scanner output was not JSON"
        return run, None
    return run, (result.stdout or '{"results": []}').encode()


def discover(
    repo: Path,
    assessment_id: str,
    *,
    runner: Runner = sandbox_run,
    usage: UsageLog | None = None,
    job_id: str = "discovery",
    scanner: ScannerConfig | None = None,
    osv: OsvConfig | None = None,
) -> Discovery:
    """Run both scanners and parse their output with the existing ingest code. No model calls."""
    usage = usage or UsageLog()
    osv_cfg = osv or load_osv()
    sem, sarif = run_semgrep(repo, runner=runner, usage=usage, job_id=job_id,
                             scanner=scanner or load_scanner())  # fmt: skip
    dep, osv_raw = run_osv(repo, runner=runner, usage=usage, job_id=job_id, cfg=osv_cfg)
    found = Discovery([sem, dep], coverage_statement(db_status(osv_cfg)[0]), sarif, osv_raw)
    if sarif is not None:
        found.code_findings = parse_sarif(sarif, assessment_id).findings
        sem.findings = len(found.code_findings)
    if osv_raw is not None:
        found.dependency_findings = [f for f, _ in parse_osv(osv_raw, assessment_id, repo)]
        dep.findings = len(found.dependency_findings)
    return found
