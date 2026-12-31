"""Built-in scanning (Task 038, Phase D0.1, D-044): autosp runs Semgrep and osv-scanner itself.

Both scanners run on a copy of the repository already in scope, in the existing sandbox (no network,
read-only, non-root), with the same pinned images as the Gate 3 re-scans and autosp's own committed
Semgrep rules. Their output goes into the existing ingest path unchanged. No model is involved.

Honesty rules (D-044): a scan with no findings is NO_FINDINGS (report.py), never
"clean" or "secure"; a scanner that could not run is an error, never zero findings; the coverage
statement accompanies every discovery record.

Task 065 (D-053): for autosp's own open-source outreach, an operator can add CodeQL with
`--codeql OWNER/NAME`. It runs only after codeql.check_repository allows it (public, OSI-licensed,
clean checkout of a commit hosted on GitHub.com); a refusal is a scanner error, never zero findings.

Task 112 (D-119): a repo whose language setting is JavaScript gets JavaScript's rules and its own
coverage statement (node/discover.py). Every other language is scanned as before.
"""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any

from autosp import codeql as cq
from autosp.ingest import parse_sarif
from autosp.ingest.sca import parse_osv
from autosp.models import Finding
from autosp.report import scanner_summary
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace, readable_by_sandbox
from autosp.sandbox import run as sandbox_run
from autosp.testplan import image_present
from autosp.usage import SandboxUsage, UsageLog
from autosp.verifier.osv_rescan import OsvConfig, db_status, load_osv
from autosp.verifier.rescan import (
    RULES_DIR,
    ScannerConfig,
    copy_rules,
    load_scanner,
    rules_hash,
)
from autosp.workspace import EXCLUDED

STAGE = "discovery"
OSV_NO_PACKAGES = 128  # osv-scanner: no manifest or lock file it recognises
DEFAULT_SCAN_CWES = ("CWE-89", "CWE-79", "SCA")  # what the built-in scanners can find
# Gate 3 re-scan only (founder, 2026-12-22): CWE-78 findings come from customers' SARIF and CodeQL
# outreach, never from `--scan`.
RESCAN_ONLY_RULES = ("cwe78.yml",)
CODEQL_PYTHON_ONLY = "--codeql has Python queries only: not for a JavaScript repository (D-053)"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

Runner = Callable[[SandboxSpec], SandboxResult]


def _osv_coverage(osv_db_date: str | None) -> str:
    db = osv_db_date[:10] if osv_db_date else "unknown (database unavailable)"
    return (
        "osv-scanner checks dependencies in manifest and lock files it recognises, against an "
        f"offline database dated {db}."
    )


def coverage_statement(osv_db_date: str | None, codeql: cq.CodeqlConfig | None = None) -> str:
    """The fixed coverage line printed with every discovery record (founder, 2026-10-22), plus
    one sentence when CodeQL ran (Task 065)."""
    line = (
        "Built-in coverage is narrow. Semgrep runs 2 autosp rules for Python only: SQL built from "
        "strings reaching execute() (CWE-89) and HTML built from unescaped input (CWE-79). No "
        f"built-in rule detects IDOR or any other class. {_osv_coverage(osv_db_date)} These rules "
        "have been validated only on autosp's test apps. No findings does not mean the code is "
        "secure."
    )
    if codeql is not None:
        line += (
            f" CodeQL {codeql.version} ran GitHub's default code-scanning queries for Python "
            f"({codeql.suite}) on this public open-source repository, for autosp's outreach only."
        )
    return line


@dataclass
class ScannerRun:
    name: str  # "semgrep" | "osv-scanner" | "codeql"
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
    # One SARIF document with a run per code scanner that succeeded (Semgrep, CodeQL), paths
    # repo-relative; None when none did.
    sarif: bytes | None = None
    osv: bytes | None = None  # osv-scanner JSON; None on error or nothing to scan
    code_findings: list[Finding] = field(default_factory=list)
    dependency_findings: list[Finding] = field(default_factory=list)
    codeql: dict[str, str] | None = None  # Task 065: the licence evidence CodeQL ran on
    language: str | None = None  # Task 112: set, with `files`, for JavaScript only
    files: dict[str, Any] | None = None  # how many files were checked, and left out by reason
    flow: dict[str, Any] | None = None  # Task 116 (D-126): what was followed, and what was not
    # Task 120 (D-134), PHP: every result whose source isn't shown; None for other languages
    worth_checking: list[dict[str, Any]] | None = None
    rest: bytes | None = None  # those results as SARIF, fixed only when the operator asks

    @property
    def any_error(self) -> bool:
        return any(not s.status.startswith("ok") for s in self.scanners)

    def record(self) -> dict[str, Any]:
        rec: dict[str, Any] = {
            "scanners": [asdict(s) for s in self.scanners],
            "coverage": self.coverage,
        }
        if self.codeql is not None:
            rec["codeql"] = self.codeql
        if self.language is not None:
            rec.update(language=self.language, files=self.files)
        if self.flow is not None:
            rec["flow"] = self.flow
        if self.worth_checking is not None:
            rec["worth_checking"] = self.worth_checking
        return rec

    def lines(self) -> list[str]:
        out = [*(s.summary() for s in self.scanners), self.coverage]
        if self.worth_checking is not None:
            out.append(
                f"Likely bugs: {len(self.code_findings)}, a request value followed to each. "
                f"Worth checking: {len(self.worth_checking)}, listed below; not sent to fixing."
            )
            out += [
                f"- worth checking: {w['cwe']} {w['file']}:{w['line']}: {w['why']}"
                for w in self.worth_checking
            ]
        return out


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
    with job_workspace(prefix="autosp-discover-") as ws:
        _copy_repo(repo, ws / "src")
        rules = ws / "rules"
        copy_rules(RULES_DIR, rules, *RESCAN_ONLY_RULES)
        run = ScannerRun("semgrep", scanner.version, scanner.image, rules_hash(rules), "ok")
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


def run_codeql(
    repo: Path,
    slug: str,
    *,
    runner: Runner,
    usage: UsageLog,
    job_id: str,
    cfg: cq.CodeqlConfig,
    get: cq.GitHubGet = cq.github_get,
    image_ok: Callable[[str], bool] = image_present,
) -> tuple[ScannerRun, bytes | None, dict[str, str] | None]:
    """Task 065: CodeQL on a public open-source repository, after the licence check allows it.
    Returns the scanner run, its SARIF (None on refusal or error) and the licence evidence."""
    image = cq.image_tag(cfg)
    ruleset = f"{cfg.suite} (bundle sha256:{cfg.bundle_sha256[:16]})"
    run = ScannerRun("codeql", cfg.version, image, ruleset, "ok")
    try:
        evidence = cq.check_repository(slug, repo, cfg, get=get)
    except cq.CodeqlRefused as exc:
        run.status = f"error: refused: {exc}"
        return run, None, None
    run.note = (
        f"{evidence.repository} at {evidence.commit[:12]}, public, licence {evidence.licence}"
    )
    if not image_ok(image):
        run.status = "error: the CodeQL image is not built (run scripts/setup-codeql.sh)"
        return run, None, evidence.as_dict()
    raw: str | None = None
    with job_workspace(prefix="autosp-discover-codeql-") as ws:
        _copy_repo(repo, ws / "src")
        cq.prepare_workspace(ws)
        spec = cq.analysis_spec(ws, image, cfg)
        try:
            result = runner(spec)
        except OSError:
            run.status = "error: CodeQL could not be started (is Docker running?)"
            return run, None, evidence.as_dict()
        out = ws / cq.SARIF_PATH
        if out.is_file():
            raw = out.read_text("utf-8")
    usage.record(SandboxUsage(job_id, "-", STAGE, result.wall_seconds, float(spec.cpus)))
    if result.timed_out:
        run.status = "error: CodeQL timed out"
        return run, None, evidence.as_dict()
    if result.exit_code != 0:
        tail = " ".join((result.stderr or result.stdout).split())[-300:]
        run.status = f"error: CodeQL exited with code {result.exit_code}: {tail}".rstrip(": ")
        return run, None, evidence.as_dict()
    if raw is None:
        run.status = "error: CodeQL wrote no SARIF"
        return run, None, evidence.as_dict()
    try:
        doc = json.loads(raw)
        invocations = [i for r in doc.get("runs") or [] for i in r.get("invocations") or []]
    except (json.JSONDecodeError, AttributeError):
        run.status = "error: CodeQL output was not SARIF"
        return run, None, evidence.as_dict()
    if any(i.get("executionSuccessful") is False for i in invocations):
        run.status = "error: CodeQL reported an unsuccessful run"
        return run, None, evidence.as_dict()
    return run, json.dumps(doc, sort_keys=True).encode(), evidence.as_dict()


def with_worth_checking(found: Discovery) -> Discovery:
    """The same scan with its second group sent to fixing too (Task 120, --fix-worth-checking)."""
    if found.rest is None:
        return found
    return replace(found, sarif=merge_sarif([s for s in (found.sarif, found.rest) if s]))


def merge_sarif(documents: list[bytes]) -> bytes | None:
    """One SARIF 2.1.0 document holding every run of the given documents, in order. Finding ids
    don't change: the ingest key includes the tool, so runs of different tools never collide."""
    if not documents:
        return None
    if len(documents) == 1:
        return documents[0]
    runs = [r for d in documents for r in json.loads(d).get("runs") or []]
    return json.dumps({"version": "2.1.0", "$schema": SARIF_SCHEMA, "runs": runs}).encode()


def discover(
    repo: Path,
    assessment_id: str,
    *,
    runner: Runner = sandbox_run,
    usage: UsageLog | None = None,
    job_id: str = "discovery",
    scanner: ScannerConfig | None = None,
    osv: OsvConfig | None = None,
    codeql_repo: str | None = None,
    codeql: cq.CodeqlConfig | None = None,
    github_get: cq.GitHubGet = cq.github_get,
    codeql_image_ok: Callable[[str], bool] = image_present,
    language: str = "python",
    follow_calls: bool = False,
    browser_pages: bool = False,
) -> Discovery:
    """Run the scanners and parse their output with the existing ingest code. No model calls.
    CodeQL runs only when the operator named the GitHub repository (`codeql_repo`, Task 065).
    language: the operator's setting, never guessed from the repo; it picks Semgrep's rules.
    follow_calls: also follow request values between functions (Task 116, D-126; JavaScript).
    browser_pages: also check browser code (Task 116, D-127; JavaScript)."""
    usage = usage or UsageLog()
    osv_cfg = osv or load_osv()
    files: dict[str, Any] | None = None
    if language == "javascript":
        from autosp.node import discover as javascript

        if codeql_repo is not None:
            raise ValueError(CODEQL_PYTHON_ONLY)
        sem, sarif, files = javascript.run_semgrep(
            repo, runner=runner, usage=usage, job_id=job_id, scanner=scanner or load_scanner()
        )
        coverage = javascript.coverage(
            _osv_coverage(db_status(osv_cfg)[0]), follow_calls, browser_pages
        )
    elif language == "php":
        from autosp.php import discover as php

        if codeql_repo is not None:
            raise ValueError(CODEQL_PYTHON_ONLY)
        sem, sarif, files = php.run_semgrep(
            repo, runner=runner, usage=usage, job_id=job_id, scanner=scanner or load_scanner()
        )
        coverage = php.coverage(_osv_coverage(db_status(osv_cfg)[0]))
    else:
        sem, sarif = run_semgrep(repo, runner=runner, usage=usage, job_id=job_id,
                                 scanner=scanner or load_scanner())  # fmt: skip
        coverage = ""
    scanners = [sem]
    flow_run, flow_sarif, flow_record = None, None, None
    if follow_calls and language == "javascript":
        from autosp.node import flow

        flow_run, flow_sarif, sarif, flow_record = flow.scan(
            repo, sarif, runner=runner, usage=usage, job_id=job_id
        )
        scanners.append(flow_run)
    page_run, page_sarif = None, None
    if browser_pages and language == "javascript":
        page_run, page_sarif, page_files = javascript.run_semgrep(
            repo, runner=runner, usage=usage, job_id=job_id, scanner=scanner or load_scanner(),
            pages=True,
        )  # fmt: skip
        if (files or {}).get("checked") == 0 and page_files["checked"]:
            scanners[0].status = "ok"  # browser code only: checked by the other rules
        scanners.append(page_run)
        files = {**(files or {}), "browser": page_files}
    split = None
    if language == "php":  # Task 120 (D-134): which results are likely bugs
        from autosp.php import flow as php_flow

        split = php_flow.scan(repo, sarif, runner=runner, usage=usage, job_id=job_id)
        flow_run, flow_sarif, sarif = split.run, split.likely, split.semgrep
        flow_record = split.record
        scanners.append(flow_run)
    codeql_sarif: bytes | None = None
    evidence: dict[str, str] | None = None
    cq_cfg: cq.CodeqlConfig | None = None
    cq_run: ScannerRun | None = None
    if codeql_repo is not None:
        cq_cfg = codeql or cq.load_codeql()
        cq_run, codeql_sarif, evidence = run_codeql(
            repo, codeql_repo, runner=runner, usage=usage, job_id=job_id, cfg=cq_cfg,
            get=github_get, image_ok=codeql_image_ok,
        )  # fmt: skip
        scanners.append(cq_run)
    if language == "php":  # Task 120: often two databases, npm's and Packagist's (it needs 2 GB)
        osv_cfg = replace(osv_cfg, memory="3g")
    dep, osv_raw = run_osv(repo, runner=runner, usage=usage, job_id=job_id, cfg=osv_cfg)
    scanners.append(dep)
    ran = cq_cfg if codeql_sarif is not None else None
    found = Discovery(
        scanners,
        coverage or coverage_statement(db_status(osv_cfg)[0], ran),
        merge_sarif([d for d in (sarif, flow_sarif, page_sarif, codeql_sarif) if d is not None]),
        osv_raw,
        codeql=evidence,
        language=language if files is not None else None,
        files=files,
        flow=flow_record,
        worth_checking=None if split is None else split.worth_checking,
        rest=None if split is None else split.rest,
    )
    if page_run is not None and page_sarif is not None:
        page_run.findings = len(parse_sarif(page_sarif, assessment_id).findings)
    if flow_run is not None and flow_sarif is not None:
        flow_run.findings = len(parse_sarif(flow_sarif, assessment_id).findings)
    if sarif is not None:
        sem.findings = len(parse_sarif(sarif, assessment_id).findings)
    if cq_run is not None and codeql_sarif is not None:
        cq_run.findings = len(parse_sarif(codeql_sarif, assessment_id).findings)
    if found.sarif is not None:
        found.code_findings = parse_sarif(found.sarif, assessment_id).findings
    if osv_raw is not None:
        ecosystem = "Packagist" if language == "php" else "PyPI"
        found.dependency_findings = [
            f for f, _ in parse_osv(osv_raw, assessment_id, repo, ecosystem)
        ]
        dep.findings = len(found.dependency_findings)
    return found
