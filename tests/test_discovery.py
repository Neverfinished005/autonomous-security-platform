"""Task 038 (D0.1, D-044): autosp runs Semgrep and osv-scanner itself, honestly."""

import ast
import json
import uuid
from pathlib import Path

import pytest

from autosp.cli import _cwes, build_parser
from autosp.db import create_tenant, tenant_session
from autosp.discovery import DEFAULT_SCAN_CWES, coverage_statement, discover
from autosp.evidence_pack import generate
from autosp.github.service import ServiceConfig, WebhookService
from autosp.ingest import parse_sarif
from autosp.models import VerificationOutcome
from autosp.pipeline import PipelineDeps, run_scan
from autosp.report import NO_FINDINGS, render_markdown
from autosp.sandbox import SandboxResult, SandboxSpec
from tests.osv_support import TEST_OSV
from tests.test_blue import patch_script
from tests.test_pipeline import config, factory
from tests.test_red import APP

ROOT = Path(__file__).resolve().parents[1]
TESTAPPS = ROOT / "testapps"
SRC = ROOT / "src" / "autosp"
COVERAGE = "Semgrep runs 2 autosp rules for Python only"


def sarif(uri: str = "src/app/db.py", results: bool = True) -> str:
    result = {
        "ruleId": "autosp.cwe89.sql-built-from-strings",
        "level": "error",
        "message": {"text": "SQL text built from strings reaches a database execute call"},
        "properties": {"tags": ["CWE-89"]},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri},
                                            "region": {"startLine": 15}}}],
    }  # fmt: skip
    rule = {"id": result["ruleId"], "properties": {"tags": ["CWE-89: SQL Injection"]}}
    run = {
        "tool": {"driver": {"name": "Semgrep OSS", "rules": [rule]}},
        "invocations": [{"executionSuccessful": True}],
        "results": [result] if results else [],
    }
    return json.dumps({"version": "2.1.0", "runs": [run]})


def fake(semgrep: SandboxResult, osv: SandboxResult | None = None):  # type: ignore[no-untyped-def]
    specs: list[SandboxSpec] = []

    def runner(spec: SandboxSpec) -> SandboxResult:
        specs.append(spec)
        if spec.command[0] == "semgrep":
            return semgrep
        return osv or SandboxResult(128, "", "no packages", False, 0.1, "fake-osv")

    return runner, specs


def ok(stdout: str) -> SandboxResult:
    return SandboxResult(0, stdout, "", False, 0.1, "fake")


# ---------- unit (fake sandbox runner) ----------


def test_semgrep_sarif_goes_through_existing_ingest_with_repo_relative_paths() -> None:
    runner, _ = fake(ok(sarif()))
    found = discover(APP, "a1", runner=runner, osv=TEST_OSV)
    (finding,) = found.code_findings
    assert finding.location == "app/db.py:15" and finding.category == "CWE-89"
    uploaded = parse_sarif(sarif(uri="app/db.py").encode(), "a1").findings[0]
    assert finding.finding_id == uploaded.finding_id  # same id as a customer's own run


def test_scan_never_runs_the_cwe78_rule() -> None:
    """Founder, 2026-12-22: CWE-78 findings come from customers' SARIF and CodeQL, not --scan.
    Its rule is for Gate 3's re-scan only."""
    seen: list[list[str]] = []

    def runner(spec: SandboxSpec) -> SandboxResult:
        if spec.command[0] == "semgrep":
            seen.append(sorted(p.name for p in (spec.workspace / "rules").iterdir()))
            return ok(sarif(results=False))
        return SandboxResult(128, "", "no packages", False, 0.1, "fake-osv")

    discover(APP, "a1", runner=runner, osv=TEST_OSV)
    assert seen == [["cwe79.yml", "cwe89.yml"]]
    assert (SRC / "verifier" / "rules" / "cwe78.yml").is_file()  # the re-scan still has it
    assert "CWE-78" not in DEFAULT_SCAN_CWES


def test_zero_results_is_no_findings_never_clean() -> None:
    runner, _ = fake(ok(sarif(results=False)))
    found = discover(APP, "a1", runner=runner, osv=TEST_OSV)
    text = "\n".join(found.lines()).lower()
    assert f"semgrep: {NO_FINDINGS}" in text and COVERAGE.lower() in text
    assert "clean" not in text and "no vulnerabilities" not in text
    assert "no findings does not mean the code is secure" in text


@pytest.mark.parametrize(
    "result",
    [
        SandboxResult(2, "", "boom", False, 0.1, "fake"),
        SandboxResult(None, "", "", True, 120.0, "fake"),
        ok("not json"),
        ok(sarif().replace('"executionSuccessful": true', '"executionSuccessful": false')),
    ],
    ids=["crash", "timeout", "not-sarif", "unsuccessful"],
)
def test_scanner_failure_is_an_error_never_zero_findings(result: SandboxResult) -> None:
    runner, _ = fake(result)
    found = discover(APP, "a1", runner=runner, osv=TEST_OSV)
    sem = found.scanners[0]
    assert sem.status.startswith("error") and found.sarif is None and found.any_error
    assert NO_FINDINGS not in sem.summary() and "scanner error" in sem.summary()


def test_runner_that_cannot_start_is_an_error() -> None:
    def broken(spec: SandboxSpec) -> SandboxResult:
        raise OSError("docker not running")

    found = discover(APP, "a1", runner=broken, osv=TEST_OSV)
    assert all(s.status.startswith("error") for s in found.scanners)


def test_stale_osv_database_is_an_osv_error_while_semgrep_proceeds(tmp_path: Path) -> None:
    stale = type(TEST_OSV)(TEST_OSV.image, TEST_OSV.version, TEST_OSV.timeout_s,
                           TEST_OSV.memory, tmp_path / "missing-db", 7.0)  # fmt: skip
    runner, specs = fake(ok(sarif()))
    found = discover(APP, "a1", runner=runner, osv=stale)
    sem, dep = found.scanners
    assert sem.status == "ok" and len(found.code_findings) == 1
    assert dep.status.startswith("error: OSV database missing")
    assert [s.command[0] for s in specs] == ["semgrep"]  # osv never ran on a bad database


def test_osv_no_manifest_is_stated_not_hidden() -> None:
    runner, _ = fake(ok(sarif(results=False)))
    dep = discover(APP, "a1", runner=runner, osv=TEST_OSV).scanners[1]
    assert dep.status == "ok" and dep.findings == 0
    assert "no manifest or lock file it recognises" in dep.summary()


def test_scans_run_offline_read_only() -> None:
    runner, specs = fake(ok(sarif()))
    discover(APP, "a1", runner=runner, osv=TEST_OSV)
    assert len(specs) == 2
    for spec in specs:
        assert spec.network == "none" and not spec.workspace_writable
        assert not spec.egress_allowlist and not spec.extra_mounts
        assert "@sha256:" in spec.image


def test_discovery_never_imports_agents() -> None:
    tree = ast.parse((SRC / "discovery.py").read_text("utf-8"))
    mods = {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert not any(m.startswith("autosp.agents") for m in mods)


def test_cli_scan_flag_rules() -> None:
    parser = build_parser()
    base = ["run", "--repo", ".", "--tenant", str(uuid.uuid4()), "--project", "p",
            "--assessment", "a", "--authorization", "x"]  # fmt: skip
    with pytest.raises(SystemExit):
        parser.parse_args([*base, "--scan", "--sarif", "f.sarif"])
    assert _cwes(parser.parse_args([*base, "--scan"])) == DEFAULT_SCAN_CWES
    assert DEFAULT_SCAN_CWES == ("CWE-89", "CWE-79", "SCA")  # IDOR stays opt-in
    assert _cwes(parser.parse_args([*base, "--sarif", "f"])) == ("CWE-89",)
    assert _cwes(parser.parse_args([*base, "--scan", "--cwes", "CWE-639"])) == ("CWE-639",)


def test_report_shows_discovery_with_coverage() -> None:
    record = {"scanners": [{"name": "semgrep", "status": "ok", "findings": 0, "note": ""}],
              "coverage": coverage_statement("2026-10-22T00:00:00")}  # fmt: skip
    data = {"job_id": "j", "finding_id": "f", "category": "CWE-89", "location": "x",
            "source_tool": "semgrep", "final_state": "x", "finding_status": "x",
            "generated_at": "now", "discovery": record}  # fmt: skip
    md = render_markdown(data)
    assert "## Discovery (autosp ran the scanners)" in md and COVERAGE in md
    assert f"semgrep: {NO_FINDINGS}" in md and "2026-10-22" in md


# ---------- real scanners (Docker) ----------


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize(
    "app, expected",
    [
        ("sqli_app", ["CWE-89"]),
        # One flow, two hits: render_greeting() builds the HTML and render_page() wraps its
        # result. Semgrep CE taint is per function, so the call result counts as unescaped too.
        ("xss_app", ["CWE-79", "CWE-79"]),
        ("idor_app", []),
        ("sca_app", ["SCA"]),
    ],
)
def test_real_scanners_on_testapps(app: str, expected: list[str]) -> None:
    found = discover(TESTAPPS / app, "a1", osv=TEST_OSV)
    assert not found.any_error, found.lines()
    cats = sorted(f.category for f in [*found.code_findings, *found.dependency_findings])
    assert cats == expected
    if app == "idor_app":
        assert f"semgrep: {NO_FINDINGS}" in found.lines()[0]
        assert "No built-in rule detects IDOR" in found.coverage


@pytest.mark.usefixtures("docker")
def test_scan_then_pipeline_verifies_and_is_audited(postgres_dsn: str, tmp_path: Path) -> None:
    tenant = uuid.uuid4()
    with tenant_session(postgres_dsn, tenant) as conn:
        create_tenant(conn, tenant, "scan")
    cfg = config(tenant, tmp_path, github_repo=None, enabled_cwes=DEFAULT_SCAN_CWES)
    found = discover(APP, cfg.assessment_id, osv=TEST_OSV)
    deps = PipelineDeps(postgres_dsn, factory(patch_script))
    (result,) = run_scan(cfg, deps, found)  # no dependency findings in sqli_app
    (run,) = result.runs
    assert run.verification is not None
    assert run.verification.outcome is VerificationOutcome.VERIFIED_FIXED
    with tenant_session(postgres_dsn, tenant) as conn:
        (entry,) = conn.execute(
            "SELECT entry FROM audit_log WHERE kind = 'discovery.completed'"
        ).fetchone() or (None,)
    assert entry["assessment_id"] == cfg.assessment_id and COVERAGE in entry["coverage"]
    assert entry["scanners"][0]["findings"] == 1
    # The report is written at completion, rebuilt from the database: it must carry discovery.
    svc = WebhookService(ServiceConfig(postgres_dsn, "s", "bot", cfg.prices, cfg.artifact_dir))
    svc.finalize(tenant, run.job.job_id, run.finding.finding_id, "https://github.test/pr/1")
    report = (cfg.artifact_dir / "reports" / f"{run.job.job_id}.md").read_text("utf-8")
    assert "## Discovery (autosp ran the scanners)" in report and COVERAGE in report
    pack = generate(postgres_dsn, tenant, tmp_path / "pack").md_path.read_text("utf-8")
    assert "### Discovery (autosp ran the scanners itself)" in pack and COVERAGE in pack
