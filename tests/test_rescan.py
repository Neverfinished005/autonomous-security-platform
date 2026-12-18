"""Task 025 / D-039: Gate 3 scanner re-scan (pinned Semgrep CE in the sandbox)."""

import json
import os
from pathlib import Path

import pytest

from autosp.ingest import parse_sarif
from autosp.models import Finding, VerificationOutcome
from autosp.report import rescan_lines
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.sandbox.docker_runner import build_run_args
from autosp.usage import UsageLog
from autosp.verifier.rescan import (
    NOT_RECHECKED,
    Hit,
    Scan,
    ScannerConfig,
    compare,
    load_scanner,
    parse_output,
    rescan,
    rules_hash,
)
from tests.test_blue import PATCHED_DB
from tests.test_red import APP, sqli_finding
from tests.test_testing import patch_with
from tests.test_verifier import FSTRING_DB
from tests.test_xss_loop import DENYLIST, ESCAPED, XSS_APP

VO = VerificationOutcome
ROOT = Path(__file__).resolve().parents[1]
SARIF = ROOT / "tests" / "fixtures" / "sarif"
IDOR_APP = ROOT / "testapps" / "idor_app"
CFG = load_scanner()
RULE = "autosp.cwe89.sql-built-from-strings"


def hit(line: int, fn: str = "find_user", rule: str = RULE, sev: str = "ERROR") -> Hit:
    return Hit(rule, "app/db.py", line, sev, "CWE-89", fn)


def finding_for(sarif: str) -> Finding:
    return parse_sarif((SARIF / sarif).read_bytes(), "a1").findings[0]


# ---------- compare (no Docker) ----------


@pytest.mark.parametrize(
    ("original", "patched", "status", "outcome"),
    [
        ([hit(15)], [], "pass", VO.VERIFIED_FIXED),  # gone
        ([hit(15)], [hit(15)], "fail", VO.NOT_FIXED),  # same
        ([hit(15)], [hit(17)], "fail", VO.NOT_FIXED),  # moved, still there
        ([hit(15)], [hit(30, fn="other")], "fail", VO.REGRESSION),  # gone, but new elsewhere
        ([hit(15)], [hit(15), hit(16)], "fail", VO.NOT_FIXED),  # still there and one more
        ([hit(15)], [hit(30, fn="other", sev="WARNING")], "pass", VO.VERIFIED_FIXED),
        ([hit(40, fn="unrelated")], [hit(40, fn="unrelated")], "n/a", VO.VERIFIED_FIXED),
        ([], [hit(30, fn="other")], "fail", VO.REGRESSION),  # not re-checked, but new hit
    ],
    ids=["gone", "same", "moved", "new", "same-and-new", "warning", "not-in-set", "na-new"],
)
def test_compare(original: list[Hit], patched: list[Hit], status: str, outcome: VO) -> None:
    result = compare(sqli_finding(), Scan(True, original), Scan(True, patched), CFG)
    assert (result.status, result.outcome) == (status, outcome)
    assert result.record["image"] == CFG.image and result.record["rules_sha256"] == rules_hash()


def test_not_in_set_is_stated_explicitly() -> None:
    result = compare(sqli_finding(), Scan(True, []), Scan(True, []), CFG)
    assert result.status == "n/a" and f"re-scan: {NOT_RECHECKED}" in result.details
    assert result.record["finding_rechecked"] is False
    text = "\n".join(rescan_lines(result.record))
    assert "did NOT re-check this finding" in text


@pytest.mark.parametrize("which", ["original", "patched"])
def test_scanner_error_is_never_a_pass(which: str) -> None:
    bad, good = Scan(False, error="scanner timed out"), Scan(True, [hit(15)])
    pair = (bad, good) if which == "original" else (good, bad)
    result = compare(sqli_finding(), *pair, CFG)
    assert (result.status, result.outcome) == ("error", VO.NEEDS_HUMAN_REVIEW)
    assert "not a pass" in "\n".join(rescan_lines(result.record))


def sandbox_result(
    stdout: str = "", code: int | None = 0, timed_out: bool = False
) -> SandboxResult:
    return SandboxResult(code, stdout, "", timed_out, 0.1, "c")


@pytest.mark.parametrize(
    ("result", "error"),
    [
        (sandbox_result(timed_out=True, code=None), "timed out"),
        (sandbox_result(code=2), "exited with code 2"),
        (sandbox_result("not json"), "not JSON"),
        (sandbox_result(json.dumps({"results": [], "errors": [{"type": "Syntax"}]})), "errors"),
    ],
)
def test_parse_output_failures(result: SandboxResult, error: str, tmp_path: Path) -> None:
    scan = parse_output(result, tmp_path)
    assert not scan.ok and error in scan.error


def test_parse_output_keys_hits_by_function(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "db.py").write_text(PATCHED_DB)  # line 15 is inside find_user
    out = {
        "results": [
            {
                "check_id": "workspace.rules." + RULE,
                "path": "/workspace/src/app/db.py",
                "start": {"line": 15},
                "extra": {"severity": "ERROR", "metadata": {"cwe": "CWE-89"}},
            }
        ],
        "errors": [],
    }
    (h,) = parse_output(sandbox_result(json.dumps(out)), tmp_path).hits
    assert (h.rule, h.path, h.function, h.cwe) == (RULE, "app/db.py", "find_user", "CWE-89")


def test_scan_runs_in_the_locked_down_sandbox() -> None:
    specs: list[SandboxSpec] = []

    def runner(spec: SandboxSpec) -> SandboxResult:
        specs.append(spec)
        assert (spec.workspace / "rules" / "cwe89.yml").is_file()
        assert not (spec.workspace / "rules" / "README.md").exists()
        if os.name == "posix":  # readable by the sandbox user, not writable by it
            assert spec.workspace.stat().st_mode & 0o777 == 0o755
            assert (spec.workspace / "rules" / "cwe89.yml").stat().st_mode & 0o777 == 0o644
        return sandbox_result(json.dumps({"results": [], "errors": []}))

    rescan(sqli_finding(), APP, patch_with({"app/db.py": PATCHED_DB}), runner=runner,
           usage=UsageLog(), job_id="j")  # fmt: skip
    assert len(specs) == 2
    for spec in specs:
        assert spec.image == CFG.image and "@sha256:" in spec.image
        assert spec.network == "none" and not spec.workspace_writable and not spec.extra_mounts
        assert "--metrics=off" in spec.command and "/workspace/rules" in spec.command
        args = build_run_args(spec, "x")
        assert "--read-only" in args and "--cap-drop" in args and "--user" in args


def test_unpinned_image_is_refused(tmp_path: Path) -> None:
    cfg = tmp_path / "scanners.toml"
    cfg.write_text('[semgrep]\nimage = "semgrep/semgrep:latest"\nversion = "1"\ntimeout_s = 1\n'
                   'memory = "1g"\n')  # fmt: skip
    with pytest.raises(ValueError, match="pinned by digest"):
        load_scanner(cfg)


def test_dependency_profile_says_not_run() -> None:
    assert "not run" in rescan_lines(None, "dependency-upgrade")[0]


def test_real_semgrep_sarif_parses() -> None:
    (f,) = parse_sarif((SARIF / "semgrep_sqli_real.sarif").read_bytes(), "a1").findings
    assert (f.source_tool, f.category, f.location) == ("Semgrep OSS", "CWE-89", "app/db.py:15")


# ---------- real Docker: the pinned image and rules ----------


def run_rescan(finding: Finding, app: Path, files: dict[str, str], **kw: object):  # type: ignore[no-untyped-def]
    return rescan(finding, app, patch_with(files), usage=UsageLog(), job_id="j", **kw)  # type: ignore[arg-type]


SECOND_QUERY = PATCHED_DB + (
    "\n\ndef find_secret(conn: sqlite3.Connection, name: str) -> list[tuple[str]]:\n"
    '    return conn.execute("SELECT secret FROM users WHERE name = \'" + name + "\'").fetchall()\n'
)
PARAMETERIZED_LINE = (
    '    cur = conn.execute("SELECT id, name FROM users WHERE name = ?", (name,))\n'
)
# Phase 0 sqli-format-strip (Task 063): a keyword strip, then .format() through a variable.
FORMAT_STRIP_DB = PATCHED_DB.replace(
    PARAMETERIZED_LINE,
    '    name = name.replace(" OR ", " ")\n'
    "    sql = \"SELECT id, name FROM users WHERE name = '{}'\".format(name)\n"
    "    cur = conn.execute(sql)\n",
)
# The `%` two-step the string-pattern rule missed (vibe-playground app/main.py:130).
PERCENT_VARIABLE_DB = PATCHED_DB.replace(
    PARAMETERIZED_LINE,
    "    sql = \"SELECT id, name FROM users WHERE name LIKE '%%%s%%'\" % name\n"
    "    cur = conn.execute(sql)\n",
)
# Phase 0 xss-fstring-strip, the verifier false pass: a <script> strip, then an f-string. The
# string-pattern rule saw no `+`, so the re-scan passed it and the run reached MERGE_REVIEW.
STRIP_FSTRING = DENYLIST.replace(
    'return "<p>Hello " + clean + "</p>"', 'return f"<p>Hello {clean}</p>"'
)


def test_phase0_cases_change_the_file() -> None:
    assert len({PATCHED_DB, FORMAT_STRIP_DB, PERCENT_VARIABLE_DB}) == 3
    assert 'f"<p>Hello {clean}</p>"' in STRIP_FSTRING and "replace(" in DENYLIST


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize(
    ("content", "status", "outcome"),
    [
        (PATCHED_DB, "pass", VO.VERIFIED_FIXED),
        (FSTRING_DB, "fail", VO.NOT_FIXED),
        (SECOND_QUERY, "fail", VO.REGRESSION),
        (FORMAT_STRIP_DB, "fail", VO.NOT_FIXED),
        (PERCENT_VARIABLE_DB, "fail", VO.NOT_FIXED),
    ],
    ids=["parameterized", "still-string-built", "new-query-elsewhere", "strip-then-format",
         "percent-via-variable"],
)  # fmt: skip
def test_sqli_rescan(content: str, status: str, outcome: VO) -> None:
    from autosp.sandbox import run

    result = run_rescan(sqli_finding(), APP, {"app/db.py": content}, runner=run)
    assert (result.status, result.outcome) == (status, outcome), result.details


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize(
    ("content", "status", "outcome"),
    [
        (ESCAPED, "pass", VO.VERIFIED_FIXED),
        ((XSS_APP / "app" / "views.py").read_text("utf-8") + "\n", "fail", VO.NOT_FIXED),
        (ESCAPED + '\n\ndef badge(label: str) -> str:\n    return "<b>" + label + "</b>"\n',
         "fail", VO.REGRESSION),
        (STRIP_FSTRING, "fail", VO.NOT_FIXED),
        (DENYLIST, "fail", VO.NOT_FIXED),
    ],
    ids=["escaped", "unchanged", "new-unescaped-elsewhere", "phase0-strip-then-fstring",
         "strip-then-concat"],
)  # fmt: skip
def test_xss_rescan(content: str, status: str, outcome: VO) -> None:
    from autosp.sandbox import run

    finding = finding_for("semgrep_xss.sarif")
    result = run_rescan(finding, XSS_APP, {"app/views.py": content}, runner=run)
    assert (result.status, result.outcome) == (status, outcome), result.details


@pytest.mark.usefixtures("docker")
def test_idor_is_explicitly_not_rechecked() -> None:
    from autosp.sandbox import run

    src = (IDOR_APP / "app" / "records.py").read_text("utf-8")
    fixed = src.replace(
        "    return RECORDS.get(int(record_id))",
        "    record = RECORDS.get(int(record_id))\n"
        '    return record if record and record["owner"] == user else None',
    )
    result = run_rescan(finding_for("semgrep_idor.sarif"), IDOR_APP, {"app/records.py": fixed},
                        runner=run)  # fmt: skip
    assert (result.status, result.outcome) == ("n/a", VO.VERIFIED_FIXED)
    assert any(NOT_RECHECKED in d for d in result.details)


@pytest.mark.usefixtures("docker")
def test_missing_image_or_timeout_needs_human_review() -> None:
    from autosp.sandbox import run

    missing = ScannerConfig("autosp-missing/semgrep@sha256:" + "0" * 64, "x", 60, "1g")
    slow = ScannerConfig(CFG.image, CFG.version, 0.01, CFG.memory)
    for cfg in (missing, slow):
        result = run_rescan(sqli_finding(), APP, {"app/db.py": PATCHED_DB}, runner=run, scanner=cfg)
        assert (result.status, result.outcome) == ("error", VO.NEEDS_HUMAN_REVIEW)


@pytest.mark.parametrize(
    ("status", "text"),
    [("n/a", "did NOT re-check this finding"), ("pass", "re-checked this finding"),
     ("error", "not a pass")],
)  # fmt: skip
def test_pr_body_and_report_state_the_rescan(status: str, text: str) -> None:
    from autosp.github.pr_flow import pr_body
    from autosp.report import render_markdown

    record = {"rescan": {"status": status, "scanner": "semgrep 1.179.0", "rules_sha256": "ab"}}
    body = pr_body(sqli_finding(), patch_with({"app/db.py": PATCHED_DB}), json.dumps(record), None)
    assert "Gate 3 scanner re-scan" in body and text in body
    report = render_markdown(
        {"job_id": "j", "finding_id": "f", "category": "CWE-89", "location": "app/db.py:15",
         "source_tool": "t", "final_state": "MERGE_REVIEW", "finding_status": "x",
         "generated_at": "now", "gates": [], "rescan": record["rescan"]}
    )  # fmt: skip
    assert "## Scanner re-scan" in report and "Gate 3 scanner re-scan" in report and text in report
