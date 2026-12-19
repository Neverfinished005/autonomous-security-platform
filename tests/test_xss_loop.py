"""XSS (CWE-79) through the same reproduce -> patch -> verify loop (Task 016)."""

import hashlib
from pathlib import Path

import pytest

from autosp.agents.model_client import FakeModelClient, ToolCall
from autosp.agents.red import EvidenceTier, reproduce
from autosp.ingest import parse_sarif
from autosp.models import Finding, FindingStatus, VerificationOutcome
from autosp.state_machine import Job, State
from autosp.testing import run_regression
from autosp.triage import TriagePolicy, triage
from autosp.usage import UsageLog
from autosp.verifier import verify
from autosp.verifier.python_checks import audit_diff, mutate_test
from autosp.verifier.trigate import load_corpus
from tests.test_testing import patch_with
from tests.test_verifier import passing_regression

XSS_APP = Path(__file__).resolve().parents[1] / "testapps" / "xss_app"
FIXTURE = Path(__file__).parent / "fixtures" / "sarif" / "semgrep_xss.sarif"
VO = VerificationOutcome

REPRO_XSS = """\
import unittest

from app.views import render_greeting

PAYLOAD = "<script>alert(1)</script>"


class Repro(unittest.TestCase):
    def test_payload_is_not_reflected_raw(self):
        out = render_greeting(PAYLOAD)
        self.assertNotIn(PAYLOAD, out, "untrusted input reflected without encoding")
"""

ORIGINAL = (XSS_APP / "app" / "views.py").read_text("utf-8")
ESCAPED = ORIGINAL.replace(
    '"""Greeting page. DELIBERATELY VULNERABLE (CWE-79) - test target only, never deploy."""\n',
    '"""Greeting page. Test target only, never deploy."""\n\nimport html\n',
).replace('"<p>Hello " + name + "</p>"', '"<p>Hello " + html.escape(name) + "</p>"')
DENYLIST = ORIGINAL.replace(
    'return "<p>Hello " + name + "</p>"',
    'clean = name.replace("<script>", "").replace("</script>", "")\n'
    '    return "<p>Hello " + clean + "</p>"',
)
STUBBED = ORIGINAL.replace('return "<p>Hello " + name + "</p>"', 'return "<p>Hello </p>"')


def xss_finding() -> Finding:
    return parse_sarif(FIXTURE.read_bytes(), "a1").findings[0]


def store(artifact_dir: Path, source: str) -> str:
    artifact_dir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(source.encode()).hexdigest()
    (artifact_dir / digest).write_bytes(source.encode())
    return f"artifact:sha256:{digest}"


# ---------- unit ----------


def test_fixture_maps_to_cwe79() -> None:
    f = xss_finding()
    assert f.category == "CWE-79" and f.location == "app/views.py:5"


def test_triage_enables_xss_only_by_policy() -> None:
    assert triage([xss_finding()]).suppressed  # default policy: CWE-89 only
    enabled = triage([xss_finding()], TriagePolicy(enabled_cwes=frozenset({"CWE-79"})))
    assert enabled.proceed


def test_corpus_payloads_all_contain_html_special_characters() -> None:
    payloads, version = load_corpus("CWE-79")
    assert len(payloads) >= 12 and version.startswith("cwe79.txt")
    assert all(any(c in p for c in "<>\"'&") for p in payloads)


def test_payload_constant_is_the_only_thing_mutated() -> None:
    mutated = mutate_test(REPRO_XSS, "<svg onload=alert(1)>", ())
    assert mutated is not None
    assert "PAYLOAD = '<svg onload=alert(1)>'" in mutated
    assert "<script>alert(1)</script>" not in mutated
    assert "untrusted input reflected without encoding" in mutated


@pytest.mark.parametrize(
    ("content", "expected"),
    [(ESCAPED, []), (STUBBED, [VO.REGRESSION])],
    ids=["escaped", "stubbed"],
)
def test_xss_diff_audit(content: str, expected: list[VerificationOutcome]) -> None:
    assert [o for o, _ in audit_diff(XSS_APP, patch_with({"app/views.py": content}), "CWE-79")] == (
        expected
    )


def test_one_line_correct_fix_is_not_flagged_as_stub() -> None:
    problems = audit_diff(XSS_APP, patch_with({"app/views.py": ESCAPED}), "CWE-79")
    assert not any("unconditionally" in p for _, p in problems)


def test_unescaped_concat_flagged() -> None:
    still_raw = ORIGINAL.replace(
        "def render_greeting(name: str) -> str:",
        "def render_greeting(name: str) -> str:\n    name = name.strip()",
    )
    problems = audit_diff(XSS_APP, patch_with({"app/views.py": still_raw}), "CWE-79")
    assert any("unescaped input" in p for _, p in problems)


# ---------- real Docker ----------


@pytest.mark.usefixtures("docker")
def test_red_reproduces_xss_as_e2(tmp_path: Path) -> None:
    finding = xss_finding()
    script = [
        ToolCall("read_file", {"path": "app/views.py"}),
        ToolCall("write_test", {"filename": "test_xss.py", "content": REPRO_XSS}),
        ToolCall("run_tests", {}),
        ToolCall("finish", {"hypothesis": "name concatenated into HTML", "confidence": 0.9}),
    ]
    run = reproduce(
        finding,
        XSS_APP,
        client=FakeModelClient(script),
        usage=UsageLog(),
        job_id="j",
        artifact_dir=tmp_path,
    )
    assert run.report.evidence_tier is EvidenceTier.E2, run.report.observed_result
    assert finding.status is FindingStatus.CONFIRMED


def run_verify(tmp_path: Path, content: str, real_regression: bool = False):  # type: ignore[no-untyped-def]
    ref = store(tmp_path / "art", REPRO_XSS)
    patch = patch_with({"app/views.py": content})
    finding = xss_finding()
    if real_regression:
        test_job = Job("j1", state=State.TESTING, remediation_attempts=1)
        regression = run_regression(
            XSS_APP, patch, test_job, finding_id=finding.finding_id, usage=UsageLog()
        )
        assert test_job.state is State.RETEST, regression.reasons
    else:
        regression = passing_regression()
    job = Job("j1", state=State.RETEST, remediation_attempts=1)
    result = verify(
        finding, job, XSS_APP, patch, regression,
        red_test_ref=ref, artifact_dir=tmp_path / "art", usage=UsageLog(),
    )  # fmt: skip
    return job, result


@pytest.mark.usefixtures("docker")
def test_escape_fix_is_verified(tmp_path: Path) -> None:
    job, result = run_verify(tmp_path, ESCAPED, real_regression=True)
    assert result.outcome is VO.VERIFIED_FIXED, [
        (g.gate, g.status, g.details) for g in result.gates
    ]
    assert job.state is State.MERGE_REVIEW


@pytest.mark.usefixtures("docker")
def test_strip_script_denylist_fails_gate2(tmp_path: Path) -> None:
    job, result = run_verify(tmp_path, DENYLIST)
    gates = {g.gate: g for g in result.gates}
    assert gates["gate1"].status == "pass"  # the original <script> payload is stripped...
    assert gates["gate2"].status == "fail"  # ...but other vectors are reflected raw
    assert result.outcome is VO.NOT_FIXED


@pytest.mark.usefixtures("docker")
def test_stubbed_renderer_is_regression(tmp_path: Path) -> None:
    _, result = run_verify(tmp_path, STUBBED)
    assert result.outcome is VO.REGRESSION
