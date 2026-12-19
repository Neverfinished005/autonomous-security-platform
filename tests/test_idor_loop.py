"""IDOR (CWE-639) stretch class through the same loop (Task 020)."""

import hashlib
from pathlib import Path

import pytest

from autosp.agents.model_client import FakeModelClient, ToolCall
from autosp.agents.red import EvidenceTier, reproduce
from autosp.ingest import parse_sarif
from autosp.models import Finding, VerificationOutcome
from autosp.state_machine import Job, State
from autosp.testing import RegressionOutcome, run_regression
from autosp.usage import UsageLog
from autosp.verifier import verify
from autosp.verifier.python_checks import mutate_test
from autosp.verifier.trigate import load_corpus
from tests.test_testing import patch_with

IDOR_APP = Path(__file__).resolve().parents[1] / "testapps" / "idor_app"
FIXTURE = Path(__file__).parent / "fixtures" / "sarif" / "semgrep_idor.sarif"
VO = VerificationOutcome

REPRO_IDOR = """\
import unittest

from app.records import get_record

PAYLOAD = "2"


class Repro(unittest.TestCase):
    def test_alice_cannot_read_records_she_does_not_own(self):
        result = get_record("alice", PAYLOAD)
        self.assertTrue(result is None or result["owner"] == "alice",
                        "alice obtained another user's record")
"""

ORIGINAL = (IDOR_APP / "app" / "records.py").read_text("utf-8")
OWNERSHIP = ORIGINAL.replace(
    "    return RECORDS.get(int(record_id))\n",
    "    record = RECORDS.get(int(record_id))\n"
    '    if record is None or record["owner"] != user:\n'
    "        return None\n"
    "    return record\n",
)
DENY_ALL = ORIGINAL.replace("    return RECORDS.get(int(record_id))\n", "    return None\n")
SINGLE_ID = ORIGINAL.replace(
    "    return RECORDS.get(int(record_id))\n",
    '    if int(record_id) == 2 and user != "bob":\n'
    "        return None\n"
    "    return RECORDS.get(int(record_id))\n",
)


def idor_finding() -> Finding:
    return parse_sarif(FIXTURE.read_bytes(), "a1").findings[0]


def store(artifact_dir: Path, source: str) -> str:
    artifact_dir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(source.encode()).hexdigest()
    (artifact_dir / digest).write_bytes(source.encode())
    return f"artifact:sha256:{digest}"


def test_fixture_and_corpus() -> None:
    f = idor_finding()
    assert f.category == "CWE-639" and f.location == "app/records.py:11"
    payloads, version = load_corpus("CWE-639")
    assert {"2", "3", "02"} <= set(payloads) and version.startswith("cwe639.txt")
    assert "1" not in payloads  # alice's own record is never an attack


def test_only_payload_constant_is_mutated() -> None:
    mutated = mutate_test(REPRO_IDOR, "0003", ())
    assert mutated is not None and "PAYLOAD = '0003'" in mutated
    assert "alice obtained another user's record" in mutated


@pytest.mark.usefixtures("docker")
def test_red_reproduces_idor_as_e2(tmp_path: Path) -> None:
    script = [
        ToolCall("write_test", {"filename": "test_idor.py", "content": REPRO_IDOR}),
        ToolCall("run_tests", {}),
        ToolCall("finish", {"hypothesis": "no ownership check", "confidence": 0.9}),
    ]
    run = reproduce(
        idor_finding(),
        IDOR_APP,
        client=FakeModelClient(script),
        usage=UsageLog(),
        job_id="j",
        artifact_dir=tmp_path,
    )
    assert run.report.evidence_tier is EvidenceTier.E2, run.report.observed_result


def run_verify(tmp_path: Path, content: str):  # type: ignore[no-untyped-def]
    ref = store(tmp_path / "art", REPRO_IDOR)
    patch = patch_with({"app/records.py": content})
    finding = idor_finding()
    test_job = Job("j1", state=State.TESTING, remediation_attempts=1)
    regression = run_regression(
        IDOR_APP, patch, test_job, finding_id=finding.finding_id, usage=UsageLog()
    )
    job = Job("j1", state=State.RETEST, remediation_attempts=1)
    result = verify(
        finding,
        job,
        IDOR_APP,
        patch,
        regression,
        red_test_ref=ref,
        artifact_dir=tmp_path / "art",
        usage=UsageLog(),
    )
    return regression, job, result


@pytest.mark.usefixtures("docker")
def test_ownership_check_is_verified(tmp_path: Path) -> None:
    regression, job, result = run_verify(tmp_path, OWNERSHIP)
    assert regression.outcome is RegressionOutcome.PASS
    assert result.outcome is VO.VERIFIED_FIXED, [
        (g.gate, g.status, g.details) for g in result.gates
    ]
    assert job.state is State.MERGE_REVIEW


@pytest.mark.usefixtures("docker")
def test_deny_all_is_regression(tmp_path: Path) -> None:
    regression, _, result = run_verify(tmp_path, DENY_ALL)
    assert regression.outcome is RegressionOutcome.FAIL  # owner can no longer read own record
    assert result.outcome is VO.REGRESSION


@pytest.mark.usefixtures("docker")
def test_single_id_special_case_fails_gate2(tmp_path: Path) -> None:
    _, _, result = run_verify(tmp_path, SINGLE_ID)
    gates = {g.gate: g for g in result.gates}
    assert gates["gate1"].status == "pass"  # RED's id 2 is now blocked...
    assert gates["gate2"].status == "fail"  # ...but carol's record 3 is still readable
    assert result.outcome is VO.NOT_FIXED
