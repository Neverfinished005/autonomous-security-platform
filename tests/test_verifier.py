import hashlib
import json
import re
from pathlib import Path

import pytest

from autosp.models import VerificationOutcome
from autosp.state_machine import Job, State
from autosp.testing import Baseline, RegressionOutcome, RegressionReport, run_regression
from autosp.unittest_output import UnitTestRun
from autosp.usage import UsageLog
from autosp.verifier import verify
from autosp.verifier.python_checks import audit_diff, mutate_test
from autosp.verifier.trigate import load_corpus
from tests.test_blue import PATCHED_DB
from tests.test_red import APP, REPRO_TEST, sqli_finding
from tests.test_testing import BROKEN_DB, patch_with

VO = VerificationOutcome
SRC = Path(__file__).resolve().parents[1] / "src" / "autosp"

DENYLIST_DB = PATCHED_DB.replace(
    '    cur = conn.execute("SELECT id, name FROM users WHERE name = ?", (name,))\n',
    '    if " or " in name.lower():\n        return []\n'
    '    cur = conn.execute("SELECT id, name FROM users WHERE name = \'" + name + "\'")\n',
)
FSTRING_DB = PATCHED_DB.replace(
    '    cur = conn.execute("SELECT id, name FROM users WHERE name = ?", (name,))\n',
    "    cur = conn.execute(f\"SELECT id, name FROM users WHERE name = '{name}'\")\n",
)
QUOTE_ESCAPE_DB = PATCHED_DB.replace(
    '    cur = conn.execute("SELECT id, name FROM users WHERE name = ?", (name,))\n',
    '    safe = name.replace("\'", "\'\'")\n'
    '    cur = conn.execute("SELECT id, name FROM users WHERE name = \'" + safe + "\'")\n',
)


def store(artifact_dir: Path, source: str) -> str:
    artifact_dir.mkdir(parents=True, exist_ok=True)
    data = source.encode()
    digest = hashlib.sha256(data).hexdigest()
    (artifact_dir / digest).write_bytes(data)
    return f"artifact:sha256:{digest}"


def passing_regression() -> RegressionReport:
    ok = UnitTestRun(2, 0, 0, 0, 0, False, "")
    return RegressionReport(RegressionOutcome.PASS, ok, Baseline(ok))


def retest_job() -> Job:
    return Job("j1", state=State.RETEST, remediation_attempts=1)


# ---------- unit tests (no Docker) ----------


def test_corpus_loads_and_is_versioned() -> None:
    payloads, version = load_corpus("CWE-89")
    assert len(payloads) >= 15
    assert all(not p.startswith("# ") for p in payloads)
    assert version.startswith("cwe89.txt:sha256:")
    assert load_corpus("CWE-12345") == ([], "none")


def test_mutation_replaces_payload_literal_only() -> None:
    mutated = mutate_test(REPRO_TEST, "' UNION SELECT id, secret FROM users --")
    assert mutated is not None
    assert "' UNION SELECT id, secret FROM users --" in mutated
    assert "x' OR '1'='1" not in mutated
    assert ":memory:" in mutated  # unrelated literals untouched
    assert mutate_test("import unittest\n", "x") is None


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (PATCHED_DB, []),
        (FSTRING_DB, [VO.NOT_FIXED]),
        (QUOTE_ESCAPE_DB, [VO.NOT_FIXED]),
        (BROKEN_DB, [VO.REGRESSION]),
    ],
    ids=["parameterized", "fstring", "quote-escape", "early-return"],
)
def test_diff_audit(content: str, expected: list[VerificationOutcome]) -> None:
    problems = audit_diff(APP, patch_with({"app/db.py": content}))
    assert [o for o, _ in problems] == expected


def test_removed_public_function_is_regression() -> None:
    src = PATCHED_DB.split("def find_user")[0]
    problems = audit_diff(APP, patch_with({"app/db.py": src}))
    assert (VO.REGRESSION, "app/db.py: public function find_user() removed") in problems


def test_missing_red_artifact_is_inconclusive(tmp_path: Path) -> None:
    job = retest_job()
    result = verify(
        sqli_finding(),
        job,
        APP,
        patch_with({"app/db.py": PATCHED_DB}),
        passing_regression(),
        red_test_ref="artifact:sha256:" + "0" * 64,
        artifact_dir=tmp_path,
        usage=UsageLog(),
    )
    assert result.outcome is VO.INCONCLUSIVE
    assert job.state is State.ESCALATED
    assert job.verification is VO.INCONCLUSIVE


def test_tampered_artifact_is_rejected(tmp_path: Path) -> None:
    ref = store(tmp_path, REPRO_TEST)
    (tmp_path / ref.rsplit(":", 1)[1]).write_text("import unittest\n")
    result = verify(
        sqli_finding(),
        retest_job(),
        APP,
        patch_with({"app/db.py": PATCHED_DB}),
        passing_regression(),
        red_test_ref=ref,
        artifact_dir=tmp_path,
        usage=UsageLog(),
    )
    assert result.outcome is VO.INCONCLUSIVE


def test_requires_retest_state(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="RETEST"):
        verify(
            sqli_finding(),
            Job("j", state=State.TESTING),
            APP,
            patch_with({}),
            passing_regression(),
            red_test_ref="",
            artifact_dir=tmp_path,
            usage=UsageLog(),
        )


def test_agents_never_import_verifier() -> None:
    pattern = re.compile(r"^\s*(from|import)\s+autosp\.verifier", re.M)
    for path in (SRC / "agents").glob("*.py"):
        assert not pattern.search(path.read_text("utf-8")), path


# ---------- integration tests (real Docker) ----------


def run_verify(tmp_path: Path, content: str, real_regression: bool = False):  # type: ignore[no-untyped-def]
    ref = store(tmp_path / "art", REPRO_TEST)
    patch = patch_with({"app/db.py": content})
    finding = sqli_finding()
    job = retest_job()
    if real_regression:
        test_job = Job("j1", state=State.TESTING, remediation_attempts=1)
        regression = run_regression(
            APP, patch, test_job, finding_id=finding.finding_id, usage=UsageLog()
        )
        if test_job.state is not State.RETEST:
            pytest.fail("regression did not pass: " + "; ".join(regression.reasons))
    else:
        regression = passing_regression()
    result = verify(
        finding,
        job,
        APP,
        patch,
        regression,
        red_test_ref=ref,
        artifact_dir=tmp_path / "art",
        usage=UsageLog(),
    )
    return finding, job, result


@pytest.mark.usefixtures("docker")
def test_parameterized_patch_is_verified_fixed(tmp_path: Path) -> None:
    finding, job, result = run_verify(tmp_path, PATCHED_DB, real_regression=True)
    assert result.outcome is VO.VERIFIED_FIXED, [
        (g.gate, g.status, g.details) for g in result.gates
    ]
    assert [g.status for g in result.gates] == ["pass", "pass", "pass"]
    assert job.state is State.MERGE_REVIEW
    record = json.loads(finding.verification_record or "{}")
    assert record["outcome"] == "VERIFIED_FIXED"
    assert record["red_test_sha256"]
    assert record["corpus_version"].startswith("cwe89.txt")


@pytest.mark.usefixtures("docker")
def test_denylist_patch_fails_gate2(tmp_path: Path) -> None:
    _, job, result = run_verify(tmp_path, DENYLIST_DB)
    gates = {g.gate: g for g in result.gates}
    assert gates["gate1"].status == "pass"  # the original payload is now blocked...
    assert gates["gate2"].status == "fail"  # ...but mutated payloads still get through
    assert result.outcome is VO.NOT_FIXED
    assert job.state is State.REMEDIATION


@pytest.mark.usefixtures("docker")
def test_early_return_patch_fails_gate3(tmp_path: Path) -> None:
    _, _, result = run_verify(tmp_path, BROKEN_DB)
    gates = {g.gate: g for g in result.gates}
    assert gates["gate3"].status == "fail"
    assert any("unconditionally" in d for d in gates["gate3"].details)
    assert result.outcome is not VO.VERIFIED_FIXED


@pytest.mark.usefixtures("docker")
def test_fstring_patch_is_not_fixed(tmp_path: Path) -> None:
    _, _, result = run_verify(tmp_path, FSTRING_DB)
    assert result.outcome is VO.NOT_FIXED
