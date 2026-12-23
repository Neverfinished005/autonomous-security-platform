"""Task 064: RED and the verifier go through the language pack; nothing in them assumes Python.

A made-up language runs through the same code as Python. A stage that still assumed Python fails.
"""

import ast
import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

import pytest

from autosp import testplan
from autosp.agents import red
from autosp.agents.blue import BluePatch
from autosp.agents.model_client import FakeModelClient, ToolCall
from autosp.ingest import parse_sarif
from autosp.lang import Env, get_pack
from autosp.lang.python import PYTHON
from autosp.models import Finding, VerificationOutcome
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.state_machine import Job, State
from autosp.testing import Baseline, RegressionOutcome, RegressionReport
from autosp.testplan import TestPlan
from autosp.unittest_output import UnitTestRun
from autosp.usage import UsageLog
from autosp.verifier import trigate
from autosp.verifier.checks import checks_for
from autosp.verifier.python_checks import PYTHON_CHECKS

VO = VerificationOutcome
SRC = Path(__file__).resolve().parents[1] / "src" / "autosp"
FIXTURE = Path(__file__).parent / "fixtures" / "sarif" / "semgrep_sqli.sarif"
CHECK = "PAYLOAD=first-attack\nlookup(PAYLOAD)\n"


class FakePack:
    id = "fakelang"
    test_name = re.compile(r"^check_[a-z0-9_]{1,30}\.fk$")
    test_name_hint = "check_*.fk"
    red_test_kind = "fakelang check"

    def red_note(self, runner: str) -> str:
        return " Fakelang note."

    def test_file(self, stem: str) -> str:
        return f"check_{stem}.fk"

    def prepare_test_dir(self, folder: Path) -> None:
        folder.mkdir(exist_ok=True)

    def payload_unused(self, source: str) -> bool:
        return source.count("PAYLOAD") < 2

    def payload_value(self, source: str) -> str | None:
        m = re.search(r"^PAYLOAD=(.*)$", source, re.M)
        return m[1] if m else None

    def target_lines(self, source: str, line: int) -> frozenset[int] | None:
        return frozenset({line})

    def install_tracer(
        self, ws: Path, target: str, lines: frozenset[int], env: Env
    ) -> tuple[Env, str]:
        return (*env, ("FAKE_TRACE", target)), "MARK"

    def remove_tracer(self, ws: Path) -> None:
        return None

    def executed(self, output: str, marker: str) -> str:
        return "yes" if "REACHED" in output else "unknown"


class FakeChecks:
    def __init__(self, has_sql_rule: bool = False) -> None:
        self.has_sql_rule = has_sql_rule
        self.sql_rule = "fake-sql-rule"
        self.xss_rule = "fake-xss-rule"
        self.cmdi_rule = "fake-cmdi-rule"
        self.corpus_extra = ""

    def mutate_test(self, source: str, payload: str, category: str) -> str | None:
        return re.sub(r"^PAYLOAD=.*$", lambda _: f"PAYLOAD={payload}", source, flags=re.M)

    def xss_test(self, red_src: str, corpus: list[str]) -> tuple[str, int] | None:
        return None

    def sql_test(self, base: str, pairs: list[tuple[str, str]]) -> tuple[str, int] | None:
        return ("gate 2 rule", 1) if self.has_sql_rule else None

    def cmdi_test(self, red_src: str, corpus: list[str]) -> tuple[str, int] | None:
        return None

    def audit_diff(
        self, original: Path, patch: BluePatch, category: str, scan: object = None
    ) -> list[tuple[VerificationOutcome, str]]:
        stubbed = any("STUB" in (c or "") for c in patch.patched_files.values())
        return [(VO.REGRESSION, "fake audit problem")] if stubbed else []


@dataclass(frozen=True)
class FakePlan(TestPlan):
    __test__ = False
    language: str = "fakelang"

    @property
    def image(self) -> str:
        return "fake-image:1"

    def command(self, target: str | None = None) -> tuple[str, ...]:
        return ("faketest", target or "suite")

    def parse(self, result: SandboxResult) -> UnitTestRun:
        ran, failed = (int(n) for n in re.findall(r"ran=(\d+) failed=(\d+)", result.stdout)[0])
        return UnitTestRun(ran, failed, 0, 0, result.exit_code, False, result.stdout)


@pytest.fixture
def checks(monkeypatch: pytest.MonkeyPatch) -> FakeChecks:
    fake = FakeChecks()
    monkeypatch.setattr(testplan, "get_pack", lambda language: FakePack())
    monkeypatch.setattr(trigate, "checks_for", lambda language: fake)
    return fake


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "target.fk").write_text("fn lookup(name)\n  query(name)\n")
    return root


def finding() -> Finding:
    f = parse_sarif(FIXTURE.read_bytes(), "a1").findings[0]
    f.location = "src/target.fk:2"
    return f


# ---------- registry and Python unchanged ----------


def test_registered_languages() -> None:
    assert get_pack("python") is PYTHON and checks_for("python") is PYTHON_CHECKS
    assert get_pack("javascript").id == "javascript"  # Task 100; its verifier checks come later
    for lookup in (get_pack, checks_for):
        with pytest.raises(ValueError, match="fakelang"):
            lookup("fakelang")
    with pytest.raises(ValueError, match="cobol"):  # refused up front, never run as Python
        TestPlan(language="cobol")


def test_agents_side_never_imports_the_verifier() -> None:
    for path in (SRC / "lang").glob("*.py"):
        assert "autosp.verifier" not in re.sub(
            r'""".*?"""', "", path.read_text("utf-8"), flags=re.S
        )


@pytest.mark.parametrize("rel", ["agents/red.py", "verifier/trigate.py", "retry_feedback.py"])
def test_shared_stages_hold_no_python_specific_text(rel: str) -> None:
    tree = ast.parse((SRC / rel).read_text("utf-8"))
    docs = {
        id(n.body[0].value)
        for n in ast.walk(tree)
        if isinstance(n, ast.Module | ast.ClassDef | ast.FunctionDef)
        and n.body
        and isinstance(n.body[0], ast.Expr)
    }
    words = ("python", "unittest", "pytest", "__init__", ".py", "sqlite")
    bad = [
        n.value
        for n in ast.walk(tree)
        if isinstance(n, ast.Constant)
        and isinstance(n.value, str)
        and id(n) not in docs
        and any(w in n.value.lower() for w in words)
    ]
    assert bad == []


# ---------- the made-up language ----------


def test_red_confirms_a_finding_in_another_language(
    checks: FakeChecks, repo: Path, tmp_path: Path
) -> None:
    specs: list[SandboxSpec] = []

    def runner(spec: SandboxSpec) -> SandboxResult:
        specs.append(spec)
        return SandboxResult(1, "ran=1 failed=1 REACHED", "", False, 0.1, "fake")

    client = FakeModelClient(
        [
            ToolCall("write_test", {"filename": "test_repro.py", "content": CHECK}),
            ToolCall("write_test", {"filename": "check_repro.fk", "content": CHECK}),
            ToolCall("run_tests", {}),
            ToolCall("finish", {"hypothesis": "h", "confidence": 0.9}),
        ]
    )
    out = red.reproduce(
        finding(), repo, client=client, usage=UsageLog(), job_id="j",
        artifact_dir=tmp_path / "art", runner=runner, plan=FakePlan(),
    )  # fmt: skip
    assert out.report.evidence_tier is red.EvidenceTier.E2
    assert out.report.test_identifier == "autosp_red/check_repro.fk"
    assert {(s.image, s.command) for s in specs} == {("fake-image:1", ("faketest", "autosp_red"))}
    assert dict(specs[-1].env)["FAKE_TRACE"] == "src/target.fk"
    system = client.requests[0].system
    assert "ONE fakelang check file" in system and system.endswith("Fakelang note.")
    assert "filename must match check_*.fk" in client.requests[1].messages[-1].content


def run_verify(
    repo: Path, tmp_path: Path, patched: str, category: str = "CWE-89"
) -> tuple[trigate.VerificationResult, list[list[str]]]:
    """Gate 1 fails on the original and passes on the patch; Gate 2 tests all pass."""
    art = tmp_path / "art"
    art.mkdir()
    digest = hashlib.sha256(CHECK.encode()).hexdigest()
    (art / digest).write_bytes(CHECK.encode())  # the stored bytes must hash to the digest
    seen: list[list[str]] = []

    def runner(spec: SandboxSpec) -> SandboxResult:
        files = sorted(p.name for p in (spec.workspace / trigate.SCRATCH).iterdir())
        seen.append(files)
        original = "query(name)" in (spec.workspace / "src" / "target.fk").read_text()
        failed = len(files) if original else 0
        return SandboxResult(
            int(original), f"ran={len(files)} failed={failed}", "", False, 0.1, "f"
        )

    f = finding()
    f.category = category
    ok = UnitTestRun(2, 0, 0, 0, 0, False, "")
    patch = BluePatch("", "", ["src/target.fk"], [], {"src/target.fk": patched}, [], "", "", "")
    result = trigate.verify(
        f,
        Job("j", state=State.RETEST, remediation_attempts=1),
        repo,
        patch,
        RegressionReport(RegressionOutcome.PASS, ok, Baseline(ok)),
        red_test_ref=f"artifact:sha256:{digest}",
        artifact_dir=art,
        usage=UsageLog(),
        runner=runner,
        plan=FakePlan(),
    )
    return result, seen


def test_verifier_uses_the_languages_files_and_rules(
    checks: FakeChecks, repo: Path, tmp_path: Path
) -> None:
    checks.has_sql_rule = True
    result, seen = run_verify(repo, tmp_path, "fn lookup(name)\n  safe(name)\n")
    gates = {g.gate: g for g in result.gates}
    assert seen[:3] == [["check_red.fk"], ["check_red.fk"], ["check_gate2_sqli.fk"]]
    assert (gates["gate1"].status, gates["gate2"].status) == ("pass", "pass")


@pytest.mark.parametrize("category", ["CWE-89", "CWE-79", "CWE-78"])
def test_a_language_without_a_gate2_rule_never_passes(
    checks: FakeChecks, repo: Path, tmp_path: Path, category: str
) -> None:
    result, _ = run_verify(repo, tmp_path, "fn lookup(name)\n  safe(name)\n", category)
    gates = {g.gate: g for g in result.gates}
    assert (gates["gate2"].status, gates["gate2"].outcome) == ("n/a", VO.NEEDS_HUMAN_REVIEW)
    assert result.outcome is not VO.VERIFIED_FIXED


def test_the_languages_own_audit_decides_gate3(
    checks: FakeChecks, repo: Path, tmp_path: Path
) -> None:
    result, _ = run_verify(repo, tmp_path, "fn lookup(name)\n  STUB\n")
    gate3 = next(g for g in result.gates if g.gate == "gate3")
    assert "fake audit problem" in gate3.details and gate3.status == "fail"
