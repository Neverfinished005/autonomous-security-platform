"""RED and BLUE's list_files and search, and what BLUE is told on a retry (Task 063)."""

import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from autosp import pipeline, retry_feedback
from autosp.agents import blue, red, repo_tools
from autosp.agents.model_client import FakeModelClient, ToolCall
from autosp.ingest import parse_sarif
from autosp.lang.python import PYTHON
from autosp.models import Finding, FindingStatus, VerificationOutcome
from autosp.payload import payload_value
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.state_machine import Job, State
from autosp.testing import Baseline, RegressionOutcome, RegressionReport
from autosp.testplan import TestPlan
from autosp.unittest_output import UnitTestRun
from autosp.usage import UsageLog
from autosp.verifier import trigate
from autosp.verifier.trigate import GateResult, VerificationResult

VO = VerificationOutcome
APP = Path(__file__).resolve().parents[1] / "testapps" / "sqli_app"
FIXTURE = Path(__file__).parent / "fixtures" / "sarif" / "semgrep_sqli.sarif"


def recorder(output: str, exit_code: int = 1) -> tuple[list[SandboxSpec], object]:
    calls: list[SandboxSpec] = []

    def runner(spec: SandboxSpec) -> SandboxResult:
        calls.append(spec)
        return SandboxResult(exit_code, output, "", False, 0.1, "fake")

    return calls, runner


# ---------- list_files, search and the file summary ----------


@pytest.fixture
def ws(tmp_path: Path) -> Path:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "db.py").write_text("def find_user():\n    return EXECUTE_HERE\n")
    (tmp_path / "app" / "bin.dat").write_bytes(b"EXECUTE_HERE\x00\x01")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "skip.js").write_text("EXECUTE_HERE\n")
    (tmp_path / "README.md").write_text("SECRETCONTENT\n")
    return tmp_path


def test_list_files_stays_inside_and_skips_noise(
    ws: Path, tmp_path_factory: pytest.TempPathFactory
) -> None:
    listing = repo_tools.list_files(ws) or ""
    assert "app/db.py" in listing and "README.md" in listing and "node_modules" not in listing
    assert (repo_tools.list_files(ws, "app") or "").splitlines() == ["app/bin.dat", "app/db.py"]
    for bad in ("../x", "/etc", "C:\\x", "app/db.py", "missing"):
        assert repo_tools.list_files(ws, bad) is None
    outside = tmp_path_factory.mktemp("outside")
    (outside / "leak.txt").write_text("EXECUTE_HERE\n")
    (ws / "link").symlink_to(outside)
    (ws / "filelink").symlink_to(outside / "leak.txt")
    listing_after = repo_tools.list_files(ws) or ""
    assert "filelink" not in listing_after and "link/" not in listing_after  # never followed
    assert repo_tools.list_files(ws, "link") is None
    # the linked file also holds the search text; only the real file may be reported
    assert repo_tools.search(ws, "execute_here") == "app/db.py:2: return EXECUTE_HERE"


def test_list_files_caps_its_output(tmp_path: Path) -> None:
    for i in range(repo_tools.MAX_LIST + 25):
        (tmp_path / f"f{i:04d}.txt").write_text("x")
    text = repo_tools.list_files(tmp_path) or ""
    assert len(text.splitlines()) == repo_tools.MAX_LIST + 1 and "25 more not shown" in text


def test_search_is_literal_case_insensitive_and_skips_binary_and_noise(ws: Path) -> None:
    assert repo_tools.search(ws, "execute_here") == "app/db.py:2: return EXECUTE_HERE"
    assert repo_tools.search(ws, "nothing like this") == "(no matches)"
    for bad in ("", "a", "x" * 101):
        assert repo_tools.search(ws, bad) is None
    assert repo_tools.search(ws, "EXECUTE", "../..") is None
    # a pattern that would hang a regex engine is just text here
    assert repo_tools.search(ws, "(a+)+$" + "a" * 40) == "(no matches)"


def test_search_caps_matches_and_line_length(tmp_path: Path) -> None:
    (tmp_path / "big.txt").write_text("\n".join(f"hit {i} " + "y" * 500 for i in range(100)))
    lines = (repo_tools.search(tmp_path, "hit") or "").splitlines()
    assert len(lines) == repo_tools.MAX_MATCHES + 1 and "stopped at" in lines[-1]
    assert all(len(line) < 250 for line in lines)


def test_summary_is_names_only_and_bounded(ws: Path) -> None:
    text = repo_tools.summary(ws)
    assert "app/db.py" in text and "SECRETCONTENT" not in text and "EXECUTE_HERE" not in text
    many = ws / "many"
    many.mkdir()
    for i in range(repo_tools.SUMMARY_FILES + 10):
        (many / f"{i}.txt").write_text("x")
    assert "use list_files and search" in repo_tools.summary(ws)


def test_red_uses_the_new_tools_and_their_results_arrive_delimited() -> None:
    calls, runner = recorder("Ran 0 tests\n", exit_code=0)
    client = FakeModelClient(
        [
            ToolCall("list_files", {"path": "app"}),
            ToolCall("search", {"query": "execute"}),
            ToolCall("list_files", {"path": "../.."}),
            ToolCall("search", {"query": "x"}),
            ToolCall("finish", {}),
        ]
    )
    with tempfile.TemporaryDirectory() as art:
        out = red.reproduce(
            fake_python_finding(), APP, client=client, usage=UsageLog(), job_id="j",
            artifact_dir=Path(art), runner=runner,  # type: ignore[arg-type]
        )  # fmt: skip
    first = client.requests[0].messages[0].content
    assert 'source="repo:files"' in first and "app/db.py" in first  # the file summary
    listing = client.requests[1].messages[-1].content
    assert listing.startswith("<untrusted_data") and "app/db.py" in listing
    assert "db.py" in client.requests[2].messages[-1].content  # search hit, delimited too
    assert client.requests[3].messages[-1].content == f"rejected: {repo_tools.REJECTED}"
    assert client.requests[4].messages[-1].content == f"rejected: {repo_tools.REJECTED}"
    assert out.tool_log[:5] == [
        "list_files: ok", "search: ok",
        f"list_files: rejected ({repo_tools.REJECTED})",
        f"search: rejected ({repo_tools.REJECTED})", "finish: ok",
    ]  # fmt: skip
    assert not calls  # no test was written, so nothing ran


def fake_python_finding() -> Finding:
    return parse_sarif(FIXTURE.read_bytes(), "a1").findings[0]


def test_blue_uses_the_new_tools_too() -> None:
    f = fake_python_finding()
    f.status = FindingStatus.CONFIRMED
    client = FakeModelClient(
        [
            ToolCall("list_files", {}),
            ToolCall("search", {"query": "execute", "path": "app"}),
            ToolCall("list_files", {"path": "/etc"}),
            ToolCall("finish", {"root_cause": "x"}),
        ]
    )
    job = Job("j", state=State.REMEDIATION, remediation_attempts=1)
    _, runner = recorder("Ran 1 test\n\nOK\n", exit_code=0)
    out = blue.remediate(f, job, APP, client=client, usage=UsageLog(), runner=runner)  # type: ignore[arg-type]
    assert out.patch is None and out.escalation_reason == "no change produced"
    assert 'source="repo:files"' in client.requests[0].messages[0].content
    assert client.requests[1].messages[-1].content.startswith("<untrusted_data")
    assert client.requests[2].messages[-1].content.startswith("<untrusted_data")
    assert client.requests[3].messages[-1].content == f"rejected: {repo_tools.REJECTED}"


# ---------- retry feedback ----------

PAYLOAD = "alice' OR '1'='1"


def gate(name: str, outcome: VerificationOutcome, *details: str) -> GateResult:
    status = "pass" if outcome is VO.VERIFIED_FIXED else "fail"
    return GateResult(name, status, outcome, list(details))


def result_of(*gates: GateResult) -> VerificationResult:
    return VerificationResult(VO.NOT_FIXED, list(gates), "c", None, "p", "t")


def test_feedback_keeps_reasons_and_drops_everything_else() -> None:
    res = result_of(
        gate(
            "gate1",
            VO.NOT_FIXED,
            "original: ran=1 failures=1 errors=0",
            "patched: ran=1 failures=1 errors=0",
        ),
        gate(
            "gate2",
            VO.NOT_FIXED,
            "variants=18 ran=18 failures=3 errors=0",
            "rule=sqli-queryshape-v1",
            "query-shape rule: statement was SELECT x WHERE n = '' OR 1=1",  # not a known shape
            f"patched: the output said {PAYLOAD}",  # known shape, but it contains the payload
        ),
        gate(
            "gate3", VO.REGRESSION, "regression=PASS", "app/db.py:15: SQL still built from strings"
        ),
        gate("gate4", VO.VERIFIED_FIXED, "variants=1"),  # passed: nothing to say
    )
    lines = retry_feedback.from_verification(res, secrets=(PAYLOAD,))
    text = "\n".join(lines)
    assert "Gate 1: the reproduction test still fails" in text
    assert "original: ran=1 failures=1 errors=0" in text and "variants=18 ran=18" in text
    assert "app/db.py:15: SQL still built from strings" in text
    assert "query-shape rule" not in text and PAYLOAD not in text and "OR 1=1" not in text
    assert "variants=1\n" not in text + "\n"  # the passing gate is left out


def test_feedback_is_empty_when_a_human_decides() -> None:
    res = result_of(
        gate("gate2", VO.NEEDS_HUMAN_REVIEW, "variants=1"), gate("gate3", VO.INCONCLUSIVE)
    )
    assert retry_feedback.from_verification(res) == ()


def test_feedback_is_capped() -> None:
    many = [f"variants={i} " + "z" * 500 for i in range(60)]
    lines = retry_feedback.from_verification(result_of(gate("gate2", VO.NOT_FIXED, *many)))
    assert len(lines) <= retry_feedback.MAX_LINES
    assert all(len(line) <= retry_feedback.MAX_LINE + 4 for line in lines)


def suite(ran: int = 3) -> UnitTestRun:
    return UnitTestRun(ran, 1, 0, 0, 1, False, "")


def test_regression_feedback() -> None:
    report = RegressionReport(
        RegressionOutcome.FAIL, suite(), Baseline(suite()),
        [
            "failures=1 errors=0 exit=1",
            "test count dropped from 3 to 2",
            "free text we do not pass on",
        ],
    )  # fmt: skip
    lines = retry_feedback.from_regression(report)
    assert lines[0] == "The repository's own tests failed on your patch."
    assert (
        lines[1:] == ("  - failures=1 errors=0 exit=1", "  - test count dropped from 3 to 2")[0:2]
    )
    passed = RegressionReport(RegressionOutcome.PASS, suite(), Baseline(suite()), [])
    assert retry_feedback.from_regression(passed) == ()


def test_secrets_are_the_red_payload_and_the_corpus() -> None:
    red_source = f'PAYLOAD = "{PAYLOAD}"\nrun(PAYLOAD)\n'
    secrets = retry_feedback.secrets_for(PYTHON, "CWE-89", red_source)
    assert PAYLOAD in secrets
    corpus, _ = trigate.load_corpus("CWE-89")
    assert corpus and all(p in secrets for p in corpus if len(p) >= retry_feedback.MIN_SECRET)
    assert retry_feedback.secrets_for(PYTHON, "CWE-89", "") != ()  # corpus alone still filters


def test_blue_is_told_why_the_last_attempt_failed() -> None:
    f = fake_python_finding()
    f.status = FindingStatus.CONFIRMED
    _, runner = recorder("Ran 1 test\n\nOK\n", exit_code=0)

    def first_message(**kw: object) -> str:
        client = FakeModelClient([ToolCall("finish", {})])
        job = Job("j", state=State.REMEDIATION, remediation_attempts=2)
        blue.remediate(f, job, APP, client=client, usage=UsageLog(), runner=runner, **kw)  # type: ignore[arg-type]
        return client.requests[0].messages[0].content

    plain = first_message()
    assert "FAILED independent verification" not in plain and "verifier.feedback" not in plain
    told = first_message(
        feedback=("Gate 1: the reproduction test still fails", "  - patched: ran=1 failures=1"),
        previous_diff="--- a/app/db.py\n+++ b/app/db.py\n" + "x" * 10_000,
    )
    assert "FAILED independent verification" in told
    assert 'source="verifier.feedback"' in told and "patched: ran=1 failures=1" in told
    assert 'source="previous.diff"' in told
    assert told.count("x") <= blue.MAX_FEEDBACK_DIFF + 200  # the old diff is cut


def test_payload_value_reads_only_a_module_level_string() -> None:
    assert payload_value("PAYLOAD = 'a' 'b'") == "ab"
    for source in ("PAYLOAD = 3", "X = 'a'", "def f():\n    PAYLOAD = 'a'", "not python ("):
        assert payload_value(source) is None


def test_group_feedback_hides_every_members_payload(tmp_path: Path) -> None:
    """One BLUE serves the whole group, so one member's input must not leak through another's."""
    runs = []
    for i, payload in enumerate(("first-attack", "second-attack")):
        (tmp_path / f"d{i}").write_text(f"PAYLOAD = {payload!r}", "utf-8")
        report = SimpleNamespace(evidence_refs=[f"artifact:sha256:d{i}"])
        runs.append(
            SimpleNamespace(
                red=SimpleNamespace(report=report), finding=SimpleNamespace(category="CWE-89")
            )
        )
    cfg = SimpleNamespace(artifact_dir=tmp_path, tests=TestPlan())
    secrets = pipeline._group_secrets(runs, cfg)  # type: ignore[arg-type]
    assert {"first-attack", "second-attack"} <= set(secrets)
