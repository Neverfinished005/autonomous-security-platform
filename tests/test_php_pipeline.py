"""Task 119 (D-132): the whole pipeline on a PHP repo, with scripted model answers (no paid call).
autosp's own --scan finds the planted bug; RED's PHPUnit test, BLUE's patch, all three gates, the
pull request on the fake GitHub."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from pathlib import Path

import pytest

from autosp.agents.model_client import FakeModelClient, ModelClient, ToolCall
from autosp.discovery import discover, with_worth_checking
from autosp.github.client import GitHubClient
from autosp.ingest import parse_sarif
from autosp.models import VerificationOutcome
from autosp.php.images import build_php_image
from autosp.pipeline import PipelineDeps, run_pipeline
from autosp.state_machine import State
from autosp.testplan import TestPlan
from tests.fake_github import fake_github
from tests.php_help import APP, GOOD, OLD, RED, SQLI_LINE, STORE, fixed
from tests.test_pipeline import config, tenant  # noqa: F401  (tenant is a fixture)

VO = VerificationOutcome


def factory(files: dict[str, str | None]) -> Callable[[str], ModelClient]:
    def make(stage: str) -> ModelClient:
        if stage == "red":
            calls = [
                ToolCall("read_file", {"path": STORE}),
                ToolCall("write_test", {"filename": "SearchTest.php", "content": RED}),
                ToolCall("run_tests", {}),
                ToolCall("finish", {"hypothesis": "SQL built from the text", "confidence": 0.9}),
            ]
        else:
            calls = [
                ToolCall("read_file", {"path": STORE}),
                ToolCall("write_file", {"path": STORE, "content": files[STORE]}),
                ToolCall("run_tests", {}),
                ToolCall("finish", {"root_cause": "SQL built from strings",
                                    "residual_concerns": "none"}),
            ]  # fmt: skip
        return FakeModelClient(calls)

    return make


@pytest.fixture(scope="module")
def sarif(docker: None) -> bytes:
    build_php_image("8.4")
    found = discover(APP, "php-pipeline", language="php")
    # nothing in this app calls search() with a request value: only worth checking (Task 120)
    assert found.sarif is None or parse_sarif(found.sarif, "x").findings == []
    found = with_worth_checking(found)
    assert found.sarif is not None, found.scanners
    (one,) = parse_sarif(found.sarif, "x").findings
    assert (one.category, one.location) == ("CWE-89", SQLI_LINE)
    assert "No findings does not mean the code is secure." in found.coverage
    return found.sarif


@pytest.mark.parametrize(
    "body", [GOOD, OLD.replace("$text .", "addslashes($text) ."), "return [];\n"]
)
def test_from_scan_to_pull_request(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path, sarif: bytes, body: str  # noqa: F811
) -> None:  # fmt: skip
    plan = TestPlan("phpunit", language="php", dependencies=("auto",))
    with fake_github() as gh:
        cfg = config(tenant, tmp_path, repo=APP, project_id="php-app",
                     authorized_paths=("src/*",), test_plan=plan)  # fmt: skip
        deps = PipelineDeps(dsn=postgres_dsn, model_factory=factory(fixed(body)),
                            github=GitHubClient(gh.base_url, gh.installation_token))  # fmt: skip
        (one,) = run_pipeline(sarif, cfg, deps).runs
        prs = [r.body for r in gh.requests if r.method == "POST" and r.path.endswith("/pulls")]
    assert one.red is not None and one.red.report.evidence_tier.value == "E2", one.notes
    if body == GOOD:
        assert one.verification is not None, one.notes
        assert one.verification.outcome is VO.VERIFIED_FIXED, one.verification.gates
        assert one.job.state is State.MERGE_REVIEW
        assert len(prs) == 1 and "sqli-queryshape-php-v1" in prs[0]["body"]
    else:
        assert prs == []
        assert one.verification is None or one.verification.outcome is not VO.VERIFIED_FIXED
