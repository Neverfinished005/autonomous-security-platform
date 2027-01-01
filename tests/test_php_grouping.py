"""Task 120 (D-137): one PHP bug on several lines becomes one pull request, and every finding still
proves its own line. With scripted model answers (no paid call)."""

from __future__ import annotations

import dataclasses
import json
import shutil
import uuid
from pathlib import Path
from typing import Any

import pytest

from autosp.agents.model_client import FakeModelClient, ModelClient, ToolCall
from autosp.db import tenant_session, verify_chain
from autosp.github.client import GitHubClient
from autosp.models import Finding, VerificationOutcome
from autosp.php import functions
from autosp.php.images import build_php_image, load_php_images, php_image_tag
from autosp.pipeline import PipelineDeps, PipelineResult, run_pipeline
from autosp.sandbox import SandboxResult
from autosp.sandbox import run as sandbox_run
from autosp.state_machine import State
from autosp.testplan import TestPlan
from autosp.usage import UsageLog
from tests.fake_github import fake_github
from tests.php_help import APP
from tests.test_grouping import kinds
from tests.test_node_grouping import GROUPED
from tests.test_pipeline import config, tenant  # noqa: F401  (tenant is a fixture)
from tests.test_red import sqli_finding

VO = VerificationOutcome
CARD = "src/Card.php"
SOURCE = """\
<?php

namespace Notes;

final class Card
{
    public static function show(string $name, string $about): void
    {
        echo '<h2>' . $name . '</h2>';
        echo '<p>' . $about . '</p>';
    }

    public static function tag(string $label, int $size): void
    {
        echo '<u>' . $label . '</u>';
        echo '<i>' . $size . '</i>';
    }

    public static function each(array $all): array
    {
        return array_map(function ($one) {
            $safe = trim($one);
            return '<b>' . $safe . '</b>';
        }, $all);
    }
}
"""
NAME, ABOUT, LABEL, SIZE, EACH = 9, 10, 15, 16, 21  # EACH: a closure starts here
FIX_NAME = ("'<h2>' . $name", "'<h2>' . htmlspecialchars($name)")
FIX_ABOUT = ("'<p>' . $about", "'<p>' . htmlspecialchars($about)")
FIX_LABEL = ("'<u>' . $label", "'<u>' . htmlspecialchars($label)")
FIX_SIZE = ("'<i>' . $size", "'<i>' . (int) $size")


def swap(*pairs: tuple[str, str]) -> str:
    text = SOURCE
    for old, new in pairs:
        assert text.count(old) == 1
        text = text.replace(old, new)
    return text


def red(call: str) -> str:
    return f"""<?php
use Notes\\Card;
use PHPUnit\\Framework\\TestCase;

final class CardTest extends TestCase
{{
    private const PAYLOAD = '<script>alert(1)</script>';

    public function testInputStaysText(): void
    {{
        ob_start();
        Card::{call};
        self::assertStringNotContainsString('<script', ob_get_clean());
    }}
}}
"""


RED_NAME, RED_ABOUT = red("show(self::PAYLOAD, 'b')"), red("show('a', self::PAYLOAD)")
RED_LABEL = red("tag(self::PAYLOAD, 1)")


def finding(line: int, n: int = 0, category: str = "CWE-79", rel: str = CARD) -> Finding:
    return dataclasses.replace(
        sqli_finding(), finding_id=f"f-{n or line}", location=f"{rel}:{line}", category=category
    )


@pytest.fixture(scope="module")
def image(docker: None) -> None:
    build_php_image("8.4")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    out = tmp_path / "repo"
    shutil.copytree(APP, out)
    (out / CARD).write_text(SOURCE, "utf-8")
    return out


def located(repo: Path, found: list[Finding]) -> tuple[dict[str, str], dict[str, str]]:
    return functions.locate(
        found,
        repo,
        image=php_image_tag(load_php_images()["8.4"]),
        runner=sandbox_run,
        usage=UsageLog(),
        job_id="t",
    )


@pytest.mark.usefixtures("image")
def test_the_function_of_a_line_and_every_doubt(repo: Path) -> None:
    (repo / "src/x.blade.php").write_text("{!! $a !!}\n{!! $b !!}\n", "utf-8")
    (repo / "src/Bad.php").write_text("<?php\nfunction a() {\n echo $x;\n echo $y;\n", "utf-8")
    where, unclear = located(repo, [
        finding(NAME), finding(ABOUT), finding(EACH + 1), finding(EACH + 2),
        finding(EACH), finding(5),
        finding(1, 91, rel="src/x.blade.php"), finding(2, 92, rel="src/x.blade.php"),
        finding(3, 93, rel="src/Bad.php"), finding(4, 94, rel="src/Bad.php"),
        finding(NAME, 95, "CWE-89"),
    ])  # fmt: skip
    assert where == {
        "f-9": f"{CARD}:show@7", "f-10": f"{CARD}:show@7",
        f"f-{EACH + 1}": f"{CARD}:function@{EACH}", f"f-{EACH + 2}": f"{CARD}:function@{EACH}",
    }  # fmt: skip
    assert unclear[f"f-{EACH}"] == "a function starts or ends on the line"
    assert unclear["f-5"] == "outside any function"
    assert unclear["f-91"] == unclear["f-92"] == "a template has no functions"
    assert "could not be read" in unclear["f-93"]
    assert "f-95" not in where and "f-95" not in unclear  # nothing of its class to group with


def test_a_sandbox_that_fails_groups_nothing(repo: Path) -> None:
    def broken(spec: Any) -> SandboxResult:
        return SandboxResult(1, "", "no", False, 0.1, "x")

    where, unclear = functions.locate(
        [finding(NAME), finding(ABOUT)], repo, image="x", runner=broken, usage=UsageLog(),
        job_id="t",
    )  # fmt: skip
    assert where == {} and set(unclear) == {"f-9", "f-10"}


def sarif(lines: list[int]) -> bytes:
    rows = [
        {"ruleId": "php-xss", "message": {"text": "printed as it is"}, "locations": [
            {"physicalLocation": {"artifactLocation": {"uri": CARD}, "region": {"startLine": n}}}]}
        for n in lines
    ]  # fmt: skip
    rule = {"id": "php-xss", "properties": {"tags": ["CWE-79"]}}
    tool = {"driver": {"name": "semgrep", "rules": [rule]}}
    return json.dumps({"version": "2.1.0", "runs": [{"tool": tool, "results": rows}]}).encode()


def go(
    dsn: str, tid: uuid.UUID, tmp_path: Path, repo: Path, lines: list[int], reds: list[str],
    fixes: list[str], grouping: str = "same_function",
) -> tuple[PipelineResult, list[dict[str, Any]]]:  # fmt: skip
    red_scripts, blue_scripts = iter(reds), iter(fixes)

    def make(stage: str) -> ModelClient:
        steps = [ToolCall("read_file", {"path": CARD})]
        if stage == "red":
            test = {"filename": "CardTest.php", "content": next(red_scripts)}
            steps += [ToolCall("write_test", test)]
            end = {"hypothesis": "input printed into HTML", "confidence": 0.9}
        else:
            text = next(blue_scripts, fixes[-1])
            steps += [ToolCall("write_file", {"path": CARD, "content": text})]
            end = {"root_cause": "HTML built from input", "residual_concerns": "none"}
        return FakeModelClient([*steps, ToolCall("run_tests", {}), ToolCall("finish", end)])

    policy = dataclasses.replace(GROUPED, grouping=grouping)
    plan = TestPlan("phpunit", language="php", dependencies=("auto",))
    with fake_github() as gh:
        cfg = config(tid, tmp_path, repo=repo, project_id="php-app", authorized_paths=("src/*",),
                     enabled_cwes=("CWE-79",), tenant_policy=policy,
                     test_plan=plan)  # fmt: skip
        deps = PipelineDeps(dsn=dsn, model_factory=make,
                            github=GitHubClient(gh.base_url, gh.installation_token))  # fmt: skip
        result = run_pipeline(sarif(lines), cfg, deps)
        prs = [r.body for r in gh.requests if r.method == "POST" and r.path.endswith("/pulls")]
    assert len(result.runs) == len(lines)  # nothing dropped or hidden
    with tenant_session(dsn, tid) as conn:
        assert verify_chain(conn, tid).ok
    return result, prs


def by_line(result: PipelineResult) -> dict[int, Any]:
    return {int(r.finding.location.rsplit(":", 1)[-1]): r for r in result.runs}


def outcome(run: Any) -> Any:
    return run.verification and run.verification.outcome


@pytest.mark.usefixtures("image")
@pytest.mark.parametrize("grouping", [GROUPED.grouping, "off"])
def test_two_lines_and_one_fix(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path, repo: Path, grouping: str  # noqa: F811
) -> None:  # fmt: skip
    result, prs = go(postgres_dsn, tenant, tmp_path, repo, [NAME, ABOUT], [RED_NAME, RED_ABOUT],
                     [swap(FIX_NAME, FIX_ABOUT)] * 2, grouping)  # fmt: skip
    assert [outcome(r) for r in result.runs] == [VO.VERIFIED_FIXED] * 2, result.runs[0].verification
    formed = kinds(postgres_dsn, tenant, "group.formed")
    if grouping == "off":
        assert formed == [] and len(prs) == 2
    else:
        assert [f["key"] for f in formed] == [f"CWE-79:{CARD}:show@7"]
        assert len(prs) == 1
        assert all(r.finding.finding_id in prs[0]["body"] for r in result.runs)


@pytest.mark.usefixtures("image")
def test_a_fix_for_one_line_does_not_close_both(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path, repo: Path  # noqa: F811
) -> None:  # fmt: skip
    result, prs = go(postgres_dsn, tenant, tmp_path, repo, [NAME, ABOUT], [RED_NAME, RED_ABOUT],
                     [swap(FIX_NAME)], GROUPED.grouping)  # fmt: skip
    runs = by_line(result)
    assert outcome(runs[NAME]) is VO.VERIFIED_FIXED, runs[NAME].notes
    assert outcome(runs[ABOUT]) is not VO.VERIFIED_FIXED
    assert len(prs) == 1 and runs[ABOUT].finding.finding_id not in prs[0]["body"]


@pytest.mark.usefixtures("image")
def test_a_safe_line_with_another_lines_test_goes_to_a_person(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path, repo: Path  # noqa: F811
) -> None:  # fmt: skip
    """The size is a number: its line is safe, and its "proof" fails because of the label's line."""
    result, prs = go(postgres_dsn, tenant, tmp_path, repo, [LABEL, SIZE], [RED_LABEL, RED_LABEL],
                     [swap(FIX_LABEL, FIX_SIZE)], GROUPED.grouping)  # fmt: skip
    safe = by_line(result)[SIZE]
    assert outcome(safe) is not VO.VERIFIED_FIXED and safe.job.state is State.ESCALATED, safe.notes
    assert any("does not prove this line" in n for n in safe.notes), safe.notes
    assert all(safe.finding.finding_id not in pr["body"] for pr in prs)
