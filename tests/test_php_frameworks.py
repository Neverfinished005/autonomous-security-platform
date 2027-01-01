"""Task 120 (D-137): Laravel and Symfony with Doctrine, end to end on our own small apps. autosp's
--scan follows the request into the query and the page; RED asks for the page over the app's
router; each fix goes through all three gates. Scripted model answers (no paid call)."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from pathlib import Path

import pytest

from autosp.agents.model_client import FakeModelClient, ModelClient, ToolCall
from autosp.deps import prepared
from autosp.discovery import Discovery, discover
from autosp.github.client import GitHubClient
from autosp.ingest import parse_sarif
from autosp.models import VerificationOutcome
from autosp.php.images import build_php_image
from autosp.pipeline import PipelineDeps, run_pipeline
from autosp.sandbox import SandboxSpec, run
from autosp.testing import measure_baseline
from autosp.testplan import TestPlan
from autosp.usage import UsageLog
from tests.fake_github import fake_github
from tests.test_pipeline import config, tenant  # noqa: F401  (tenant is a fixture)

VO = VerificationOutcome
APPS = Path(__file__).resolve().parents[1] / "testapps"
PLAN = TestPlan("phpunit", language="php", dependencies=("auto",))


@dataclass(frozen=True)
class Bug:
    app: str
    cwe: str
    file: str
    old: str
    good: str
    bad: str
    red: str
    scope: tuple[str, ...]


def laravel(payload: str, never: str, path: str = "/notes?q=") -> str:
    return f"""<?php
namespace Tests\\Red;

use Tests\\TestCase;

final class PageTest extends TestCase
{{
    private const PAYLOAD = "{payload}";

    public function test_the_text_is_data(): void
    {{
        $page = $this->get('{path}' . urlencode(self::PAYLOAD))->getContent();
        self::assertStringNotContainsString('{never}', $page);
    }}
}}
"""


def symfony(payload: str, never: str, page: str = "/notes", key: str = "q") -> str:
    return f"""<?php
namespace Tests\\Red;

use Tests\\PageCase;

final class PageTest extends PageCase
{{
    private const PAYLOAD = "{payload}";

    public function testTheTextIsData(): void
    {{
        $page = $this->page('{page}', ['{key}' => self::PAYLOAD]);
        self::assertStringNotContainsString('{never}', $page);
    }}
}}
"""


NOTE, BLADE = "app/Models/Note.php", "resources/views/greeting.blade.php"
REPO, TWIG = "src/Repository/NoteRepository.php", "templates/greeting.html.twig"
TAG = "<script>alert(1)</script>"
DQL = """->andWhere("n.body LIKE '%".$text."%'")"""
DQL_SECRET = "zzz') OR (n.hidden = true AND n.body LIKE '%"  # Doctrine puts brackets around an OR
BUGS = {
    "laravel-sql": Bug(
        "php_laravel_app", "CWE-89", NOTE, """->whereRaw("body like '%$text%'")""",
        '->whereRaw("body like ?", ["%$text%"])',
        """->whereRaw("body like '%" . addslashes($text) . "%'")""",
        laravel("zzz' OR hidden = 1 OR body LIKE 'zzz", "the secret"), ("app/*",),
    ),
    "laravel-page": Bug(
        "php_laravel_app", "CWE-79", BLADE, "{!! $name !!}", "{{ $name }}",
        "{!! str_replace('<script>', '', $name) !!}", laravel(TAG, "<script>alert", "/hello?name="),
        ("resources/*",),
    ),
    "symfony-sql": Bug(
        "php_symfony_app", "CWE-89", REPO, DQL,
        "->andWhere('n.body LIKE :text')\n            ->setParameter('text', \"%$text%\")",
        DQL.replace("$text", "addslashes($text)"), symfony(DQL_SECRET, "the secret"), ("src/*",),
    ),
    "symfony-page": Bug(
        "php_symfony_app", "CWE-79", TWIG, "{{ name|raw }}", "{{ name }}",
        "{{ name|striptags('<img>')|raw }}",
        symfony("<img>alert(1)</img>", "<img", "/hello", "name"),
        ("templates/*",),
    ),
}  # fmt: skip


@pytest.fixture(scope="module")
def scans(docker: None) -> dict[str, Discovery]:
    build_php_image("8.4")
    return {}


def scan(scans: dict[str, Discovery], app: str) -> bytes:
    if app not in scans:
        scans[app] = discover(APPS / app, f"scan-{app}", language="php")
    found = scans[app].sarif
    assert found is not None, scans[app].scanners
    return found


@pytest.mark.parametrize("app", ["php_laravel_app", "php_symfony_app"])
def test_the_apps_own_suite_passes(docker: None, app: str) -> None:
    build_php_image("8.4")
    with prepared(APPS / app, PLAN) as (plan, _):
        done = measure_baseline(
            APPS / app, job_id="j", finding_id="f", usage=UsageLog(), plan=plan
        ).run
    assert done.ran == 3 and done.all_passed, done.output


@pytest.mark.parametrize("app", ["php_laravel_app", "php_symfony_app"])
def test_the_scan_follows_the_request_to_both_bugs(scans: dict[str, Discovery], app: str) -> None:
    found = {(f.category, f.location.rsplit(":", 1)[0])
             for f in parse_sarif(scan(scans, app), "x").findings}  # fmt: skip
    assert found == {(b.cwe, b.file) for b in BUGS.values() if b.app == app}


@pytest.mark.parametrize("fix", ["good", "bad"])
@pytest.mark.parametrize("name", list(BUGS))
def test_from_scan_to_pull_request(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path, scans: dict[str, Discovery],  # noqa: F811
    name: str, fix: str,
) -> None:  # fmt: skip
    bug = BUGS[name]
    source = (APPS / bug.app / bug.file).read_text("utf-8")
    assert source.count(bug.old) == 1
    fixed = source.replace(bug.old, bug.good if fix == "good" else bug.bad)

    def make(stage: str) -> ModelClient:
        steps = [ToolCall("read_file", {"path": bug.file})]
        if stage == "red":
            steps += [ToolCall("write_test", {"filename": "PageTest.php", "content": bug.red})]
            end = {"hypothesis": "request text used as code", "confidence": 0.9}
        else:
            steps += [ToolCall("write_file", {"path": bug.file, "content": fixed})]
            end = {"root_cause": "text used as code", "residual_concerns": "none"}
        return FakeModelClient([*steps, ToolCall("run_tests", {}), ToolCall("finish", end)])

    with fake_github() as gh:
        cfg = config(tenant, tmp_path, repo=APPS / bug.app, project_id=bug.app,
                     authorized_paths=bug.scope, enabled_cwes=(bug.cwe,),
                     test_plan=PLAN)  # fmt: skip
        deps = PipelineDeps(dsn=postgres_dsn, model_factory=make,
                            github=GitHubClient(gh.base_url, gh.installation_token))  # fmt: skip
        runs = run_pipeline(scan(scans, bug.app), cfg, deps).runs
        prs = [r.body for r in gh.requests if r.method == "POST" and r.path.endswith("/pulls")]
    (one,) = [r for r in runs if r.finding.category == bug.cwe]
    assert one.red is not None and one.red.report.evidence_tier.value == "E2", one.notes
    outcome = one.verification and one.verification.outcome
    if fix == "good":
        assert outcome is VO.VERIFIED_FIXED, one.verification and one.verification.gates
        assert len(prs) == 1
    else:
        assert outcome in (None, VO.NOT_FIXED) and prs == []


CHECK = r"""<?php
require '/opt/autosp/php/lines.php';
$new = fn($name) => 'Source::createWithLazyPath("", "' . $name . '", $this->getSourcePath(...))';
$old = 'new Source("", "a.twig", "/workspace/templates/a.twig")';
$at = '/workspace/templates/';
echo json_encode([
    Autosp\twig_is($new('a.twig'), $at . 'a.twig'),
    Autosp\twig_is($new('@Shop/a.twig'), $at . 'a.twig'),
    Autosp\twig_is($new('b.twig'), $at . 'a.twig'), Autosp\twig_is($new('b.twig'), $at . 'b.twig'),
    Autosp\twig_is($new('sub/b.twig'), $at . 'sub/b.twig'),
    Autosp\twig_is($old, $at . 'a.twig'), Autosp\twig_is($old, $at . 'b.twig'),
]);
"""


def test_which_template_a_compiled_file_is(docker: None, tmp_path: Path) -> None:
    """Newer Twig writes the name only. Two templates that fit it: can't be told."""
    image = build_php_image("8.4")
    for name in ("a.twig", "b.twig", "sub/b.twig"):
        (tmp_path / "templates" / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "templates" / name).write_text("x", "utf-8")
    (tmp_path / "check.php").write_text(CHECK, "utf-8")
    for path in (tmp_path, *tmp_path.rglob("*")):
        path.chmod(0o755 if path.is_dir() else 0o644)
    command = ("/opt/autosp/php/supervisor", "/workspace/check.php")
    done = run(SandboxSpec(image=image, workspace=tmp_path, command=command))
    assert json.loads(done.stdout) == [True, True, False, None, True, True, False], done.stderr
