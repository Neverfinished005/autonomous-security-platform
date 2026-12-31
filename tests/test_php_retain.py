"""Task 120 (D-137): a PHP fix's test offered back in the repo's own suite, in its own style."""

from __future__ import annotations

import io
import tarfile
import uuid
from pathlib import Path
from typing import Any, cast

import pytest

from autosp.github.client import GitHubClient
from autosp.php import retain
from autosp.php.images import build_php_image
from autosp.retention import RetentionRequest, pr_body, prepare_group
from autosp.sandbox import run as sandbox_run
from autosp.testplan import TestPlan
from autosp.usage import UsageLog
from tests.php_help import APP, GOOD, RED, STORE, fixed
from tests.test_verifier import store

MERGED, BEFORE = "a" * 40, "b" * 40
PEST_XML = (APP / "pest.xml").read_text("utf-8")
WITH_HELPER = RED.replace("    public function test", "    protected function setUp(): void {}\n"
                          "    public function test")  # fmt: skip


def packed(files: dict[str, str | None]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        tree: dict[str, str | None] = {
            p.relative_to(APP).as_posix(): p.read_text("utf-8")
            for p in APP.rglob("*")
            if p.is_file() and "vendor" not in p.parts
        }
        for rel, text in sorted((tree | files).items()):
            if text is not None:
                info = tarfile.TarInfo(f"acme-shop-x/{rel}")
                info.size = len(text.encode())
                tar.addfile(info, io.BytesIO(text.encode()))
    return buf.getvalue()


class Client:
    """GitHub, for two commits."""

    def __init__(self, merged: bytes, before: bytes) -> None:
        self.trees = {MERGED: merged, BEFORE: before}
        self.asked: list[str] = []

    def request(self, method: str, path: str, body: Any = None) -> Any:
        assert (method, path) == ("GET", f"/repos/acme/shop/git/commits/{MERGED}")
        return {"parents": [{"sha": BEFORE}]}

    def download(self, path: str, limit: int) -> bytes:
        self.asked.append(path.rsplit("/", 1)[-1])
        return self.trees[self.asked[-1]]


@pytest.fixture(scope="module")
def image(docker: None) -> None:
    build_php_image("8.4")


def offered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, red: list[str], *, runner: str = "phpunit",
    args: tuple[str, ...] = (), before: dict[str, str | None] | None = None,
    merged: dict[str, str | None] | None = None,
) -> tuple[Any, Any, str, list[str], Client, list[RetentionRequest]]:  # fmt: skip
    plan = TestPlan(runner, language="php", dependencies=("auto",), args=args)
    monkeypatch.setattr("autosp.retention.plan_for", lambda *a, **k: plan)
    client = Client(packed(fixed(GOOD) if merged is None else merged), packed(before or {}))
    art = tmp_path / "art"
    reqs = [
        RetentionRequest(f"job-{i}", f"f-{i}", "acme/shop", "main", MERGED,
                         "https://github.test/pull/7", store(art, r).rsplit(":", 1)[-1], "p" * 64)
        for i, r in enumerate(red)
    ]  # fmt: skip
    files, run, why, left = prepare_group(
        reqs,
        cast(GitHubClient, client),
        art,
        sandbox_run,
        UsageLog(),
        uuid.uuid4(),
    )
    return files, run, why, left, client, reqs


@pytest.mark.usefixtures("image")
def test_a_phpunit_repo_gets_a_phpunit_class(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files, run, why, left, client, reqs = offered(tmp_path, monkeypatch, [RED])
    assert files is not None, (why, left)
    ((path, text),) = files.items()
    assert path == "tests/Unit/Autosp/AutospF0Test.php"
    assert "final class AutospF0Test extends TestCase" in text and "SearchTest" not in text
    assert text.startswith("<?php\n\n// Regression test for autosp finding f-0")
    assert (run.ran, left, client.asked) == (1, [], [MERGED])
    body = pr_body(reqs[0], [path], "0" * 64, run, (), retain.how(files))
    assert "Your usual test command runs it" in body and "Pest" not in body
    assert "vendor/bin/phpunit --filter 'AutospF0Test'" in body


@pytest.mark.usefixtures("image")
def test_a_pest_repo_gets_a_pest_test_proven_on_the_code_before(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files, run, why, left, client, _ = offered(
        tmp_path, monkeypatch, [RED], runner="pest", args=("-c", "pest.xml")
    )
    assert files is not None, (why, left)
    ((path, text),) = files.items()
    assert path == "tests/Pest/Autosp/AutospF0Test.php"
    assert "test('search keeps to one owner', function () {" in text
    assert "class AutospF0Test" not in text and r"'x\' OR 1=1 -- '" in text
    assert client.asked == [MERGED, BEFORE] and run.ran == 1
    assert "in Pest's form" in "\n".join(retain.how(files))


@pytest.mark.usefixtures("image")
@pytest.mark.parametrize("why", ["not a plain class", "passes on the code before too"])
def test_a_pest_repo_gets_the_class_when_in_doubt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, why: str
) -> None:
    red, before = (WITH_HELPER, None) if why == "not a plain class" else (RED, fixed(GOOD))
    files, _, reason, left, client, _ = offered(
        tmp_path, monkeypatch, [red], runner="pest", args=("-c", "pest.xml"), before=before
    )
    assert files is not None, (reason, left)
    (text,) = files.values()
    assert "final class AutospF0Test extends TestCase" in text
    assert client.asked == ([MERGED] if before is None else [MERGED, BEFORE])


@pytest.mark.usefixtures("image")
def test_two_findings_two_files_run_together(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files, run, why, left, _, _ = offered(tmp_path, monkeypatch, [RED, WITH_HELPER])
    assert files is not None and len(files) == 2 and run.ran == 2, (why, left)


@pytest.mark.usefixtures("image")
def test_nothing_is_offered_without_a_passing_run_by_the_repos_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files, run, why, _, _, _ = offered(tmp_path, monkeypatch, [RED], merged={STORE: None})
    assert files is None and "did not pass on the merged tree" in why
    no_suite: dict[str, str | None] = {**fixed(GOOD), "phpunit.xml": "<phpunit/>"}
    files, run, why, left, _, _ = offered(tmp_path, monkeypatch, [RED], merged=no_suite)
    assert files is None and run is None and "name no test folder" in why
    # the operator's own arguments leave the folder out
    files, run, why, _, _, _ = offered(tmp_path, monkeypatch, [RED], args=("--testsuite", "other"))
    assert files is None


def test_the_folder_comes_from_the_repos_settings(tmp_path: Path) -> None:
    for name in ("tests/Unit", "tests/Feature", "tests/Slow"):
        (tmp_path / name).mkdir(parents=True)

    def places(xml: str, args: tuple[str, ...] = ()) -> list[str]:
        (tmp_path / "phpunit.xml").write_text(xml, "utf-8")
        return retain.folders(
            tmp_path, TestPlan("phpunit", language="php", dependencies=("auto",), args=args)
        )

    def suite(*rows: str) -> str:
        return f"<phpunit><testsuites><testsuite>{''.join(rows)}</testsuite></testsuites></phpunit>"

    unit, feature = "<directory>tests/Unit</directory>", "<directory>./tests/Feature</directory>"
    assert places(suite(unit, feature)) == ["tests/Feature", "tests/Unit"]
    assert places(suite(unit, feature), ("tests/Unit",)) == ["tests/Unit"]
    assert places(suite('<directory suffix="Spec.php">tests/Slow</directory>')) == []
    assert places(suite("<directory>../../etc</directory>", "<directory>gone</directory>")) == []
    assert places("<!DOCTYPE x>" + suite(unit)) == [] and places("not xml") == []


def test_nothing_in_the_header_ends_its_comment() -> None:
    lines = retain.header("f-1", "j\n?><b>", "p", "https://x\u2028evil();")
    text = retain.with_header("<?php\ncode();", lines)
    assert "?>" not in text and "\u2028" not in text
    assert [x for x in text.splitlines() if x and not x.startswith("//")] == ["<?php", "code();"]
