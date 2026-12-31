"""Task 119 (D-131): tests left out by name, and front-end files the operator supplies, for PHP."""

from __future__ import annotations

import re
import shutil
from collections.abc import Iterator
from pathlib import Path

import pytest

from autosp.check_repo import check
from autosp.deps import DepsError, prepared
from autosp.php import built
from autosp.php.images import build_php_image
from autosp.php.runners import name_filter
from autosp.testplan import TestPlan, TestSetupError
from tests.php_help import APP

PEST = "P\\Tests\\Feature\\AuthTest::__pest_evaluable_"


def php(**kw: object) -> TestPlan:
    return TestPlan("phpunit", language="php", dependencies=("auto",), **kw)  # type: ignore[arg-type]  # noqa: E501


# ---------- left-out tests ----------


@pytest.mark.parametrize(
    ("name", "filtered", "kept"),
    [
        # what PHPUnit or Pest matches the filter against
        ("A\\B::testX", ["A\\B::testX", 'A\\B::testX with data set "a"', "A\\B::testX with data set #1"],  # noqa: E501
         ["A\\B::testXY", "A\\BB::testX", "A\\B::testx", "Z\\A\\B::testX"]),
        ("A::t#3", ["A::t with data set #3", "A::t with data set #3 (1, 2)"],
         ["A::t", "A::t with data set #30", 'A::t with data set "3"']),
        ("A::t#a/b", ['A::t with data set "a/b"'], ["A::t with data set #0", "A::t"]),
        (PEST + "users_can_register", ["Tests\\Feature\\AuthTest::users can register",
         "Tests\\Feature\\AuthTest::users can register with data set #0"],
         ["Tests\\Feature\\AuthTest::users can registers", "Tests\\Feature\\AuthTest::users_can_register"]),  # noqa: E501
        (PEST + "a__b", ["Tests\\Feature\\AuthTest::a_b", "Tests\\Feature\\AuthTest::a: b"],
         ["Tests\\Feature\\AuthTest::a b", "Tests\\Feature\\AuthTest::ab"]),
    ],
)  # fmt: skip
def test_a_name_leaves_out_that_test_and_no_other(
    name: str, filtered: list[str], kept: list[str]
) -> None:
    def pattern(only: bool) -> re.Pattern[str]:
        text = name_filter((name, "Other::one"), only)[1]
        assert text.startswith("/") and text.endswith("/s")
        return re.compile(text[1:-2].replace(r"\/", "/"), re.S)

    for test in filtered:
        assert not pattern(False).search(test) and pattern(True).search(test), test
    for test in kept:
        assert pattern(False).search(test) and not pattern(True).search(test), test


@pytest.mark.parametrize(
    ("kw", "words"),
    [
        ({"exclude": ("testX",)}, "a test's full name"),
        ({"exclude": ("A::.*",)}, "a test's full name"),
        ({"exclude": ("A::x\n",)}, "a test's full name"),
        ({"exclude": ("A::" + "_" * 13,)}, "a test's full name"),
        ({"exclude": ("A::x",), "args": ("--filter", "y")}, "can't be used with a --filter"),
        ({"exclude": ("A::x",), "args": ("--exclude-filter=y",)}, "can't be used with a --filter"),
        ({"built_files": "/x"}, "go together"),
        ({"built_sha256": "a" * 64}, "go together"),
    ],
)
def test_bad_settings_are_refused(kw: dict[str, object], words: str) -> None:
    with pytest.raises(TestSetupError, match=re.escape(words)):
        php(**kw)


@pytest.mark.parametrize("language", ["python", "javascript"])
def test_the_settings_are_for_php_only(language: str) -> None:
    runner = "pytest" if language == "python" else "node"
    with pytest.raises(TestSetupError, match="PHP"):
        TestPlan(runner, language=language, exclude=("A::x",))


# ---------- front-end files ----------


def folder(root: Path, **files: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for name, text in (files or {"a.js": "1;"}).items():
        (root / name).write_text(text)
    return root


@pytest.mark.parametrize(
    "name",
    ["x.php", "x.phar", "x.phtml", "vendor/a.js", "tests/a.js", ".env", ".htaccess", "a/composer.json",  # noqa: E501
     "autosp_red/a.js", "phpunit.xml", "a.so", "Vendor/a.js", "x.php.", "x"],
)  # fmt: skip
def test_only_front_end_files_are_taken(tmp_path: Path, name: str) -> None:
    root = folder(tmp_path / "b")
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text("x")
    with pytest.raises(DepsError, match="is not a front-end file"):
        built.files_of(root)


def test_the_files_are_pinned_and_never_replace_the_repos(tmp_path: Path) -> None:
    root, repo = folder(tmp_path / "b"), folder(tmp_path / "repo", **{"index.php": "<?php"})
    pinned = built.files_of(root)[1]
    assert built.stage(root, pinned, repo, folder(tmp_path / "1", **{}) and tmp_path / "2") == [
        "a.js"
    ]
    (root / "a.js").write_text("2;")
    with pytest.raises(DepsError, match="not built_files_sha256"):
        built.stage(root, pinned, repo, tmp_path / "3")
    (repo / "a.js").write_text("mine")
    with pytest.raises(DepsError, match="the repo already has a.js"):
        built.stage(root, built.files_of(root)[1], repo, tmp_path / "4")
    with pytest.raises(DepsError, match="outside the repo"):
        built.stage(folder(repo / "public"), pinned, repo, tmp_path / "5")
    (root / "b.js").symlink_to("/etc/passwd")
    with pytest.raises(DepsError, match="link or special file"):
        built.files_of(root)


# ---------- with Docker ----------

SUITE = """<?php
namespace Tests\\Unit;
final class MoreTest extends \\PHPUnit\\Framework\\TestCase {
  public function testPage(): void { self::assertSame('1;', file_get_contents('public/a.js')); }
  public function testBroken(): void { self::assertTrue(false); }
  #[\\PHPUnit\\Framework\\Attributes\\TestWith([1])]
  #[\\PHPUnit\\Framework\\Attributes\\TestWith([2])]
  public function testSet(int $n): void { self::assertSame(1, $n); }
}
"""


@pytest.fixture(scope="module")
def repo(docker: None, tmp_path_factory: pytest.TempPathFactory) -> Iterator[Path]:
    build_php_image("8.4")
    root = tmp_path_factory.mktemp("php") / "repo"
    shutil.copytree(APP, root)
    (root / "tests" / "Unit" / "MoreTest.php").write_text(SUITE)
    yield root


def test_ready_narrowed_names_every_left_out_test(repo: Path, tmp_path: Path) -> None:
    files = folder(tmp_path / "b" / "public").parent
    more = "Tests\\Unit\\MoreTest::"
    names = (more + "testBroken", more + "testSet#1")
    plan = php(exclude=names, built_files=str(files), built_sha256=built.files_of(files)[1])
    report = check(repo, plan, "test")
    assert report.verdict == "READY (narrowed)", report.render()
    assert sorted(report.left_out) == sorted(names)
    assert all(n in report.render() for n in names)
    assert "1 built front-end files" in report.render()

    # a name the suite doesn't have is not quietly accepted; one that passes is said
    wrong = php(exclude=(*names, more + "testGone", more + "testPage"),
                built_files=plan.built_files, built_sha256=plan.built_sha256)  # fmt: skip
    report = check(repo, wrong, "test")
    assert report.verdict == "NOT READY" and "testGone" in report.cause, report.render()
    assert "1 of them pass here" in report.render()


def test_a_repo_that_needs_the_files_is_not_ready_without_them(repo: Path) -> None:
    more = "Tests\\Unit\\MoreTest::"
    report = check(repo, php(exclude=(more + "testBroken", more + "testSet#1")), "test")
    assert report.verdict == "NOT READY", report.render()


def test_the_suite_gets_the_files_read_only(repo: Path, tmp_path: Path) -> None:
    files = folder(tmp_path / "b" / "public").parent
    plan = php(built_files=str(files), built_sha256=built.files_of(files)[1])
    with prepared(repo, plan) as (ready, record):
        assert record is not None and record["built_files"]["files"] == 1
        assert any(built.TARGET in str(m) for m in ready.mounts)
        assert ready.built_paths == ("public/a.js",)
