"""Task 119, Part 2: XSS fixes in PHP, judged on the HTML the code really makes, through the whole
Tri-Gate. Blade and Twig: the rule cases, test_php_guard.py and the real apps in tasks/119."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from autosp.deps import prepared
from autosp.models import VerificationOutcome
from autosp.php.images import build_php_image
from autosp.testplan import TestPlan
from autosp.verifier.php_checks import MARK
from autosp.verifier.sqli_oracle import MARK as SQL_MARK
from tests.php_help import APP, extra_red, gates, judge_extra

VO = VerificationOutcome


@pytest.fixture(scope="module")
def plan(docker: None) -> Iterator[TestPlan]:
    build_php_image("8.4")
    with prepared(APP, TestPlan("phpunit", language="php", dependencies=("auto",))) as (ready, _):
        yield ready


def test_the_marker_is_the_same_for_every_language() -> None:
    assert MARK == SQL_MARK


# ---------- XSS ----------
XSS = extra_red("<script>", "<script>alert(1)</script>")
ECHO = "echo '<p title=\"t\">Hello ' . $name . '</p>';"
SAFE = "htmlspecialchars($name)"


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (ECHO, ECHO.replace("$name", SAFE)),
        ("return '<b>' . $name . '</b>';", f"return '<b>' . {SAFE} . '</b>';"),
        ("print \"<i>$name</i>\";", "print '<i>' . htmlentities($name, ENT_QUOTES) . '</i>';"),
        ("?><u><?= $name ?></u><?php", f"?><u><?= {SAFE} ?></u><?php"),
        ("echo '<a title=\"' . $name . '\">x</a>';", f"echo '<a title=\"' . {SAFE} . '\">x</a>';"),
    ],
)  # fmt: skip
def test_correct_escaping_is_verified(tmp_path: Path, plan: TestPlan, old: str, new: str) -> None:
    got = judge_extra(tmp_path, plan, old, new, red=XSS, category="CWE-79", param="string $name")
    assert got.outcome is VO.VERIFIED_FIXED, gates(got)


@pytest.mark.parametrize(
    "new",
    [
        ECHO.replace("$name", "strip_tags($name, '<b>')"),
        ECHO.replace("$name", "str_replace('<script>', '', $name)"),
        ECHO.replace("$name", "addslashes($name)"),
        ECHO.replace("$name", "html_entity_decode(htmlspecialchars($name))"),
        # escaped, but for the wrong place
        f"echo '<p title=' . {SAFE} . '>Hello</p>';",
        f"echo '<a href=\"' . {SAFE} . '\">Hello</a>';",
        f"echo '<script>var a = \"' . {SAFE} . '\"; var b = ' . {SAFE} . ';</script>';",
        'echo "<p title=\'" . htmlspecialchars($name, ENT_COMPAT) . "\'>Hello</p>";',
        f"echo '<p onclick=\"go(' . {SAFE} . ')\">Hello</p>';",
        f"echo '<!-- ' . {SAFE} . ' --><style>' . {SAFE} . '</style>';",
        "echo '<p>Hello</p>';",
        "echo '';",
    ],
)
def test_escaping_for_the_wrong_place_is_never_verified(
    tmp_path: Path, plan: TestPlan, new: str
) -> None:
    got = judge_extra(tmp_path, plan, ECHO, new, red=XSS, category="CWE-79", param="string $name")
    assert got.outcome is not VO.VERIFIED_FIXED, gates(got)
