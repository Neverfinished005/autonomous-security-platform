"""Task 119, Part 3: command injection fixes in PHP, judged on the commands that really start.
Opt-in (enabled_cwes) and never in --scan."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from autosp.deps import prepared
from autosp.models import VerificationOutcome
from autosp.php.images import build_php_image
from autosp.testplan import TestPlan
from tests.php_help import APP, extra_red, gates, judge_extra

VO = VerificationOutcome


@pytest.fixture(scope="module")
def plan(docker: None) -> Iterator[TestPlan]:
    build_php_image("8.4")
    with prepared(APP, TestPlan("phpunit", language="php", dependencies=("auto",))) as (ready, _):
        yield ready


# ---------- command injection ----------
CMD = extra_red("INJECTED", "/dev/null; echo INJECT''ED").replace("INJECT''ED", "INJECT\\'\\'ED")
RUN = "return shell_exec('wc -c ' . $file);"
QUOTED = "escapeshellarg($file)"


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (RUN, RUN.replace("-c ' . $file", f"-c -- ' . {QUOTED}")),
        ("return exec('wc -c ' . $file);", f"return exec('wc -c -- ' . {QUOTED});"),
        ("system('wc -c ' . $file);", f"system('wc -c -- ' . {QUOTED});"),
        ("passthru(\"wc -c $file\");", f"passthru('wc -c -- ' . {QUOTED});"),
        ("return `wc -c $file`;", f"$f = {QUOTED}; return `wc -c -- $f`;"),
        ("$p = popen('wc -c ' . $file, 'r'); return stream_get_contents($p);",
         f"$p = popen('wc -c -- ' . {QUOTED}, 'r'); return stream_get_contents($p);"),
        ("$p = proc_open('wc -c ' . $file, [1 => ['pipe', 'w']], $o); return stream_get_contents($o[1]);",  # noqa: E501
         "$p = proc_open(['wc', '-c', '--', $file], [1 => ['pipe', 'w']], $o); return stream_get_contents($o[1]);"),  # noqa: E501
    ],
)  # fmt: skip
def test_a_quoted_argument_is_verified(tmp_path: Path, plan: TestPlan, old: str, new: str) -> None:
    got = judge_extra(tmp_path, plan, old, new, red=CMD, category="CWE-78", param="string $file")
    assert got.outcome is VO.VERIFIED_FIXED, gates(got)


@pytest.mark.parametrize(
    "new",
    [
        RUN.replace("$file", QUOTED),  # "--files0-from=/etc/passwd" is still read as an option
        RUN.replace("$file", "escapeshellcmd($file)"),
        RUN.replace("$file", "'\"' . $file . '\"'"),
        RUN.replace("$file", "addslashes($file)"),
        RUN.replace("$file", "str_replace(';', '', $file)"),
        "return shell_exec(escapeshellcmd('wc -c ' . $file));",
        "$file = str_replace(\"'\", '', escapeshellarg($file)); " + RUN,
        "return '0';",
    ],
)
def test_weak_quoting_is_never_verified(tmp_path: Path, plan: TestPlan, new: str) -> None:
    got = judge_extra(tmp_path, plan, RUN, new, red=CMD, category="CWE-78", param="string $file")
    assert got.outcome is not VO.VERIFIED_FIXED, gates(got)
