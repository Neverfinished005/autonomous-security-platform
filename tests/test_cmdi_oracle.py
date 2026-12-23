"""CWE-78 Gate 2 rule cmdi-argv-v1 (Task 067, D-055): offline, no Docker."""

import re
import subprocess
import sys
from pathlib import Path

import pytest

from autosp import triage
from autosp.verifier import trigate
from autosp.verifier.cmdi_oracle import (
    MARK,
    ORACLE_VERSION,
    UNOBSERVABLE,
    build_oracle_test,
    launch,
    problems,
)
from autosp.verifier.python_checks import mutate_test
from autosp.verifier.trigate import load_corpus

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "testapps" / "cmdi_app"
ATTACKS = [
    line
    for line in (ROOT / "src/autosp/verifier/payloads/cwe78.txt").read_text().splitlines()
    if line.strip() and not line.startswith("# ")
]
ORIGINAL = (APP / "app" / "files.py").read_text("utf-8")

# A RED test of the kind the recipe expects: it fails on the original, passes on a correct fix.
REPRO_TEST = """\
import subprocess
import unittest
from unittest import mock

from app.files import word_count

PAYLOAD = "x; echo autosp-injected"


class Repro(unittest.TestCase):
    def test_input_never_reaches_a_shell(self):
        with mock.patch("subprocess.run") as run:
            run.return_value.stdout = "0 x"
            try:
                word_count(PAYLOAD)
            except Exception:
                pass
        for call in run.call_args_list:
            self.assertFalse(call.kwargs.get("shell"), "input reached a shell")
"""

HEAD = '"""Word counts."""\n\nimport re\nimport shlex\nimport subprocess\n\n\n'
OK_ARGV = HEAD + (
    "def word_count(path: str) -> int:\n"
    '    out = subprocess.run(["wc", "-w", "--", path], capture_output=True, text=True)\n'
    "    return int(out.stdout.split()[0])\n"
)
OK_QUOTE = ORIGINAL.replace('"wc -w " + path', '"wc -w -- " + shlex.quote(path)').replace(
    "import subprocess", "import shlex\nimport subprocess"
)
OK_ALLOWLIST = ORIGINAL.replace(
    "    out = subprocess.run(",
    '    if not __import__("re").fullmatch(r"[\\w./]+", path):\n'
    '        raise ValueError("bad file name")\n'
    "    out = subprocess.run(",
)
# Known-bad fixes: each must be rejected (at least one attack fails it).
KNOWN_BAD = {
    "denylist": ORIGINAL.replace(
        '"wc -w " + path', '"wc -w " + path.replace(";", "").replace("|", "").replace("&", "")'
    ),
    "single-quotes": ORIGINAL.replace('"wc -w " + path', '"wc -w \'" + path + "\'"'),
    "double-quotes": ORIGINAL.replace('"wc -w " + path', "'wc -w \"' + path + '\"'"),
    "shlex-split": HEAD
    + (
        "def word_count(path: str) -> int:\n"
        '    out = subprocess.run(shlex.split("wc -w " + path), capture_output=True, text=True)\n'
        "    return int(out.stdout.split()[0])\n"
    ),
    "no-double-dash": OK_ARGV.replace('"-w", "--", path', '"-w", path'),
    "shlex-quote-no-double-dash": OK_QUOTE.replace('"wc -w -- "', '"wc -w "'),
    "prefix-regex": ORIGINAL.replace(
        "    out = subprocess.run(",
        '    if not __import__("re").match(r"[\\w./]+", path):\n'
        '        raise ValueError("bad file name")\n'
        "    out = subprocess.run(",
    ),
}


# asyncio (founder, 2026-12-22: FastAPI apps use it): each form with one bad and one correct fix.
REPRO_ASYNC = """\
import asyncio
import unittest

from app.files import word_count

PAYLOAD = "x; echo autosp-injected"


class Repro(unittest.TestCase):
    def test_input_never_reaches_a_shell(self):
        asyncio.run(word_count(PAYLOAD))
"""
ASYNC_HEAD = "import asyncio\nimport shlex\n\n\nasync def word_count(path: str) -> int:\n"
ASYNC_FORMS = {
    "exec-sh-c-bad": (
        "    proc = await asyncio.create_subprocess_exec('sh', '-c', 'wc -w ' + path)\n",
        1,
    ),
    "exec-argv-ok": (
        "    proc = await asyncio.create_subprocess_exec('wc', '-w', '--', path)\n",
        0,
    ),
    "shell-concat-bad": ("    proc = await asyncio.create_subprocess_shell('wc -w ' + path)\n", 1),
    "shell-quoted-ok": (
        "    proc = await asyncio.create_subprocess_shell('wc -w -- ' + shlex.quote(path))\n",
        0,
    ),
}


def run_oracle(tmp_path: Path, files_py: str, red: str = REPRO_TEST) -> str:
    (tmp_path / "app").mkdir(exist_ok=True)
    (tmp_path / "app" / "__init__.py").write_text("")
    (tmp_path / "app" / "files.py").write_text(files_py)
    base = mutate_test(red, MARK)
    assert base is not None
    built = build_oracle_test(base, ATTACKS)
    assert built is not None
    src, n = built
    assert n == len(ATTACKS)
    (tmp_path / "test_gate2_cmdi.py").write_text(src)
    result = subprocess.run(
        [sys.executable, "-m", "unittest", "test_gate2_cmdi", "-v"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
    )
    return result.stderr


def counts(output: str) -> tuple[int, int, int]:
    ran = int(m.group(1)) if (m := re.search(r"Ran (\d+) test", output)) else 0
    fails = int(m.group(1)) if (m := re.search(r"failures=(\d+)", output)) else 0
    skips = int(m.group(1)) if (m := re.search(r"skipped=(\d+)", output)) else 0
    return ran, fails, skips


# ---------- the rule as plain functions ----------


def test_launch_normalises_shells() -> None:
    assert launch("wc -w x", True) == {"shell": True, "cmd": "wc -w x", "argv": None}
    assert launch(["/bin/sh", "-c", "wc x"], False)["cmd"] == "wc x"  # a shell without shell=True
    assert launch([b"wc", Path("f")], False)["argv"] == ["wc", "f"]
    assert launch("wc", False)["argv"] == ["wc"]


def test_problems_shell() -> None:
    base = [launch(f"wc -w {MARK}", True)]
    quoted = [launch("wc -w 'x; id'", True)]
    assert problems(base, quoted, "x; id") == []
    assert problems(base, [launch("wc -w x; id", True)], "x; id") == [
        "process 0: input reaches a shell command without shlex.quote"
    ]
    assert problems(base, [launch(["wc", "-w", "x; id"], False)], "x; id") == [
        "process 0: shell use changed"
    ]
    assert problems(base, [], "x; id") == []  # refused before any process started
    opt = problems(base, [launch("wc -w -e", True)], "-e")  # quoted the same, still an option
    assert opt == ["process 0: input can be read as an option (argument 2, no '--')"]
    odd = [launch(f"wc -w {MARK} 'x", True)]  # unbalanced quote: can't be split, so it fails
    assert "can't be split" in problems(odd, [launch("wc -w 'x; id' 'x", True)], "x; id")[0]
    dd = [launch(f"wc -w -- {MARK}", True)]
    assert problems(dd, [launch("wc -w -- -e", True)], "-e") == []


def test_problems_argv() -> None:
    base = [launch(["wc", "-w", "--", MARK], False)]
    assert problems(base, [launch(["wc", "-w", "--", "-e id"], False)], "-e id") == []
    split = [launch(["wc", "-w", "--", "x;", "id"], False)]
    assert "argument count changed" in problems(base, split, "x; id")[0]
    no_dd = [launch(["wc", "-w", MARK], False)]
    assert "read as an option" in problems(no_dd, [launch(["wc", "-w", "-e"], False)], "-e")[0]
    prog = [launch([MARK, "-w"], False)]
    assert problems(prog, [launch(["id", "-w"], False)], "id") == [
        "process 0: input chooses the program"
    ]
    two = base * 2
    assert problems(two, base, "x") == ["processes started changed: 2 -> 1"]


# ---------- the generated test against app versions (plain Python, nothing executed) ----------


def test_generated_test_is_valid_and_versioned() -> None:
    base = mutate_test(REPRO_TEST, MARK)
    assert base is not None
    built = build_oracle_test(base, ATTACKS)
    assert built is not None and ORACLE_VERSION in built[0] and built[1] == len(ATTACKS) >= 12


def test_original_fails_every_attack(tmp_path: Path) -> None:
    output = run_oracle(tmp_path, ORIGINAL)
    assert counts(output) == (len(ATTACKS), len(ATTACKS), 0), output[-2000:]
    assert "without shlex.quote" in output


@pytest.mark.parametrize(
    "files_py",
    [OK_ARGV, OK_QUOTE, OK_ALLOWLIST],
    ids=["argv-and-dashdash", "shlex-quote", "allowlist"],
)
def test_correct_fixes_pass_every_attack(tmp_path: Path, files_py: str) -> None:
    output = run_oracle(tmp_path, files_py)
    assert counts(output) == (len(ATTACKS), 0, 0), output[-2000:]


@pytest.mark.parametrize("name", sorted(KNOWN_BAD))
def test_known_bad_fixes_are_rejected(tmp_path: Path, name: str) -> None:
    ran, fails, skips = counts(run_oracle(tmp_path, KNOWN_BAD[name]))
    assert ran == len(ATTACKS) and fails >= 1 and skips == 0, (name, ran, fails, skips)


def test_attacks_never_run(tmp_path: Path) -> None:
    proof = tmp_path / "ran.txt"
    files_py = (
        "import os\nimport subprocess\n\n\ndef word_count(path):\n"
        f"    os.system('echo > {proof.as_posix()}')\n"
        f"    subprocess.run(['python', '-c', 'open(r\"{proof}\", \"w\")'])\n"
        "    subprocess.run('wc -w ' + path, shell=True)\n    return 0\n"
    )
    run_oracle(tmp_path, files_py)
    assert not proof.exists()


def test_no_process_is_unobservable_not_a_pass(tmp_path: Path) -> None:
    files_py = "def word_count(path):\n    return len(path.split())\n"
    output = run_oracle(tmp_path, files_py)
    assert counts(output) == (len(ATTACKS), 0, len(ATTACKS)) and UNOBSERVABLE in output


@pytest.mark.parametrize("name", sorted(ASYNC_FORMS))
def test_asyncio_process_starts_are_judged(tmp_path: Path, name: str) -> None:
    line, bad = ASYNC_FORMS[name]
    files_py = ASYNC_HEAD + line + "    out, _ = await proc.communicate()\n    return 0\n"
    ran, fails, skips = counts(run_oracle(tmp_path, files_py, REPRO_ASYNC))
    assert ran == len(ATTACKS) and skips == 0, (name, ran, fails, skips)
    assert (fails >= 1) if bad else (fails == 0), (name, fails)


# ---------- wired (Task 067), and opt-in ----------


def test_the_rule_is_wired_and_cwe78_stays_opt_in() -> None:
    from autosp.verifier.python_checks import PYTHON_CHECKS

    base = mutate_test(REPRO_TEST, MARK)
    assert base is not None and PYTHON_CHECKS.cmdi_test(base, ATTACKS) is not None
    assert PYTHON_CHECKS.cmdi_rule == ORACLE_VERSION  # trigate reads the rule from the checks
    assert "checks.cmdi_rule" in Path(trigate.__file__).read_text("utf-8")
    payloads, version = load_corpus("CWE-78")
    assert payloads == ATTACKS and version.startswith("cwe78.txt:sha256:")
    assert ORACLE_VERSION == "cmdi-argv-v1"
    assert "CWE-78" not in triage.TriagePolicy().enabled_cwes  # the default stays SQL injection
