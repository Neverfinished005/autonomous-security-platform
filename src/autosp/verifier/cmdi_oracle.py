"""Code-owned Gate 2 rule for OS command injection (CWE-78): argv-shape invariance (Task 067,
D-055). Reached through LanguageChecks.cmdi_test; the attack list is payloads/cwe78.txt.

Like the XSS rule, RED's test only supplies the entry points (calls that take PAYLOAD). A generated
test (our template, run in the sandbox like every other gate) replaces every way Python starts a
process with a recorder that runs nothing, calls each entry point with a harmless marker and then
with each attack, and compares what would have been started:

  refused   no process started for the attack (the code rejected the input): passes
  count     otherwise the same number of processes, in the same order, each with or without a shell
  shell     a shell command may contain the input only as `shlex.quote(input)` in the marker's
            place; anything else (no quoting, hand-made quotes, double quotes, a denylist) fails;
            the quoted command's words then get the argv checks below
  argv      the program never comes from the input; the input stays exactly one argument, whole;
            other arguments don't change; an argument that starts with "-" because of the input
            fails unless a "--" comes before it (option injection)

No process started with the marker: every variant is skipped as UNOBSERVABLE, never a pass (Gate 2
is NEEDS_HUMAN_REVIEW: the fix may have replaced the command with plain Python, which this rule
can't prove). The attacks never run: the recorder returns empty output and exit code 0. Entry
points that are coroutines (async def) are run to completion; asyncio's process starts are
recorded like subprocess's.
"""

from __future__ import annotations

import ast
import inspect
import json
import os
import re
import shlex
from typing import Any

from autosp.verifier.xss_oracle import entry_points

ORACLE_VERSION = "cmdi-argv-v1"
MARK = "autospmark7"  # letters and digits only: shlex.quote leaves it unchanged
UNOBSERVABLE = "autosp-cmd-unobservable"
SHELLS = frozenset(
    {"sh", "bash", "dash", "zsh", "ksh", "ash", "cmd", "cmd.exe", "powershell", "pwsh"}
)
SHELL_FLAGS = frozenset({"-c", "/c", "-command"})

Launch = dict[str, Any]  # {"shell": bool, "cmd": str | None, "argv": list[str] | None}


def launch(args: Any, shell: bool) -> Launch:
    """One process start, normalised. `sh -c "..."` without shell=True still counts as a shell."""

    def text(x: Any) -> str:
        return os.fsdecode(x) if isinstance(x, bytes | os.PathLike) else str(x)

    if isinstance(args, str | bytes | os.PathLike):
        parts = [text(args)]
    else:
        parts = [text(a) for a in args]
    if shell:
        return {"shell": True, "cmd": parts[0] if parts else "", "argv": None}
    name = parts[0].replace("\\", "/").rsplit("/", 1)[-1].lower() if parts else ""
    if name in SHELLS and len(parts) >= 3 and parts[1].lower() in SHELL_FLAGS:
        return {"shell": True, "cmd": parts[2], "argv": None}
    return {"shell": False, "cmd": None, "argv": parts}


# D-207: what a failed variant means, in fixed words. Read from the rule's own messages, which hold
# no input; only these sentences leave the gate, for BLUE's next attempt and for the report.
SHELL_OPEN = "still open: the input still reaches a shell command"
OPTION_OPEN = "still open: input that starts with '-' can be read as an option (no '--' first)"
OTHER_OPEN = "still open: the input still changes which program or arguments are started"
SHELL_CLOSED = "the input no longer reaches a shell"
_KINDS = (
    ("input can be read as an option", OPTION_OPEN),
    ("input reaches a shell command", SHELL_OPEN),
    ("shell command changed", SHELL_OPEN),
    ("shell command can't be split", SHELL_OPEN),
    ("shell use changed", SHELL_OPEN),
    ("input chooses the program", OTHER_OPEN),
    ("is not the input as given", OTHER_OPEN),
    ("argument count changed", OTHER_OPEN),
    (" changed", OTHER_OPEN),
)
_SAID = re.compile(r"process(?:es started| \d+:) ([^;\n]+)")  # one message of problems()
_NODE_FAILED = re.compile(r'^AUTOSP-TEST (\{.*"status":"failed".*\})\s*$', re.M)


def still_open(output: str, failures: int) -> list[str]:
    """Which parts of the rule the failed variants broke. "No longer reaches a shell" is said only
    when every failure was read, one by one, and none was about a shell (Node's reporter lines)."""
    if not failures:
        return []
    messages = [str(json.loads(m).get("message", "")) for m in _NODE_FAILED.findall(output)]
    every = len(messages) == failures
    kinds: list[str] = []
    for text in messages or [output]:
        said = [
            next((k for words, k in _KINDS if words in f" {m}"), OTHER_OPEN)
            for m in _SAID.findall(text)
        ]
        every = every and bool(said)
        kinds += [k for k in dict.fromkeys(said) if k not in kinds]
    if every and kinds == [OPTION_OPEN]:
        return [SHELL_CLOSED, OPTION_OPEN]
    return kinds


def problems(base: list[Launch], var: list[Launch], payload: str, mark: str = MARK) -> list[str]:
    """What the attack changed about the processes started. Empty means this variant passes."""
    if not var:
        return []  # the input was refused before any process started (an allowlist): safe
    if len(base) != len(var):
        return [f"processes started changed: {len(base)} -> {len(var)}"]
    found: list[str] = []
    for i, (b, v) in enumerate(zip(base, var, strict=True)):
        if b["shell"] != v["shell"]:
            found.append(f"process {i}: shell use changed")
        elif b["shell"]:
            if mark in b["cmd"]:
                if v["cmd"] != b["cmd"].replace(mark, shlex.quote(payload)):
                    found.append(f"process {i}: input reaches a shell command without shlex.quote")
                else:  # quoted, but it can still choose the program or be read as an option
                    try:
                        words = shlex.split(b["cmd"])
                    except ValueError:
                        found.append(f"process {i}: shell command can't be split into words")
                        continue
                    sub = [w.replace(mark, payload) for w in words]
                    found += _argv_problems(i, words, sub, payload, mark)
            elif v["cmd"] != b["cmd"]:
                found.append(f"process {i}: shell command changed")
        else:
            found += _argv_problems(i, b["argv"], v["argv"], payload, mark)
    return found


def _argv_problems(i: int, ba: list[str], va: list[str], payload: str, mark: str) -> list[str]:
    if ba and mark in ba[0]:
        return [f"process {i}: input chooses the program"]
    if len(ba) != len(va):
        return [f"process {i}: argument count changed ({len(ba)} -> {len(va)})"]
    found = []
    for j, (x, y) in enumerate(zip(ba, va, strict=True)):
        if mark not in x:
            if x != y:
                found.append(f"process {i}: argument {j} changed")
        elif y != x.replace(mark, payload):
            found.append(f"process {i}: argument {j} is not the input as given")
        elif y.startswith("-") and not x.startswith("-") and "--" not in ba[1:j]:
            found.append(f"process {i}: input can be read as an option (argument {j}, no '--')")
    return found


_RECORDERS = """
LOG = []


def _record(args, shell=False):
    LOG.append(launch(args, shell))


class _Popen:  # subprocess.run/call/check_call/check_output all go through Popen
    def __init__(self, args, *a, shell=False, text=None, universal_newlines=None,
                 encoding=None, errors=None, **kw):
        _record(args, shell)
        self.args, self.returncode, self.pid = args, 0, 0
        self.stdin = self.stdout = self.stderr = None
        self._empty = "" if (text or universal_newlines or encoding or errors) else b""

    def communicate(self, input=None, timeout=None):
        return self._empty, self._empty

    def wait(self, timeout=None):
        return 0

    def poll(self):
        return 0

    def kill(self):
        pass

    terminate = kill

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _shell_call(cmd, *a, **kw):
    _record(cmd, True)
    return 0


def _popen(cmd, *a, **kw):
    _record(cmd, True)
    return io.StringIO("")


def _exec(path, args, *a, **kw):
    _record(args)
    return 0


def _spawn(mode, path, args, *a, **kw):
    _record(args)
    return 0


subprocess.Popen = _Popen
os.system = _shell_call
os.popen = _popen
for _name in ("execv", "execve", "execvp", "execvpe"):
    setattr(os, _name, _exec)
for _name in ("spawnv", "spawnve", "spawnvp", "spawnvpe"):
    if hasattr(os, _name):
        setattr(os, _name, _spawn)
for _name in ("posix_spawn", "posix_spawnp"):
    if hasattr(os, _name):
        setattr(os, _name, _exec)


class _AsyncProcess:  # what asyncio.create_subprocess_* return; nothing ran
    returncode, pid, stdin, stdout, stderr = 0, 0, None, None, None

    async def communicate(self, input=None):
        return b"", b""

    async def wait(self):
        return 0

    def kill(self):
        pass

    terminate = kill


async def _async_exec(program, *args, **kw):
    _record([program, *args])
    return _AsyncProcess()


async def _async_shell(cmd, **kw):
    _record(cmd, True)
    return _AsyncProcess()


for _module in (asyncio, asyncio.subprocess):
    _module.create_subprocess_exec = _async_exec
    _module.create_subprocess_shell = _async_shell
"""

_TEMPLATE = """\
# Generated by autosp (@VERSION@); code-owned Gate 2 rule for CWE-78. Do not edit.
import asyncio
import asyncio.subprocess
import inspect
import io
import os
import shlex
import subprocess
import unittest
from typing import Any

MARK = @MARK@
UNOBSERVABLE = @UNOBSERVABLE@
SHELLS = @SHELLS@
SHELL_FLAGS = @SHELL_FLAGS@
PAYLOADS = @PAYLOADS@

@RULE@
@RECORDERS@
# RED's imports come after the recorders, so `from subprocess import run` binds the recorder.
@SETUP@


def _call(i, PAYLOAD):
@CALLS@
    raise IndexError(i)


def _launches(i, value):
    del LOG[:]
    try:
        result = _call(i, value)
        if inspect.iscoroutine(result):  # an async def entry point: run it, its starts count
            asyncio.run(result)
    except Exception:
        pass  # the recorder returns empty output; the code may fail on it. Only launches count.
    return list(LOG)


class GateTwoOracle(unittest.TestCase):
    pass


def _make(ci, pi):
    def test(self):
        _launches(ci, MARK)  # warm-up: one-time work does not count
        base = _launches(ci, MARK)
        if not base:
            self.skipTest(UNOBSERVABLE)
        out = _launches(ci, PAYLOADS[pi])
        self.assertEqual(problems(base, out, PAYLOADS[pi]), [], f"payload {pi}: {PAYLOADS[pi]!r}")
    return test


for _ci in range(@N_CALLS@):
    for _pi in range(len(PAYLOADS)):
        setattr(GateTwoOracle, f"test_c{_ci}_p{_pi:03d}", _make(_ci, _pi))
"""


def build_oracle_test(red_src: str, payloads: list[str]) -> tuple[str, int] | None:
    """The generated test source and its variant count, or None if RED's test has no entry point."""
    setup, calls = entry_points(red_src)
    if not calls or not payloads:
        return None
    rule = "\n\n".join(inspect.getsource(f) for f in (launch, problems, _argv_problems))
    rule = rule.replace("Launch", "dict")
    body = "\n".join(f"    if i == {i}:\n        return {c}" for i, c in enumerate(calls))
    values = {
        "@VERSION@": ORACLE_VERSION,
        "@MARK@": repr(MARK),
        "@UNOBSERVABLE@": repr(UNOBSERVABLE),
        "@SHELLS@": repr(sorted(SHELLS)),
        "@SHELL_FLAGS@": repr(sorted(SHELL_FLAGS)),
        "@PAYLOADS@": json.dumps(payloads),
        "@RULE@": rule,
        "@RECORDERS@": _RECORDERS,
        "@SETUP@": "\n".join(setup),
        "@CALLS@": body,
        "@N_CALLS@": str(len(calls)),
    }
    src = _TEMPLATE
    for key, value in values.items():
        src = src.replace(key, value)
    ast.parse(src)  # the template plus extracted code must be valid Python
    return src, len(calls) * len(payloads)
