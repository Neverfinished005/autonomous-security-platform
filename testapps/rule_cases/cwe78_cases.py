# ruff: noqa: UP031, UP032, S602, S605, S606  (the unsafe forms are the point of these cases)
"""CWE-78 rule cases (Task 067). DELIBERATELY VULNERABLE - scanner test input only, never run.

`# ruleid: autosp.cwe78.command-built-from-input` marks the next line as a required hit and
`# ok: autosp.cwe78.command-built-from-input` as a line that must not hit; any other hit fails
tests/test_rules.py. Each way into a shell appears from a request and from a function parameter,
inline and through a variable.
"""

import asyncio
import os
import shlex
import subprocess

from flask import request

COMMAND = "uptime"


# ---- request input ----


def shell_concat_inline() -> None:
    # ruleid: autosp.cwe78.command-built-from-input
    subprocess.run("wc -w " + request.args["path"], shell=True)


def shell_fstring_variable() -> None:
    cmd = f"wc -w {request.args['path']}"
    # ruleid: autosp.cwe78.command-built-from-input
    subprocess.run(cmd, shell=True)


def system_percent() -> None:
    # ruleid: autosp.cwe78.command-built-from-input
    os.system("wc -w %s" % request.args["path"])


# ---- parameter input ----


def popen_format(path: str) -> None:
    # ruleid: autosp.cwe78.command-built-from-input
    os.popen("wc -w {}".format(path))


def check_output_variable(path: str) -> bytes:
    cmd = "wc -w " + path
    # ruleid: autosp.cwe78.command-built-from-input
    return subprocess.check_output(cmd, shell=True)


def sh_dash_c(path: str) -> None:
    # ruleid: autosp.cwe78.command-built-from-input
    subprocess.run(["sh", "-c", "wc -w " + path])


def program_from_input(tool: str) -> None:
    # ruleid: autosp.cwe78.command-built-from-input
    subprocess.run([tool, "--version"])


def exec_program(tool: str) -> None:
    # ruleid: autosp.cwe78.command-built-from-input
    os.execvp(tool, [tool])


async def async_shell(path: str) -> None:
    # ruleid: autosp.cwe78.command-built-from-input
    await asyncio.create_subprocess_shell("wc -w " + path)


async def async_exec_program(tool: str) -> None:
    # ruleid: autosp.cwe78.command-built-from-input
    await asyncio.create_subprocess_exec(tool, "--version")


# ---- correct code: must stay quiet ----


def quoted(path: str) -> None:
    # ok: autosp.cwe78.command-built-from-input
    subprocess.run("wc -w -- " + shlex.quote(path), shell=True)


def argv_argument(path: str) -> None:
    # ok: autosp.cwe78.command-built-from-input
    subprocess.run(["wc", "-w", "--", path])


async def async_argv_argument(path: str) -> None:
    # ok: autosp.cwe78.command-built-from-input
    await asyncio.create_subprocess_exec("wc", "-w", "--", path)


def constant_command() -> None:
    # ok: autosp.cwe78.command-built-from-input
    os.system(COMMAND)


def number(count: int) -> None:
    # ok: autosp.cwe78.command-built-from-input
    subprocess.run("head -n " + str(count) + " log.txt", shell=True)
