"""Node test runners (Task 100, D-101): the command for each and one parser for their output.

The runner is an operator setting, never read from the repo. `node --test` is Node's own; jest,
vitest and mocha come from the repo's lock (D-102), at a major version autosp's reporter for it
was checked with. Each run prints autosp's reporter lines (docker/node-test/autosp/), and only
those are parsed. RED's tests and autosp's own test files always run with `node --test`, whatever
runner the repo's suite uses.

shortcut: under jest, vitest and mocha the suite's own code shares the reporter's stdout, so it
could print reporter lines. Forged lines that disagree with the real summary make the run an
error, never a pass; a run where the suite's code prints a whole new summary after the real one
is not caught. Only the regression run uses these runners; add a per-run nonce if RED ever does.
"""

from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath

from autosp.node.images import AUTOSP_DIR
from autosp.node.workspaces import modules_of
from autosp.sandbox import SandboxResult
from autosp.sandbox.docker_runner import NODE_MODULES_TARGET
from autosp.testplan import TestSetupError
from autosp.unittest_output import OUTPUT_LIMIT, UnitTestRun

RUNNERS = frozenset({"node", "jest", "vitest", "mocha"})
DEFAULT_RUNNER = "node"
_SCRIPT_RUNNER = re.compile(r"(?<![\w-])(vitest|jest|_?mocha)(?![\w-])|\bnode\b[^|&;]*\s--test\b")


def runner_hint(package: dict[str, object], runner: str) -> str | None:
    """Task 105: one line when `npm test` runs another runner. A hint only: the operator setting
    is what runs, never the repo's script."""
    scripts = package.get("scripts")
    script = scripts.get("test") if isinstance(scripts, dict) else None
    if not isinstance(script, str):
        return None
    m = _SCRIPT_RUNNER.search(script)
    if m is None:
        return None
    found = (m[1] or "node").lstrip("_")
    if found == runner:
        return None
    return f"npm test runs {found} ({script[:80]!r}); the operator setting {runner} is what runs"


# The files autosp writes itself (RED's test, Gate 2, the trace): <stem>.test.cjs
OWN_TEST_GLOB = "**/*.test.cjs"
# One file at a time: a run's test files share one database (services). Node does that by itself
# only where it sees the sandbox's 1-CPU limit (cgroup v2); on cgroup v1 it counts host cores.
_NODE_TEST = (
    "node",
    "--test",
    "--test-concurrency=1",
    f"--test-reporter={AUTOSP_DIR}/reporter-node.mjs",
)
_TEST = re.compile(r"^AUTOSP-TEST (\{.*\})\s*$", re.M)
_SUMMARY = re.compile(r"^AUTOSP-SUMMARY (\{.*\})\s*$", re.M)
# The majors each reporter was checked with (2026-12-22): jest 30, vitest 5, mocha 12 run in tests.
SUPPORTED = {"jest": range(29, 31), "vitest": range(3, 6), "mocha": range(10, 13)}


def modules_with(node_modules: Path, runner: str, package: str) -> str:
    """Where the runner is, relative to node_modules: the workspace package's own copy first (Task
    116), else the root's ("")."""
    for at in modules_of(package):
        if (node_modules / at / runner / "package.json").is_file():
            return at
    return ""


def runner_bin(node_modules: Path, runner: str, at: str = "") -> str:
    """The runner's start file inside the mounted tree, from its own package.json there."""
    node_modules = node_modules / at
    try:
        data = json.loads((node_modules / runner / "package.json").read_text("utf-8"))
        major = int(str(data["version"]).split(".")[0])
        bins = data["bin"]
        rel = bins if isinstance(bins, str) else bins[runner]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise TestSetupError(
            f"test runner {runner}: not found in the repo's installed packages ({exc})"
        ) from exc
    if major not in SUPPORTED[runner]:
        versions = SUPPORTED[runner]
        raise TestSetupError(
            f"test runner {runner} {data['version']}: autosp reads {runner} "
            f"{versions.start} to {versions.stop - 1}"
        )
    path = PurePosixPath(str(rel))
    if path.is_absolute() or ".." in path.parts:
        raise TestSetupError(f"test runner {runner}: its bin {str(rel)[:80]!r} leaves the package")
    return f"{NODE_MODULES_TARGET}/{at}{runner}/{path}"


# Task 105: vite 6 and later writes the vitest config it compiles to node_modules/.vite-temp, which
# is read-only here (D-102); vitest 3.1 added a loader that compiles it in memory instead.
_IN_MEMORY_CONFIG = ("--configLoader", "runner")


def runner_extra(node_modules: Path, runner: str) -> tuple[str, ...]:
    """Flags the installed runner needs in autosp's sandbox (checked after runner_bin)."""
    if runner != "vitest":
        return ()
    try:
        version = json.loads((node_modules / runner / "package.json").read_text("utf-8"))["version"]
        major, minor = (int(x) for x in str(version).split(".")[:2])
    except (OSError, ValueError, KeyError, TypeError):
        return ()
    return _IN_MEMORY_CONFIG if (major, minor) >= (3, 1) else ()


def command(
    runner: str,
    args: tuple[str, ...],
    target: str | None = None,
    node_flags: tuple[str, ...] = (),
    bin: str | None = None,
    extra: tuple[str, ...] = (),
) -> tuple[str, ...]:
    """The repo's suite under `runner`, or (target) only autosp's own test folder, always under
    `node --test`. `node_flags` go before the test arguments (a pack's loader, for example);
    `bin` is the runner's start file (runner_bin) for jest, vitest and mocha."""
    if target is not None:
        return (*_NODE_TEST[:1], *node_flags, *_NODE_TEST[1:], f"{target}/{OWN_TEST_GLOB}")
    if runner == "node":
        return (*_NODE_TEST[:1], *node_flags, *_NODE_TEST[1:], *args)
    if bin is None:
        raise ValueError(f"test runner {runner!r} needs its bin from the repo's dependencies")
    start = ("node", *node_flags, bin)
    if runner == "jest":  # --reporters takes a list: anything after it would be read as one
        return (
            *start,
            "--ci",
            "--watchman=false",
            *args,
            f"--reporters={AUTOSP_DIR}/reporter-jest.cjs",
        )
    if runner == "vitest":
        return (*start, "run", *extra, f"--reporter={AUTOSP_DIR}/reporter-vitest.mjs", *args)
    return (*start, f"--reporter={AUTOSP_DIR}/reporter-mocha.cjs", *args)


def in_folder(package: str, command: tuple[str, ...]) -> tuple[str, ...]:
    """Task 116 (D-125): a workspace package's suite runs in its own folder, as `npm test` does."""
    if package in ("", "."):
        return command
    return ("sh", "-c", 'cd "$1" && shift && exec "$@"', "autosp-cd", package, *command)


def parse(result: SandboxResult) -> UnitTestRun:
    """autosp reporter lines into the shape every gate reads. A run with no summary line, an
    unexpected exit code or no tests at all has an error: never a pass. Exit codes: 0 when all
    passed, else 1 (node --test, jest, vitest) or the number of failures (mocha, at most 255)."""
    out = (result.stdout or "") + (result.stderr or "")
    counts = {"passed": 0, "failed": 0, "errors": 0, "skipped": 0}
    for raw in _TEST.findall(out):
        try:
            status = json.loads(raw).get("status")
        except json.JSONDecodeError:
            status = None
        counts["errors" if status not in counts else status] += 1
    summaries = _SUMMARY.findall(out)
    try:
        summary = json.loads(summaries[-1]) if summaries else None
    except json.JSONDecodeError:
        summary = None
    failures, errors, skipped = counts["failed"], counts["errors"], counts["skipped"]
    ran = sum(counts.values())
    bad = failures + errors
    if (
        result.timed_out
        or not isinstance(summary, dict)
        or summary != counts
        or (result.exit_code == 0) != (bad == 0)
        or result.exit_code not in (0, 1, min(bad, 255))
        or ran == 0
    ):
        errors = max(errors, 1)
    return UnitTestRun(
        ran=ran,
        failures=failures,
        errors=errors,
        skipped=skipped,
        exit_code=result.exit_code,
        timed_out=result.timed_out,
        output=out[-OUTPUT_LIMIT:],
    )
