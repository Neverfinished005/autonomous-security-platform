"""Node test runners (Task 100, D-101): the command for each and one parser for their output.

The runner is an operator setting, never read from the repo. `node --test` is Node's own; jest,
vitest and mocha come from the repo's lock (Task 100 push 2). Each run prints autosp's reporter
lines (docker/node-test/autosp/), and only those are parsed. RED's tests and autosp's own test
files always run with `node --test`, whatever runner the repo's suite uses.
"""

from __future__ import annotations

import json
import re

from autosp.node.images import AUTOSP_DIR
from autosp.sandbox import SandboxResult
from autosp.unittest_output import UnitTestRun

RUNNERS = frozenset({"node", "jest", "vitest", "mocha"})
DEFAULT_RUNNER = "node"
# The files autosp writes itself (RED's test, Gate 2, the trace): <stem>.test.cjs
OWN_TEST_GLOB = "**/*.test.cjs"
_NODE_TEST = ("node", "--test", f"--test-reporter={AUTOSP_DIR}/reporter-node.mjs")
_TEST = re.compile(r"^AUTOSP-TEST (\{.*\})\s*$", re.M)
_SUMMARY = re.compile(r"^AUTOSP-SUMMARY (\{.*\})\s*$", re.M)


def command(
    runner: str, args: tuple[str, ...], target: str | None = None, node_flags: tuple[str, ...] = ()
) -> tuple[str, ...]:
    """The repo's suite under `runner`, or (target) only autosp's own test folder, always under
    `node --test`. `node_flags` go before the test arguments (a pack's loader, for example)."""
    if target is not None:
        return (*_NODE_TEST[:1], *node_flags, *_NODE_TEST[1:], f"{target}/{OWN_TEST_GLOB}")
    if runner == "node":
        return (*_NODE_TEST[:1], *node_flags, *_NODE_TEST[1:], *args)
    # shortcut: jest, vitest and mocha start from the repo's lock in push 2; refused until then
    raise ValueError(f"test runner {runner!r} needs the repo's dependencies (Task 100 push 2)")


def parse(result: SandboxResult) -> UnitTestRun:
    """autosp reporter lines into the shape every gate reads. A run with no summary line, an
    unexpected exit code or no tests at all has an error: never a pass."""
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
    if (
        result.timed_out
        or not isinstance(summary, dict)
        or summary != counts
        or result.exit_code not in (0, 1)
        or (result.exit_code == 1 and failures + errors == 0)
        or (result.exit_code == 0 and failures + errors > 0)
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
        output=out[-4000:],
    )
