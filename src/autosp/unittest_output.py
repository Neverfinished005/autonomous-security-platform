"""Parse `python -m unittest` and `python -m pytest` results from a sandbox run.

Crashes and hangs count as errors."""

from __future__ import annotations

import re
from dataclasses import dataclass

from autosp.sandbox import SandboxResult

OUTPUT_LIMIT = 4000  # characters kept of a run's output: its end
_RAN = re.compile(r"Ran (\d+) tests?")
_SUMMARY = re.compile(r"^(OK|FAILED)(?: \(([^)]*)\))?\s*$", re.M)


@dataclass(frozen=True)
class UnitTestRun:
    ran: int
    failures: int
    errors: int
    skipped: int
    exit_code: int | None
    timed_out: bool
    output: str

    @property
    def passed(self) -> int:
        return max(0, self.ran - self.failures - self.errors - self.skipped)

    @property
    def all_passed(self) -> bool:
        return (
            self.ran >= 1
            and self.failures == 0
            and self.errors == 0
            and self.exit_code == 0
            and not self.timed_out
        )


def parse_unittest(result: SandboxResult) -> UnitTestRun:
    out = (result.stdout or "") + (result.stderr or "")
    ran = int(m.group(1)) if (m := _RAN.search(out)) else 0
    failures = errors = skipped = 0
    summaries = _SUMMARY.findall(out)
    if summaries:
        _, details = summaries[-1]
        for part in (details or "").split(","):
            key, _, value = part.strip().partition("=")
            if not value.isdigit():
                continue
            if key == "failures":
                failures = int(value)
            elif key == "errors":
                errors = int(value)
            elif key == "skipped":
                skipped = int(value)
    if result.timed_out or (ran == 0 and result.exit_code != 0):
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


_PYTEST_SUMMARY = re.compile(r"^=+ (.+?) in [\d.]+s(?: \([^)]*\))? =+\s*$", re.M)
_PYTEST_COUNT = re.compile(r"(\d+) (passed|failed|errors?|skipped|xfailed|xpassed)\b")
_PYTEST_FAILED = re.compile(r"^FAILED \S+(?: - (.*))?$", re.M)
# A failed test counts as a failure (as unittest does) only when an assertion failed; any other
# exception is an error, so a test that merely crashes never reads as "fails on the original".
_ASSERTION = ("AssertionError", "assert ", "Failed: ")


def parse_pytest(result: SandboxResult) -> UnitTestRun:
    """Parse `python -m pytest -vv -rfEs` (Task 053) into the same shape as a unittest run.

    Exit codes: 0 passed, 1 tests failed; 2 interrupted, 3 internal error, 4 usage error and 5 no
    tests collected all count as errors. A missing summary line is an error, never a pass.
    """
    out = (result.stdout or "") + (result.stderr or "")
    summaries = _PYTEST_SUMMARY.findall(out)
    counts: dict[str, int] = {}
    for n, key in _PYTEST_COUNT.findall(summaries[-1] if summaries else ""):
        counts[key.removesuffix("s") if key == "errors" else key] = int(n)
    failed = counts.get("failed", 0)
    assertion = sum(1 for msg in _PYTEST_FAILED.findall(out) if (msg or "").startswith(_ASSERTION))
    failures = min(failed, assertion)
    errors = counts.get("error", 0) + failed - failures
    skipped = counts.get("skipped", 0) + counts.get("xfailed", 0) + counts.get("xpassed", 0)
    ran = counts.get("passed", 0) + failed + counts.get("error", 0) + skipped
    if (
        result.timed_out
        or not summaries
        or result.exit_code not in (0, 1)
        or (result.exit_code == 1 and failed + errors == 0)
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
