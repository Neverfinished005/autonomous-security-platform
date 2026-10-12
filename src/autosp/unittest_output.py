"""Parse `python -m unittest` results from a sandbox run. Crashes and hangs count as errors."""

from __future__ import annotations

import re
from dataclasses import dataclass

from autosp.sandbox import SandboxResult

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
        output=out[-4000:],
    )
