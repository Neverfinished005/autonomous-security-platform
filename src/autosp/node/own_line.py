"""Does this finding's test prove this finding's line? (Task 114, D-121; JavaScript groups, and
PHP's, Task 120.)

In a group, one patch fixes several lines of one function. RED's test for a safe line can fail
because of another line in that function, and then pass once that other line is fixed. So a member
that would be verified must also show that its own line matters:

  the fix changed the line     put the original line back into the fixed file; the member's test
                               must fail again
  the fix left the line alone  its line must be one the scanner reported before and no longer does

Anything else goes to a human. This only refuses: it can never turn a result into a pass. It reads
text, not the language, and every doubt is a refusal.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable
from dataclasses import dataclass
from difflib import SequenceMatcher
from pathlib import Path

from autosp.agents.blue import BluePatch
from autosp.grouping import split_location
from autosp.models import Finding, VerificationOutcome
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace
from autosp.testing import build_patched_tree
from autosp.testplan import TestPlan
from autosp.usage import UsageLog
from autosp.verifier.trigate import GateResult, VerificationResult, _run_tests

GATE = "own-line"
ANOTHER_LINE = (
    "its test does not prove this line: it passes with the original line {line} put back, so it "
    "failed because of another line"
)
STILL_REPORTED = (
    "its test does not prove this line: it passes although the fix left line {line} as it was and "
    "the scanner still reports it"
)
NOT_RECHECKED = (
    "the fix left line {line} as it was and the scanner can't say whether it is still a problem"
)
CANT_REVERT = "the original line {line} could not be put back into the fixed file ({why})"
CANT_JUDGE = "its test could not be judged with the original line {line} put back"
MAX_STATEMENT = 40  # lines
MIN_ALIKE = 0.4  # below this a new line is not "the finding's line, changed"
_CLOSES = {")": "(", "]": "[", "}": "{"}


@dataclass(frozen=True)
class Reverted:
    """`source`: the fixed file with the original line back; `unchanged`: the fix left it alone."""

    source: str | None = None
    unchanged: bool = False
    why: str = ""


def statement_end(lines: list[str], first: int) -> int:
    """The last line of the code starting on line `first` (from 1): brackets opened on it close."""
    depth = 0
    quote = ""
    for number in range(first, min(len(lines), first + MAX_STATEMENT) + 1):
        text = lines[number - 1]
        skip = False
        for at, char in enumerate(text):
            if skip:
                skip = False
            elif char == "\\":
                skip = True
            elif quote:
                quote = "" if char == quote else quote
            elif char in "\"'`":
                quote = char
            elif text.startswith("//", at):
                break
            elif char in _CLOSES.values():
                depth += 1
            elif char in _CLOSES:
                depth -= 1
        if quote in ('"', "'"):  # these can't span lines: the text was not read right
            quote = ""
        if depth <= 0 and not quote:
            return number
    return first


def _best(old: list[str], new: list[str], line: int, block: range) -> tuple[int, float, bool]:
    """The new line most like the old one: (line, how alike, whether another is just as alike)."""
    text = " ".join("".join(old[line - 1 : statement_end(old, line)]).split())
    scored = sorted(
        (
            (
                SequenceMatcher(
                    None, text, " ".join("".join(new[n - 1 : statement_end(new, n)]).split()),
                    autojunk=False,
                ).ratio(),
                -n,
            )
            for n in block
        ),
        reverse=True,
    )  # fmt: skip
    if not scored:
        return 0, 0.0, False
    ratio, number = scored[0]
    return -number, ratio, len(scored) > 1 and scored[1][0] == ratio


def put_back(old_source: str, new_source: str, line: int, others: list[int]) -> Reverted:
    """The fixed file with only the finding's own statement as it was. `others`: the lines of the
    group's other findings, which must stay as the fix left them."""
    old, new = old_source.splitlines(keepends=True), new_source.splitlines(keepends=True)
    if not 1 <= line <= len(old):
        return Reverted(why="it is not in the original file")
    end = statement_end(old, line)
    if any(line < o <= end for o in others):
        return Reverted(why="another finding is inside the same statement")
    own = old[line - 1 : end]
    codes = SequenceMatcher(None, old, new, autojunk=False).get_opcodes()
    tag, a1, a2, b1, b2 = next(c for c in codes if c[1] < line <= c[2])
    if tag == "delete":
        return Reverted("".join([*new[:b1], *own, *new[b1:]]))
    if tag == "equal":
        start = line - a1 + b1
    else:
        start, alike, tied = _best(old, new, line, range(b1 + 1, b2 + 1))
        if alike < MIN_ALIKE or tied:
            return Reverted(why="the fix changed it too much to find it again")
        for other in (o for o in others if a1 < o <= a2):
            if _best(old, new, other, range(b1 + 1, b2 + 1))[0] == start:
                return Reverted(why="the fix merged it with another finding's line")
    stop = statement_end(new, start)
    if new[start - 1 : stop] == own:
        return Reverted(unchanged=True)
    return Reverted("".join([*new[: start - 1], *own, *new[stop:]]))


def doubt(
    finding: Finding,
    others: list[Finding],
    result: VerificationResult,
    original: Path,
    patch: BluePatch,
    red_src: str,
    run: Callable[[BluePatch], tuple[bool, bool]],
) -> str | None:
    """Why this member's proof may be another line's; None if its own line is proven or its test
    still fails. `run`: the member's test on a patched tree -> (it failed by its own assertion,
    everything passed)."""
    gates = {g.gate: g.status for g in result.gates}
    if gates.get("gate1") != "pass":
        return None  # the test still fails, so nothing is claimed for this member
    verified = result.outcome is VerificationOutcome.VERIFIED_FIXED
    parsed = split_location(finding.location)
    if parsed is None:
        return CANT_REVERT.format(line="?", why="the finding has no line")
    rel, line = parsed
    old_source = (original / rel).read_text("utf-8")
    new_source = patch.patched_files.get(rel, old_source)
    if new_source is None:
        return CANT_REVERT.format(line=line, why="the fix deletes the file")
    other_lines = [p[1] for o in others if (p := split_location(o.location)) and p[0] == rel]
    reverted = put_back(old_source, new_source, line, other_lines)
    if reverted.unchanged:
        rescan = result.rescan or {}
        if rescan.get("finding_still_reported"):
            return STILL_REPORTED.format(line=line)
        if verified and not rescan.get("finding_rechecked"):
            return NOT_RECHECKED.format(line=line)
        return None
    if not verified:
        return None  # the fix worked on this line and a gate refused it: the usual split
    if reverted.source is None:
        return CANT_REVERT.format(line=line, why=reverted.why)
    trial = dataclasses.replace(patch, patched_files={**patch.patched_files, rel: reverted.source})
    failed, passed = run(trial)
    if failed:
        return None
    return (ANOTHER_LINE if passed else CANT_JUDGE).format(line=line)


def refuse(
    finding: Finding,
    others: list[Finding],
    result: VerificationResult,
    original: Path,
    patch: BluePatch,
    red_src: str,
    *,
    runner: Callable[[SandboxSpec], SandboxResult],
    usage: UsageLog,
    job_id: str,
    plan: TestPlan,
) -> VerificationResult | None:
    """The member's result with the reason added when a human must look; None to leave it alone."""

    def run(trial: BluePatch) -> tuple[bool, bool]:
        with job_workspace(prefix="autosp-own-") as ws:
            build_patched_tree(original, trial, ws)
            tests = {plan.pack.test_file("red"): red_src}
            r = _run_tests(ws, tests, runner, usage, job_id, finding.finding_id, plan)
        return r.ran >= 1 and r.failures >= 1 and r.errors == 0, r.all_passed

    why = doubt(finding, others, result, original, patch, red_src, run)
    if why is None:
        return None
    human = VerificationOutcome.NEEDS_HUMAN_REVIEW
    outcome = human if result.outcome is VerificationOutcome.VERIFIED_FIXED else result.outcome
    gate = GateResult(GATE, "inconclusive", human, [why])
    return dataclasses.replace(result, outcome=outcome, gates=[*result.gates, gate])
