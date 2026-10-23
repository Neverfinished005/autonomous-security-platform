"""Recommendation mode (Task 040, Phase D0.2, D-044): advice for findings autosp cannot fix
with proof.

The ADVISOR agent (agents/advisor.py) writes the text. Everything that decides how much to trust it
is set here, in code: the confidence ceiling, the priority, the label, and the disclosure of a fix
that was tried and failed verification (founder, 2026-10-22: a failed fix is never re-suggested as
if it were sound). A recommendation is advice: it is never labelled, counted or delivered as a
verified fix.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from autosp.models import Finding

LABEL = "Advice, not a verified fix. autosp did not prove this change works."
UNREADABLE = (
    "autosp could not read the referenced code; this advice is based only on the scanner's "
    "description."
)
SAME_AS_ATTEMPT = "Same approach as the attempted fix, which did not pass verification:"
_ENGAGES = re.compile(r"\b(attempt\w*|tried|previous\w*)\b", re.I)
MIN_MATCH = 15  # an added line of the failed patch at least this long counts as a match
CONFIDENCE = ("low", "medium", "high")
REQUIRED = ("what_is_wrong", "why_it_matters", "change")
# Brief 040 scope: of the suppressed findings, only an unsupported class gets advice. Duplicates,
# out-of-scope and below-floor findings already carry their own recorded reason.
ADVISED_RULE = "unsupported_class"
MAX_FIELD = 2000


class RecommendationRefused(ValueError):
    """The ADVISOR's output was missing a required field; nothing is recorded as advice."""


@dataclass(frozen=True)
class Evidence:
    """What the code knows about a finding, independent of anything the model says."""

    source: str  # scanner / rule that reported it
    severity: str
    location: str
    evidence_tier: str | None = None  # RED's tier, if RED ran
    attempted_fix: bool = False
    attempt_outcome: str | None = None  # e.g. NOT_FIXED, REGRESSION, NEEDS_HUMAN_REVIEW
    attempt_reasons: tuple[str, ...] = ()  # recorded reasons it did not pass
    red_tool_log: tuple[str, ...] = ()
    attempt_diff: str = ""  # BLUE's diff for the attempt, shown to the ADVISOR (Task 041)
    code_readable: bool = True  # set by code after the ADVISOR ran (readability())
    target_read: bool = False

    @property
    def precise_location(self) -> bool:
        return bool(re.search(r":\d+$", self.location))


@dataclass
class Recommendation:
    finding_id: str
    category: str
    location: str
    what_is_wrong: str
    why_it_matters: str
    change: str
    priority: str
    confidence: str
    confidence_basis: str
    evidence: dict[str, Any]
    attempted_fix: dict[str, Any] | None
    label: str = LABEL
    job_id: str | None = None
    code_readable: bool = True
    target_read: bool = False
    matches_attempted_fix: bool = False
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)

    def digest(self) -> str:
        return hashlib.sha256(json.dumps(self.as_dict(), sort_keys=True).encode()).hexdigest()

    def lines(self) -> list[str]:
        out = [
            f"- **{self.finding_id}** ({self.category}, `{self.location}`), priority "
            f"{self.priority}, confidence {self.confidence}. *{self.label}*",
        ]
        if self.attempted_fix:
            out.append(
                f"  - **Fix attempted, did not pass verification:** {self.attempted_fix['summary']}"
            )
        out += [
            f"  - What is wrong: {self.what_is_wrong}",
            f"  - Why it matters: {self.why_it_matters}",
            f"  - Suggested change: {self.change}",
            f"  - Confidence basis: {self.confidence_basis}",
        ]
        return out


def ceiling(ev: Evidence) -> tuple[str, str]:
    """(highest confidence allowed, why). The model may go lower, never higher."""
    if not ev.code_readable:
        return "low", "autosp could not read the referenced code"
    if ev.attempted_fix:
        return "medium", "a fix was attempted and did not pass verification"
    if ev.evidence_tier == "E2" and ev.precise_location:
        return "high", "RED reproduced the finding with a failing test at a specific line"
    if ev.precise_location:
        return "medium", "a scanner finding at a specific line, not reproduced by autosp"
    return "low", "no reproduction and no precise location"


def priority(ev: Evidence) -> str:
    """P1-P3 from the scanner's severity and whether autosp reproduced it. Never the model's."""
    reproduced = ev.evidence_tier == "E2"
    sev = ev.severity.lower()
    if sev in ("critical", "high"):
        return "P1" if reproduced or sev == "critical" else "P2"
    if sev == "medium":
        return "P2" if reproduced else "P3"
    return "P3"


def target_path(location: str) -> str:
    head, sep, tail = location.rpartition(":")
    return (head if sep and tail.isdigit() else location).replace("\\", "/")


def readability(
    repo: Path, location: str, read_ok: set[str], read_rejected: set[str]
) -> tuple[bool, bool]:
    """(code_readable, target_read), decided in code: the file must exist inside the repository
    and not have had every ADVISOR read of it rejected (Task 041)."""
    rel = target_path(location)
    root = repo.resolve()
    path = (repo / rel).resolve()
    exists = (root in path.parents) and path.is_file()
    all_rejected = rel in read_rejected and rel not in read_ok
    return exists and not all_rejected, rel in read_ok


def missing_file_note(repo: Path, location: str) -> str:
    """A code-known fact for the ADVISOR's context: the referenced file isn't in the repository, so
    it should not spend its steps searching, and must base its advice on the scanner alone."""
    rel = target_path(location)
    if readability(repo, location, set(), set())[0]:
        return ""
    return (
        f"The referenced file {rel} does not exist in the repository; you cannot read it. Base "
        "your advice only on the scanner's description and say that you could not see the code."
    )


def engages_attempt(text: str) -> bool:
    return bool(_ENGAGES.search(text))


def added_lines(diff: str) -> list[str]:
    lines = [ln[1:] for ln in diff.splitlines() if ln.startswith("+") and not ln.startswith("+++")]
    return [n for n in (" ".join(x.split()) for x in lines) if len(n) >= MIN_MATCH]


def _clean(value: Any) -> str:
    return " ".join(str(value or "").split())[:MAX_FIELD]


def build(
    finding: Finding, ev: Evidence, advice: dict[str, Any], job_id: str | None = None
) -> Recommendation:
    """Turn the ADVISOR's finish() arguments into a recommendation the code vouches for."""
    fields = {k: _clean(advice.get(k)) for k in REQUIRED}
    missing = [k for k, v in fields.items() if not v]
    if missing:
        raise RecommendationRefused(f"ADVISOR output missing: {', '.join(missing)}")
    cap, basis = ceiling(ev)
    asked = str(advice.get("confidence", "")).strip().lower()
    confidence = asked if asked in CONFIDENCE else "low"
    notes: list[str] = []
    if CONFIDENCE.index(confidence) > CONFIDENCE.index(cap):
        notes.append(f"confidence lowered from {confidence} to {cap}: {basis}")
        confidence = cap
    what = fields["what_is_wrong"]
    if not ev.code_readable and UNREADABLE not in what:
        what = f"{UNREADABLE} {what}"
    if confidence == "low" and not what.lower().startswith("low confidence"):
        what = "Low confidence: " + what
    change = fields["change"]
    attempted = None
    matches = False
    if ev.attempted_fix:
        if not engages_attempt(f"{what} {change}"):
            raise RecommendationRefused("ADVISOR output does not address the attempted fix")
        flat = " ".join(change.split())
        matches = advice.get("same_as_attempt") is True or any(
            line in flat for line in added_lines(ev.attempt_diff)
        )
        if matches:
            change = f"{SAME_AS_ATTEMPT} {change}"
        why = "; ".join(ev.attempt_reasons) or "no reason recorded"
        attempted = {
            "outcome": ev.attempt_outcome,
            "reasons": list(ev.attempt_reasons),
            "summary": f"autosp tried a fix; verification outcome {ev.attempt_outcome}: {why}. "
            "The suggestion below was not verified either.",
        }
    return Recommendation(
        finding_id=finding.finding_id,
        category=finding.category,
        location=finding.location,
        what_is_wrong=what,
        why_it_matters=fields["why_it_matters"],
        change=change,
        priority=priority(ev),
        confidence=confidence,
        confidence_basis=basis,
        evidence={
            "source": ev.source,
            "severity": ev.severity,
            "evidence_tier": ev.evidence_tier,
            "red_tool_log": list(ev.red_tool_log),
        },
        attempted_fix=attempted,
        job_id=job_id,
        notes=notes,
        code_readable=ev.code_readable,
        target_read=ev.target_read,
        matches_attempted_fix=matches,
    )
