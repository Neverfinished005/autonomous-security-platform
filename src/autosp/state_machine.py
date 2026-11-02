"""Deterministic job state machine (blueprint C.9.1).

Policy lives here, in code, never in a prompt. Two invariants are enforced:
  * verification must be VERIFIED_FIXED before a job may enter MERGE_REVIEW;
  * leaving MERGE_REVIEW for COMPLETED requires explicit human approval;
  * COMPLETED -> ROLLED_BACK (Task 045) needs the human who merged autosp's revert PR;
  * INTERRUPTED -> CREATED (Task 048) is reached only through `autosp resume`. These are the only
    moves out of a terminal state.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

from autosp.models import VerificationOutcome


class State(StrEnum):
    CREATED = "CREATED"
    SCOPE_VALIDATION = "SCOPE_VALIDATION"
    INGESTION = "INGESTION"
    TRIAGE = "TRIAGE"
    INVESTIGATION = "INVESTIGATION"
    REMEDIATION = "REMEDIATION"
    TESTING = "TESTING"
    RETEST = "RETEST"
    VERIFICATION = "VERIFICATION"
    MERGE_REVIEW = "MERGE_REVIEW"
    ESCALATED = "ESCALATED"
    CLOSED_INCONCLUSIVE = "CLOSED_INCONCLUSIVE"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    REJECTED = "REJECTED"
    ROLLED_BACK = "ROLLED_BACK"
    INTERRUPTED = "INTERRUPTED"  # a provider failure stopped it; says nothing about the code


TERMINAL: frozenset[State] = frozenset(
    {
        State.COMPLETED,
        State.FAILED,
        State.CANCELLED,
        State.REJECTED,
        State.CLOSED_INCONCLUSIVE,
        State.ESCALATED,
        State.ROLLED_BACK,
        State.INTERRUPTED,
    }
)

_ALLOWED: dict[State, frozenset[State]] = {
    State.CREATED: frozenset({State.SCOPE_VALIDATION}),
    State.SCOPE_VALIDATION: frozenset({State.INGESTION, State.REJECTED}),
    State.INGESTION: frozenset({State.TRIAGE}),
    State.TRIAGE: frozenset({State.INVESTIGATION, State.COMPLETED}),
    State.INVESTIGATION: frozenset({State.REMEDIATION, State.CLOSED_INCONCLUSIVE}),
    State.REMEDIATION: frozenset({State.TESTING, State.ESCALATED}),
    State.TESTING: frozenset({State.RETEST, State.REMEDIATION, State.ESCALATED}),
    State.RETEST: frozenset({State.VERIFICATION}),
    State.VERIFICATION: frozenset({State.MERGE_REVIEW, State.REMEDIATION, State.ESCALATED}),
    State.MERGE_REVIEW: frozenset({State.COMPLETED, State.REJECTED}),
}


class TransitionError(Exception):
    """A requested transition violates policy."""


@dataclass(frozen=True)
class HumanApproval:
    approver: str  # authenticated human identity; agents must never populate this
    note: str = ""


@dataclass
class Job:
    job_id: str
    state: State = State.CREATED
    verification: VerificationOutcome | None = None
    remediation_attempts: int = 0
    max_remediation_attempts: int = 3
    history: list[tuple[State, State]] = field(default_factory=list)


def transition(
    job: Job, to: State, approval: HumanApproval | None = None, *, resume: bool = False
) -> Job:
    """Move ``job`` to ``to`` or raise TransitionError. Never forces a pass."""
    frm = job.state
    if frm is State.COMPLETED and to is State.ROLLED_BACK:
        if approval is None or not approval.approver.strip():
            raise TransitionError("ROLLED_BACK requires the human who merged the revert")
        job.history.append((frm, to))
        job.state = to
        return job
    if frm is State.INTERRUPTED and to is State.CREATED and resume:
        job.history.append((frm, to))
        job.state = to
        job.remediation_attempts = 0
        return job
    if frm in TERMINAL:
        raise TransitionError(f"{frm} is terminal")

    if to in (State.FAILED, State.CANCELLED, State.INTERRUPTED):
        pass  # permitted from any non-terminal state
    elif to not in _ALLOWED.get(frm, frozenset()):
        raise TransitionError(f"illegal transition {frm} -> {to}")

    if to is State.REMEDIATION:
        if job.remediation_attempts >= job.max_remediation_attempts:
            raise TransitionError("remediation attempt budget exhausted; escalate instead")
        job.remediation_attempts += 1

    if to is State.MERGE_REVIEW and job.verification is not VerificationOutcome.VERIFIED_FIXED:
        raise TransitionError("MERGE_REVIEW requires verification outcome VERIFIED_FIXED")

    if frm is State.MERGE_REVIEW and to is State.COMPLETED:
        if approval is None or not approval.approver.strip():
            raise TransitionError("COMPLETED from MERGE_REVIEW requires human approval")

    job.history.append((frm, to))
    job.state = to
    return job
