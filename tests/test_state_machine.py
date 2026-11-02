"""Exhaustive transition table, written independently of the code (docs/architecture.md)."""

import itertools

import pytest

from autosp.models import VerificationOutcome
from autosp.state_machine import HumanApproval, Job, State, TransitionError, transition

S = State
TERMINAL = {S.COMPLETED, S.FAILED, S.CANCELLED, S.REJECTED, S.CLOSED_INCONCLUSIVE, S.ESCALATED,
            S.ROLLED_BACK, S.INTERRUPTED}  # fmt: skip

DOC_TABLE: dict[State, set[State]] = {
    S.CREATED: {S.SCOPE_VALIDATION},
    S.SCOPE_VALIDATION: {S.INGESTION, S.REJECTED},
    S.INGESTION: {S.TRIAGE},
    S.TRIAGE: {S.INVESTIGATION, S.COMPLETED},
    S.INVESTIGATION: {S.REMEDIATION, S.CLOSED_INCONCLUSIVE},
    S.REMEDIATION: {S.TESTING, S.ESCALATED},
    S.TESTING: {S.RETEST, S.REMEDIATION, S.ESCALATED},
    S.RETEST: {S.VERIFICATION},
    S.VERIFICATION: {S.MERGE_REVIEW, S.REMEDIATION, S.ESCALATED},
    S.MERGE_REVIEW: {S.COMPLETED, S.REJECTED},
}


def legal(frm: State, to: State) -> bool:
    if (frm, to) == (S.COMPLETED, S.ROLLED_BACK):  # Task 045: a human merged the revert
        return True
    if frm in TERMINAL:
        return False
    return to in DOC_TABLE.get(frm, set()) or to in (S.FAILED, S.CANCELLED, S.INTERRUPTED)


ALL_PAIRS = list(itertools.product(list(State), list(State)))


@pytest.mark.parametrize(("frm", "to"), ALL_PAIRS, ids=[f"{a}->{b}" for a, b in ALL_PAIRS])
def test_every_state_pair(frm: State, to: State) -> None:
    # Preconditions satisfied so only the table decides.
    job = Job("t", state=frm, verification=VerificationOutcome.VERIFIED_FIXED)
    approval = HumanApproval(approver="reviewer@example.com")
    if legal(frm, to):
        transition(job, to, approval)
        assert job.state is to
        assert job.history[-1] == (frm, to)
    else:
        with pytest.raises(TransitionError):
            transition(job, to, approval)
        assert job.state is frm


@pytest.mark.parametrize("approval", [None, HumanApproval(approver="  ")])
def test_rollback_needs_the_human_who_merged_the_revert(approval: HumanApproval | None) -> None:
    job = Job("t", state=S.COMPLETED)
    with pytest.raises(TransitionError):
        transition(job, S.ROLLED_BACK, approval)
    assert job.state is S.COMPLETED


def test_only_resume_leaves_interrupted() -> None:
    job = Job("t", state=S.INTERRUPTED, remediation_attempts=2)
    for to in State:  # the table above proves this too; here it is stated outright
        with pytest.raises(TransitionError):
            transition(job, to, HumanApproval(approver="reviewer@example.com"))
    with pytest.raises(TransitionError):
        transition(Job("t", state=S.COMPLETED), S.CREATED, resume=True)  # resume is not a free pass
    transition(job, S.CREATED, resume=True)
    assert job.state is S.CREATED and job.remediation_attempts == 0


def test_merge_review_is_only_path_from_verification_to_completed() -> None:
    assert S.COMPLETED not in DOC_TABLE[S.VERIFICATION]
    assert S.MERGE_REVIEW in DOC_TABLE[S.VERIFICATION]


@pytest.mark.parametrize(
    "outcome", [o for o in VerificationOutcome if o is not VerificationOutcome.VERIFIED_FIXED]
)
def test_non_verified_outcomes_cannot_reach_merge_review(outcome: VerificationOutcome) -> None:
    job = Job("t", state=S.VERIFICATION, verification=outcome)
    with pytest.raises(TransitionError):
        transition(job, S.MERGE_REVIEW)
    assert job.state is S.VERIFICATION


def test_missing_verification_cannot_reach_merge_review() -> None:
    job = Job("t", state=S.VERIFICATION, verification=None)
    with pytest.raises(TransitionError):
        transition(job, S.MERGE_REVIEW)
