"""The human merge gate is a hard invariant: verification alone never completes a patch."""

import pytest

from autosp.models import VerificationOutcome
from autosp.state_machine import HumanApproval, Job, State, TransitionError, transition


def verified_job_in_merge_review() -> Job:
    job = Job("g1", state=State.VERIFICATION, verification=VerificationOutcome.VERIFIED_FIXED)
    return transition(job, State.MERGE_REVIEW)


def test_completed_without_human_approval_fails() -> None:
    job = verified_job_in_merge_review()
    with pytest.raises(TransitionError):
        transition(job, State.COMPLETED)
    assert job.state is State.MERGE_REVIEW


@pytest.mark.parametrize("approver", ["", "   "])
def test_blank_approver_does_not_count_as_approval(approver: str) -> None:
    job = verified_job_in_merge_review()
    with pytest.raises(TransitionError):
        transition(job, State.COMPLETED, HumanApproval(approver=approver))
    assert job.state is State.MERGE_REVIEW


def test_completed_with_human_approval_succeeds() -> None:
    job = verified_job_in_merge_review()
    transition(job, State.COMPLETED, HumanApproval(approver="alice@example.com"))
    assert job.state is State.COMPLETED


def test_human_can_reject_in_merge_review() -> None:
    job = verified_job_in_merge_review()
    transition(job, State.REJECTED)
    assert job.state is State.REJECTED


def test_verification_cannot_skip_merge_review_to_completed() -> None:
    job = Job("g2", state=State.VERIFICATION, verification=VerificationOutcome.VERIFIED_FIXED)
    with pytest.raises(TransitionError):
        transition(job, State.COMPLETED, HumanApproval(approver="alice@example.com"))
