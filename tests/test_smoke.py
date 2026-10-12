import pytest

from autosp.models import Finding, FindingStatus, VerificationOutcome
from autosp.state_machine import Job, State, TransitionError, transition


def make_finding() -> Finding:
    return Finding(
        finding_id="f1",
        source_tool="semgrep",
        assessment_id="a1",
        title="SQL injection",
        category="injection",
        location="app/db.py:10",
        severity="high",
        confidence=0.4,
    )


def test_finding_defaults() -> None:
    f = make_finding()
    assert f.status is FindingStatus.SUSPECTED
    assert f.suppression_reason is None


def test_suppression_requires_reason_and_retains_finding() -> None:
    f = make_finding()
    with pytest.raises(ValueError):
        f.suppress("  ")
    f.suppress("test fixture, not reachable")
    assert f.status is FindingStatus.SUPPRESSED
    assert f.suppression_reason == "test fixture, not reachable"


def test_happy_path_up_to_verification() -> None:
    job = Job("j1")
    for s in (
        State.SCOPE_VALIDATION,
        State.INGESTION,
        State.TRIAGE,
        State.INVESTIGATION,
        State.REMEDIATION,
        State.TESTING,
        State.RETEST,
        State.VERIFICATION,
    ):
        transition(job, s)
    assert job.state is State.VERIFICATION


def test_illegal_transition_rejected() -> None:
    with pytest.raises(TransitionError):
        transition(Job("j2"), State.TESTING)


def test_terminal_state_is_final() -> None:
    job = Job("j3", state=State.REJECTED)
    with pytest.raises(TransitionError):
        transition(job, State.INGESTION)


def test_remediation_budget_enforced() -> None:
    job = Job("j4", state=State.INVESTIGATION, max_remediation_attempts=1)
    transition(job, State.REMEDIATION)
    transition(job, State.TESTING)
    with pytest.raises(TransitionError):
        transition(job, State.REMEDIATION)


def test_unverified_job_cannot_reach_merge_review() -> None:
    job = Job("j5", state=State.VERIFICATION, verification=VerificationOutcome.INCONCLUSIVE)
    with pytest.raises(TransitionError):
        transition(job, State.MERGE_REVIEW)
