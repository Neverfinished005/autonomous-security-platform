"""Reports must not claim anything the code does not do."""

from autosp import false_closure
from autosp.report import LIMITATIONS


def test_false_closure_claim_is_backed_by_code() -> None:
    text = " ".join(LIMITATIONS).lower()
    assert "audits a sample of verified fixes by hand" in text
    # the claim holds only because sampling and human verdicts exist (Task 024)
    assert callable(false_closure.decide) and callable(false_closure.record_verdict)
    assert "planned" not in text
