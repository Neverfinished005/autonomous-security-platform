"""Reports must not claim anything the code does not do."""

from autosp.report import LIMITATIONS


def test_false_closure_tracking_is_described_as_planned_until_built() -> None:
    text = " ".join(LIMITATIONS).lower()
    assert "false-closure rate" in text and "planned and not yet active" in text
    assert "autosp tracks" not in text
