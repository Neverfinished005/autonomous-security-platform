"""What BLUE is told after a failed attempt (Task 063).

A fix that fails independent verification goes back to BLUE (the state machine allows 3 attempts).
BLUE used to start each attempt blind. It now gets the reasons, written by code from the gate
results, so it can fix the cause instead of guessing again.

Safety: only lines in a known shape are passed on, each is capped, and any line that contains RED's
attack input or a Gate 2 corpus payload is dropped. BLUE must never see RED's payload or tests
(blueprint C.6); the filter makes that hold for feedback too.
"""

from __future__ import annotations

from collections.abc import Iterable

from autosp.lang import LanguagePack
from autosp.models import VerificationOutcome
from autosp.testing import RegressionOutcome, RegressionReport
from autosp.verifier.checks import checks_for
from autosp.verifier.trigate import VerificationResult, load_corpus

MAX_LINES = 14
MAX_LINE = 240
MIN_SECRET = 3  # a shorter payload would drop ordinary words

# Gate and regression detail lines that are counts, rule names, file:line problems and scanner
# re-check results. Anything else (test output, SQL text, skip messages) is not passed on.
_PREFIXES = (
    "original:",
    "patched:",
    "variants=",
    "rule=",
    "regression=",
    "failures=",
    "test count",
    "suite did not run",
    "baseline (unpatched)",
    "ignored protected",
    "re-scan:",
    "still open:",  # D-207: fixed sentences from cmdi_oracle.still_open
    "the input no longer reaches a shell",
)
_MARKERS = (
    "SQL still built",
    "unescaped input",
    "stubbed",
    "public function",
    "file with public",
)
_FAILED = (VerificationOutcome.NOT_FIXED, VerificationOutcome.REGRESSION)
_GATE_HINTS = {
    "gate1": "Gate 1: the reproduction test still fails on your patch, so the bug is not fixed.",
    "gate2": (
        "Gate 2: other attack inputs of the same kind still get through on your patch. Fix the "
        "root cause, not only one input."
    ),
    "gate3": (
        "Gate 3: the repository's tests, the code audit or the scanner re-check found a problem "
        "with your patch."
    ),
}


def secrets_for(pack: LanguagePack, category: str, red_source: str) -> tuple[str, ...]:
    """Strings that must never reach BLUE: RED's attack input and the class's corpus payloads."""
    found = [
        pack.payload_value(red_source) or "",
        *load_corpus(category, checks_for(pack.id).corpus_extra)[0],
    ]
    return tuple(dict.fromkeys(s for s in found if len(s) >= MIN_SECRET))


def _safe(line: str, secrets: Iterable[str]) -> str | None:
    text = line.strip()
    if not text or not (text.startswith(_PREFIXES) or any(m in text for m in _MARKERS)):
        return None
    lowered = text.lower()
    if any(s.lower() in lowered for s in secrets):
        return None
    return text[:MAX_LINE]


def _lines(heading: str, details: Iterable[str], secrets: Iterable[str]) -> list[str]:
    kept = [x for d in details if (x := _safe(d, secrets)) is not None]
    return [heading, *(f"  - {x}" for x in kept)]


def from_regression(report: RegressionReport, secrets: Iterable[str] = ()) -> tuple[str, ...]:
    if report.outcome is RegressionOutcome.PASS:
        return ()
    heading = (
        "The repository's own tests failed on your patch."
        if report.outcome is RegressionOutcome.FAIL
        else "The repository's test suite could not be judged against your patch."
    )
    return tuple(_lines(heading, report.reasons, secrets)[:MAX_LINES])


def from_verification(result: VerificationResult, secrets: Iterable[str] = ()) -> tuple[str, ...]:
    out: list[str] = []
    for gate in result.gates:
        if gate.outcome in _FAILED:
            hint = _GATE_HINTS.get(gate.gate, f"{gate.gate}: failed.")
            out += _lines(hint, gate.details, secrets)
    return tuple(out[:MAX_LINES])
