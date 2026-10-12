"""Finding and evidence data model (docs/architecture.md, blueprint C.7)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum


class FindingStatus(StrEnum):
    SUSPECTED = "suspected"
    CONFIRMED = "confirmed"
    REMEDIATION_READY = "remediation-ready"
    FIXED_PENDING_VERIFICATION = "fixed-pending-verification"
    VERIFIED = "verified"
    UNRESOLVED = "unresolved"
    INCONCLUSIVE = "inconclusive"
    SUPPRESSED = "suppressed"


class VerificationOutcome(StrEnum):
    VERIFIED_FIXED = "VERIFIED_FIXED"
    NOT_FIXED = "NOT_FIXED"
    REGRESSION = "REGRESSION"
    INCONCLUSIVE = "INCONCLUSIVE"
    NEEDS_HUMAN_REVIEW = "NEEDS_HUMAN_REVIEW"


def _now() -> datetime:
    return datetime.now(UTC)


@dataclass
class Finding:
    finding_id: str
    source_tool: str
    assessment_id: str
    title: str
    category: str
    location: str
    severity: str
    confidence: float  # kept separate from severity
    status: FindingStatus = FindingStatus.SUSPECTED
    suppression_reason: str | None = None
    evidence_refs: list[str] = field(default_factory=list)
    reproduction: str | None = None
    root_cause: str | None = None
    patch_ref: str | None = None
    verification_record: str | None = None
    cost_to_close: float | None = None
    model_provenance: list[str] = field(default_factory=list)
    created_at: datetime = field(default_factory=_now)
    updated_at: datetime = field(default_factory=_now)

    def suppress(self, reason: str) -> None:
        """Discard at triage. A reason is mandatory; the finding is retained, not deleted."""
        if not reason.strip():
            raise ValueError("suppression requires a non-empty reason")
        self.status = FindingStatus.SUPPRESSED
        self.suppression_reason = reason
        self.updated_at = _now()
