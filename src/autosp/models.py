"""Finding and evidence data model (docs/architecture.md, blueprint C.7)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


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


@dataclass(frozen=True)
class ModelProvenance:
    """Which model produced an artifact at a given stage, for reproducibility (D-003)."""

    stage: str  # e.g. "red", "blue", "judge"
    provider: str
    model: str
    prompt_template_version: str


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
    cost_to_close: float | None = None  # set by the cost ledger at a terminal outcome
    model_provenance: list[ModelProvenance] = field(default_factory=list)
    created_at: datetime = field(default_factory=_now)
    updated_at: datetime = field(default_factory=_now)

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "status" and value is FindingStatus.SUPPRESSED:
            reason = getattr(self, "suppression_reason", None)
            if not (isinstance(reason, str) and reason.strip()):
                raise ValueError("SUPPRESSED requires a reason; use suppress(reason)")
        if name == "cost_to_close" and value is not None and value < 0:
            raise ValueError("cost_to_close cannot be negative")
        super().__setattr__(name, value)

    def suppress(self, reason: str) -> None:
        """Discard at triage. A reason is mandatory; the finding is retained, not deleted."""
        if not reason.strip():
            raise ValueError("suppression requires a non-empty reason")
        self.suppression_reason = reason
        self.status = FindingStatus.SUPPRESSED
        self.updated_at = _now()
