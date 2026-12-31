"""Deterministic triage (Task 003, blueprint C.4 suppression accountability, D-013).

No LLM is involved. Every input finding ends up in exactly one of `proceed` or `suppressed`, and
every finding gets a TriageDecision record for the audit log. Nothing is ever dropped.

Rule order (fixed; first match wins):
  1. out_of_scope         path not matched by policy.allow_globs, or matched by policy.deny_globs
                          (authorization first: out-of-scope code is never examined further)
  2. duplicate            same finding_id, or same (category, location) as an earlier finding;
                          the earliest one in input order is kept. Dependency (SCA) findings use
                          the finding_id only: their location is the manifest, shared by every
                          package in it, and each finding is already one per package (Task 030)
  3. unsupported_class    category not in policy.enabled_cwes
  4. below_severity_floor severity ranks below policy.severity_floor
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from fnmatch import fnmatchcase

from autosp.ingest.sca import SCA_CATEGORY
from autosp.models import Finding

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
ACCEPTED = "accepted"


@dataclass(frozen=True)
class TriagePolicy:
    enabled_cwes: frozenset[str] = frozenset({"CWE-89"})
    allow_globs: tuple[str, ...] = ("*",)
    deny_globs: tuple[str, ...] = ()
    severity_floor: str = "low"
    unsupported: str = ""  # why no class is enabled, if it isn't the operator's choice (Task 118)


@dataclass(frozen=True)
class TriageDecision:
    finding_id: str
    rule: str
    reason: str
    proceed: bool
    decided_at: datetime


@dataclass
class TriageResult:
    proceed: list[Finding] = field(default_factory=list)
    suppressed: list[Finding] = field(default_factory=list)
    decisions: list[TriageDecision] = field(default_factory=list)


def _path(location: str) -> str:
    head, sep, tail = location.rpartition(":")
    return head if sep and tail.isdigit() else location


def _check(
    f: Finding, policy: TriagePolicy, seen: dict[tuple[str, ...], str]
) -> tuple[str, str] | None:
    path = _path(f.location).replace("\\", "/")
    if not any(fnmatchcase(path, g) for g in policy.allow_globs):
        return "out_of_scope", f"path {path!r} not in scope allow list"
    for g in policy.deny_globs:
        if fnmatchcase(path, g):
            return "out_of_scope", f"path {path!r} matches deny glob {g!r}"

    keys: list[tuple[str, ...]] = [("id", f.finding_id)]
    if f.location != "<none>" and f.category != SCA_CATEGORY:
        keys.append(("loc", f.category, f.location))
    for key in keys:
        if key in seen:
            return "duplicate", f"duplicate of {seen[key]}"
    for key in keys:
        seen[key] = f.finding_id

    if f.category not in policy.enabled_cwes:
        return "unsupported_class", policy.unsupported or f"class {f.category} not enabled"
    floor = SEVERITY_RANK.get(policy.severity_floor, 0)
    if SEVERITY_RANK.get(f.severity, 0) < floor:
        return "below_severity_floor", f"severity {f.severity} below floor {policy.severity_floor}"
    return None


def triage(findings: list[Finding], policy: TriagePolicy | None = None) -> TriageResult:
    policy = policy or TriagePolicy()
    result = TriageResult()
    seen: dict[tuple[str, ...], str] = {}
    for f in findings:
        now = datetime.now(UTC)
        hit = _check(f, policy, seen)
        if hit is None:
            result.proceed.append(f)
            result.decisions.append(
                TriageDecision(f.finding_id, ACCEPTED, "passed all rules", True, now)
            )
            continue
        rule, reason = hit
        f.suppress(f"{rule}: {reason}")
        result.suppressed.append(f)
        result.decisions.append(TriageDecision(f.finding_id, rule, reason, False, now))
    return result
