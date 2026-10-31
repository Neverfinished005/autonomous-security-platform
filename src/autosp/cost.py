"""Cost-per-finding ledger (Task 007, blueprint C.15.2: cost is a pricing precondition).

Every usage event (LLM call, sandbox run) and every human review becomes a ledger entry from
the very first run. Retries and failed attempts are included. A model missing from the price
table yields an entry with `usd=None` that is flagged; it is never priced as zero, and a finding
with any unpriced entry gets no `cost_to_close` (an understated cost is worse than a missing one).
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path

from autosp.models import Finding, FindingStatus
from autosp.usage import LlmUsage, SandboxUsage, UsageEvent

DEFAULT_PRICES = Path(__file__).resolve().parents[2] / "config" / "model_prices.toml"
TERMINAL_FINDING_STATUSES = frozenset(
    {
        FindingStatus.VERIFIED,
        FindingStatus.UNRESOLVED,
        FindingStatus.INCONCLUSIVE,
        FindingStatus.SUPPRESSED,
    }
)


@dataclass(frozen=True)
class ModelPrice:
    input_per_m: float
    output_per_m: float
    cached_per_m: float


@dataclass(frozen=True)
class PriceTable:
    as_of: str
    models: dict[tuple[str, str], ModelPrice]
    sandbox_vcpu_hour_usd: float
    human_hour_usd: float
    # Providers used only for development (e.g. a free tier). Their usage is recorded but never
    # priced: usd=None with DEV_MODEL_LABEL, so it is excluded from pricing data (Task 022).
    dev_providers: frozenset[str] = frozenset()


DEV_MODEL_LABEL = "dev model, not for pricing"


def load_prices(path: Path = DEFAULT_PRICES) -> PriceTable:
    data = tomllib.loads(path.read_text("utf-8"))
    models = {
        (str(m["provider"]), str(m["model"])): ModelPrice(
            float(m["input_per_m"]), float(m["output_per_m"]), float(m.get("cached_per_m", 0.0))
        )
        for m in data.get("model", [])
    }
    return PriceTable(
        as_of=str(data["as_of"]),
        models=models,
        sandbox_vcpu_hour_usd=float(data["sandbox"]["vcpu_hour_usd"]),
        human_hour_usd=float(data["human"]["hour_usd"]),
        dev_providers=frozenset(str(p) for p in data.get("dev_providers", [])),
    )


@dataclass(frozen=True)
class CostEntry:
    kind: str  # "llm" | "sandbox" | "human"
    finding_id: str
    job_id: str
    stage: str
    usd: float | None
    detail: str
    at: datetime

    @property
    def unpriced(self) -> bool:
        return self.usd is None


@dataclass(frozen=True)
class CostSummary:
    finding_id: str
    total_usd: float  # sum of priced entries only
    by_component: dict[str, float]
    unpriced_entries: int
    entries: int

    @property
    def complete(self) -> bool:
        return self.unpriced_entries == 0


@dataclass
class CostLedger:
    prices: PriceTable
    entries: list[CostEntry] = field(default_factory=list)

    def add_usage(self, event: UsageEvent) -> CostEntry:
        now = datetime.now(UTC)
        if isinstance(event, LlmUsage):
            price = self.prices.models.get((event.provider, event.model))
            usd = (
                None
                if price is None
                else (
                    event.input_tokens * price.input_per_m
                    + event.output_tokens * price.output_per_m
                    + event.cached_tokens * price.cached_per_m
                )
                / 1_000_000
            )
            detail = (
                f"{event.provider}/{event.model} in={event.input_tokens} "
                f"out={event.output_tokens} cached={event.cached_tokens}"
            )
            if event.provider in self.prices.dev_providers:
                usd = None  # free/dev tier: never $0, never pricing data
                detail = f"{DEV_MODEL_LABEL}: {detail}"
            entry = CostEntry("llm", event.finding_id, event.job_id, event.stage, usd, detail, now)
        elif isinstance(event, SandboxUsage):
            vcpu_hours = event.wall_seconds * event.cpus / 3600
            usd = vcpu_hours * self.prices.sandbox_vcpu_hour_usd
            detail = f"wall={event.wall_seconds:.2f}s cpus={event.cpus}"
            entry = CostEntry(
                "sandbox", event.finding_id, event.job_id, event.stage, usd, detail, now
            )
        else:  # pragma: no cover - exhaustive over UsageEvent
            raise TypeError(f"unknown usage event {event!r}")
        self.entries.append(entry)
        return entry

    def add_usage_log(self, events: list[UsageEvent]) -> None:
        for event in events:
            self.add_usage(event)

    def add_shared(
        self, events: list[UsageEvent], finding_id: str, job_id: str, members: int, group_id: str
    ) -> None:
        """Task 046: one member's equal share of a group's BLUE and regression work, marked
        "shared". An unpriced event stays unpriced; it is never split into a number."""
        scratch = CostLedger(self.prices)
        for event in events:
            e = scratch.add_usage(event)
            self.entries.append(
                replace(
                    e,
                    finding_id=finding_id,
                    job_id=job_id,
                    usd=None if e.usd is None else e.usd / members,
                    detail=f"{e.detail} (shared 1/{members} of {group_id})",
                )
            )

    def add_human_review(
        self, finding_id: str, job_id: str, stage: str, minutes: float
    ) -> CostEntry:
        if minutes < 0:
            raise ValueError("review minutes cannot be negative")
        usd = minutes / 60 * self.prices.human_hour_usd
        entry = CostEntry(
            "human", finding_id, job_id, stage, usd, f"{minutes} min", datetime.now(UTC)
        )
        self.entries.append(entry)
        return entry

    def summary(self, finding_id: str) -> CostSummary:
        mine = [e for e in self.entries if e.finding_id == finding_id]
        by_component: dict[str, float] = {}
        for e in mine:
            if e.usd is not None:
                by_component[e.kind] = by_component.get(e.kind, 0.0) + e.usd
        return CostSummary(
            finding_id=finding_id,
            total_usd=sum(by_component.values()),
            by_component=by_component,
            unpriced_entries=sum(e.unpriced for e in mine),
            entries=len(mine),
        )

    def close_finding(self, finding: Finding) -> CostSummary:
        """Set cost_to_close at a terminal outcome. Unpriced entries leave it None."""
        if finding.status not in TERMINAL_FINDING_STATUSES:
            raise ValueError(f"finding {finding.finding_id} is not terminal ({finding.status})")
        s = self.summary(finding.finding_id)
        if s.complete:
            finding.cost_to_close = s.total_usd
        return s


@dataclass(frozen=True)
class AssessmentCost:
    findings: int
    total_usd: float
    mean_usd: float
    max_usd: float
    incomplete_findings: int


def assessment_summary(ledger: CostLedger, finding_ids: list[str]) -> AssessmentCost:
    summaries = [ledger.summary(fid) for fid in finding_ids]
    totals = [s.total_usd for s in summaries]
    return AssessmentCost(
        findings=len(summaries),
        total_usd=sum(totals),
        mean_usd=(sum(totals) / len(totals)) if totals else 0.0,
        max_usd=max(totals, default=0.0),
        incomplete_findings=sum(not s.complete for s in summaries),
    )
