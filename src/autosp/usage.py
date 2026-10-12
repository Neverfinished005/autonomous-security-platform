"""Raw usage events recorded by agents and sandbox runs; the cost ledger (Task 007) prices them."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime


def _now() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class LlmUsage:
    job_id: str
    finding_id: str
    stage: str
    provider: str
    model: str
    input_tokens: int
    output_tokens: int
    cached_tokens: int = 0
    at: datetime = field(default_factory=_now)


@dataclass(frozen=True)
class SandboxUsage:
    job_id: str
    finding_id: str
    stage: str
    wall_seconds: float
    cpus: float
    at: datetime = field(default_factory=_now)


UsageEvent = LlmUsage | SandboxUsage


@dataclass
class UsageLog:
    events: list[UsageEvent] = field(default_factory=list)

    def record(self, event: UsageEvent) -> None:
        self.events.append(event)
