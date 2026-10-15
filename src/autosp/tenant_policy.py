"""Per-tenant policies from config/tenant_policies.toml (Tasks 030, 032). Defaults apply to every
tenant without an override; unknown values are refused rather than guessed."""

from __future__ import annotations

import tomllib
import uuid
from dataclasses import dataclass
from pathlib import Path

DEFAULT_PATH = Path(__file__).resolve().parents[2] / "config" / "tenant_policies.toml"
MAJOR_JUMP_POLICIES = frozenset({"allow", "review"})
RETENTION_POLICIES = frozenset({"follow_up_pr", "off"})


@dataclass(frozen=True)
class TenantPolicy:
    major_version_jumps: str = "allow"
    retention: str = "follow_up_pr"  # Task 032: offer RED's test back as a regression test


def load_tenant_policy(tenant_id: uuid.UUID, path: Path = DEFAULT_PATH) -> TenantPolicy:
    data = tomllib.loads(path.read_text("utf-8")) if path.is_file() else {}
    merged = {**data.get("default", {}), **data.get("tenant", {}).get(str(tenant_id), {})}
    policy = TenantPolicy(**{k: str(v) for k, v in merged.items()})
    if policy.major_version_jumps not in MAJOR_JUMP_POLICIES:
        raise ValueError(
            "tenant_policies.toml: major_version_jumps must be one of "
            f"{sorted(MAJOR_JUMP_POLICIES)}"
        )
    if policy.retention not in RETENTION_POLICIES:
        raise ValueError(
            f"tenant_policies.toml: retention must be one of {sorted(RETENTION_POLICIES)}"
        )
    return policy
