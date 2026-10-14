"""Per-tenant policies from config/tenant_policies.toml (Task 030). Defaults apply to every tenant
without an override; unknown values are refused rather than guessed."""

from __future__ import annotations

import tomllib
import uuid
from dataclasses import dataclass
from pathlib import Path

DEFAULT_PATH = Path(__file__).resolve().parents[2] / "config" / "tenant_policies.toml"
MAJOR_JUMP_POLICIES = frozenset({"allow", "review"})


@dataclass(frozen=True)
class TenantPolicy:
    major_version_jumps: str = "allow"


def load_tenant_policy(tenant_id: uuid.UUID, path: Path = DEFAULT_PATH) -> TenantPolicy:
    data = tomllib.loads(path.read_text("utf-8")) if path.is_file() else {}
    merged = {**data.get("default", {}), **data.get("tenant", {}).get(str(tenant_id), {})}
    policy = TenantPolicy(**{k: str(v) for k, v in merged.items()})
    if policy.major_version_jumps not in MAJOR_JUMP_POLICIES:
        raise ValueError(
            "tenant_policies.toml: major_version_jumps must be one of "
            f"{sorted(MAJOR_JUMP_POLICIES)}"
        )
    return policy
