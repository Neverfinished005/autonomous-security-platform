"""Per-tenant policies from config/tenant_policies.toml (Tasks 030, 032). Defaults apply to every
tenant without an override; unknown values are refused rather than guessed."""

from __future__ import annotations

import re
import tomllib
import uuid
from dataclasses import dataclass
from pathlib import Path

DEFAULT_PATH = Path(__file__).resolve().parents[2] / "config" / "tenant_policies.toml"
MAJOR_JUMP_POLICIES = frozenset({"allow", "review"})
RETENTION_POLICIES = frozenset({"follow_up_pr", "off"})
ISSUE_POLICIES = frozenset({"off", "on"})
GROUPING_POLICIES = frozenset({"off", "same_function"})
NOTIFICATION_POLICIES = frozenset({"off", "slack"})
ENV_NAME = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
# Task 053: how tests run; read by autosp.testplan (also per repo, [tenant."<id>".repo."o/n"]).
TEST_KEYS = frozenset(
    {
        "test_runner", "test_args", "python", "dependencies",
        "dependency_extras", "dependency_groups", "test_env",  # Task 057
        "services", "postgres_url_env",  # Task 060, D-051
        "mysql_url_env",  # Task 100, D-105
        "language", "node",  # Task 100, D-101
        "npm_skip_install_scripts",  # Task 100, D-102
        "java",  # Task 302, D-300
        "php", "test_folder",  # Task 118, D-129
        "test_exclude", "built_files", "built_files_sha256",  # Task 119, D-131
        "test_left_out",  # Task 105: what a narrowed run leaves out
        "service_address", "service_port", "service_user", "service_password",  # Task 109, D-116
        "service_database", "test_setup", "test_memory_mb",
        "redis_url_env", "mongodb_url_env",  # Task 116, D-123
        "test_build", "build_output", "build_in_place",  # Task 116, D-124
        "follow_calls",  # Task 116, D-126
        "browser_pages",  # Task 116, D-127
        "workspace_package", "workspace_tests",  # Task 116, D-125
    }
)  # fmt: skip


@dataclass(frozen=True)
class TenantPolicy:
    major_version_jumps: str = "allow"
    retention: str = "follow_up_pr"  # Task 032: offer RED's test back as a regression test
    recommendation_issues: str = "off"  # Task 040: needs the App's Issues: write when "on"
    grouping: str = "off"  # Task 046: "same_function" sends one fix for one root cause
    notifications: str = "off"  # Task 047: "slack" needs slack_webhook_env
    slack_webhook_env: str = ""  # the NAME of the variable holding the URL, never the URL


def load_tenant_policy(tenant_id: uuid.UUID, path: Path = DEFAULT_PATH) -> TenantPolicy:
    data = tomllib.loads(path.read_text("utf-8")) if path.is_file() else {}
    merged = {**data.get("default", {}), **data.get("tenant", {}).get(str(tenant_id), {})}
    skip = TEST_KEYS | {"repo"}
    policy = TenantPolicy(**{k: str(v) for k, v in merged.items() if k not in skip})
    if policy.major_version_jumps not in MAJOR_JUMP_POLICIES:
        raise ValueError(
            "tenant_policies.toml: major_version_jumps must be one of "
            f"{sorted(MAJOR_JUMP_POLICIES)}"
        )
    if policy.recommendation_issues not in ISSUE_POLICIES:
        raise ValueError(
            f"tenant_policies.toml: recommendation_issues must be one of {sorted(ISSUE_POLICIES)}"
        )
    if policy.notifications not in NOTIFICATION_POLICIES:
        raise ValueError(
            f"tenant_policies.toml: notifications must be one of {sorted(NOTIFICATION_POLICIES)}"
        )
    if policy.notifications == "slack" and not ENV_NAME.fullmatch(policy.slack_webhook_env):
        raise ValueError(
            "tenant_policies.toml: slack_webhook_env must name an environment variable"
        )
    if policy.grouping not in GROUPING_POLICIES:
        raise ValueError(
            f"tenant_policies.toml: grouping must be one of {sorted(GROUPING_POLICIES)}"
        )
    if policy.retention not in RETENTION_POLICIES:
        raise ValueError(
            f"tenant_policies.toml: retention must be one of {sorted(RETENTION_POLICIES)}"
        )
    return policy
