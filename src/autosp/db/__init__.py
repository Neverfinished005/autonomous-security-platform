"""PostgreSQL persistence (Task 011). Plain SQL, tenant isolation via row-level security."""

from autosp.db.audit import GENESIS, ChainCheck, append_audit, canonical_json, verify_chain
from autosp.db.migrate import MIGRATIONS_DIR, migrate
from autosp.db.repo import (
    ApprovalError,
    complete_with_approval,
    create_tenant,
    load_finding,
    load_job,
    load_pull_request,
    load_usage,
    persist_history,
    record_cost_entries,
    record_delivery,
    record_merge_approval,
    record_triage,
    record_usage,
    save_finding,
    save_job,
    save_pull_request,
    tenant_for_installation,
    transition_and_persist,
)
from autosp.db.session import tenant_session

__all__ = [
    "GENESIS",
    "MIGRATIONS_DIR",
    "ApprovalError",
    "ChainCheck",
    "append_audit",
    "canonical_json",
    "complete_with_approval",
    "create_tenant",
    "load_finding",
    "load_job",
    "load_pull_request",
    "load_usage",
    "migrate",
    "persist_history",
    "record_cost_entries",
    "record_delivery",
    "record_merge_approval",
    "record_triage",
    "record_usage",
    "save_finding",
    "save_job",
    "save_pull_request",
    "tenant_for_installation",
    "tenant_session",
    "transition_and_persist",
    "verify_chain",
]
