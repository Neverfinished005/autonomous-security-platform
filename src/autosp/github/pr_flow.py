"""Verified patch -> pull request + check run; webhooks -> approval / completion (Task 012).

autosp never calls the merge API. A job completes only when GitHub reports the PR merged, the
merged head is exactly the commit autosp created, and a human approval for that exact patch hash
was recorded from a verified pull_request_review webhook.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

import psycopg

from autosp.agents.blue import BluePatch
from autosp.db import (
    ApprovalError,
    append_audit,
    complete_with_approval,
    load_job_finding,
    record_merge_approval,
    save_finding,
    save_job_record,
    transition_and_persist,
)
from autosp.github.client import GitHubClient
from autosp.models import Finding, FindingStatus, VerificationOutcome
from autosp.report import gate2_rule_lines, lock_lines, rescan_lines, upgrade_warning
from autosp.state_machine import Job, State

CHECK_NAME = "autosp verification"
BRANCH_PREFIX = "autosp/fix/"
GROUP_PREFIX = "g-"  # finding ids start with "f-", so a branch's last segment tells them apart


@dataclass(frozen=True)
class PullRequestRecord:
    repo: str  # "owner/name"
    number: int
    url: str
    branch: str
    head_sha: str
    patch_sha256: str
    check_run_id: int


def narrowed_lines(left_out: object) -> list[str]:
    """Task 106 (Task 105's gap): a narrowed regression suite is said plainly, with what it left
    out. Nothing for a full run."""
    if not left_out or not isinstance(left_out, list):
        return []
    return [
        "",
        "**Narrowed test run:** the operator's test settings left part of the test suite out of "
        "the regression check (gate3), so those tests did not run against this fix. Left out: "
        + "; ".join(str(x) for x in left_out)
        + ". Your CI on this pull request runs the whole suite.",
    ]


def pr_body(
    finding: Finding, patch: BluePatch, verification_json: str, cost_usd: float | None
) -> str:
    cost = f"${cost_usd:.4f} so far" if cost_usd is not None else "not yet complete"
    try:
        record = json.loads(verification_json)
    except json.JSONDecodeError:
        record = {}
    gates = record.get("gates") or []
    passed = [g["gate"] for g in gates if g.get("status") == "pass"]
    not_applicable = [g["gate"] for g in gates if g.get("status") == "n/a"]
    if record.get("profile") == "dependency-upgrade":
        upgrade = record.get("upgrade") or {}
        method = [
            "Dependency-upgrade verification (D-012a): the vulnerable version is no longer pinned "
            "(gate1) and the regression suite, which imports the package, passed (gate3).",
            "**The mutation check (gate2) does not apply to dependency upgrades and was not run.**",
            f"Regression installed and ran {upgrade.get('package')} {upgrade.get('to')} from the "
            "patched lock; your CI on this pull request still checks it on your own platforms."
            if upgrade.get("installed")
            else "Regression ran offline against the installed environment; your CI on this pull "
            "request is what tests the upgraded version itself.",
            *lock_lines(upgrade),
        ]
    else:
        method = [
            "Independent Tri-Gate verification (exploit retest, mutation re-probe, regression "
            "and diff audit)."
        ]
    warning = upgrade_warning(record.get("upgrade"))
    return "\n".join(
        [
            *([warning, ""] if warning else []),
            f"## autosp verified fix for `{finding.finding_id}`",
            "",
            f"- Finding: {finding.category} at `{finding.location}` (from {finding.source_tool})",
            f"- Files changed: {', '.join(f'`{p}`' for p in patch.affected_files)}",
            f"- Patch sha256: `{patch.digest()}`",
            f"- Measured cost: {cost}",
            "",
            "### Verification",
            *method,
            f"- Checks passed: {', '.join(passed) or 'none'}",
            f"- Checks not applicable: {', '.join(not_applicable) or 'none'}",
            *gate2_rule_lines(record.get("gate2_rule")),
            *rescan_lines(record.get("rescan"), str(record.get("profile") or "tri-gate")),
            *narrowed_lines(record.get("tests_left_out")),
            "",
            "Full record:",
            "```json",
            verification_json,
            "```",
            "",
            "### Limitations",
            "- Verification covers the tested scope only; it is not a guarantee that the "
            "application is secure.",
            "- This change must be reviewed and approved by a human before merging. Approving a "
            "later commit than the one autosp created does not count as approval of this patch.",
            "",
            f"Rollback: {patch.rollback_instructions}",
        ]
    )


def open_fix_pr(
    client: GitHubClient,
    repo: str,
    base_branch: str,
    finding: Finding,
    patch: BluePatch,
    verification: VerificationOutcome,
    verification_json: str,
    cost_usd: float | None = None,
    *,
    assessment_id: str,
) -> PullRequestRecord:
    if verification is not VerificationOutcome.VERIFIED_FIXED:
        raise ValueError("only VERIFIED_FIXED patches are delivered as pull requests")
    return _deliver(
        client,
        repo,
        base_branch,
        f"{BRANCH_PREFIX}{assessment_id}/{finding.finding_id}",  # one per assessment
        patch,
        f"autosp: fix {finding.category} in {finding.location}\n\n"
        f"Finding {finding.finding_id}; patch sha256 {patch.digest()}",
        f"autosp: verified fix for {finding.category} ({finding.finding_id})",
        pr_body(finding, patch, verification_json, cost_usd),
    )


def group_of_branch(branch: str) -> str | None:
    """Task 046: the group id ending a fix, regression-test or rollback branch, else None."""
    tail = branch.rsplit("/", 1)[-1]
    return tail if tail.startswith(GROUP_PREFIX) else None


def group_pr_body(
    group_id: str, findings: list[Finding], patch: BluePatch, cost_usd: float | None
) -> str:
    """Task 046: one row per verified finding, each with its own gates. Only verified members."""
    cost = f"${cost_usd:.4f} so far" if cost_usd is not None else "not yet complete"
    rows: list[str] = []
    left_out: list[str] = []
    for f in findings:
        record = json.loads(f.verification_record or "{}")
        left_out = left_out or record.get("tests_left_out") or []  # one plan for the whole group
        gates = record.get("gates") or []
        status = ", ".join(f"{g['gate']} {g['status']}" for g in gates) or "none recorded"
        rows.append(f"| `{f.finding_id}` | {f.category} | `{f.location}` | {status} |")
    return "\n".join(
        [
            f"## autosp verified fix for {len(findings)} finding(s) with one root cause",
            "",
            f"- Group: `{group_id}`",
            f"- Files changed: {', '.join(f'`{p}`' for p in patch.affected_files)}",
            f"- Patch sha256: `{patch.digest()}`",
            f"- Measured cost: {cost}",
            "",
            "### Verification, per finding",
            "Each finding was reproduced by its own test and verified separately against this "
            "one patch. Findings that did not verify are not listed here.",
            "",
            "| Finding | Class | Location | Checks |",
            "|---|---|---|---|",
            *rows,
            *narrowed_lines(left_out),
            "",
            "### Limitations",
            "- Verification covers the tested scope only; it is not a guarantee that the "
            "application is secure.",
            "- This change must be reviewed and approved by a human before merging. One approval "
            "of autosp's exact commit covers every finding listed; a later commit does not count.",
            "- Rolling this back rolls back every finding listed, since they share one patch.",
            "",
            f"Rollback: {patch.rollback_instructions}",
        ]
    )


def open_group_pr(
    client: GitHubClient,
    repo: str,
    base_branch: str,
    group_id: str,
    findings: list[Finding],
    patch: BluePatch,
    cost_usd: float | None = None,
    *,
    assessment_id: str,
) -> PullRequestRecord:
    """One PR for the members verified against one patch (Task 046). Same gate as open_fix_pr."""
    return _deliver(
        client,
        repo,
        base_branch,
        f"{BRANCH_PREFIX}{assessment_id}/{group_id}",
        patch,
        f"autosp: fix {findings[0].category} root cause ({len(findings)} findings)\n\n"
        f"Group {group_id}; patch sha256 {patch.digest()}",
        f"autosp: verified fix for {len(findings)} {findings[0].category} findings ({group_id})",
        group_pr_body(group_id, findings, patch, cost_usd),
    )


def _deliver(
    client: GitHubClient,
    repo: str,
    base_branch: str,
    branch: str,
    patch: BluePatch,
    message: str,
    title: str,
    body: str,
) -> PullRequestRecord:
    base = client.request("GET", f"/repos/{repo}/git/ref/heads/{base_branch}")
    base_sha = base["object"]["sha"]
    base_commit = client.request("GET", f"/repos/{repo}/git/commits/{base_sha}")
    tree_items: list[dict[str, Any]] = [
        {"path": path, "mode": "100644", "type": "blob", "content": content}
        if content is not None
        else {"path": path, "mode": "100644", "type": "blob", "sha": None}
        for path, content in sorted(patch.patched_files.items())
    ]
    tree = client.request(
        "POST",
        f"/repos/{repo}/git/trees",
        {"base_tree": base_commit["tree"]["sha"], "tree": tree_items},
    )
    commit = client.request(
        "POST",
        f"/repos/{repo}/git/commits",
        {
            "message": message,
            "tree": tree["sha"],
            "parents": [base_sha],
        },
    )
    client.request(
        "POST", f"/repos/{repo}/git/refs", {"ref": f"refs/heads/{branch}", "sha": commit["sha"]}
    )
    pr = client.request(
        "POST",
        f"/repos/{repo}/pulls",
        {
            "title": title,
            "head": branch,
            "base": base_branch,
            "body": body,
        },
    )
    check = client.request(
        "POST",
        f"/repos/{repo}/check-runs",
        {
            "name": CHECK_NAME,
            "head_sha": commit["sha"],
            "status": "completed",
            "conclusion": "success",
            "output": {
                "title": "VERIFIED_FIXED (human approval still required)",
                "summary": f"Patch sha256 {patch.digest()}. Verification passed; see PR body.",
            },
        },
    )
    return PullRequestRecord(
        repo=repo,
        number=int(pr["number"]),
        url=str(pr["html_url"]),
        branch=branch,
        head_sha=str(commit["sha"]),
        patch_sha256=patch.digest(),
        check_run_id=int(check["id"]),
    )


class WebhookOutcome(StrEnum):
    IGNORED = "ignored"
    APPROVAL_RECORDED = "approval_recorded"
    APPROVAL_IGNORED = "approval_ignored"
    COMPLETED = "completed"
    REJECTED = "rejected"
    MERGED_WITHOUT_VALID_APPROVAL = "merged_without_valid_approval"


def handle_event(
    conn: psycopg.Connection,
    tenant_id: uuid.UUID,
    job: Job,
    finding_id: str,
    pr: PullRequestRecord,
    event: str,
    payload: dict[str, Any],
    *,
    bot_login: str,
) -> WebhookOutcome:
    """Apply one VERIFIED webhook (see webhooks.parse_verified) to a job in MERGE_REVIEW."""
    pr_payload = payload.get("pull_request") or {}
    if int(pr_payload.get("number", -1)) != pr.number:
        return WebhookOutcome.IGNORED

    if event == "pull_request_review" and payload.get("action") == "submitted":
        review = payload.get("review") or {}
        user = review.get("user") or {}
        reasons = []
        if str(review.get("state", "")).lower() != "approved":
            return WebhookOutcome.IGNORED
        if user.get("type") == "Bot" or user.get("login") == bot_login:
            reasons.append("approval by a bot account")
        if review.get("commit_id") != pr.head_sha:
            reasons.append("approval is for a different commit than autosp created")
        if reasons:
            append_audit(
                conn,
                tenant_id,
                "merge.approval_ignored",
                {"job_id": job.job_id, "review_id": review.get("id"), "reasons": reasons},
            )
            return WebhookOutcome.APPROVAL_IGNORED
        record_merge_approval(
            conn,
            tenant_id,
            job_id=job.job_id,
            finding_id=finding_id,
            approver=str(user.get("login", "")),
            source=f"github:pull_request_review:{review.get('id')}",
            patch_sha256=pr.patch_sha256,
        )
        return WebhookOutcome.APPROVAL_RECORDED

    if event == "pull_request" and payload.get("action") == "closed":
        if not pr_payload.get("merged"):
            transition_and_persist(conn, tenant_id, job, State.REJECTED)
            finding = load_job_finding(conn, job.job_id, finding_id)
            if finding is not None:  # Task 050: the job's own record stops saying it is ready
                finding.status = FindingStatus.UNRESOLVED
                save_finding(conn, tenant_id, finding)  # the latest event anywhere
                save_job_record(conn, tenant_id, job.job_id, finding)
            return WebhookOutcome.REJECTED
        merged_head = (pr_payload.get("head") or {}).get("sha")
        if merged_head != pr.head_sha:
            append_audit(
                conn,
                tenant_id,
                "merge.head_changed",
                {"job_id": job.job_id, "expected": pr.head_sha, "merged": merged_head},
            )
            return WebhookOutcome.MERGED_WITHOUT_VALID_APPROVAL
        try:
            complete_with_approval(conn, tenant_id, job, pr.patch_sha256)
        except ApprovalError:
            append_audit(conn, tenant_id, "merge.without_approval", {"job_id": job.job_id})
            return WebhookOutcome.MERGED_WITHOUT_VALID_APPROVAL
        return WebhookOutcome.COMPLETED

    return WebhookOutcome.IGNORED
