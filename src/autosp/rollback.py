"""Rollback after merge (Task 045, Phase A4): undo a merged autosp fix through a revert PR.

`python -m autosp rollback --job <id> --reason ...` builds the revert from the trees GitHub
recorded: every file the fix changed (and its regression-test PR, if that was merged) goes back to
its content before the fix, or is deleted if the fix added it. If any of those files changed on the
default branch since, nothing is opened: no half reverts, no three-way merge, a human reverts by
hand. The revert goes on a new `autosp/rollback/...` branch; autosp only ever creates refs, never
updates or force-pushes one, and never merges. Opening the PR changes nothing about the job. Only
when a human merges the revert (exact head autosp created) does the job become ROLLED_BACK and the
finding reopen as `confirmed`, with reason "rolled back". An open regression-test PR is left open,
with a "do not merge" comment. Every outcome is an audit entry. No model is called here.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any

import psycopg

from autosp.db import (
    append_audit,
    group_job_ids,
    load_job,
    load_job_finding,
    save_finding,
    save_job_record,
    save_pull_request,
    tenant_session,
    transition_and_persist,
)
from autosp.github.client import GitHubClient, GitHubError
from autosp.github.pr_flow import BRANCH_PREFIX, PullRequestRecord, group_of_branch
from autosp.models import FindingStatus
from autosp.notify import Event, Notification, dispatch
from autosp.retention import REGRESSION_BRANCH_PREFIX
from autosp.state_machine import HumanApproval, State

ROLLBACK_BRANCH_PREFIX = "autosp/rollback/"
CHECK_NAME = "autosp rollback"
REOPEN_REASON = "rolled back"
SUBMODULE_MODE = "160000"

Tree = dict[str, tuple[str, str]]  # path -> (mode, object sha)


class RollbackRefused(Exception):
    """A precondition failed; nothing was created on GitHub."""


class RollbackOutcome(StrEnum):
    IGNORED = "ignored"
    REVIEW_RECORDED = "rollback_review_recorded"
    MERGED = "rolled_back"
    MERGE_UNVERIFIED = "rollback_merge_unverified"
    ABANDONED = "rollback_abandoned"


@dataclass(frozen=True)
class RollbackResult:
    status: str  # "opened" | "existing" | "refused" | "conflict"
    reason: str
    pr_url: str | None = None
    files: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def is_rollback_branch(branch: str) -> bool:
    return branch.startswith(ROLLBACK_BRANCH_PREFIX)


def rollback_branch(fix_branch: str) -> str:
    """`autosp/fix/{assessment}/{finding}` -> `autosp/rollback/{assessment}/{finding}`."""
    return ROLLBACK_BRANCH_PREFIX + fix_branch.removeprefix(BRANCH_PREFIX)


def plan_revert(
    changes: list[tuple[Tree, Tree]], now: Tree, labels: list[str] | None = None
) -> tuple[list[dict[str, Any]], list[str], dict[str, str]]:
    """(tree items, conflicting paths, what happens to each path) for undoing `changes`.

    `changes` are (before, after) trees of each merged PR, oldest first. A path is restored to its
    state before the first change that touched it, and only if the default branch still holds
    exactly what the last change left there. `labels` name each change in the per-file actions
    (default: the fix, then its regression-test PR)."""
    names = labels or ["the fix", "the regression-test PR"]
    restore: dict[str, tuple[str, str] | None] = {}
    origin: dict[str, str] = {}  # which change first touched the path
    expected: dict[str, tuple[str, str] | None] = {}
    for i, (before, after) in enumerate(changes):
        for path in sorted(set(before) | set(after)):
            if before.get(path) == after.get(path):
                continue
            if path not in restore:
                restore[path] = before.get(path)
                origin[path] = names[i] if i < len(names) else f"change {i + 1}"
            expected[path] = after.get(path)
    conflicts = [p for p in sorted(expected) if now.get(p) != expected[p]]
    items: list[dict[str, Any]] = []
    actions: dict[str, str] = {}
    for path in sorted(restore):
        orig = restore[path]
        if orig == now.get(path):
            continue
        if orig is None:
            items.append({"path": path, "mode": "100644", "type": "blob", "sha": None})
            actions[path] = f"deleted (added by {origin[path]})"
        else:
            kind = "commit" if orig[0] == SUBMODULE_MODE else "blob"
            items.append({"path": path, "mode": orig[0], "type": kind, "sha": orig[1]})
            actions[path] = (
                f"restored to before {origin[path]}"
                if now.get(path)
                else f"re-added (deleted by {origin[path]})"
            )
    return items, conflicts, actions


def flat_tree(client: GitHubClient, repo: str, tree_sha: str) -> Tree:
    data = client.request("GET", f"/repos/{repo}/git/trees/{tree_sha}?recursive=1")
    if data.get("truncated"):
        raise RollbackRefused("repository tree too large to compare safely; revert by hand")
    return {
        str(e["path"]): (str(e["mode"]), str(e["sha"]))
        for e in data.get("tree", [])
        if e.get("type") in ("blob", "commit")
    }


def _commit_tree(client: GitHubClient, repo: str, sha: str) -> tuple[str, list[str]]:
    commit = client.request("GET", f"/repos/{repo}/git/commits/{sha}")
    return str(commit["tree"]["sha"]), [str(p["sha"]) for p in commit.get("parents", [])]


def merged_change(client: GitHubClient, repo: str, pr: dict[str, Any]) -> tuple[Tree, Tree]:
    """(before, after) trees of one merged single-commit autosp PR, from its merge commit."""
    if int(pr.get("commits") or 0) != 1:
        raise RollbackRefused(f"PR #{pr['number']} has {pr.get('commits')} commits, expected 1")
    after_tree, parents = _commit_tree(client, repo, str(pr["merge_commit_sha"]))
    if not parents:
        raise RollbackRefused(f"merge commit of PR #{pr['number']} has no parent")
    before_tree, _ = _commit_tree(client, repo, parents[0])
    return flat_tree(client, repo, before_tree), flat_tree(client, repo, after_tree)


def job_prs(conn: psycopg.Connection, job_id: str) -> list[dict[str, Any]]:
    """The job's PRs; for a group member (Task 046), the group's, recorded under one member."""
    cur = conn.execute(
        "SELECT repo, number, finding_id, url, branch FROM pull_requests WHERE job_id = ANY(%s) "
        "ORDER BY created_at",
        (group_job_ids(conn, job_id),),
    )
    names = [c.name for c in cur.description or []]
    return [dict(zip(names, row, strict=True)) for row in cur.fetchall()]


def fix_repo(dsn: str, tenant_id: uuid.UUID, job_id: str) -> str | None:
    with tenant_session(dsn, tenant_id) as conn:
        fix = [p for p in job_prs(conn, job_id) if p["branch"].startswith(BRANCH_PREFIX)]
    return str(fix[0]["repo"]) if fix else None


def pr_body(
    job_id: str,
    finding_id: str,
    reason: str,
    fix: dict[str, Any],
    retention: dict[str, Any] | None,
    actions: dict[str, str],
    members: int = 1,
) -> str:
    lines = [
        f"## autosp rollback of the verified fix for `{finding_id}`",
        "",
        "**Merging this reintroduces the vulnerability.** The finding then reopens as "
        '`confirmed` with reason "rolled back".',
        "",
        f"- Reason given: {reason}",
        f"- Fix being undone: {fix['html_url']} (merge commit `{fix['merge_commit_sha']}`)",
    ]
    if members > 1:
        lines.append(f"- This fix closed {members} findings as one group; all of them reopen.")
    if retention is not None:
        lines.append(f"- Regression test also removed: {retention['html_url']}")
    lines += ["", "### Files", *(f"- `{p}`: {a}" for p, a in sorted(actions.items()))]
    lines += [
        "",
        "### Limitations",
        "- autosp checked that each file is still exactly what the fix left; nothing else on the "
        "branch is touched.",
        "- This PR must be reviewed and merged by a human. autosp never merges. Closing it "
        "without merging leaves the fix in place.",
        "",
        f"Job `{job_id}`",
    ]
    return "\n".join(lines)


def request_rollback(
    dsn: str, tenant_id: uuid.UUID, client: GitHubClient, job_id: str, reason: str
) -> RollbackResult:
    """Open a revert PR for a merged autosp fix, or say exactly why not. Every outcome audited."""
    base = {"job_id": job_id}
    with tenant_session(dsn, tenant_id) as conn:
        jobs = [load_job(conn, j) for j in group_job_ids(conn, job_id)]
        job = next((j for j in jobs if j is not None and j.job_id == job_id), None)
        member_ids = [j.job_id for j in jobs if j is not None]
        prs = job_prs(conn, job_id)
        append_audit(conn, tenant_id, "rollback.requested", {**base, "reason": reason})

    def refuse(why: str, kind: str = "rollback.refused", **extra: Any) -> RollbackResult:
        with tenant_session(dsn, tenant_id) as conn:
            append_audit(conn, tenant_id, kind, {**base, "reason": why, **extra})
        return RollbackResult("conflict" if kind == "rollback.conflict" else "refused", why,
                              files=list(extra.get("files", [])))  # fmt: skip

    if not reason.strip():
        return refuse("a reason is required")
    if job is None or job.state is not State.COMPLETED:
        state = job.state.value if job else "unknown"
        return refuse(f"job is {state}; only a COMPLETED (merged) fix can be rolled back")
    if any(j is None or j.state is not State.COMPLETED for j in jobs):
        return refuse("not every job in the fix's group is COMPLETED; revert by hand")
    fix_rows = [p for p in prs if p["branch"].startswith(BRANCH_PREFIX)]
    if len(fix_rows) != 1:
        return refuse(f"expected one fix PR for the job, found {len(fix_rows)}")
    fix_row = fix_rows[0]
    repo, finding_id = str(fix_row["repo"]), str(fix_row["finding_id"])
    try:
        for row in (p for p in prs if is_rollback_branch(p["branch"])):
            existing = client.request("GET", f"/repos/{repo}/pulls/{row['number']}")
            if existing.get("state") == "open":
                with tenant_session(dsn, tenant_id) as conn:
                    append_audit(conn, tenant_id, "rollback.duplicate_ignored",
                                 {**base, "pr": row["number"]})  # fmt: skip
                return RollbackResult("existing", "a rollback PR is already open", row["url"])
        fix = client.request("GET", f"/repos/{repo}/pulls/{fix_row['number']}")
        if not fix.get("merged") or not fix.get("merge_commit_sha"):
            return refuse(f"fix PR #{fix_row['number']} is not merged on GitHub")
        merged = [fix]
        open_retention: dict[str, Any] | None = None
        for row in (p for p in prs if p["branch"].startswith(REGRESSION_BRANCH_PREFIX)):
            reg = client.request("GET", f"/repos/{repo}/pulls/{row['number']}")
            if reg.get("merged") and reg.get("merge_commit_sha"):
                merged.append(reg)
            elif reg.get("state") == "open":
                open_retention = reg
        merged.sort(key=lambda p: str(p.get("merged_at") or ""))
        changes = [merged_change(client, repo, p) for p in merged]
        base_branch = str((fix.get("base") or {}).get("ref") or "main")
        head = client.request("GET", f"/repos/{repo}/git/ref/heads/{base_branch}")
        head_sha = str(head["object"]["sha"])
        head_tree, _ = _commit_tree(client, repo, head_sha)
        labels = ["the fix" if p is fix else "the regression-test PR" for p in merged]
        items, conflicts, actions = plan_revert(changes, flat_tree(client, repo, head_tree), labels)
        if conflicts:
            return refuse(
                f"{len(conflicts)} file(s) changed on {base_branch} since the merge; "
                "revert by hand (autosp does not half-revert)",
                "rollback.conflict",
                files=conflicts,
            )
        if not items:
            return refuse(f"{base_branch} already matches the code before the fix")
        branch = rollback_branch(str(fix_row["branch"]))
        try:
            client.request("GET", f"/repos/{repo}/git/ref/heads/{branch}")
            return refuse(f"branch {branch} already exists; delete it after review and retry")
        except GitHubError as exc:
            if exc.status != 404:
                raise
        tree = client.request(
            "POST", f"/repos/{repo}/git/trees", {"base_tree": head_tree, "tree": items}
        )
        digest = hashlib.sha256(
            json.dumps(items, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        commit = client.request(
            "POST",
            f"/repos/{repo}/git/commits",
            {
                "message": f"autosp: roll back fix for {finding_id}\n\n"
                f"Job {job_id}; reverts {fix['html_url']}; revert sha256 {digest}",
                "tree": tree["sha"],
                "parents": [head_sha],
            },
        )
        client.request(  # create only; an existing ref was refused above
            "POST", f"/repos/{repo}/git/refs", {"ref": f"refs/heads/{branch}", "sha": commit["sha"]}
        )
        check = client.request(
            "POST",
            f"/repos/{repo}/check-runs",
            {
                "name": CHECK_NAME,
                "head_sha": commit["sha"],
                "status": "completed",
                "conclusion": "neutral",
                "output": {
                    "title": "Revert of a verified fix: merging reintroduces the vulnerability",
                    "summary": f"Revert sha256 {digest}. See the PR body. Human merge required.",
                },
            },
        )
        retention = next((p for p in merged if p is not fix), None)
        pr = client.request(
            "POST",
            f"/repos/{repo}/pulls",
            {
                "title": f"autosp: roll back fix for {finding_id}",
                "head": branch,
                "base": base_branch,
                "body": pr_body(
                    job_id, finding_id, reason, fix, retention, actions, len(member_ids)
                ),
            },
        )
    except RollbackRefused as exc:
        return refuse(str(exc))
    with tenant_session(dsn, tenant_id) as conn:
        finding = load_job_finding(conn, job_id, finding_id)
        save_pull_request(
            conn,
            tenant_id,
            repo=repo,
            number=int(pr["number"]),
            job_id=job_id,
            finding_id=finding_id,
            url=str(pr["html_url"]),
            branch=branch,
            head_sha=str(commit["sha"]),
            patch_sha256=digest,
            check_run_id=int(check["id"]),
        )
    commented = None
    if open_retention is not None:
        try:
            client.request(
                "POST",
                f"/repos/{repo}/issues/{open_retention['number']}/comments",
                {"body": f"Do not merge: the fix this test covers is being rolled back in "
                         f"{pr['html_url']}."},
            )  # fmt: skip
            commented = True
        except GitHubError:
            commented = False  # recorded below; the revert PR itself is already open
    with tenant_session(dsn, tenant_id) as conn:
        for member in member_ids:  # a group's one patch: every member records the same revert
            append_audit(
                conn,
                tenant_id,
                "rollback.opened",
                {
                    "job_id": member,
                    "pr": int(pr["number"]),
                    "branch": branch,
                    "revert_sha256": digest,
                    "files": actions,
                    "fix_pr": fix["html_url"],
                    "retention_pr_removed": retention["html_url"] if retention else None,
                    "retention_pr_left_open": (
                        open_retention["html_url"] if open_retention else None
                    ),
                    "do_not_merge_comment": commented,
                    "reason": reason,
                },
            )
    dispatch(  # Task 047: after the audit entry, and it can't fail the rollback
        dsn,
        tenant_id,
        Notification(
            Event.REVERT_OPENED,
            str(finding.category) if finding else "",
            len(member_ids),
            group_of_branch(branch) or job_id,
            str(pr["html_url"]),
        ),
    )
    return RollbackResult("opened", "revert PR opened", str(pr["html_url"]), sorted(actions))


def handle_rollback_event(
    conn: psycopg.Connection,
    tenant_id: uuid.UUID,
    pr: PullRequestRecord,
    job_id: str,
    finding_id: str,
    event: str,
    payload: dict[str, Any],
    *,
    bot_login: str,
) -> RollbackOutcome:
    """The human gate on a revert PR. Only a human merge of the exact revert rolls the job back."""
    pr_payload = payload.get("pull_request") or {}
    if int(pr_payload.get("number", -1)) != pr.number:
        return RollbackOutcome.IGNORED
    base = {"job_id": job_id, "pr": pr.number}
    if event == "pull_request_review" and payload.get("action") == "submitted":
        review = payload.get("review") or {}
        append_audit(
            conn,
            tenant_id,
            "rollback.review",
            {
                **base,
                "state": str(review.get("state", "")).lower(),
                "by": str((review.get("user") or {}).get("login", "")),
                "commit_matches": review.get("commit_id") == pr.head_sha,
            },
        )
        return RollbackOutcome.REVIEW_RECORDED
    if not (event == "pull_request" and payload.get("action") == "closed"):
        return RollbackOutcome.IGNORED
    if not pr_payload.get("merged"):
        append_audit(conn, tenant_id, "rollback.abandoned", base)
        return RollbackOutcome.ABANDONED
    user = pr_payload.get("merged_by") or {}
    login = str(user.get("login") or "")
    reasons = []
    if not login or user.get("type") == "Bot" or login == bot_login:
        reasons.append("merge not recorded as made by a human")
    if (pr_payload.get("head") or {}).get("sha") != pr.head_sha:
        reasons.append("merged head differs from the revert autosp created")
    job = load_job(conn, job_id)
    if job is None or job.state is not State.COMPLETED:
        reasons.append(f"job is {job.state.value if job else 'unknown'}, not COMPLETED")
    if reasons or job is None:
        append_audit(conn, tenant_id, "rollback.merge_unverified", {**base, "reasons": reasons})
        return RollbackOutcome.MERGE_UNVERIFIED
    approval = HumanApproval(approver=login, note=f"github:revert-pr:{pr.number}")
    transition_and_persist(conn, tenant_id, job, State.ROLLED_BACK, approval)
    append_audit(
        conn,
        tenant_id,
        "rollback.merged",
        {**base, "by": login, "merge_commit": pr_payload.get("merge_commit_sha")},
    )
    finding = load_job_finding(conn, job_id, finding_id)
    if finding is not None:
        finding.status = FindingStatus.CONFIRMED
        save_finding(conn, tenant_id, finding)  # the latest event anywhere
        save_job_record(conn, tenant_id, job_id, finding)
    append_audit(
        conn,
        tenant_id,
        "finding.reopened",
        {"finding_id": finding_id, "job_id": job_id, "reason": REOPEN_REASON,
         "revert_pr": pr.url, "by": login, "status": FindingStatus.CONFIRMED.value},
    )  # fmt: skip
    return RollbackOutcome.MERGED
