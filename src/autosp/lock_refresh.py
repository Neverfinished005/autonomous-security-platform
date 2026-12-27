"""Lock-refresh pull requests (Task 107, D-113): offer a customer their own lock with old hashes
upgraded, so autosp can install from it.

Started only by an operator (`python -m autosp refresh-lock ... --open-pr`), with a recorded
authorization. One commit on a new `autosp/lock-refresh/...` branch, from the exact commit that was
read, changing only the lock file; a human reviews and merges it, autosp never does. It is tied to
no finding and no job and claims no fix, so its check run and text never say VERIFIED_FIXED. Every
outcome is an audit entry. No model is called here.
"""

from __future__ import annotations

import hashlib
import subprocess
import uuid
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

import psycopg

from autosp.db import append_audit, tenant_session
from autosp.github.client import GitHubClient
from autosp.node.refresh import Refresh

BRANCH_PREFIX = "autosp/lock-refresh/"
CHECK_NAME = "autosp lock refresh"
MAX_LISTED = 300  # GitHub refuses a PR body over 65536 characters


class LockRefreshRefused(Exception):
    """A precondition failed; nothing was created on GitHub."""


class LockRefreshOutcome(StrEnum):
    IGNORED = "ignored"
    MERGED = "lock_refresh_merged"
    CLOSED = "lock_refresh_closed"


@dataclass(frozen=True)
class LockRefreshResult:
    status: str  # "opened" | "existing"
    pr_url: str


def branch_name(r: Refresh) -> str:
    return f"{BRANCH_PREFIX}{r.new_sha256[:12]}"


def _git(repo: Path, *args: str) -> str | None:
    try:
        out = subprocess.run(
            ["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=30, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return out.stdout.strip() if out.returncode == 0 else None


def committed_head(repo: Path, r: Refresh) -> str:
    """The checkout's commit, only if the lock that was read is byte for byte the one committed
    there (a checkout can convert line endings, and the pull request would then rewrite them)."""
    head = _git(repo, "rev-parse", "HEAD")
    if not head or _git(repo, "rev-parse", "--show-prefix") != "":
        raise LockRefreshRefused(f"{repo} is not the root of a git checkout")
    blob = hashlib.sha1(b"blob %d\0" % len(r.old) + r.old, usedforsecurity=False).hexdigest()
    listed = (_git(repo, "ls-tree", "HEAD", "--", r.lock) or "").split()
    if listed[:1] not in ([], ["100644"]):
        raise LockRefreshRefused(f"{r.lock} is not a plain file in git (mode {listed[0]})")
    if listed[2:3] != [blob]:
        raise LockRefreshRefused(
            f"{r.lock} in the checkout is not byte for byte the committed one (uncommitted, or its "
            "line endings were converted); clone again with `git -c core.autocrlf=false clone`"
        )
    return head


def pr_body(r: Refresh, head: str) -> str:
    matched = [p for p in r.packages if p.matched]
    listed = r.packages[:MAX_LISTED]
    more = len(r.packages) - len(listed)
    rows = [
        f"| `{p.spec}` | {'matches ' + ', '.join(p.matched) if p.matched else '**none**'} |"
        for p in listed
    ]
    unmatched = ", ".join(f"`{p.spec}`" for p in r.unmatched[:MAX_LISTED])
    return "\n".join(
        [
            f"## autosp: refresh old hashes in `{r.lock}`",
            "",
            f"{r.entries} entries in this lock file have no sha512 hash (only an older sha1, or no "
            "hash). autosp installs only packages it can check with a sha512, so it can't run this "
            "repo's tests until they are refreshed. A plain reinstall keeps such entries as they "
            "are.",
            "",
            "### What changes",
            f"- Only `{r.lock}`, and only the hash (and a missing download URL) of those entries.",
            "- **No package version changes.** Nothing is added or removed.",
            "",
            "### How it was checked",
            "- autosp downloaded each package's file from registry.npmjs.org and computed the new "
            "sha512 from it. It equals the one the registry publishes.",
            f"- For {len(matched)} of {len(r.packages)} packages, that file also matches the hash "
            "this lock already had, so it is the same file you locked before.",
            *(
                [
                    f"- **Look at these {len(r.unmatched)}:** the lock had no hash for them, so "
                    "there was nothing to compare with. Their new hash is what the registry "
                    f"publishes today: {unmatched}. Check that you do use the public npm "
                    "package, not a private one of the same name."
                ]
                if r.unmatched
                else []
            ),
            "",
            "### Limitations",
            "- This is not a security fix, and autosp has not verified a vulnerability here.",
            "- autosp did not run this repo's tests; your CI on this pull request does.",
            "- Merging it removes this one obstacle. autosp may still need something else before "
            "it can run your tests.",
            "- This PR must be reviewed and merged by a human. autosp never merges.",
            "",
            "<details><summary>Packages, and the old hash each file was checked against</summary>",
            "",
            "| Package | Old hash |",
            "|---|---|",
            *rows,
            *([f"| and {more} more | see the diff |"] if more else []),
            "",
            "</details>",
            "",
            f"Read at commit `{head}`. {r.lock} sha256: `{r.old_sha256}` before, "
            f"`{r.new_sha256}` after.",
        ]
    )


def opened(conn: psycopg.Connection, repo: str, new_sha256: str) -> str | None:
    """The pull request that already offered this exact lock to this repo, if any."""
    row = conn.execute(
        "SELECT entry->>'pr_url' FROM audit_log WHERE kind = 'lock_refresh.opened' "
        "AND entry->>'repo' = %s AND entry->>'new_sha256' = %s ORDER BY seq DESC LIMIT 1",
        (repo, new_sha256),
    ).fetchone()
    return str(row[0]) if row else None


def audit_refused(dsn: str, tenant: uuid.UUID, repo: str, authorization: str, reason: str) -> None:
    entry = {"repo": repo, "authorization": authorization, "reason": reason[:2000]}
    with tenant_session(dsn, tenant) as conn:
        append_audit(conn, tenant, "lock_refresh.refused", entry)


def offer(
    dsn: str,
    tenant: uuid.UUID,
    client: GitHubClient,
    repo: str,
    base_branch: str,
    r: Refresh,
    head: str,
    authorization: str,
) -> LockRefreshResult:
    """Open the pull request from `head`, the commit the lock was read at; once per new lock."""
    if not authorization.strip():
        raise LockRefreshRefused("no authorization basis given")
    with tenant_session(dsn, tenant) as conn:
        if existing := opened(conn, repo, r.new_sha256):
            return LockRefreshResult("existing", existing)
    base = client.request("GET", f"/repos/{repo}/git/commits/{head}")
    tree = client.request(
        "POST",
        f"/repos/{repo}/git/trees",
        {
            "base_tree": base["tree"]["sha"],
            "tree": [
                {"path": r.lock, "mode": "100644", "type": "blob", "content": r.new.decode("utf-8")}
            ],
        },
    )
    title = f"autosp: refresh {r.entries} old hashes in {r.lock} (no version changes)"
    commit = client.request(
        "POST",
        f"/repos/{repo}/git/commits",
        {
            "message": f"{title}\n\n{r.lock} sha256 {r.new_sha256}",
            "tree": tree["sha"],
            "parents": [head],
        },
    )
    branch = branch_name(r)
    client.request(
        "POST", f"/repos/{repo}/git/refs", {"ref": f"refs/heads/{branch}", "sha": commit["sha"]}
    )
    pr = client.request(
        "POST",
        f"/repos/{repo}/pulls",
        {"title": title, "head": branch, "base": base_branch, "body": pr_body(r, head)},
    )
    entry = {
        "repo": repo,
        "number": int(pr["number"]),
        "pr_url": str(pr["html_url"]),
        "branch": branch,
        "base_commit": head,
        "head_sha": str(commit["sha"]),
        "authorization": authorization,
        "lock": r.lock,
        "old_sha256": r.old_sha256,
        "new_sha256": r.new_sha256,
        "packages": [{"package": p.spec, "matched": list(p.matched)} for p in r.packages],
    }
    with tenant_session(dsn, tenant) as conn:  # before the check run: the PR exists already
        append_audit(conn, tenant, "lock_refresh.opened", entry)
    client.request(
        "POST",
        f"/repos/{repo}/check-runs",
        {
            "name": CHECK_NAME,
            "head_sha": commit["sha"],
            "status": "completed",
            "conclusion": "success",
            "output": {
                "title": "Hashes checked, no version changed (human approval required)",
                "summary": f"{r.lock} sha256 {r.new_sha256}. Tests were not run. See the PR body.",
            },
        },
    )
    return LockRefreshResult("opened", str(pr["html_url"]))


def handle_event(
    conn: psycopg.Connection,
    tenant: uuid.UUID,
    repo: str,
    number: int,
    event: str,
    payload: dict[str, Any],
) -> LockRefreshOutcome | None:
    """Audit what a human did with a lock-refresh PR; None when the PR isn't one. No job or finding
    is ever touched."""
    row = conn.execute(
        "SELECT entry FROM audit_log WHERE kind = 'lock_refresh.opened' "
        "AND entry->>'repo' = %s AND entry->>'number' = %s ORDER BY seq DESC LIMIT 1",
        (repo, str(number)),
    ).fetchone()
    if row is None:
        return None
    if event != "pull_request" or payload.get("action") != "closed":
        return LockRefreshOutcome.IGNORED
    pr = payload.get("pull_request") or {}
    base = {"repo": repo, "number": number, "new_sha256": row[0]["new_sha256"]}
    if not pr.get("merged"):
        append_audit(conn, tenant, "lock_refresh.closed_unmerged", base)
        return LockRefreshOutcome.CLOSED
    merged_head = (pr.get("head") or {}).get("sha")
    entry = {
        **base,
        "merged_by": str((pr.get("merged_by") or {}).get("login", "")),
        "head_matches": merged_head == row[0]["head_sha"],
        "merged_head": merged_head,
    }
    append_audit(conn, tenant, "lock_refresh.merged", entry)
    return LockRefreshOutcome.MERGED
