"""Retention loop (Task 032, D-043): offer RED's verified reproduction test back as a lasting
regression test.

After a human merges an autosp fix (job COMPLETED), and only if the tenant's policy is
`follow_up_pr`:
  1. RED's test is loaded by its stored content hash (a mismatch means no PR);
  2. it is re-run in the sandbox on the *merged* tree (GitHub's merge commit), and must pass there;
  3. a second, small PR from `autosp/regression-test/{assessment}/{finding}` adds only that test
     (plus `__init__.py`), with a check run and the same human merge gate. autosp never merges.
Every outcome, including every reason for not opening a PR, is an audit entry. The job stays
COMPLETED: retention is a follow-up, never a condition for the fix. No model is called here.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import tarfile
import uuid
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import asdict, dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

import psycopg

from autosp.db import append_audit
from autosp.deps import prepared
from autosp.github.client import GitHubClient
from autosp.github.pr_flow import BRANCH_PREFIX, PullRequestRecord
from autosp.node import retain, runners
from autosp.node.page import is_page_source
from autosp.php import retain as php_retain
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace
from autosp.sandbox import run as sandbox_run
from autosp.testplan import TestPlan, TestSetupError, plan_for, require_image
from autosp.unittest_output import UnitTestRun
from autosp.usage import SandboxUsage, UsageLog

STAGE = "retention"
REGRESSION_BRANCH_PREFIX = "autosp/regression-test/"
TEST_DIR = "tests/autosp"
CHECK_NAME = "autosp regression test"
MAX_TARBALL_BYTES = 200 * 1024 * 1024
MAX_TAR_MEMBERS = 50_000

Runner = Callable[[SandboxSpec], SandboxResult]


class RetentionOutcome(StrEnum):
    IGNORED = "ignored"
    APPROVAL_RECORDED = "regression_test_approval_recorded"
    APPROVAL_IGNORED = "regression_test_approval_ignored"
    MERGED = "regression_test_merged"
    CLOSED = "regression_test_closed"


@dataclass(frozen=True)
class RetentionRequest:
    job_id: str
    finding_id: str
    repo: str
    base_branch: str
    merge_commit_sha: str
    fix_pr_url: str
    red_test_sha256: str
    patch_sha256: str
    artifact_dir: Path | None = None  # where this job's run kept RED's test, if recorded


@dataclass(frozen=True)
class RetentionResult:
    status: str  # "opened" | "skipped" | "off"
    reason: str
    pr_url: str | None = None
    test_path: str | None = None
    test_sha256: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def is_regression_branch(branch: str) -> bool:
    return branch.startswith(REGRESSION_BRANCH_PREFIX)


def regression_branch(fix_branch: str) -> str:
    """`autosp/fix/{assessment}/{finding}` -> `autosp/regression-test/{assessment}/{finding}`."""
    return REGRESSION_BRANCH_PREFIX + fix_branch.removeprefix(BRANCH_PREFIX)


def regression_test_path(finding_id: str) -> str:
    return f"{TEST_DIR}/test_{re.sub(r'[^a-z0-9_]', '_', finding_id.lower())}.py"


def payload_of(red_src: str) -> str | None:
    match = re.search(r"^PAYLOAD\s*=\s*(.+)$", red_src, re.M)
    return match.group(1).strip()[:120] if match else None


def build_test_file(red_src: str, req: RetentionRequest) -> str:
    payload = payload_of(red_src)
    header = [
        f"# Regression test for autosp finding {req.finding_id} (job {req.job_id}).",
        "# Written by autosp's reproduction agent (RED) and verified by autosp's independent",
        "# verifier: it failed on the vulnerable code and passed on the fix",
        f"# (patch sha256 {req.patch_sha256}; fix PR {req.fix_pr_url}).",
        "# It checks RED's original payload only"
        + (f" (PAYLOAD = {payload})." if payload else ".")
        + " The verifier's payload",
        "# variants (Gate 2) are not part of this test. Report: artifacts/reports/"
        + f"{req.job_id}.md",
        "",
    ]
    return "\n".join(header) + red_src


def files_digest(files: dict[str, str]) -> str:
    canonical = json.dumps(files, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def load_red_test(artifact_dir: Path, sha256: str) -> str | None:
    """RED's stored test, only if its content still matches the recorded hash."""
    if not re.fullmatch(r"[0-9a-f]{64}", sha256 or ""):
        return None
    path = artifact_dir / sha256
    if not path.is_file():
        return None
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != sha256:
        return None
    return data.decode("utf-8")


def extract_tarball(data: bytes, dest: Path) -> None:
    """Unpack GitHub's repo tarball (one top-level directory) into `dest`, refusing anything that
    could escape it: absolute paths, '..', links and special files are rejected, not skipped."""
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        members = tar.getmembers()
        if len(members) > MAX_TAR_MEMBERS:
            raise ValueError("tarball has too many entries")
        root = dest.resolve()
        for m in members:
            if m.type == tarfile.XGLTYPE or m.type == tarfile.XHDTYPE:
                continue  # pax headers (GitHub adds a global one with the commit id)
            parts = Path(m.name).parts[1:]  # drop GitHub's "<owner>-<repo>-<sha>/" prefix
            if not parts:
                continue
            if m.name.startswith(("/", "\\")) or ".." in parts:
                raise ValueError(f"unsafe path in tarball: {m.name!r}")
            target = (root / Path(*parts)).resolve()
            if root not in target.parents:
                raise ValueError(f"unsafe path in tarball: {m.name!r}")
            if m.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif m.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tar.extractfile(m)
                target.write_bytes(src.read() if src else b"")
            else:
                raise ValueError(f"links and special files are not accepted: {m.name!r}")


def rerun_on_tree(
    tree: Path,
    files: dict[str, str],
    runner: Runner,
    usage: UsageLog,
    req: RetentionRequest,
    plan: TestPlan | None = None,
    command: tuple[str, ...] | None = None,
) -> UnitTestRun:
    plan = plan or TestPlan()
    for rel, content in files.items():
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        (tree / rel).write_text(content, "utf-8")
    spec = plan.sandbox_spec(tree, command or plan.command(TEST_DIR), 120.0)
    result = runner(spec)
    usage.record(
        SandboxUsage(req.job_id, req.finding_id, STAGE, result.wall_seconds, float(spec.cpus))
    )
    return plan.parse(result)


def pr_body(
    req: RetentionRequest,
    paths: list[str],
    test_sha: str,
    run: UnitTestRun,
    left_out: tuple[str, ...] = (),
    how: list[str] | None = None,  # Task 120: how to run a PHP repo's
) -> str:
    named = ", ".join(f"`{p}`" for p in paths)
    gap = ", ".join(f"`{f}`" for f in left_out if ": " not in f)  # Task 049: no RED test
    why = [f.split(": ", 1) for f in left_out if ": " in f]  # Task 103: "finding: reason"
    node = all(p.startswith(f"{retain.TEST_DIR}/") for p in paths)
    return "\n".join(
        [
            f"## autosp regression test for `{req.finding_id}`",
            "",
            f"Follow-up to the merged fix {req.fix_pr_url}. This PR adds only {named}.",
            "",
            "### What this test proves",
            "- It is the reproduction test autosp's RED agent wrote for this finding. autosp's "
            "independent verifier confirmed it **failed on the vulnerable code and passed on the "
            "fix** (patch sha256 `" + req.patch_sha256 + "`).",
            f"- Before opening this PR, autosp re-ran it on the merged code "
            f"(`{req.merge_commit_sha}`) in its sandbox: ran={run.ran}, failures={run.failures}, "
            f"errors={run.errors}.",
            "- Keeping it in your suite means a change that reintroduces this vulnerability "
            "fails your CI.",
            "",
            *(_node_lines() if node else how or []),
            "### Limitations",
            *([f"- **No test here for {gap}:** its RED test was not available."] if gap else []),
            *(f"- **No test here for `{f}`:** {reason}." for f, reason in why),
            "- **This test checks RED's original payload only.** The verifier also checked a "
            "corpus of payload variants (Gate 2) before the fix was offered; those variants are "
            "not part of this test.",
            "- It was written by an AI agent and verified by autosp's code-owned checks; review "
            "it like any other contributed test.",
            "- This PR must be reviewed and merged by a human. autosp never merges.",
            "",
            f"Test file sha256: `{test_sha}`",
        ]
    )


def _node_lines() -> list[str]:
    return [
        "### How to run it",
        f"- From the repo root, with Node 22 or later: `{retain.RUN_COMMAND}`. autosp ran this "
        "command on the merged code, with the merged lock's packages and no network.",
        "- **Your usual test command won't run it.** It is a Node `node:test` file, named so "
        "that no runner's default pattern picks it up (jest, vitest and mocha would fail on a "
        "file that isn't theirs; a bare `node --test` skips it too). Add the command above to "
        "your CI to keep it running; autosp changes neither package.json nor your CI config.",
        "",
    ]


def open_regression_pr(
    client: GitHubClient,
    req: RetentionRequest,
    branch: str,
    files: dict[str, str],
    run: UnitTestRun,
    left_out: tuple[str, ...] = (),
) -> PullRequestRecord:
    """Branch from the merge commit autosp tested, add only the test files, open the PR."""
    base_commit = client.request("GET", f"/repos/{req.repo}/git/commits/{req.merge_commit_sha}")
    tree = client.request(
        "POST",
        f"/repos/{req.repo}/git/trees",
        {
            "base_tree": base_commit["tree"]["sha"],
            "tree": [
                {"path": p, "mode": "100644", "type": "blob", "content": c}
                for p, c in sorted(files.items())
            ],
        },
    )
    digest = files_digest(files)
    paths = sorted(p for p in files if not p.endswith("__init__.py"))
    test_sha = hashlib.sha256(files[paths[0]].encode()).hexdigest() if len(paths) == 1 else digest
    commit = client.request(
        "POST",
        f"/repos/{req.repo}/git/commits",
        {
            "message": f"autosp: regression test for {req.finding_id}\n\n"
            f"Job {req.job_id}; fix patch sha256 {req.patch_sha256}; test files sha256 {digest}",
            "tree": tree["sha"],
            "parents": [req.merge_commit_sha],
        },
    )
    client.request(
        "POST", f"/repos/{req.repo}/git/refs", {"ref": f"refs/heads/{branch}", "sha": commit["sha"]}
    )
    pr = client.request(
        "POST",
        f"/repos/{req.repo}/pulls",
        {
            "title": f"autosp: regression test for {req.finding_id}",
            "head": branch,
            "base": req.base_branch,
            "body": pr_body(req, paths, test_sha, run, left_out, php_retain.how(files)),
        },
    )
    check = client.request(
        "POST",
        f"/repos/{req.repo}/check-runs",
        {
            "name": CHECK_NAME,
            "head_sha": commit["sha"],
            "status": "completed",
            "conclusion": "success",
            "output": {
                "title": "Regression test passes on the merged code (human approval required)",
                "summary": f"Test files sha256 {digest}. See the PR body.",
            },
        },
    )
    return PullRequestRecord(
        repo=req.repo,
        number=int(pr["number"]),
        url=str(pr["html_url"]),
        branch=branch,
        head_sha=str(commit["sha"]),
        patch_sha256=digest,
        check_run_id=int(check["id"]),
    )


def prepare(
    req: RetentionRequest,
    client: GitHubClient,
    artifact_dir: Path,
    runner: Runner,
    usage: UsageLog,
) -> tuple[dict[str, str] | None, UnitTestRun | None, str]:
    """(files to add, re-run result, reason). Files are None when no PR may be opened."""
    return prepare_group([req], client, artifact_dir, runner, usage)[:3]


def prepare_group(
    reqs: list[RetentionRequest],
    client: GitHubClient,
    artifact_dir: Path,
    runner: Runner,
    usage: UsageLog,
    tenant_id: uuid.UUID | None = None,  # Task 053: the tenant's test settings for this repo
) -> tuple[dict[str, str] | None, UnitTestRun | None, str, list[str]]:
    """Task 046: one test file per member, all re-run together on the one merged tree. Task 049: a
    member with no usable RED test is left out and named; the others still get their tests."""
    first = reqs[0]
    sources: list[tuple[str, RetentionRequest]] = []
    left_out: list[str] = []
    for req in reqs:
        red_src = load_red_test(artifact_dir, req.red_test_sha256)
        if red_src is None and req.artifact_dir is not None:  # `run --artifacts <other dir>`
            red_src = load_red_test(req.artifact_dir, req.red_test_sha256)
        if red_src is None:
            left_out.append(req.finding_id)
        else:
            sources.append((red_src, req))
    if not sources:
        reason = "RED test artifact missing or its content no longer matches its hash"
        return None, None, reason if len(reqs) == 1 else f"every member: {reason}", left_out
    if not re.fullmatch(r"[0-9a-f]{40}", first.merge_commit_sha or ""):
        return None, None, "GitHub did not report a merge commit for the fix PR", left_out
    tarball = client.download(
        f"/repos/{first.repo}/tarball/{first.merge_commit_sha}", MAX_TARBALL_BYTES
    )
    with ExitStack() as stack:
        ws = stack.enter_context(job_workspace(prefix="autosp-retain-"))
        extract_tarball(tarball, ws)
        try:
            plan = plan_for(ws, tenant_id, first.repo) if tenant_id else TestPlan()
        except TestSetupError as exc:
            return None, None, f"test setup refused: {exc}", left_out
        if plan.language == "javascript":  # Task 103 (D-109)
            if plan.build is not None:  # Task 116 (D-124): the repo's own CI would run it unbuilt
                return None, None, "no test to offer: it needs the repo's build first", left_out
            files = _javascript_files(ws, sources, plan, left_out)
            command: tuple[str, ...] | None = runners.command("node", (retain.GLOB,))
            if not files:
                return None, None, "no test to offer: " + "; ".join(left_out), left_out
        elif plan.language == "php":  # Task 120 (D-137)
            return _php_files(ws, sources, client, runner, usage, first, plan, left_out)
        elif plan.language == "python":
            files = {regression_test_path(req.finding_id): build_test_file(src, req)
                     for src, req in sources}  # fmt: skip
            command = None
        else:
            return None, None, f"not offered for {plan.language} yet", left_out
        for path in files:
            if (ws / path).exists():
                return None, None, f"{path} already exists in the merged tree", left_out
        if plan.language == "python" and not (ws / TEST_DIR / "__init__.py").exists():
            files[f"{TEST_DIR}/__init__.py"] = ""
        try:
            if runner is sandbox_run:
                require_image(plan)
            plan, _ = stack.enter_context(prepared(ws, plan, runner=runner))  # Task 054
        except TestSetupError as exc:
            return None, None, f"test setup refused: {exc}", left_out
        run = rerun_on_tree(ws, files, runner, usage, first, plan, command)
    if not run.all_passed:
        return (
            None,
            run,
            f"test did not pass on the merged tree (ran={run.ran} failures={run.failures} "
            f"errors={run.errors})",
            left_out,
        )
    return files, run, "passes on the merged tree", left_out


def _php_files(
    ws: Path,
    sources: list[tuple[str, RetentionRequest]],
    client: GitHubClient,
    runner: Runner,
    usage: UsageLog,
    first: RetentionRequest,
    plan: TestPlan,
    left_out: list[str],
) -> tuple[dict[str, str] | None, UnitTestRun | None, str, list[str]]:
    """Task 120 (D-137): files of the repo's own suite, run by the repo's own test command."""

    def code_before(dest: Path) -> None:
        commit = client.request("GET", f"/repos/{first.repo}/git/commits/{first.merge_commit_sha}")
        parent = str(commit["parents"][0]["sha"])
        if not re.fullmatch(r"[0-9a-f]{40}", parent):
            raise ValueError("no usable parent commit")
        extract_tarball(
            client.download(f"/repos/{first.repo}/tarball/{parent}", MAX_TARBALL_BYTES), dest
        )

    tests = [
        php_retain.Source(r.finding_id, src, php_retain.header(r.finding_id, r.job_id,
                                                                r.patch_sha256, r.fix_pr_url))
        for src, r in sources
    ]  # fmt: skip

    def run_on(tree: Path, files: dict[str, str], p: TestPlan, command: Any) -> UnitTestRun:
        return rerun_on_tree(tree, files, runner, usage, first, p, command)

    try:
        if runner is sandbox_run:
            require_image(plan)
        with prepared(ws, plan, runner=runner) as (ready, _):
            files, run, why = php_retain.offer(ws, tests, ready, plan, run_on, runner, code_before)
    except TestSetupError as exc:
        return None, None, f"test setup refused: {exc}", left_out
    left_out += why
    if files is None:
        return None, run, "no test to offer: " + "; ".join(why), left_out
    return files, run, "passes on the merged tree", left_out


def _javascript_files(
    ws: Path, sources: list[tuple[str, RetentionRequest]], plan: TestPlan, left_out: list[str]
) -> dict[str, str]:
    """One `.cjs` per member. A test that needs a database service the repo's settings don't
    set is left out and named ("finding: reason"), not run without it."""
    files = {}
    for src, req in sources:
        if is_page_source(src):  # Task 116 (D-127)
            left_out.append(f"{req.finding_id}: its proof is a browser page, not a node:test file")
            continue
        path = retain.regression_path(req.finding_id)
        missing = sorted(retain.services_needed(ws, path, src) - set(plan.services))
        if missing:
            left_out.append(
                f"{req.finding_id}: its test needs a {' and a '.join(missing)} database, which "
                "this repo's test settings don't start (services in tenant_policies.toml)"
            )
            continue
        files[path] = retain.build_test_file(
            src, req.finding_id, req.job_id, req.patch_sha256, req.fix_pr_url
        )
    return files


def existing_regression_pr(conn: psycopg.Connection, job_id: str) -> str | None:
    row = conn.execute(
        "SELECT url FROM pull_requests WHERE job_id = %s AND branch LIKE %s LIMIT 1",
        (job_id, REGRESSION_BRANCH_PREFIX + "%"),
    ).fetchone()
    return str(row[0]) if row else None


def handle_regression_event(
    conn: psycopg.Connection,
    tenant_id: uuid.UUID,
    pr: PullRequestRecord,
    job_id: str,
    event: str,
    payload: dict[str, Any],
    *,
    bot_login: str,
) -> RetentionOutcome:
    """Audit the human gate on a regression-test PR. The fix job is never touched."""
    pr_payload = payload.get("pull_request") or {}
    if int(pr_payload.get("number", -1)) != pr.number:
        return RetentionOutcome.IGNORED
    base = {"job_id": job_id, "pr": pr.number, "test_sha256": pr.patch_sha256}
    if event == "pull_request_review" and payload.get("action") == "submitted":
        review = payload.get("review") or {}
        user = review.get("user") or {}
        if str(review.get("state", "")).lower() != "approved":
            return RetentionOutcome.IGNORED
        reasons = []
        if user.get("type") == "Bot" or user.get("login") == bot_login:
            reasons.append("approval by a bot account")
        if review.get("commit_id") != pr.head_sha:
            reasons.append("approval is for a different commit than autosp created")
        if reasons:
            append_audit(
                conn, tenant_id, "retention.approval_ignored", {**base, "reasons": reasons}
            )
            return RetentionOutcome.APPROVAL_IGNORED
        append_audit(
            conn,
            tenant_id,
            "retention.approval_recorded",
            {**base, "approver": str(user.get("login", "")), "review_id": review.get("id")},
        )
        return RetentionOutcome.APPROVAL_RECORDED
    if event == "pull_request" and payload.get("action") == "closed":
        if not pr_payload.get("merged"):
            append_audit(conn, tenant_id, "retention.closed_unmerged", base)
            return RetentionOutcome.CLOSED
        merged_head = (pr_payload.get("head") or {}).get("sha")
        append_audit(
            conn,
            tenant_id,
            "retention.merged",
            {**base, "head_matches": merged_head == pr.head_sha, "merged_head": merged_head},
        )
        return RetentionOutcome.MERGED
    return RetentionOutcome.IGNORED
