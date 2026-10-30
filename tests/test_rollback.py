"""Task 045 (Phase A4): rollback after merge, through a revert PR under the human gate."""

import dataclasses
import uuid
from pathlib import Path
from typing import Any, cast

import psycopg
import pytest

from autosp import compliance, evidence_pack, speed
from autosp.cost_report import OUTCOME_BY_STATE
from autosp.db import (
    create_tenant,
    link_findings,
    load_finding,
    save_finding,
    save_job,
    save_pull_request,
    tenant_session,
    verify_chain,
)
from autosp.github.client import GitHubClient, GitHubError
from autosp.github.service import ServiceConfig, WebhookService
from autosp.models import FindingStatus, VerificationOutcome
from autosp.rollback import ROLLBACK_BRANCH_PREFIX, plan_revert, request_rollback, rollback_branch
from autosp.state_machine import Job, State
from tests.test_github_service import PRICES, SECRET, deliver
from tests.test_red import sqli_finding

REPO = "acme/shop"
T0 = {"app/db.py": ("100644", "vuln0"), "app/x.py": ("100644", "x0")}  # before the fix
T1 = {**T0, "app/db.py": ("100644", "fixed1")}  # fix PR #5 merged
TEST = "tests/autosp/test_f.py"
T2 = {**T1, TEST: ("100644", "test1"), "tests/autosp/__init__.py": ("100644", "init")}  # PR #6


# ---------- pure: the revert plan ----------


def test_plan_restores_modified_and_deletes_added_files() -> None:
    items, conflicts, actions = plan_revert([(T0, T1), (T1, T2)], T2)
    assert conflicts == []
    assert {i["path"]: i["sha"] for i in items} == {
        "app/db.py": "vuln0",
        TEST: None,
        "tests/autosp/__init__.py": None,
    }
    assert actions["app/db.py"] == "restored to before the fix"
    assert actions[TEST] == "deleted (added by the regression-test PR)"  # PR #6, not the fix


def test_plan_leaves_unrelated_later_changes_alone() -> None:
    now = {**T2, "app/other.py": ("100644", "new")}
    items, conflicts, _ = plan_revert([(T0, T1), (T1, T2)], now)
    assert conflicts == [] and "app/other.py" not in {i["path"] for i in items}


def test_plan_conflict_when_a_fixed_file_changed_since() -> None:
    now = {**T2, "app/db.py": ("100644", "edited-later")}
    _, conflicts, _ = plan_revert([(T0, T1), (T1, T2)], now)
    assert conflicts == ["app/db.py"]


def test_plan_re_adds_a_file_the_fix_deleted() -> None:
    after = {"app/x.py": ("100644", "x0")}
    items, _, actions = plan_revert([(T0, after)], after)
    assert items == [{"path": "app/db.py", "mode": "100644", "type": "blob", "sha": "vuln0"}]
    assert actions["app/db.py"] == "re-added (deleted by the fix)"


def test_branch_name() -> None:
    assert rollback_branch("autosp/fix/a1/f-1") == "autosp/rollback/a1/f-1"


# ---------- a fake GitHub repository, in process ----------


class FakeRepo:
    """Answers only the reads and creates autosp's rollback needs; anything else is a 404."""

    def __init__(self, head_tree: dict[str, tuple[str, str]] = T2, retention: str = "merged"):
        self.trees = {"t0": T0, "t1": T1, "t2": T2, "thead": head_tree}
        self.commits = {
            "b0": ("t0", []),
            "m1": ("t1", ["b0"]),
            "m2": ("t2", ["m1"]),
            "head": ("thead", ["m2"]),
        }
        self.prs: dict[int, dict[str, Any]] = {
            5: {
                "number": 5,
                "state": "closed",
                "merged": True,
                "merge_commit_sha": "m1",
                "merged_at": "2026-10-30T04:38:34Z",
                "commits": 1,
                "base": {"ref": "main"},
                "html_url": f"https://github.test/{REPO}/pull/5",
            },
            6: {
                "number": 6,
                "state": "open",
                "merged": False,
                "merge_commit_sha": None,
                "commits": 1,
                "html_url": f"https://github.test/{REPO}/pull/6",
            }
            if retention == "open"
            else {
                "number": 6,
                "state": "closed",
                "merged": True,
                "merge_commit_sha": "m2",
                "merged_at": "2026-10-30T04:42:03Z",
                "commits": 1,
                "html_url": f"https://github.test/{REPO}/pull/6",
            },
        }
        self.refs = {"main": "head"}
        self.requests: list[tuple[str, str, Any]] = []

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        self.requests.append((method, path, body))
        rest = path.removeprefix(f"/repos/{REPO}")
        if method == "GET" and rest.startswith("/pulls/"):
            return self.prs[int(rest.rsplit("/", 1)[-1])]
        if method == "GET" and rest.startswith("/git/commits/"):
            tree, parents = self.commits[rest.rsplit("/", 1)[-1]]
            return {"tree": {"sha": tree}, "parents": [{"sha": p} for p in parents]}
        if method == "GET" and rest.startswith("/git/trees/"):
            files = self.trees[rest.removeprefix("/git/trees/").split("?")[0]]
            entries = [
                {"path": p, "mode": m, "type": "blob", "sha": s} for p, (m, s) in files.items()
            ]
            return {"tree": entries, "truncated": False}
        if method == "GET" and rest.startswith("/git/ref/heads/"):
            name = rest.removeprefix("/git/ref/heads/")
            if name in self.refs:
                return {"object": {"sha": self.refs[name]}}
        if method == "POST" and rest == "/git/trees":
            return {"sha": "revtree"}
        if method == "POST" and rest == "/git/commits":
            return {"sha": "revcommit"}
        if method == "POST" and rest == "/git/refs":
            self.refs[str(cast(dict[str, Any], body)["ref"]).removeprefix("refs/heads/")] = "x"
            return {}
        if method == "POST" and rest == "/check-runs":
            return {"id": 55}
        if method == "POST" and rest == "/pulls":
            self.prs[9] = {
                "number": 9,
                "state": "open",
                "html_url": f"https://github.test/{REPO}/pull/9",
            }
            return self.prs[9]
        if method == "POST" and rest.endswith("/comments"):
            return {"id": 1}
        raise GitHubError(method, path, 404, "Not Found")

    def writes(self) -> list[tuple[str, str]]:
        return [(m, p) for m, p, _ in self.requests if m != "GET"]


def client(repo: FakeRepo) -> GitHubClient:
    return cast(GitHubClient, repo)


# ---------- database ----------


@pytest.fixture
def ctx(postgres_dsn: str, tmp_path: Path) -> dict[str, Any]:
    tenant = uuid.uuid4()
    name = f"rb{tenant.hex[:8]}"
    finding = dataclasses.replace(
        sqli_finding(), finding_id=f"f-{name}", evidence_refs=[], model_provenance=[]
    )
    finding.status = FindingStatus.VERIFIED
    assessment = f"a-{name}"
    job = Job(
        f"job-{assessment}-{finding.finding_id}",
        state=State.COMPLETED,
        verification=VerificationOutcome.VERIFIED_FIXED,
    )
    fix_branch = f"autosp/fix/{assessment}/{finding.finding_id}"
    installation = int(uuid.uuid4().int % 10**9)
    with tenant_session(postgres_dsn, tenant) as conn:
        create_tenant(conn, tenant, name)
        conn.execute(
            "INSERT INTO projects (tenant_id, project_id, name) VALUES (%s, 'p', 'p')",
            (str(tenant),),
        )
        conn.execute(
            "INSERT INTO assessments (tenant_id, assessment_id, project_id) VALUES (%s, %s, 'p')",
            (str(tenant), assessment),
        )
        save_finding(conn, tenant, finding)
        link_findings(conn, tenant, assessment, [finding.finding_id])
        save_job(conn, tenant, job, finding_id=finding.finding_id)
        for number, branch in [
            (5, fix_branch),
            (6, fix_branch.replace("autosp/fix/", "autosp/regression-test/")),
        ]:
            save_pull_request(
                conn,
                tenant,
                repo=REPO,
                number=number,
                job_id=job.job_id,
                finding_id=finding.finding_id,
                url=f"https://github.test/{REPO}/pull/{number}",
                branch=branch,
                head_sha=f"h{number}",
                patch_sha256="p" * 64,
                check_run_id=1,
            )
    with psycopg.connect(postgres_dsn) as conn:
        conn.execute(
            "INSERT INTO github_installations (installation_id, tenant_id) VALUES (%s, %s)",
            (installation, str(tenant)),
        )
    cfg = ServiceConfig(postgres_dsn, SECRET, "autosp[bot]", PRICES, tmp_path / "artifacts")
    return {
        "tenant": tenant,
        "job": job,
        "finding": finding,
        "dsn": postgres_dsn,
        "installation": installation,
        "service": WebhookService(cfg),
    }


def audit(ctx: dict[str, Any], kind: str) -> list[dict[str, Any]]:
    with tenant_session(ctx["dsn"], ctx["tenant"]) as conn:
        rows = conn.execute(
            "SELECT entry FROM audit_log WHERE kind = %s ORDER BY seq", (kind,)
        ).fetchall()
    return [r[0] for r in rows]


def state(ctx: dict[str, Any]) -> str:
    with tenant_session(ctx["dsn"], ctx["tenant"]) as conn:
        row = conn.execute("SELECT state FROM jobs WHERE job_id = %s", (ctx["job"].job_id,))
        return str(row.fetchone()[0])  # type: ignore[index]


def rollback(ctx: dict[str, Any], repo: FakeRepo, reason: str = "broke checkout") -> Any:
    return request_rollback(ctx["dsn"], ctx["tenant"], client(repo), ctx["job"].job_id, reason)


@pytest.mark.usefixtures("postgres_dsn")
def test_opens_revert_pr_never_merges_or_force_pushes(ctx: dict[str, Any]) -> None:
    repo = FakeRepo()
    result = rollback(ctx, repo)
    assert result.status == "opened" and result.pr_url.endswith("/pull/9")
    assert set(result.files) == {"app/db.py", TEST, "tests/autosp/__init__.py"}
    tree = next(b for m, p, b in repo.requests if m == "POST" and p.endswith("/git/trees"))
    assert tree["base_tree"] == "thead"
    commit = next(b for m, p, b in repo.requests if m == "POST" and p.endswith("/git/commits"))
    assert commit["parents"] == ["head"]
    branch = f"{ROLLBACK_BRANCH_PREFIX}a-rb{ctx['tenant'].hex[:8]}/{ctx['finding'].finding_id}"
    refs = [b for m, p, b in repo.requests if m == "POST" and p.endswith("/git/refs")]
    assert refs == [{"ref": f"refs/heads/{branch}", "sha": "revcommit"}]
    # Only creates: no PATCH/PUT/DELETE (no ref update, no force-push), no merge endpoint.
    assert {m for m, _ in repo.writes()} == {"POST"}
    assert not any("/merge" in p for _, p, _ in repo.requests)
    body = next(b for m, p, b in repo.requests if m == "POST" and p.endswith("/pulls"))["body"]
    assert "reintroduces the vulnerability" in body and "broke checkout" in body
    assert "autosp never merges" in body
    assert state(ctx) == "COMPLETED"  # opening the revert changes nothing
    opened = audit(ctx, "rollback.opened")
    assert opened[-1]["reason"] == "broke checkout" and opened[-1]["pr"] == 9
    # Idempotent: the open revert PR is returned, nothing new is created.
    before = len(repo.writes())
    again = rollback(ctx, repo)
    assert again.status == "existing" and len(repo.writes()) == before


@pytest.mark.usefixtures("postgres_dsn")
def test_conflict_refuses_whole_rollback(ctx: dict[str, Any]) -> None:
    repo = FakeRepo(head_tree={**T2, "app/db.py": ("100644", "edited-later")})
    result = rollback(ctx, repo)
    assert result.status == "conflict" and result.files == ["app/db.py"]
    assert repo.writes() == []
    assert audit(ctx, "rollback.conflict")[-1]["files"] == ["app/db.py"]


@pytest.mark.usefixtures("postgres_dsn")
def test_refusals_create_nothing(ctx: dict[str, Any]) -> None:
    assert rollback(ctx, FakeRepo(), reason="  ").status == "refused"
    repo = FakeRepo()
    repo.prs[5]["merged"] = False
    assert "not merged" in rollback(ctx, repo).reason and repo.writes() == []
    repo = FakeRepo()
    repo.refs[
        rollback_branch(f"autosp/fix/a-rb{ctx['tenant'].hex[:8]}/{ctx['finding'].finding_id}")
    ] = "x"
    assert "already exists" in rollback(ctx, repo).reason and repo.writes() == []
    with tenant_session(ctx["dsn"], ctx["tenant"]) as conn:
        save_job(conn, ctx["tenant"], Job(ctx["job"].job_id, state=State.MERGE_REVIEW))
    assert "only a COMPLETED" in rollback(ctx, FakeRepo()).reason
    assert len(audit(ctx, "rollback.refused")) == 4


@pytest.mark.usefixtures("postgres_dsn")
def test_open_retention_pr_left_open_with_comment(ctx: dict[str, Any]) -> None:
    repo = FakeRepo(head_tree=T1, retention="open")
    result = rollback(ctx, repo)
    assert result.status == "opened" and result.files == ["app/db.py"]
    comment = next(b for m, p, b in repo.requests if p.endswith("/issues/6/comments"))
    assert comment["body"].startswith("Do not merge")
    assert not any(p.endswith("/pulls/6") and m != "GET" for m, p in repo.writes())  # not closed
    assert audit(ctx, "rollback.opened")[-1]["do_not_merge_comment"] is True


def closed(
    ctx: dict[str, Any],
    merged: bool = True,
    by: str = "alice",
    kind: str = "User",
    head: str = "revcommit",
) -> dict[str, Any]:
    pr = {
        "number": 9,
        "merged": merged,
        "head": {"sha": head},
        "merge_commit_sha": "r" * 40,
        "merged_by": {"login": by, "type": kind} if merged else None,
    }
    return {
        "installation": {"id": ctx["installation"]},
        "repository": {"full_name": REPO},
        "action": "closed",
        "pull_request": pr,
    }


@pytest.mark.usefixtures("postgres_dsn")
def test_human_merge_rolls_back_and_reopens_finding(ctx: dict[str, Any]) -> None:
    rollback(ctx, FakeRepo())
    svc = ctx["service"]
    assert deliver(svc, "pull_request", closed(ctx, by="autosp[bot]", kind="Bot")) == (
        200,
        "rollback_merge_unverified",
    )
    assert deliver(svc, "pull_request", closed(ctx, head="other")) == (
        200,
        "rollback_merge_unverified",
    )
    assert state(ctx) == "COMPLETED"
    assert deliver(svc, "pull_request", closed(ctx)) == (200, "rolled_back")
    assert state(ctx) == "ROLLED_BACK"
    with tenant_session(ctx["dsn"], ctx["tenant"]) as conn:
        finding = load_finding(conn, ctx["finding"].finding_id)
        chain = verify_chain(conn, ctx["tenant"])
        r = speed.collect(conn)
        pack = evidence_pack.collect(conn, ctx["tenant"])
        bundle = compliance.collect(conn, ctx["tenant"], compliance.load_mapping())
    assert finding is not None and finding.status is FindingStatus.CONFIRMED
    reopened = audit(ctx, "finding.reopened")[-1]
    assert reopened["reason"] == "rolled back" and reopened["by"] == "alice"
    assert chain.ok
    # Reports stop counting it as a verified fix.
    assert OUTCOME_BY_STATE["ROLLED_BACK"] == "rolled_back"
    assert r.not_completed.get("ROLLED_BACK") == 1 and r.completed == 0
    assert [x["job_id"] for x in pack["rolled_back"]] == [ctx["job"].job_id]
    assert pack["fixes_verified"] == [] and pack["in_progress"] == []
    assert pack["rolled_back"][0]["reason"] == "broke checkout"
    assert "Rolled back" in evidence_pack.render_markdown(pack)
    assert bundle["fixes"] == [] and bundle["excluded"]["rolled_back"] == [ctx["job"].job_id]
    assert "Rolled back" in compliance.render_readme(bundle)


@pytest.mark.usefixtures("postgres_dsn")
def test_closed_without_merge_is_abandoned(ctx: dict[str, Any]) -> None:
    rollback(ctx, FakeRepo())
    assert deliver(ctx["service"], "pull_request", closed(ctx, merged=False)) == (
        200,
        "rollback_abandoned",
    )
    assert state(ctx) == "COMPLETED"
