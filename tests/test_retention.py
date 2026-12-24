"""Task 032 / D-043: the retention loop offers RED's verified test back as a regression test."""

import ast
import dataclasses
import io
import json
import tarfile
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import psycopg
import pytest

from autosp.db import (
    create_tenant,
    save_finding,
    save_job,
    save_job_record,
    save_pull_request,
    tenant_session,
    transition_and_persist,
)
from autosp.github.client import GitHubClient
from autosp.github.service import ServiceConfig, WebhookService
from autosp.models import FindingStatus, VerificationOutcome
from autosp.retention import extract_tarball, regression_branch, regression_test_path
from autosp.state_machine import Job, State
from autosp.tenant_policy import load_tenant_policy
from tests.fake_github import FakeGitHub, fake_github
from tests.test_blue import PATCHED_DB
from tests.test_github_service import PRICES, SECRET, deliver
from tests.test_red import APP, REPRO_TEST, sqli_finding
from tests.test_verifier import store

pytestmark = pytest.mark.usefixtures("postgres_dsn")
MERGE_SHA = "a" * 40
SRC = Path(__file__).resolve().parents[1] / "src" / "autosp"


def tarball(
    db_source: str | None = PATCHED_DB, extra: dict[str, bytes] | None = None, app: Path = APP
) -> bytes:
    """GitHub-style repo tarball of an app (sqli_app): one top-level directory and a pax global
    header."""
    buf = io.BytesIO()
    with tarfile.open(
        fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT, pax_headers={"comment": MERGE_SHA}
    ) as tar:
        files = {
            p.relative_to(app).as_posix(): p.read_bytes()
            for p in app.rglob("*")
            if p.is_file() and "__pycache__" not in p.parts and "node_modules" not in p.parts
        }
        if db_source is not None:
            files["app/db.py"] = db_source.encode()
        files.update(extra or {})
        for rel, data in sorted(files.items()):
            info = tarfile.TarInfo(f"acme-shop-{MERGE_SHA[:7]}/{rel}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def write_policy(tmp_path: Path, tenant: uuid.UUID, value: str) -> Path:
    path = tmp_path / "tenant_policies.toml"
    path.write_text(
        f'[default]\nretention = "follow_up_pr"\n\n[tenant."{tenant}"]\nretention = "{value}"\n'
    )
    return path


@pytest.fixture
def gh() -> Iterator[FakeGitHub]:
    with fake_github() as state:
        state.tarball = tarball()
        state.next_pr = 8  # the fixture's fix PR is #7
        yield state


@pytest.fixture
def ctx(postgres_dsn: str, tmp_path: Path, gh: FakeGitHub) -> dict[str, Any]:
    return make_ctx(postgres_dsn, tmp_path, gh, REPRO_TEST)


def make_ctx(postgres_dsn: str, tmp_path: Path, gh: FakeGitHub, red_test: str) -> dict[str, Any]:
    """A merged-fix-ready job whose RED test is red_test (Task 103: any language's)."""
    tenant = uuid.uuid4()
    installation = int(uuid.uuid4().int % 10**9)
    artifacts = tmp_path / "artifacts"
    red_sha = store(artifacts, red_test).rsplit(":", 1)[-1]
    finding = sqli_finding()
    finding.status = FindingStatus.REMEDIATION_READY
    finding.verification_record = json.dumps(
        {"outcome": "VERIFIED_FIXED", "patch_sha256": "p" * 64, "red_test_sha256": red_sha,
         "gates": []}
    )  # fmt: skip
    job = Job(
        f"job-{uuid.uuid4().hex[:6]}",
        state=State.VERIFICATION,
        verification=VerificationOutcome.VERIFIED_FIXED,
    )
    fix_branch = f"autosp/fix/a1/{finding.finding_id}"
    with tenant_session(postgres_dsn, tenant) as conn:
        create_tenant(conn, tenant, "retention")
        save_finding(conn, tenant, finding)
        save_job(conn, tenant, job, finding_id=finding.finding_id)
        save_job_record(conn, tenant, job.job_id, finding)
        transition_and_persist(conn, tenant, job, State.MERGE_REVIEW)
        save_pull_request(
            conn, tenant, repo="acme/shop", number=7, job_id=job.job_id,
            finding_id=finding.finding_id, url="https://github.test/acme/shop/pull/7",
            branch=fix_branch, head_sha="commit111", patch_sha256="p" * 64, check_run_id=99,
        )  # fmt: skip
    with psycopg.connect(postgres_dsn) as conn:
        conn.execute(
            "INSERT INTO github_installations (installation_id, tenant_id) VALUES (%s, %s)",
            (installation, str(tenant)),
        )
    cfg = ServiceConfig(
        postgres_dsn, SECRET, "autosp[bot]", PRICES, artifacts,
        github=lambda _inst, _repo: GitHubClient(gh.base_url, "ghs_test"),
        tenant_policy_path=write_policy(tmp_path, tenant, "follow_up_pr"),
    )  # fmt: skip
    return {"tenant": tenant, "installation": installation, "job": job, "finding": finding,
            "cfg": cfg, "red_sha": red_sha, "artifacts": artifacts, "fix_branch": fix_branch,
            "tmp": tmp_path}  # fmt: skip


def event(ctx: dict[str, Any], number: int = 7, **extra: Any) -> dict[str, Any]:
    return {
        "installation": {"id": ctx["installation"]},
        "repository": {"full_name": "acme/shop"},
        "pull_request": {"number": number, **extra.pop("pr", {})},
        **extra,
    }


def approve(ctx: dict[str, Any], number: int = 7, commit: str = "commit111") -> dict[str, Any]:
    review = {"id": 31, "state": "approved", "commit_id": commit,
              "user": {"login": "alice", "type": "User"}}  # fmt: skip
    return event(ctx, number, action="submitted", review=review)


def merge(ctx: dict[str, Any], number: int = 7, head: str = "commit111") -> dict[str, Any]:
    pr = {"merged": True, "head": {"sha": head}, "merge_commit_sha": MERGE_SHA,
          "base": {"ref": "main"}}  # fmt: skip
    return event(ctx, number, action="closed", pr=pr)


def complete_fix(ctx: dict[str, Any], service: WebhookService) -> str:
    """Approve and merge the fix PR; returns the merge delivery id."""
    assert deliver(service, "pull_request_review", approve(ctx)) == (200, "approval_recorded")
    delivery = f"merge-{uuid.uuid4().hex}"
    assert deliver(service, "pull_request", merge(ctx), delivery) == (200, "completed")
    return delivery


def audit(ctx: dict[str, Any], kind: str, dsn: str) -> list[dict[str, Any]]:
    with tenant_session(dsn, ctx["tenant"]) as conn:
        rows = conn.execute(
            "SELECT entry FROM audit_log WHERE kind = %s ORDER BY seq", (kind,)
        ).fetchall()
    return [r[0] for r in rows]


def regression_prs(gh: FakeGitHub) -> list[Any]:
    return [r.body for r in gh.requests
            if r.method == "POST" and r.path.endswith("/pulls")
            and str(r.body.get("head", "")).startswith("autosp/regression-test/")]  # fmt: skip


def job_state(ctx: dict[str, Any], dsn: str) -> str:
    with tenant_session(dsn, ctx["tenant"]) as conn:
        query = "SELECT state FROM jobs WHERE job_id = %s"
        row = conn.execute(query, (ctx["job"].job_id,)).fetchone()
    return str(row[0]) if row else ""


def report_text(ctx: dict[str, Any]) -> str:
    path: Path = ctx["artifacts"] / "reports" / f"{ctx['job'].job_id}.md"
    return path.read_text("utf-8")


# ---------- unit (no Docker) ----------


def test_paths_and_branch_names() -> None:
    assert (
        regression_test_path("f-62396319b6c0ca29792b")
        == "tests/autosp/test_f_62396319b6c0ca29792b.py"
    )
    assert regression_branch("autosp/fix/a1/f-1") == "autosp/regression-test/a1/f-1"


def test_tarball_extraction_refuses_escapes(tmp_path: Path) -> None:
    extract_tarball(tarball(), tmp_path / "ok")
    assert (tmp_path / "ok" / "app" / "db.py").read_text() == PATCHED_DB
    for name, kind in [("x/../../evil.py", tarfile.REGTYPE), ("x/link", tarfile.SYMTYPE)]:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            info = tarfile.TarInfo(name)
            info.type = kind
            info.linkname = "/etc/passwd" if kind == tarfile.SYMTYPE else ""
            tar.addfile(info, io.BytesIO(b""))
        with pytest.raises(ValueError):
            extract_tarball(buf.getvalue(), tmp_path / "bad")
    assert not (tmp_path / "evil.py").exists()


def test_policy_values(tmp_path: Path) -> None:
    tenant = uuid.uuid4()
    assert load_tenant_policy(uuid.uuid4()).retention == "follow_up_pr"  # repo default
    assert load_tenant_policy(tenant, write_policy(tmp_path, tenant, "off")).retention == "off"
    with pytest.raises(ValueError, match="retention"):
        load_tenant_policy(tenant, write_policy(tmp_path, tenant, "always"))


def test_retention_never_imports_agents_or_models() -> None:
    tree = ast.parse((SRC / "retention.py").read_text("utf-8"))
    imported = {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    imported |= {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    assert not any(m.startswith(("autosp.agents", "anthropic", "google")) for m in imported)


def test_policy_off_opens_nothing(ctx: dict[str, Any], gh: FakeGitHub, postgres_dsn: str) -> None:
    cfg = ctx["cfg"]
    off = dataclasses.replace(
        cfg, tenant_policy_path=write_policy(ctx["tmp"], ctx["tenant"], "off")
    )
    complete_fix(ctx, WebhookService(off))
    assert regression_prs(gh) == [] and len(audit(ctx, "retention.off", postgres_dsn)) == 1
    assert "tenant policy: retention = off" in report_text(ctx)


def test_tampered_red_test_opens_nothing(
    ctx: dict[str, Any], gh: FakeGitHub, postgres_dsn: str
) -> None:
    (ctx["artifacts"] / ctx["red_sha"]).write_text(REPRO_TEST + "\n# edited\n")
    complete_fix(ctx, WebhookService(ctx["cfg"]))
    (entry,) = audit(ctx, "retention.skipped", postgres_dsn)
    assert "no longer matches its hash" in entry["reason"]
    assert regression_prs(gh) == [] and job_state(ctx, postgres_dsn) == "COMPLETED"
    assert not any("/tarball/" in p for p in gh.paths())  # stopped before touching GitHub


def test_no_app_credentials_is_recorded(
    ctx: dict[str, Any], gh: FakeGitHub, postgres_dsn: str
) -> None:
    cfg = ctx["cfg"]
    bare = dataclasses.replace(cfg, github=None)
    complete_fix(ctx, WebhookService(bare))
    (entry,) = audit(ctx, "retention.skipped", postgres_dsn)
    assert "no GitHub App credentials" in entry["reason"] and regression_prs(gh) == []


def test_human_gate_on_regression_pr_is_audited_and_never_merged_by_autosp(
    ctx: dict[str, Any], gh: FakeGitHub, postgres_dsn: str
) -> None:
    cfg = ctx["cfg"]
    policy = write_policy(ctx["tmp"], ctx["tenant"], "off")
    off = dataclasses.replace(cfg, github=None, tenant_policy_path=policy)
    service = WebhookService(off)
    complete_fix(ctx, service)
    with tenant_session(postgres_dsn, ctx["tenant"]) as conn:  # as if retention had opened it
        save_pull_request(
            conn, ctx["tenant"], repo="acme/shop", number=8, job_id=ctx["job"].job_id,
            finding_id=ctx["finding"].finding_id, url="https://github.test/acme/shop/pull/8",
            branch=regression_branch(ctx["fix_branch"]), head_sha="commit222",
            patch_sha256="t" * 64, check_run_id=100,
        )  # fmt: skip
        approvals_before = conn.execute("SELECT count(*) FROM merge_approvals").fetchone()
    bot = approve(ctx, 8, "commit222")
    bot["review"]["user"] = {"login": "autosp[bot]", "type": "Bot"}
    assert deliver(service, "pull_request_review", bot)[1] == "regression_test_approval_ignored"
    assert deliver(service, "pull_request_review", approve(ctx, 8, "commit222")) == (
        200, "regression_test_approval_recorded")  # fmt: skip
    assert deliver(service, "pull_request", merge(ctx, 8, "commit222")) == (
        200, "regression_test_merged")  # fmt: skip
    assert audit(ctx, "retention.approval_recorded", postgres_dsn)[0]["approver"] == "alice"
    assert audit(ctx, "retention.merged", postgres_dsn)[0]["head_matches"] is True
    with tenant_session(postgres_dsn, ctx["tenant"]) as conn:
        approvals_after = conn.execute("SELECT count(*) FROM merge_approvals").fetchone()
    assert approvals_after == approvals_before  # the fix's approval binding is untouched
    assert job_state(ctx, postgres_dsn) == "COMPLETED"
    assert not any(p.endswith("/merge") for p in gh.paths())


# ---------- real sandbox ----------


@pytest.mark.usefixtures("docker")
def test_merge_opens_regression_test_pr(
    ctx: dict[str, Any], gh: FakeGitHub, postgres_dsn: str
) -> None:
    service = WebhookService(ctx["cfg"])
    merge_delivery = complete_fix(ctx, service)
    skipped = audit(ctx, "retention.skipped", postgres_dsn)
    assert skipped == [] and len(regression_prs(gh)) == 1, skipped
    (pr,) = regression_prs(gh)
    finding_id = ctx["finding"].finding_id
    assert pr["head"] == f"autosp/regression-test/a1/{finding_id}" and pr["base"] == "main"
    assert "https://github.test/acme/shop/pull/7" in pr["body"]
    assert "checks RED's original payload only" in pr["body"]
    tree = [r.body for r in gh.requests if r.path.endswith("/git/trees")][-1]
    path = regression_test_path(finding_id)
    assert sorted(i["path"] for i in tree["tree"]) == ["tests/autosp/__init__.py", path]
    test_file = next(i["content"] for i in tree["tree"] if i["path"] == path)
    assert test_file.endswith(REPRO_TEST) and f"finding {finding_id}" in test_file
    assert "failed on the vulnerable code and passed on the fix" in test_file
    commits = [r.body for r in gh.requests if r.path.endswith("/git/commits")]
    assert commits[-1]["parents"] == [MERGE_SHA]  # branched from the merge commit it tested
    (opened,) = audit(ctx, "retention.opened", postgres_dsn)
    assert opened["rerun"] == "ran=1 failures=0 errors=0"
    assert job_state(ctx, postgres_dsn) == "COMPLETED"
    assert "## Regression test (retention loop)" in report_text(ctx)
    assert not any(p.endswith("/merge") for p in gh.paths())

    # Idempotent: the replayed merge delivery is refused, and a second retention run opens nothing.
    assert deliver(service, "pull_request", merge(ctx), merge_delivery)[0] == 409
    fix_pr = service_pr(ctx)
    again = service.retain(ctx["tenant"], ctx["installation"], finding_id, fix_pr, MERGE_SHA,
                           "main", None, job_id=ctx["job"].job_id)  # fmt: skip
    assert again.reason == "regression-test PR already opened" and len(regression_prs(gh)) == 1


def service_pr(ctx: dict[str, Any]) -> Any:
    from autosp.github.pr_flow import PullRequestRecord

    return PullRequestRecord("acme/shop", 7, "https://github.test/acme/shop/pull/7",
                             ctx["fix_branch"], "commit111", "p" * 64, 99)  # fmt: skip


@pytest.mark.usefixtures("docker")
def test_test_failing_on_merged_tree_opens_nothing(
    ctx: dict[str, Any], gh: FakeGitHub, postgres_dsn: str
) -> None:
    gh.tarball = tarball(db_source=None)  # merged code is still the vulnerable original
    complete_fix(ctx, WebhookService(ctx["cfg"]))
    (entry,) = audit(ctx, "retention.skipped", postgres_dsn)
    assert "did not pass on the merged tree" in entry["reason"]
    assert regression_prs(gh) == [] and job_state(ctx, postgres_dsn) == "COMPLETED"
    assert "did not pass on the merged tree" in report_text(ctx)


def test_other_languages_are_not_offered_a_regression_test_yet(
    ctx: dict[str, Any], gh: FakeGitHub, postgres_dsn: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    from autosp import retention

    other = SimpleNamespace(language="typescript")  # Python and JavaScript only (Task 103)
    monkeypatch.setattr(retention, "plan_for", lambda *args, **kwargs: other)
    complete_fix(ctx, WebhookService(ctx["cfg"]))
    (entry,) = audit(ctx, "retention.skipped", postgres_dsn)
    assert entry["reason"] == "not offered for typescript yet"
    assert regression_prs(gh) == [] and job_state(ctx, postgres_dsn) == "COMPLETED"
