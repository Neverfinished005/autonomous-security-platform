"""Task 046 (Phase A3): one fix for one root cause; every finding verified on its own."""

import dataclasses
import io
import json
import re
import tarfile
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import psycopg
import pytest

from autosp import compliance, evidence_pack
from autosp.agents.blue import _also_block
from autosp.agents.model_client import FakeModelClient, ModelClient, ToolCall
from autosp.cost import DEV_MODEL_LABEL, CostLedger, ModelPrice, PriceTable
from autosp.db import (
    create_tenant,
    group_job_ids,
    group_members,
    job_group,
    link_findings,
    load_finding,
    record_group_role,
    save_finding,
    save_job,
    save_job_record,
    save_pull_request,
    tenant_session,
    verify_chain,
)
from autosp.github.client import GitHubClient
from autosp.github.pr_flow import group_of_branch
from autosp.github.service import ServiceConfig, WebhookService
from autosp.grouping import MAX_GROUP, enclosing_function, plan
from autosp.ingest.sca import SCA_CATEGORY
from autosp.models import FindingStatus, VerificationOutcome
from autosp.pipeline import PipelineConfig, PipelineDeps, run_pipeline
from autosp.rollback import request_rollback
from autosp.state_machine import Job, State
from autosp.tenant_policy import TenantPolicy, load_tenant_policy
from autosp.usage import LlmUsage
from autosp.verifier import verify
from tests.fake_github import FakeGitHub, fake_github
from tests.test_blue import patch_script
from tests.test_github_service import PRICES as SERVICE_PRICES
from tests.test_github_service import SECRET, deliver
from tests.test_red import script_for, sqli_finding
from tests.test_rollback import REPO, T1, FakeRepo, client

APP = Path(__file__).resolve().parents[1] / "testapps" / "sqli_group_app"
SARIF = Path(__file__).parent / "fixtures" / "sarif" / "semgrep_sqli_group.sarif"
GROUPED = TenantPolicy(grouping="same_function", retention="off")
PRICES = PriceTable(
    as_of="test",
    models={("fake", "fake-model"): ModelPrice(2.0, 10.0, 0.1)},
    sandbox_vcpu_hour_usd=0.04,
    human_hour_usd=60.0,
)
ORIGINAL_DB = (APP / "app" / "db.py").read_text("utf-8").replace("\r\n", "\n")
FIXED_LINE = (
    '        return conn.execute("SELECT id, {col} FROM {table} WHERE {col} = ?", '
    "(value,)).fetchall()"
)
VULN_LINE = (
    """        return conn.execute("SELECT id, {col} FROM {table} WHERE {col} = '" + value + "'")"""
    ".fetchall()"
)
BRANCHES = [("users", "name"), ("orders", "sku"), ("coupons", "code")]


def fixed(*tables: str) -> str:
    source = ORIGINAL_DB
    for table, col in BRANCHES:
        if table in tables:
            before = VULN_LINE.format(table=table, col=col)
            assert before in source
            source = source.replace(before, FIXED_LINE.format(table=table, col=col))
    return source


FULL_FIX = fixed("users", "orders", "coupons")
PARTIAL_FIX = fixed("users")


def repro(function: str) -> str:
    return f"""\
import sqlite3
import unittest

from app.db import {function}, init_db


class Repro(unittest.TestCase):
    def test_injection_payload_returns_no_rows(self):
        conn = sqlite3.connect(":memory:")
        init_db(conn)
        rows = {function}(conn, "x' OR '1'='1")
        self.assertEqual(rows, [], "injection payload returned every row")
"""


REPROS = [repro("find_user"), repro("find_order"), repro("find_coupon")]
PASSING = REPROS[0].replace("\"x' OR '1'='1\"", '"nobody"')


def models(
    red: list[str], blue: list[list[ToolCall]], seen: list[Any] | None = None
) -> Callable[[str], ModelClient]:
    reds, blues = iter(red), iter(blue)

    def make(stage: str) -> ModelClient:
        script = script_for(next(reds), "string-built SQL") if stage == "red" else next(blues)
        model = FakeModelClient(script)
        if seen is not None and stage == "blue":
            seen.append(model)
        return model

    return make


# ---------- pure: who groups ----------


def finding(fid: str, location: str, category: str = "CWE-89") -> Any:
    return dataclasses.replace(sqli_finding(), finding_id=fid, location=location, category=category)


def test_enclosing_function(tmp_path: Path) -> None:
    (tmp_path / "bad.py").write_text("def (:\n")
    assert enclosing_function(APP, "app/db.py:29") == "app/db.py:lookup"
    assert enclosing_function(APP, "app/db.py:33") == "app/db.py:lookup"
    assert enclosing_function(APP, "app/db.py:1") is None  # outside any function
    assert enclosing_function(tmp_path, "bad.py:1") is None  # unparseable
    assert enclosing_function(APP, "../../pyproject.toml:1") is None  # outside the repo
    assert enclosing_function(APP, "app/db.py") is None  # no line


def test_innermost_function_wins(tmp_path: Path) -> None:
    (tmp_path / "m.py").write_text(
        "class A:\n    def outer(self):\n        def inner():\n            return 1\n"
        "        return inner\n"
    )
    assert enclosing_function(tmp_path, "m.py:4") == "m.py:A.outer.inner"
    assert enclosing_function(tmp_path, "m.py:5") == "m.py:A.outer"


def test_plan_groups_same_class_same_function_only() -> None:
    a, b = finding("f-a", "app/db.py:29"), finding("f-b", "app/db.py:31")
    other_fn = finding("f-c", "app/db.py:38")
    xss = finding("f-d", "app/db.py:33", "CWE-79")
    items = plan([a, other_fn, b, xss], APP)
    assert [[f.finding_id for f in i.findings] for i in items] == [["f-a", "f-b"], ["f-c"], ["f-d"]]
    assert items[0].key == "CWE-89:app/db.py:lookup" and items[1].key is None


def test_plan_never_drops_a_finding_and_caps_groups() -> None:
    many = [finding(f"f-{n}", f"app/db.py:{28 + n % 6}") for n in range(MAX_GROUP * 2 + 1)]
    sca = finding("f-sca", "requirements.txt", SCA_CATEGORY)
    bad = finding("f-none", "<none>")
    items = plan([*many, sca, bad], APP)
    out = [f.finding_id for i in items for f in i.findings]
    assert sorted(out) == sorted(f.finding_id for f in [*many, sca, bad])
    assert max(len(i.findings) for i in items) == MAX_GROUP
    assert all(i.key is None for i in items if len(i.findings) == 1)


def test_group_of_branch() -> None:
    assert group_of_branch("autosp/fix/a1/g-abc") == "g-abc"
    assert group_of_branch("autosp/rollback/a1/g-abc") == "g-abc"
    assert group_of_branch("autosp/fix/a1/f-abc") is None


def test_grouping_is_off_unless_a_tenant_opts_in(tmp_path: Path) -> None:
    assert TenantPolicy().grouping == "off"
    assert load_tenant_policy(uuid.uuid4()).grouping == "off"
    path = tmp_path / "p.toml"
    path.write_text('[default]\ngrouping = "always"\n')
    with pytest.raises(ValueError, match="grouping"):
        load_tenant_policy(uuid.uuid4(), path)


def test_shared_cost_is_split_equally_and_marked() -> None:
    prices = dataclasses.replace(PRICES, dev_providers=frozenset({"free"}))
    ledger = CostLedger(prices)
    paid = LlmUsage("g-1", "f-a", "blue", "fake", "fake-model", 1_000_000, 0)
    free = LlmUsage("g-1", "f-a", "blue", "free", "any", 10, 0)
    ledger.add_shared([paid, free], "f-b", "job-b", 4, "g-1")
    priced, unpriced = ledger.entries
    assert priced.usd == pytest.approx(0.5) and priced.finding_id == "f-b"
    assert "(shared 1/4 of g-1)" in priced.detail
    assert unpriced.usd is None and unpriced.detail.startswith(DEV_MODEL_LABEL)


def test_blue_gets_locations_only() -> None:
    block = _also_block((finding("f-b", "app/db.py:31"),))
    assert "CWE-89 at app/db.py:31" in block and "assert" not in block
    assert _also_block(()) == ""


# ---------- end to end: scripted models, real sandbox, real Postgres, fake GitHub ----------


@pytest.fixture
def tenant(postgres_dsn: str) -> uuid.UUID:
    tid = uuid.uuid4()
    with tenant_session(postgres_dsn, tid) as conn:
        create_tenant(conn, tid, f"group-{tid.hex[:8]}")
    return tid


@pytest.fixture
def gh() -> Iterator[FakeGitHub]:
    with fake_github() as state:
        yield state


def go(dsn: str, tenant: uuid.UUID, tmp_path: Path, gh: FakeGitHub, make: Any, **kw: Any) -> Any:
    cfg = PipelineConfig(
        tenant_id=tenant,
        project_id="group-app",
        assessment_id=f"a-{uuid.uuid4().hex[:6]}",
        repo=APP,
        authorization_basis="design-partner-scope-001",
        artifact_dir=tmp_path / "artifacts",
        prices=PRICES,
        authorized_paths=("app/*",),
        github_repo="o/r",
        tenant_policy=kw.pop("policy", GROUPED),
    )
    deps = PipelineDeps(
        dsn=dsn, model_factory=make, github=GitHubClient(gh.base_url, gh.installation_token)
    )
    return run_pipeline(SARIF.read_bytes(), cfg, deps)


def prs(gh: FakeGitHub) -> list[Any]:
    return [r.body for r in gh.requests if r.method == "POST" and r.path.endswith("/pulls")]


def kinds(dsn: str, tenant: uuid.UUID, kind: str) -> list[dict[str, Any]]:
    with tenant_session(dsn, tenant) as conn:
        rows = conn.execute("SELECT entry FROM audit_log WHERE kind = %s ORDER BY seq", (kind,))
        return [r[0] for r in rows.fetchall()]


@pytest.mark.usefixtures("docker")
def test_all_verify_one_pr_three_jobs_same_patch(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path, gh: FakeGitHub
) -> None:
    seen: list[Any] = []
    make = models(REPROS, [patch_script(content=FULL_FIX)], seen)
    result = go(postgres_dsn, tenant, tmp_path, gh, make)
    assert [r.job.state for r in result.runs] == [State.MERGE_REVIEW] * 3
    assert len(prs(gh)) == 1 and prs(gh)[0]["head"].rsplit("/", 1)[-1].startswith("g-")
    assert len({r.pr.patch_sha256 for r in result.runs}) == 1
    records = [json.loads(r.finding.verification_record) for r in result.runs]
    assert len({r["red_test_sha256"] for r in records}) == 3  # each on its own RED test
    assert all(r["outcome"] == "VERIFIED_FIXED" for r in records)
    for run in result.runs:
        assert run.finding.finding_id in prs(gh)[0]["body"]
    completed = kinds(postgres_dsn, tenant, "group.completed")[-1]
    assert completed["outcome"] == "VERIFIED_FIXED" and completed["split"] == []
    # BLUE was told about every location and never saw a RED test.
    prompt = seen[0].requests[0].messages[0].content
    assert "app/db.py:31" in prompt and "app/db.py:33" in prompt and "OR '1'" not in prompt
    assert len(kinds(postgres_dsn, tenant, "pr.opened")) == 3  # speed reads each member's own


@pytest.mark.usefixtures("docker")
def test_off_runs_each_finding_alone(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path, gh: FakeGitHub
) -> None:
    make = models(REPROS, [patch_script(content=FULL_FIX) for _ in REPROS])
    result = go(postgres_dsn, tenant, tmp_path, gh, make, policy=TenantPolicy(retention="off"))
    assert len(prs(gh)) == 3 and kinds(postgres_dsn, tenant, "group.formed") == []
    assert all(r.pr is not None and "/f-" in r.pr.branch for r in result.runs)


@pytest.mark.usefixtures("docker")
def test_partial_verification_splits_with_reasons_and_re_runs_alone(
    postgres_dsn: str,
    tenant: uuid.UUID,
    tmp_path: Path,
    gh: FakeGitHub,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The verifier refuses one member on the group patch: it leaves, the rest keep the PR."""
    real = verify
    refused: list[str] = []

    def one_refused(finding: Any, job: Any, *args: Any, **kw: Any) -> Any:
        result = real(finding, job, *args, **kw)
        if not refused and "find_coupon" in Path(_red_path(kw)).read_text("utf-8"):
            refused.append(finding.finding_id)
            return dataclasses.replace(result, outcome=VerificationOutcome.NOT_FIXED)
        return result

    monkeypatch.setattr("autosp.pipeline.verify", one_refused)
    make = models(REPROS, [patch_script(content=FULL_FIX), patch_script(content=FULL_FIX)])
    result = go(postgres_dsn, tenant, tmp_path, gh, make)
    by_id = {r.finding.finding_id: r for r in result.runs}
    assert len(refused) == 1
    assert len(prs(gh)) == 2  # the group's, then the split member's own
    group_pr, own_pr = prs(gh)
    assert refused[0] not in group_pr["body"]
    assert "for 2 CWE-89 findings" in group_pr["title"] and own_pr["head"].endswith(refused[0])
    assert by_id[refused[0]].job.state is State.MERGE_REVIEW  # verified alone on its re-run
    split = kinds(postgres_dsn, tenant, "group.split")
    assert [s["finding_id"] for s in split] == refused and "NOT_FIXED" in split[0]["reason"]
    assert any("Taken out of group" in n for n in by_id[refused[0]].notes)
    completed = kinds(postgres_dsn, tenant, "group.completed")[-1]
    assert completed["outcome"] == "SPLIT"  # never VERIFIED_FIXED as a group


def _red_path(kw: dict[str, Any]) -> Path:
    return Path(kw["artifact_dir"]) / str(kw["red_test_ref"]).rsplit(":", 1)[-1]


@pytest.mark.usefixtures("docker")
def test_known_bad_partial_fix_never_reaches_a_group_pr_for_unfixed_members(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path, gh: FakeGitHub
) -> None:
    """BLUE fixes one branch of the helper only. The other two RED tests still fail on it."""
    scripts = [patch_script(content=PARTIAL_FIX)] + [patch_script(content=FULL_FIX)] * 3
    result = go(postgres_dsn, tenant, tmp_path, gh, models(REPROS, scripts))
    ids = [r.finding.finding_id for r in result.runs]
    group_prs = [b for b in prs(gh) if "/g-" in b["head"]]
    for body in group_prs:  # only the branch the patch really fixed may appear
        assert ids[1] not in body["body"] and ids[2] not in body["body"]
    split = {s["finding_id"]: s["reason"] for s in kinds(postgres_dsn, tenant, "group.split")}
    assert ids[1] in split and ids[2] in split and "NOT_FIXED" in split[ids[1]]
    assert all(r.job.state is State.MERGE_REVIEW for r in result.runs)  # each verified alone


@pytest.mark.usefixtures("docker")
def test_member_without_reproduction_leaves_the_group(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path, gh: FakeGitHub
) -> None:
    make = models([REPROS[0], PASSING, REPROS[2]], [patch_script(content=FULL_FIX)])
    result = go(postgres_dsn, tenant, tmp_path, gh, make)
    assert [r.job.state for r in result.runs] == [
        State.MERGE_REVIEW,
        State.CLOSED_INCONCLUSIVE,
        State.MERGE_REVIEW,
    ]
    assert len(prs(gh)) == 1 and result.runs[1].finding.finding_id not in prs(gh)[0]["body"]
    left = kinds(postgres_dsn, tenant, "group.left")
    assert [x["finding_id"] for x in left] == [result.runs[1].finding.finding_id]


@pytest.mark.usefixtures("docker")
def test_one_reproduced_member_runs_alone(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path, gh: FakeGitHub
) -> None:
    make = models([PASSING, PASSING, REPROS[2]], [patch_script(content=FULL_FIX)])
    result = go(postgres_dsn, tenant, tmp_path, gh, make)
    assert result.runs[2].job.state is State.MERGE_REVIEW
    assert len(prs(gh)) == 1 and "/f-" in prs(gh)[0]["head"]
    assert len(kinds(postgres_dsn, tenant, "group.left")) == 3


@pytest.mark.usefixtures("docker")
def test_protected_edit_escalates_every_member_without_a_re_run(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path, gh: FakeGitHub
) -> None:
    script = patch_script(path="tests/test_app.py", content="# gutted\n")
    result = go(postgres_dsn, tenant, tmp_path, gh, models(REPROS, [script]))
    assert [r.job.state for r in result.runs] == [State.ESCALATED] * 3
    assert prs(gh) == []
    assert kinds(postgres_dsn, tenant, "group.completed")[-1]["outcome"] == "ESCALATED"


# ---------- the gate, retention, rollback and reports, on a seeded group ----------

GROUP = "g-seeded0000000001"


@pytest.fixture
def seeded(postgres_dsn: str, tmp_path: Path, gh: FakeGitHub) -> dict[str, Any]:
    tenant = uuid.uuid4()
    name = f"sg{tenant.hex[:8]}"
    assessment = f"a-{name}"
    installation = int(uuid.uuid4().int % 10**9)
    runs: list[tuple[str, str]] = []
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
        for n in range(3):
            f = dataclasses.replace(
                sqli_finding(),
                finding_id=f"f-{name}-{n}",
                location=f"app/db.py:{29 + 2 * n}",
                evidence_refs=[],
                model_provenance=[],
            )
            f.status = FindingStatus.REMEDIATION_READY
            f.verification_record = json.dumps(
                {
                    "outcome": "VERIFIED_FIXED",
                    "gates": [],
                    "patch_sha256": "p" * 64,
                    "red_test_sha256": "0" * 64,
                }
            )
            job = Job(
                f"job-{assessment}-{f.finding_id}",
                state=State.MERGE_REVIEW,
                verification=VerificationOutcome.VERIFIED_FIXED,
            )
            save_finding(conn, tenant, f)
            link_findings(conn, tenant, assessment, [f.finding_id])
            save_job(conn, tenant, job, finding_id=f.finding_id)
            save_job_record(conn, tenant, job.job_id, f)
            record_group_role(conn, tenant, GROUP, job.job_id, f.finding_id, "member")
            runs.append((job.job_id, f.finding_id))
        conn.execute(
            "INSERT INTO usage_events (tenant_id, job_id, finding_id, kind, event, at) VALUES "
            "(%s, %s, %s, 'llm', %s::jsonb, now())",
            (
                str(tenant),
                GROUP,
                runs[0][1],
                json.dumps(
                    {
                        "job_id": GROUP,
                        "finding_id": runs[0][1],
                        "stage": "blue",
                        "provider": "fake",
                        "model": "fake-model",
                        "input_tokens": 3000,
                        "output_tokens": 300,
                        "cached_tokens": 0,
                        "at": "2026-10-31T00:00:00+00:00",
                    }
                ),
            ),
        )
        save_pull_request(
            conn,
            tenant,
            repo=REPO,
            number=5,
            job_id=runs[0][0],
            finding_id=runs[0][1],
            url=f"https://github.test/{REPO}/pull/5",
            branch=f"autosp/fix/{assessment}/{GROUP}",
            head_sha="commit111",
            patch_sha256="p" * 64,
            check_run_id=1,
        )
    with psycopg.connect(postgres_dsn) as conn:
        conn.execute(
            "INSERT INTO github_installations (installation_id, tenant_id) VALUES (%s, %s)",
            (installation, str(tenant)),
        )
    cfg = ServiceConfig(postgres_dsn, SECRET, "autosp[bot]", SERVICE_PRICES, tmp_path / "artifacts")
    return {
        "tenant": tenant,
        "runs": runs,
        "dsn": postgres_dsn,
        "installation": installation,
        "service": WebhookService(cfg),
        "cfg": cfg,
        "tmp": tmp_path,
    }


def event(ctx: dict[str, Any], number: int = 5, **extra: Any) -> dict[str, Any]:
    return {
        "installation": {"id": ctx["installation"]},
        "repository": {"full_name": REPO},
        "pull_request": {"number": number, **extra.pop("pr", {})},
        **extra,
    }


def approve(ctx: dict[str, Any]) -> dict[str, Any]:
    review = {
        "id": 31,
        "state": "approved",
        "commit_id": "commit111",
        "user": {"login": "alice", "type": "User"},
    }
    return event(ctx, action="submitted", review=review)


def merge(
    ctx: dict[str, Any], number: int = 5, head: str = "commit111", **pr: Any
) -> dict[str, Any]:
    return event(
        ctx,
        number,
        action="closed",
        pr={
            "merged": True,
            "head": {"sha": head},
            "merge_commit_sha": "a" * 40,
            "base": {"ref": "main"},
            **pr,
        },
    )


def states(ctx: dict[str, Any]) -> list[str]:
    with tenant_session(ctx["dsn"], ctx["tenant"]) as conn:
        rows = conn.execute("SELECT state FROM jobs ORDER BY job_id").fetchall()
    return [r[0] for r in rows]


def complete(ctx: dict[str, Any]) -> None:
    svc = ctx["service"]
    assert deliver(svc, "pull_request_review", approve(ctx)) == (200, "approval_recorded")
    assert deliver(svc, "pull_request", merge(ctx)) == (200, "completed")


def test_one_approval_and_merge_complete_every_member(seeded: dict[str, Any]) -> None:
    complete(seeded)
    assert states(seeded) == ["COMPLETED"] * 3
    with tenant_session(seeded["dsn"], seeded["tenant"]) as conn:
        approvals = conn.execute("SELECT count(*) FROM merge_approvals").fetchone()
        shared = conn.execute(
            "SELECT detail, usd FROM cost_entries WHERE detail LIKE '%%shared 1/3%%'"
        ).fetchall()
        chain = verify_chain(conn, seeded["tenant"])
        pack = evidence_pack.collect(conn, seeded["tenant"])
        bundle = compliance.collect(conn, seeded["tenant"], compliance.load_mapping())
    assert approvals == (3,) and len(shared) == 3 and chain.ok
    assert len({round(s[1], 9) for s in shared}) == 1  # an equal share each
    assert pack["prs_vs_findings"] == {"prs_opened": 1, "findings_fixed": 3}
    assert {f["group"] for f in pack["fixes_verified"]} == {GROUP}
    assert {f["pr_url"] for f in pack["fixes_verified"]} == {f"https://github.test/{REPO}/pull/5"}
    assert "3 finding(s) in 1 PR(s)" in evidence_pack.render_markdown(pack)
    assert all("merged" in f["evidence_kinds"] for f in bundle["fixes"])  # not just the PR's owner
    report = seeded["tmp"] / "artifacts" / "reports" / f"{seeded['runs'][2][0]}.md"
    text = report.read_text("utf-8")
    assert GROUP in text and "shared" in text


def test_merge_without_approval_completes_nobody(seeded: dict[str, Any]) -> None:
    outcome = deliver(seeded["service"], "pull_request", merge(seeded))
    assert outcome == (200, "merged_without_valid_approval")
    assert states(seeded) == ["MERGE_REVIEW"] * 3


def test_closed_unmerged_rejects_every_member(seeded: dict[str, Any]) -> None:
    payload = event(seeded, action="closed", pr={"merged": False})
    assert deliver(seeded["service"], "pull_request", payload) == (200, "rejected")
    assert states(seeded) == ["REJECTED"] * 3


def test_split_member_is_not_completed_by_the_group_pr(seeded: dict[str, Any]) -> None:
    job, fid = seeded["runs"][2]
    with tenant_session(seeded["dsn"], seeded["tenant"]) as conn:
        record_group_role(conn, seeded["tenant"], GROUP, job, fid, "split")
        assert len(group_members(conn, GROUP)) == 2
        assert len(group_members(conn, GROUP, include_split=True)) == 3
        assert job_group(conn, job) is None and group_job_ids(conn, job) == [job]
    complete(seeded)
    assert sorted(states(seeded)) == ["COMPLETED", "COMPLETED", "MERGE_REVIEW"]


def test_job_groups_is_append_only(seeded: dict[str, Any]) -> None:
    with pytest.raises(psycopg.Error, match="permission denied"):  # the app role has no DELETE
        with tenant_session(seeded["dsn"], seeded["tenant"]) as conn:
            conn.execute("DELETE FROM job_groups")
    with pytest.raises(psycopg.Error, match="append-only"):  # and the owner hits the trigger
        with psycopg.connect(seeded["dsn"]) as conn:
            conn.execute("DELETE FROM job_groups")


def test_job_groups_are_tenant_isolated(seeded: dict[str, Any]) -> None:
    with tenant_session(seeded["dsn"], uuid.uuid4()) as conn:
        assert group_members(conn, GROUP) == []


def test_rollback_of_one_member_rolls_back_all(seeded: dict[str, Any]) -> None:
    complete(seeded)
    repo = FakeRepo(head_tree=T1, retention="open")
    repo.prs[5]["html_url"] = f"https://github.test/{REPO}/pull/5"
    del repo.prs[6]
    job = seeded["runs"][1][0]  # not the member the PR is recorded under
    result = request_rollback(seeded["dsn"], seeded["tenant"], client(repo), job, "broke checkout")
    assert result.status == "opened"
    body = next(b for m, p, b in repo.requests if m == "POST" and p.endswith("/pulls"))["body"]
    assert "3 findings as one group" in body
    assert len(kinds(seeded["dsn"], seeded["tenant"], "rollback.opened")) == 3
    payload = merge(seeded, 9, head="revcommit", merged_by={"login": "alice", "type": "User"})
    assert deliver(seeded["service"], "pull_request", payload) == (200, "rolled_back")
    assert states(seeded) == ["ROLLED_BACK"] * 3
    with tenant_session(seeded["dsn"], seeded["tenant"]) as conn:
        statuses = [load_finding(conn, f).status for _, f in seeded["runs"]]  # type: ignore[union-attr]
        chain = verify_chain(conn, seeded["tenant"])
    assert statuses == [FindingStatus.CONFIRMED] * 3 and chain.ok
    assert len(kinds(seeded["dsn"], seeded["tenant"], "finding.reopened")) == 3


def test_abandoned_rollback_does_not_replace_the_fix_pr_in_reports(seeded: dict[str, Any]) -> None:
    complete(seeded)
    job, fid = seeded["runs"][0]
    with tenant_session(seeded["dsn"], seeded["tenant"]) as conn:
        save_pull_request(
            conn,
            seeded["tenant"],
            repo=REPO,
            number=9,
            job_id=job,
            finding_id=fid,
            url=f"https://github.test/{REPO}/pull/9",
            branch=f"autosp/rollback/a/{GROUP}",
            head_sha="rev",
            patch_sha256="r" * 64,
            check_run_id=2,
        )
        pack = evidence_pack.collect(conn, seeded["tenant"])
        bundle = compliance.collect(conn, seeded["tenant"], compliance.load_mapping())
    assert {f["pr_url"] for f in pack["fixes_verified"]} == {f"https://github.test/{REPO}/pull/5"}
    assert {f["pull_request"] for f in bundle["fixes"]} == {f"https://github.test/{REPO}/pull/5"}


def tarball() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        files = {
            p.relative_to(APP).as_posix(): p.read_bytes()
            for p in APP.rglob("*")
            if p.is_file() and "__pycache__" not in p.parts
        }
        files["app/db.py"] = FULL_FIX.encode()
        for rel, data in sorted(files.items()):
            info = tarfile.TarInfo(f"o-r-abc/{rel}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


@pytest.mark.usefixtures("docker")
def test_retention_opens_one_pr_with_every_members_test(
    seeded: dict[str, Any], gh: FakeGitHub, tmp_path: Path
) -> None:
    from tests.test_verifier import store

    gh.tarball = tarball()
    gh.next_pr = 8
    artifacts = tmp_path / "artifacts"
    with tenant_session(seeded["dsn"], seeded["tenant"]) as conn:
        for (job, fid), src in zip(seeded["runs"], REPROS, strict=True):
            f = load_finding(conn, fid)
            assert f is not None
            sha = store(artifacts, src).rsplit(":", 1)[-1]
            f.verification_record = json.dumps({"red_test_sha256": sha, "gates": []})
            save_job_record(conn, seeded["tenant"], job, f)
    cfg = dataclasses.replace(
        seeded["cfg"],
        artifact_dir=artifacts,
        github=lambda _i, _r: GitHubClient(gh.base_url, "ghs_test"),
    )
    seeded["service"] = WebhookService(cfg)
    complete(seeded)
    body = next(r.body for r in gh.requests if r.method == "POST" and r.path.endswith("/pulls"))
    assert body["head"].endswith(GROUP) and body["head"].startswith("autosp/regression-test/")
    tree = next(r.body for r in gh.requests if r.method == "POST" and r.path.endswith("/git/trees"))
    tests = [i["path"] for i in tree["tree"] if re.search(r"test_f_", i["path"])]
    assert len(tests) == 3
    assert states(seeded) == ["COMPLETED"] * 3
