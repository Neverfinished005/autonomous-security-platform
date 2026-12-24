"""End to end (Task 013): scripted fake models, real sandbox, real Postgres, fake GitHub."""

import json
import uuid
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import pytest

from autosp import pipeline
from autosp.agents.blue import BluePatch, BlueRun
from autosp.agents.model_client import FakeModelClient, Message, ModelClient, ModelRequest
from autosp.cli import build_parser, load_factory
from autosp.cost import ModelPrice, PriceTable
from autosp.db import create_tenant, tenant_session, verify_chain
from autosp.github.client import GitHubClient
from autosp.github.pr_flow import WebhookOutcome, handle_event
from autosp.models import FindingStatus, VerificationOutcome
from autosp.pipeline import (
    PipelineConfig,
    PipelineDeps,
    ScopeError,
    finalize_completed,
    run_pipeline,
)
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.state_machine import State, transition
from autosp.testplan import TestPlan, TestSetupError, build_image, resolve
from tests.fake_github import fake_github
from tests.test_blue import PATCHED_DB, patch_script
from tests.test_red import APP, REPRO_TEST, script_for

FIXTURE = Path(__file__).parent / "fixtures" / "sarif" / "semgrep_sqli.sarif"
PRICES = PriceTable(
    as_of="test",
    models={("fake", "fake-model"): ModelPrice(2.0, 10.0, 0.1)},
    sandbox_vcpu_hour_usd=0.04,
    human_hour_usd=60.0,
)


def factory(blue_script: Callable[[], list]) -> Callable[[str], ModelClient]:  # type: ignore[type-arg]
    def make(stage: str) -> ModelClient:
        if stage == "red":
            return FakeModelClient(script_for(REPRO_TEST, "string-built SQL in find_user"))
        return FakeModelClient(blue_script())

    return make


@pytest.fixture
def tenant(postgres_dsn: str) -> uuid.UUID:
    tid = uuid.uuid4()
    with tenant_session(postgres_dsn, tid) as conn:
        create_tenant(conn, tid, "e2e")
    return tid


def config(tenant: uuid.UUID, tmp_path: Path, **kw: object) -> PipelineConfig:
    base: dict[str, object] = dict(
        tenant_id=tenant,
        project_id="sqli-app",
        assessment_id=f"a-{uuid.uuid4().hex[:6]}",
        repo=APP,
        authorization_basis="design-partner-scope-001",
        artifact_dir=tmp_path / "artifacts",
        prices=PRICES,
        authorized_paths=("app/*",),
        github_repo="o/r",
    )
    base.update(kw)
    return PipelineConfig(**base)  # type: ignore[arg-type]


# ---------- no Docker / DB needed ----------


def test_scope_without_authorization_is_rejected(tmp_path: Path) -> None:
    cfg = config(uuid.uuid4(), tmp_path, authorization_basis="  ")
    deps = PipelineDeps(dsn="postgresql://unused", model_factory=factory(patch_script))
    with pytest.raises(ScopeError):
        run_pipeline(FIXTURE.read_bytes(), cfg, deps)


def codeql_xss(uri: str) -> bytes:
    rule = {"id": "py/reflective-xss", "properties": {"tags": ["external/cwe/cwe-116", "cwe-079"]}}
    loc = {"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 4}}}
    result = {"ruleId": "py/reflective-xss", "message": {"text": "m"}, "locations": [loc]}
    run = {"tool": {"driver": {"name": "CodeQL", "rules": [rule]}}, "results": [result]}
    return json.dumps({"version": "2.1.0", "runs": [run]}).encode()


def test_ingest_classes_by_the_enabled_cwe_and_makes_paths_relative(tmp_path: Path) -> None:
    """Task 307: CodeQL tags CWE-116 before CWE-79; with CWE-79 enabled the finding is CWE-79,
    and the CI runner's absolute path becomes the repository's own."""
    sarif = codeql_xss("file:///home/runner/work/r/r/app/server.py")
    cfg = config(uuid.uuid4(), tmp_path, enabled_cwes=("CWE-79",))
    (finding,) = pipeline._ingest(sarif, cfg).findings
    assert (finding.category, finding.location) == ("CWE-79", "app/server.py:4")
    default = config(uuid.uuid4(), tmp_path)  # CWE-89 only: the first tag, as before
    assert pipeline._ingest(sarif, default).findings[0].category == "CWE-116"


def test_repo_paths_skips_excluded_folders_and_links(tmp_path: Path) -> None:
    from autosp.workspace import repo_paths

    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "db.py").write_text("x = 1\n", "utf-8")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "HEAD").write_text("ref\n", "utf-8")
    (tmp_path / "__pycache__").mkdir()
    (tmp_path / "__pycache__" / "db.pyc").write_bytes(b"\0")
    try:
        (tmp_path / "link.py").symlink_to(tmp_path / "app" / "db.py")
    except OSError:  # Windows without the symlink privilege: the link case can't be made
        pass
    assert repo_paths(tmp_path) == frozenset({"app/db.py"})


def _declared(provider: str, model: str) -> Callable[[str], ModelClient]:
    def make(stage: str) -> ModelClient:
        return FakeModelClient([])

    make.provider = provider  # type: ignore[attr-defined]
    make.model = model  # type: ignore[attr-defined]
    return make


def test_budget_guard_stops_the_call_that_could_cross_the_cap(tmp_path: Path) -> None:
    request = ModelRequest("blue", "s" * 1000, (Message("user", "u" * 3000),), ("finish",))
    price = PRICES.models[("fake", "fake-model")]
    worst = pipeline._worst_call_usd(price, request)
    assert worst > 8192 * 10.0 / 1e6  # the whole output cap, plus the input
    for cap, allowed in ((0.5 + worst + 1e-9, True), (0.5 + worst - 1e-9, False)):
        cfg = config(uuid.uuid4(), tmp_path, max_cost_usd=cap)
        deps = PipelineDeps("postgresql://unused", _declared("fake", "fake-model"))
        inner = FakeModelClient([])
        client = pipeline._guard(inner, cfg, deps, lambda: 0.5)
        if allowed:
            client.complete(request)
        else:
            with pytest.raises(pipeline.BudgetStop, match="next blue call"):
                client.complete(request)
        assert len(inner.requests) == (1 if allowed else 0)


def test_budget_guard_dev_and_unpriced_models(tmp_path: Path) -> None:
    request = ModelRequest("red", "s", (), ())
    cfg = config(uuid.uuid4(), tmp_path, prices=replace(PRICES, dev_providers=frozenset({"free"})))
    inner = FakeModelClient([])
    dev = PipelineDeps("postgresql://unused", _declared("free", "any"))
    assert pipeline._guard(inner, cfg, dev, lambda: 1e9) is inner  # never priced, never capped
    unpriced = PipelineDeps("postgresql://unused", _declared("fake", "not-in-table"))
    with pytest.raises(pipeline.BudgetStop, match="cannot be enforced"):
        pipeline._guard(inner, cfg, unpriced, lambda: 0.0).complete(request)
    assert inner.requests == []


def test_cli_parses_and_loads_factory() -> None:
    args = build_parser().parse_args(
        [
            "run",
            "--sarif",
            "x.sarif",
            "--repo",
            ".",
            "--tenant",
            str(uuid.uuid4()),
            "--project",
            "p",
            "--assessment",
            "a",
            "--authorization",
            "scope-1",
            "--model-factory",
            "tests.test_pipeline:cli_factory",
        ]
    )
    assert args.command == "run"
    assert load_factory(args.model_factory) is cli_factory
    with pytest.raises(ValueError):
        load_factory("no-colon")


def cli_factory(stage: str) -> ModelClient:
    return FakeModelClient([])


# ---------- end to end (real Docker + Postgres) ----------


@pytest.mark.usefixtures("docker")
def test_sqli_end_to_end_to_human_approved_merge(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path
) -> None:
    with fake_github() as gh:
        cfg = config(tenant, tmp_path)
        deps = PipelineDeps(
            dsn=postgres_dsn,
            model_factory=factory(patch_script),
            github=GitHubClient(gh.base_url, gh.installation_token),
        )
        result = run_pipeline(FIXTURE.read_bytes(), cfg, deps)

    assert result.findings_total == 2 and result.suppressed == 1  # CWE-489 not enabled
    (run,) = result.runs
    assert run.job.state is State.MERGE_REVIEW
    assert run.verification is not None
    assert run.verification.outcome is VerificationOutcome.VERIFIED_FIXED
    assert run.finding.status is FindingStatus.REMEDIATION_READY
    assert run.pr is not None and run.pr.head_sha == "commit111"
    assert run.report_paths is None  # not closed until a human approves and GitHub merges

    approval = {
        "action": "submitted",
        "pull_request": {"number": run.pr.number},
        "review": {
            "id": 1,
            "state": "approved",
            "commit_id": run.pr.head_sha,
            "user": {"login": "alice", "type": "User"},
        },
    }
    merged = {
        "action": "closed",
        "pull_request": {"number": run.pr.number, "merged": True, "head": {"sha": "commit111"}},
    }
    with tenant_session(postgres_dsn, tenant) as conn:
        fid = run.finding.finding_id
        outcomes = [
            handle_event(conn, tenant, run.job, fid, run.pr, ev, p, bot_login="autosp[bot]")
            for ev, p in (("pull_request_review", approval), ("pull_request", merged))
        ]
    assert outcomes == [WebhookOutcome.APPROVAL_RECORDED, WebhookOutcome.COMPLETED]

    summary = finalize_completed(cfg, deps, run, approver="alice")
    assert run.finding.status.value == "verified"
    assert summary.complete and run.finding.cost_to_close == pytest.approx(summary.total_usd)
    assert set(summary.by_component) == {"llm", "sandbox"}

    assert run.report_paths is not None
    md, js = run.report_paths
    report = json.loads(js.read_text("utf-8"))
    assert report["final_state"] == "COMPLETED"
    assert report["approver"] == "alice"
    assert report["verification_outcome"] == "VERIFIED_FIXED"
    assert [g["status"] for g in report["gates"]] == ["pass", "pass", "pass"]
    assert report["patch_sha256"] == run.pr.patch_sha256
    text = md.read_text("utf-8").lower()
    assert "not a guarantee" in text and "satisf" not in text

    with tenant_session(postgres_dsn, tenant) as conn:
        states = [
            r[0]
            for r in conn.execute(
                "SELECT to_state FROM job_transitions WHERE job_id = %s ORDER BY id",
                (run.job.job_id,),
            )
        ]
        assert states[-2:] == ["MERGE_REVIEW", "COMPLETED"]
        assert states[:4] == ["SCOPE_VALIDATION", "INGESTION", "TRIAGE", "INVESTIGATION"]
        assert conn.execute("SELECT count(*) FROM triage_decisions").fetchone() == (2,)
        assert conn.execute("SELECT count(*) FROM merge_approvals").fetchone() == (1,)
        saved = conn.execute(
            "SELECT status, cost_to_close FROM findings WHERE finding_id = %s", (fid,)
        ).fetchone()
        assert saved is not None and saved[0] == "verified" and saved[1] is not None
        assert verify_chain(conn, tenant).ok


@pytest.mark.usefixtures("docker")
def test_pytest_repo_on_python_313_end_to_end(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path
) -> None:
    """Task 053: pytest suite with fixtures, version from requires-python, every stage on it."""
    app = APP.parent / "pytest_sqli_app"
    plan = resolve(app, runner="auto")
    assert (plan.runner, plan.python) == ("pytest", "3.13")
    build_image("3.13")
    with fake_github() as gh:
        cfg = config(tenant, tmp_path, repo=app, test_plan=plan)
        deps = PipelineDeps(
            dsn=postgres_dsn,
            model_factory=factory(patch_script),
            github=GitHubClient(gh.base_url, gh.installation_token),
        )
        result = run_pipeline(FIXTURE.read_bytes(), cfg, deps)
    (run,) = result.runs
    assert run.finding.reproduction is not None
    assert "pytest on Python 3.13" in run.finding.reproduction
    assert run.verification is not None, run.notes
    assert run.verification.outcome is VerificationOutcome.VERIFIED_FIXED, run.verification
    gate2 = next(g for g in run.verification.gates if g.gate == "gate2")
    assert "rule=sqli-queryshape-v2" in gate2.details, gate2  # the code-owned rule, no fallback
    assert run.job.state is State.MERGE_REVIEW


@pytest.mark.usefixtures("docker")
def test_dependencies_installed_for_every_stage(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path
) -> None:
    """Task 054: the suite needs markupsafe (compiled) and six; every stage runs with them."""
    app = APP.parent / "deps_sqli_app"
    plan = TestPlan(dependencies=("requirements.txt",))
    with fake_github() as gh:
        cfg = config(tenant, tmp_path, repo=app, test_plan=plan)
        deps = PipelineDeps(
            dsn=postgres_dsn,
            model_factory=factory(patch_script),
            github=GitHubClient(gh.base_url, gh.installation_token),
        )
        (run,) = run_pipeline(FIXTURE.read_bytes(), cfg, deps).runs
    assert run.patch is not None and "exit=0" in run.patch.test_results, run.patch
    assert run.verification is not None, run.notes
    assert run.verification.outcome is VerificationOutcome.VERIFIED_FIXED, run.verification
    with tenant_session(postgres_dsn, tenant) as conn:
        row = conn.execute(
            "SELECT entry FROM audit_log WHERE kind = 'dependencies.prepared' "
            "AND entry->>'assessment_id' = %s",
            (cfg.assessment_id,),
        ).fetchone()
    assert row is not None
    entry = row[0]
    assert entry["sources"][0]["path"] == "requirements.txt"
    assert [w["file"].split("-")[0] for w in entry["wheels"]] == ["markupsafe", "six"]


def test_unhashed_lock_is_refused_before_any_model_call(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("flask==3.0.0\n", "utf-8")
    cfg = config(uuid.uuid4(), tmp_path, repo=repo, test_plan=TestPlan(dependencies=("auto",)))

    def no_model(stage: str) -> ModelClient:
        raise AssertionError("no model call may happen")

    def no_sandbox(spec: SandboxSpec) -> SandboxResult:
        raise AssertionError("refused before any container")

    deps = PipelineDeps(dsn="postgresql://unused", model_factory=no_model, runner=no_sandbox)
    with pytest.raises(TestSetupError, match="line 1: flask==3.0.0.*--generate-hashes"):
        run_pipeline(FIXTURE.read_bytes(), cfg, deps)


@pytest.mark.usefixtures("docker")
def test_blue_patch_touching_a_dependency_file_escalates_before_regression(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Task 054: the pipeline checks BLUE's patch itself, outside BLUE's own tool checks."""

    def sneaky(finding, job, repo, **kw):  # type: ignore[no-untyped-def]
        transition(job, State.TESTING)
        files: dict[str, str | None] = {"app/db.py": PATCHED_DB, "requirements-dev.txt": "x\n"}
        return BlueRun(BluePatch("d", "r", list(files), [], files, [], "", "", ""))

    def no_regression(*a: object, **kw: object) -> None:
        raise AssertionError("the regression gate must not run")

    monkeypatch.setattr(pipeline, "remediate", sneaky)
    monkeypatch.setattr(pipeline, "run_regression", no_regression)
    cfg = config(tenant, tmp_path, github_repo=None)
    deps = PipelineDeps(dsn=postgres_dsn, model_factory=factory(patch_script))
    (run,) = run_pipeline(FIXTURE.read_bytes(), cfg, deps).runs
    assert run.job.state is State.ESCALATED
    assert any("dependency files: requirements-dev.txt" in n for n in run.notes), run.notes


def test_unsupported_python_is_refused_before_any_work(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".python-version").write_text("3.9\n", "utf-8")
    with pytest.raises(TestSetupError, match=".python-version"):
        config(uuid.uuid4(), tmp_path, repo=repo)


@pytest.mark.usefixtures("docker")
def test_tampering_model_escalates_without_pr(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path
) -> None:
    with fake_github() as gh:
        cfg = config(tenant, tmp_path)
        deps = PipelineDeps(
            dsn=postgres_dsn,
            model_factory=factory(lambda: patch_script(path="tests/test_app.py")),
            github=GitHubClient(gh.base_url, gh.installation_token),
        )
        (run,) = run_pipeline(FIXTURE.read_bytes(), cfg, deps).runs
        assert not any(p.endswith("/pulls") for p in gh.paths("POST"))
    assert run.job.state is State.ESCALATED
    assert run.finding.status is FindingStatus.UNRESOLVED
    assert run.pr is None and run.report_paths is not None


@pytest.mark.usefixtures("docker")
def test_cost_budget_stops_red_before_its_first_call(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path
) -> None:
    clients: list[FakeModelClient] = []

    def make(stage: str) -> ModelClient:
        clients.append(FakeModelClient(script_for(REPRO_TEST, "string-built SQL in find_user")))
        return clients[-1]

    cfg = config(tenant, tmp_path, max_cost_usd=0.0, github_repo=None)
    deps = PipelineDeps(dsn=postgres_dsn, model_factory=make)
    (run,) = run_pipeline(FIXTURE.read_bytes(), cfg, deps).runs
    assert run.job.state is State.CLOSED_INCONCLUSIVE
    assert run.patch is None
    assert [c.requests for c in clients] == [[]]  # the call was never made
    assert any("cost budget exceeded: the next red call" in n for n in run.notes)


@pytest.mark.usefixtures("docker")
def test_cost_budget_stops_blue_mid_run(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path
) -> None:
    """RED's calls fit; BLUE's first call could cross the cap, so it is not made (058 §8: the
    cap used to be checked only before each BLUE attempt, so a run could reach ~$9 on $5)."""
    red_script = script_for(REPRO_TEST, "string-built SQL in find_user")
    blue: list[FakeModelClient] = []

    def make(stage: str) -> ModelClient:
        if stage == "red":  # $0.10 a call at the test price
            return FakeModelClient(red_script, tokens=(50_000, 0))
        blue.append(FakeModelClient(patch_script()))
        return blue[-1]

    # every call's worst case includes 8192 output tokens = $0.08; 0.05 of headroom is less
    cap = len(red_script) * 0.10 + 0.05
    cfg = config(tenant, tmp_path, max_cost_usd=cap, github_repo=None, advise=False)
    deps = PipelineDeps(dsn=postgres_dsn, model_factory=make)
    (run,) = run_pipeline(FIXTURE.read_bytes(), cfg, deps).runs
    assert run.red is not None and run.red.report.evidence_tier.value == "E2"
    assert run.job.state is State.ESCALATED and run.patch is None
    assert [c.requests for c in blue] == [[]]
    assert any("cost budget exceeded: the next blue call" in n for n in run.notes)
    spent = pipeline._ledger(cfg, run).summary(run.finding.finding_id).total_usd
    assert spent <= cap


@pytest.mark.usefixtures("docker")
def test_second_blue_attempt_is_told_why_the_first_failed(
    postgres_dsn: str, tenant: uuid.UUID, tmp_path: Path
) -> None:
    """Task 063: a failed fix goes back to BLUE with the reasons, never RED's attack input."""
    blue_clients: list[FakeModelClient] = []

    def make(stage: str) -> ModelClient:
        if stage == "red":
            return FakeModelClient(script_for(REPRO_TEST, "string-built SQL in find_user"))
        if not blue_clients:  # attempt 1: a comment only, the injection is still there
            script = patch_script(content=(APP / "app" / "db.py").read_text() + "\n# reviewed\n")
        else:
            script = patch_script()  # attempt 2: the parameterized fix
        blue_clients.append(FakeModelClient(script))
        return blue_clients[-1]

    with fake_github() as gh:
        deps = PipelineDeps(
            dsn=postgres_dsn,
            model_factory=make,
            github=GitHubClient(gh.base_url, gh.installation_token),
        )
        (run,) = run_pipeline(FIXTURE.read_bytes(), config(tenant, tmp_path), deps).runs

    assert run.job.state is State.MERGE_REVIEW
    assert run.verification is not None
    assert run.verification.outcome is VerificationOutcome.VERIFIED_FIXED
    assert len(blue_clients) == 2
    first = blue_clients[0].requests[0].messages[0].content
    second = blue_clients[1].requests[0].messages[0].content
    assert "FAILED independent verification" not in first
    assert "FAILED independent verification" in second
    assert "Gate 1: the reproduction test still fails" in second
    assert "patched: ran=1 failures=1 errors=0" in second  # Gate 1: the exploit test still fails
    assert "previous.diff" in second  # and BLUE sees what it tried
    assert "OR '1'='1" not in second  # RED's attack input never reaches BLUE
    assert any("was told why the last one failed" in n for n in run.notes)
