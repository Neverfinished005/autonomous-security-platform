"""Task 048: a provider failure stops one finding, not the assessment, and `resume` finishes it."""

import json
import logging
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from autosp import evidence_pack, speed
from autosp.agents.model_client import FakeModelClient, ModelClient, ModelRequest, ToolCall
from autosp.agents.providers import (
    DEV_MAX_ATTEMPTS,
    AuthError,
    ProviderFactory,
    ProviderUnavailable,
    RateLimited,
    ResilientModelClient,
    TransientError,
    TransportResult,
)
from autosp.cli import build_parser
from autosp.cost_report import OUTCOME_BY_STATE
from autosp.db import create_tenant, tenant_session, verify_chain
from autosp.github.client import GitHubClient
from autosp.pipeline import (
    PipelineConfig,
    PipelineDeps,
    ScopeError,
    _Breaker,
    resume_scope,
    run_pipeline,
    run_resume,
)
from autosp.state_machine import Job, State
from autosp.tenant_policy import TenantPolicy
from tests.fake_github import FakeGitHub, fake_github
from tests.test_blue import patch_script
from tests.test_grouping import APP, FULL_FIX, GROUPED, PASSING, PRICES, REPROS, SARIF, prs
from tests.test_providers import ScriptedTransport, ok
from tests.test_red import script_for

ALONE = TenantPolicy(retention="off")
REQUEST = ModelRequest("red", "system prompt SECRET-PROMPT", (), ("finish",))


# ---------- every retry shows the real error ----------


def resilient(script: list[object], **kw: Any) -> tuple[ResilientModelClient, list[dict[str, Any]]]:
    client = ResilientModelClient(
        ScriptedTransport(script), sleep=lambda _s: None, jitter=lambda: 1.0, **kw
    )
    events: list[dict[str, Any]] = []
    client.on_retry = events.append
    return client, events


def test_each_retry_reports_the_status_and_whether_retry_after_was_used() -> None:
    client, events = resilient(
        [
            RateLimited("HTTP 429", 7.0),
            TransientError("HTTP 503"),
            TransientError("connection error or timeout"),
            ok(),
        ]
    )
    client.complete(REQUEST)
    assert [e["error"] for e in events] == ["HTTP 429", "HTTP 503", "connection error or timeout"]
    assert [e["attempt"] for e in events] == [1, 2, 3]
    assert events[0]["retry_after_honoured"] is True and events[0]["wait_s"] == 7.0
    assert events[1]["retry_after_honoured"] is False and events[1]["stage"] == "red"


def test_auth_errors_are_never_retried() -> None:
    client, events = resilient([AuthError("HTTP 401: check the key"), ok()])
    with pytest.raises(AuthError):
        client.complete(REQUEST)
    assert events == []


def test_exhausted_retries_carry_the_last_error() -> None:
    client, events = resilient([TransientError("HTTP 503")] * 3, max_attempts=3)
    with pytest.raises(ProviderUnavailable) as err:
        client.complete(REQUEST)
    assert err.value.last_error == "HTTP 503" and err.value.attempts == 3
    assert len(events) == 2


def test_logs_show_the_status_but_no_prompt(caplog: pytest.LogCaptureFixture) -> None:
    client, events = resilient([RateLimited("HTTP 429"), ok()])
    with caplog.at_level(logging.WARNING, logger="autosp.agents.providers"):
        client.complete(REQUEST)
    assert "HTTP 429" in caplog.text and "stage=red" in caplog.text
    assert "SECRET-PROMPT" not in caplog.text and "SECRET-PROMPT" not in json.dumps(events)


def test_eight_attempts_stay_within_the_total_wait() -> None:
    waits: list[float] = []
    client = ResilientModelClient(
        ScriptedTransport([RateLimited("HTTP 429")] * DEV_MAX_ATTEMPTS),
        sleep=waits.append,
        jitter=lambda: 1.0,  # the longest each wait can be
        max_attempts=DEV_MAX_ATTEMPTS,
        max_delay=60.0,
    )
    with pytest.raises(ProviderUnavailable):
        client.complete(REQUEST)
    assert sum(waits) <= 120.0 and len(waits) >= 6


def test_only_the_dev_provider_gets_the_longer_budget() -> None:
    class Transport:
        provider = "x"

        def __init__(self, model: str, api_key: str) -> None:
            pass

        def send(self, request: ModelRequest) -> TransportResult:
            raise NotImplementedError

    dev = ProviderFactory("gemini", "m", "k", Transport)("red")
    paid = ProviderFactory("anthropic", "m", "k", Transport)("red")
    assert isinstance(dev, ResilientModelClient) and isinstance(paid, ResilientModelClient)
    assert (dev.max_attempts, dev.max_delay) == (8, 60.0)
    assert (paid.max_attempts, paid.max_delay) == (5, 30.0)


def test_breaker_trips_after_three_in_a_row_and_resets_on_a_success() -> None:
    from autosp.pipeline import FindingRun
    from autosp.usage import UsageLog
    from tests.test_red import sqli_finding

    def run(state: State) -> FindingRun:
        return FindingRun(sqli_finding(), Job("j", state=state), UsageLog())

    breaker = _Breaker()
    for state in (State.INTERRUPTED, State.INTERRUPTED, State.MERGE_REVIEW, State.INTERRUPTED):
        breaker.note(run(state))
    assert breaker.failures == 1 and not breaker.tripped
    breaker.note(run(State.INTERRUPTED))
    breaker.note(run(State.INTERRUPTED))
    assert breaker.tripped


def test_cli_has_resume_and_reports_treat_interrupted_as_no_result() -> None:
    args = build_parser().parse_args(
        ["resume", "--tenant", str(uuid.uuid4()), "--assessment", "a", "--repo", "."]
    )
    assert args.command == "resume"
    assert OUTCOME_BY_STATE["INTERRUPTED"] == "interrupted"


# ---------- failure at each stage: scripted models, real sandbox, real Postgres ----------


class Down:
    """A model client whose provider has run out of retries."""

    def complete(self, request: ModelRequest) -> Any:
        raise ProviderUnavailable("provider down", "HTTP 429", 8, 118.0)


DOWN = "down"


def sequence(red: list[Any], blue: list[Any], advisor: list[Any] | None = None) -> Any:
    queues = {"red": iter(red), "blue": iter(blue), "advisor": iter(advisor or [])}

    def make(stage: str) -> ModelClient:
        item = next(queues[stage])
        if item == DOWN:
            return Down()
        if isinstance(item, str):
            return FakeModelClient(script_for(item, "string-built SQL"))
        return FakeModelClient(item)

    return make


FIX = patch_script(content=FULL_FIX)
# Runs all three sinks: resume may take the findings in another order than the first run, and a
# test only counts for the finding whose line it runs (Task 059).
ALL_SINKS = """\
import sqlite3
import unittest

from app.db import find_coupon, find_order, find_user, init_db


class Repro(unittest.TestCase):
    def test_injection_payload_returns_no_rows(self):
        conn = sqlite3.connect(":memory:")
        init_db(conn)
        payload = "x' OR '1'='1"
        rows = find_user(conn, payload) + find_order(conn, payload) + find_coupon(conn, payload)
        self.assertEqual(rows, [], "injection payload returned rows")
"""


@pytest.fixture
def ctx(postgres_dsn: str, tmp_path: Path) -> Iterator[dict[str, Any]]:
    tenant = uuid.uuid4()
    with tenant_session(postgres_dsn, tenant) as conn:
        create_tenant(conn, tenant, f"res-{tenant.hex[:8]}")
    with fake_github() as gh:
        yield {
            "dsn": postgres_dsn,
            "tenant": tenant,
            "tmp": tmp_path,
            "gh": gh,
            "assessment": f"a-{uuid.uuid4().hex[:6]}",
        }


def setup(ctx: dict[str, Any], make: Any, policy: TenantPolicy, **kw: Any) -> tuple[Any, Any]:
    cfg = PipelineConfig(
        tenant_id=ctx["tenant"],
        project_id="p",
        assessment_id=ctx["assessment"],
        repo=APP,
        authorization_basis="design-partner-scope-001",
        artifact_dir=ctx["tmp"] / "artifacts",
        prices=PRICES,
        authorized_paths=("app/*",),
        github_repo="o/r",
        tenant_policy=policy,
        **kw,
    )
    gh: FakeGitHub = ctx["gh"]
    deps = PipelineDeps(ctx["dsn"], make, github=GitHubClient(gh.base_url, gh.installation_token))
    return cfg, deps


def run(
    ctx: dict[str, Any],
    make: Any,
    policy: TenantPolicy = ALONE,
    sarif: bytes | None = None,
    **kw: Any,
) -> Any:
    cfg, deps = setup(ctx, make, policy, **kw)
    return run_pipeline(sarif or SARIF.read_bytes(), cfg, deps)


def audit(ctx: dict[str, Any], kind: str) -> list[dict[str, Any]]:
    with tenant_session(ctx["dsn"], ctx["tenant"]) as conn:
        rows = conn.execute("SELECT entry FROM audit_log WHERE kind = %s ORDER BY seq", (kind,))
        return [r[0] for r in rows.fetchall()]


@pytest.mark.usefixtures("docker")
def test_red_failure_stops_that_finding_only_and_resume_finishes_it(ctx: dict[str, Any]) -> None:
    result = run(ctx, sequence([REPROS[0], DOWN, REPROS[2]], [FIX, FIX]))
    assert [r.job.state for r in result.runs] == [
        State.MERGE_REVIEW,
        State.INTERRUPTED,
        State.MERGE_REVIEW,
    ]
    assert len(prs(ctx["gh"])) == 2
    stopped = result.runs[1]
    assert stopped.pr is None and stopped.verification is None
    assert stopped.finding.finding_id not in " ".join(p["body"] for p in prs(ctx["gh"]))
    (down,) = audit(ctx, "provider.unavailable")
    assert down["last_error"] == "HTTP 429" and down["attempts"] == 8
    assert audit(ctx, "job.interrupted")[0]["job_id"] == stopped.job.job_id
    assert stopped.report_paths is not None

    with tenant_session(ctx["dsn"], ctx["tenant"]) as conn:
        pack = evidence_pack.collect(conn, ctx["tenant"])
        report = speed.collect(conn)
    assert [n["job_id"] for n in pack["interrupted"]] == [stopped.job.job_id]
    assert pack["in_progress"] == [] and report.not_completed.get("INTERRUPTED") == 1
    assert "provider failure" in evidence_pack.render_markdown(pack)
    assert all(stopped.job.job_id != f["job_id"] for f in pack["verified_awaiting_review"])

    cfg, deps = setup(ctx, sequence([REPROS[1]], [FIX]), ALONE)
    before = len(prs(ctx["gh"]))
    resumed = run_resume(cfg, deps)
    (again,) = resumed.runs
    assert again.job.job_id == stopped.job.job_id and again.job.state is State.MERGE_REVIEW
    assert len(prs(ctx["gh"])) == before + 1  # only that finding; finished work is untouched
    assert audit(ctx, "assessment.resumed")[0]["job_ids"] == [stopped.job.job_id]
    with tenant_session(ctx["dsn"], ctx["tenant"]) as conn:
        moved = conn.execute(
            "SELECT DISTINCT job_id FROM job_transitions WHERE from_state = 'INTERRUPTED'"
        ).fetchall()
        chain = verify_chain(conn, ctx["tenant"])
    assert moved == [(stopped.job.job_id,)] and chain.ok

    with pytest.raises(ScopeError, match="nothing to resume"):  # safe to run twice
        run_resume(cfg, deps)


@pytest.mark.usefixtures("docker")
def test_blue_failure_stops_that_finding_only(ctx: dict[str, Any]) -> None:
    result = run(ctx, sequence(REPROS, [FIX, DOWN, FIX]))
    assert [r.job.state for r in result.runs] == [
        State.MERGE_REVIEW,
        State.INTERRUPTED,
        State.MERGE_REVIEW,
    ]
    assert len(prs(ctx["gh"])) == 2


@pytest.mark.usefixtures("docker")
def test_group_member_failing_in_red_leaves_the_rest_keep_the_group(ctx: dict[str, Any]) -> None:
    result = run(ctx, sequence([REPROS[0], DOWN, REPROS[2]], [FIX]), GROUPED)
    assert [r.job.state for r in result.runs] == [
        State.MERGE_REVIEW,
        State.INTERRUPTED,
        State.MERGE_REVIEW,
    ]
    (pr,) = prs(ctx["gh"])
    assert "for 2 CWE-89 findings" in pr["title"]
    assert result.runs[1].finding.finding_id not in pr["body"]
    assert audit(ctx, "group.left")[0]["reason"] == "provider unavailable during RED"


@pytest.mark.usefixtures("docker")
def test_group_blue_failure_interrupts_every_member_with_no_pr_then_resume_regroups(
    ctx: dict[str, Any],
) -> None:
    result = run(ctx, sequence(REPROS, [DOWN]), GROUPED)
    assert [r.job.state for r in result.runs] == [State.INTERRUPTED] * 3
    assert prs(ctx["gh"]) == []
    assert audit(ctx, "group.completed")[-1]["outcome"] == "INTERRUPTED"

    cfg, deps = setup(ctx, sequence([ALL_SINKS] * 3, [FIX]), GROUPED)
    resumed = run_resume(cfg, deps)
    assert [r.job.state for r in resumed.runs] == [State.MERGE_REVIEW] * 3
    (pr,) = prs(ctx["gh"])
    assert "for 3 CWE-89 findings" in pr["title"]


@pytest.mark.usefixtures("docker")
def test_failed_advisor_keeps_the_outcome_and_loses_only_the_advice(ctx: dict[str, Any]) -> None:
    result = run(ctx, sequence([PASSING, PASSING, PASSING], [], [DOWN, DOWN, DOWN]), advise=True)
    assert [r.job.state for r in result.runs] == [State.CLOSED_INCONCLUSIVE] * 3
    assert any("Recommendation not made" in n for n in result.runs[0].notes)
    assert audit(ctx, "job.interrupted") == []


@pytest.mark.usefixtures("docker")
def test_retries_are_audited_with_the_job_and_counted_in_the_report(ctx: dict[str, Any]) -> None:
    def make(stage: str) -> ModelClient:
        script: list[object] = [RateLimited("HTTP 429"), ok(ToolCall("finish", {}))]
        return ResilientModelClient(ScriptedTransport(script), sleep=lambda _s: None)

    result = run(ctx, make)
    entries = audit(ctx, "provider.retry")
    assert [e["error"] for e in entries] == ["HTTP 429"] * 3
    assert entries[0]["job_id"] == result.runs[0].job.job_id and entries[0]["stage"] == "red"
    md, js = result.runs[0].report_paths
    assert json.loads(js.read_text("utf-8"))["provider_retries"] == 1
    assert "Model calls retried: 1" in md.read_text("utf-8")


def five_findings() -> bytes:
    data = json.loads(SARIF.read_text("utf-8"))
    results = data["runs"][0]["results"]
    for n, line in enumerate((38, 42)):
        extra = json.loads(json.dumps(results[0]))
        extra["locations"][0]["physicalLocation"]["region"]["startLine"] = line
        extra["fingerprints"]["matchBasedId/v1"] = f"4a10c0de0000{line:04d}"
        extra["message"]["text"] = f"extra finding {n}"
        results.append(extra)
    return json.dumps(data).encode()


def test_breaker_stops_calling_and_resume_picks_up_what_never_started(ctx: dict[str, Any]) -> None:
    calls: list[str] = []

    def make(stage: str) -> ModelClient:
        calls.append(stage)
        return Down()

    result = run(ctx, make, sarif=five_findings())
    assert [r.job.state for r in result.runs] == [State.INTERRUPTED] * 5
    assert len(calls) == 3  # the last two never called the provider
    reasons = [e["reason"] for e in audit(ctx, "job.interrupted")]
    assert reasons[:3] == ["provider unavailable"] * 3
    assert all(r.startswith("not started") for r in reasons[3:])
    with tenant_session(ctx["dsn"], ctx["tenant"]) as conn:
        pending = conn.execute("SELECT count(*) FROM jobs WHERE state = 'INTERRUPTED'").fetchone()
    assert pending == (5,)


def test_resume_uses_the_recorded_scope_and_refuses_an_unknown_assessment(
    ctx: dict[str, Any],
) -> None:
    run(ctx, lambda _stage: Down())
    assert resume_scope(ctx["dsn"], ctx["tenant"], ctx["assessment"]) == (
        "design-partner-scope-001",
        ("app/*",),
    )
    with pytest.raises(ScopeError, match="no recorded authorization"):
        resume_scope(ctx["dsn"], ctx["tenant"], "never-ran")
