"""D-117: an answer with no tool call, a refusal or a cut-off answer is never a finish or a pass."""

import json
from pathlib import Path
from typing import Any

import pytest

from autosp.agents.advisor import advise
from autosp.agents.model_client import FakeModelClient, NoCall
from autosp.agents.providers import ModelRefused, ProviderUnavailable
from autosp.agents.red import MAX_STEPS, EvidenceTier, reproduce
from autosp.pipeline import FindingRun, _Breaker
from autosp.state_machine import Job, State
from autosp.usage import LlmUsage, UsageLog
from tests import test_blue as blue
from tests import test_red as red
from tests.test_grouping import APP, GROUPED, PASSING, REPROS, prs
from tests.test_provider_resilience import FIX, audit, ctx, run, sequence  # noqa: F401 (fixture)

RECOVERABLE = [NoCall.NO_TOOL_CALL, NoCall.CUT_OFF]
UNUSABLE = [*RECOVERABLE, NoCall.REFUSED]


# ---------- each agent, scripted answers ----------


@pytest.mark.parametrize("answer", RECOVERABLE)
def test_red_is_told_and_goes_on(tmp_path: Path, answer: NoCall) -> None:
    script: list[Any] = [answer, *red.script_for(red.REPRO_TEST, "string-built SQL")]
    _, result, client, usage = red.go(tmp_path, script)
    assert result.tool_log[0] == answer.value and "finish: ok" in result.tool_log
    told = client.requests[1].messages[-1]
    assert told.role == "user" and "nothing" in told.content
    assert sum(isinstance(e, LlmUsage) for e in usage.events) == len(client.requests)


@pytest.mark.parametrize("answer", RECOVERABLE)
def test_red_with_only_unusable_answers_proves_nothing(tmp_path: Path, answer: NoCall) -> None:
    script: list[Any] = [answer] * MAX_STEPS
    _, result, client, _ = red.go(tmp_path, script)
    assert len(client.requests) == MAX_STEPS  # inside the usual step budget
    assert result.report.evidence_tier is EvidenceTier.E0
    assert not any(entry.startswith("finish") for entry in result.tool_log)
    assert any("reached without finish" in entry for entry in result.tool_log)


@pytest.mark.parametrize("answer", RECOVERABLE)
def test_blue_is_told_and_goes_on(answer: NoCall) -> None:
    script: list[Any] = [answer, *blue.patch_script()]
    _, job, result, _, _ = blue.go(script)
    assert result.patch is not None and job.state is State.TESTING
    assert result.tool_log[0] == answer.value


@pytest.mark.parametrize("answer", RECOVERABLE)
def test_blue_that_ends_on_an_unusable_answer_offers_no_patch(answer: NoCall) -> None:
    script: list[Any] = [
        *blue.patch_script()[:2],
        *[answer] * MAX_STEPS,
    ]  # the file is already changed
    finding, job, result, _, _ = blue.go(script)
    assert result.patch is None and finding.patch_ref is None
    assert answer.value in result.escalation_reason
    assert job.state is State.REMEDIATION  # never TESTING: the pipeline escalates it


@pytest.mark.parametrize("answer", RECOVERABLE)
def test_advisor_never_turns_an_unusable_answer_into_advice(answer: NoCall) -> None:
    client = FakeModelClient([answer] * 6)
    got = advise(red.sqli_finding(), APP, "none", client=client, usage=UsageLog(), job_id="j")
    assert got.advice == {} and "finish: ok" not in got.tool_log


def test_a_refusal_stops_each_agent_and_its_cost_is_kept(tmp_path: Path) -> None:
    usage = UsageLog()
    client = FakeModelClient([NoCall.REFUSED])
    with pytest.raises(ModelRefused, match="refused the red request"):
        reproduce(red.sqli_finding(), red.APP, client=client, usage=usage, job_id="j",
                      artifact_dir=tmp_path, runner=red.fake_runner()[0])  # fmt: skip
    assert [type(e) for e in usage.events] == [LlmUsage]
    script: list[Any] = [*blue.patch_script()[:2], NoCall.REFUSED]
    with pytest.raises(ModelRefused, match="refused the blue request"):
        blue.go(script)
    with pytest.raises(ModelRefused, match="refused the advisor request"):
        advise(red.sqli_finding(), APP, "none", client=FakeModelClient([NoCall.REFUSED]),
               usage=UsageLog(), job_id="j")  # fmt: skip


def test_refusals_never_trip_the_outage_breaker() -> None:
    breaker = _Breaker()
    for _ in range(5):
        stopped = FindingRun(red.sqli_finding(), Job("j", state=State.INTERRUPTED), UsageLog())
        stopped.model_refused = True
        breaker.note(stopped)
    assert breaker.failures == 0
    assert issubclass(ModelRefused, ProviderUnavailable)  # so every place that stops, stops


# ---------- the whole pipeline: real sandbox, real Postgres, fake GitHub ----------


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("stage", ["red", "blue"])
def test_a_refusal_stops_one_finding_with_its_own_record(ctx: dict[str, Any], stage: str) -> None:  # noqa: F811
    refused: list[Any] = [NoCall.REFUSED]
    reds: list[Any] = [REPROS[0], refused, REPROS[2]] if stage == "red" else list(REPROS)
    blues: list[Any] = [FIX, FIX] if stage == "red" else [FIX, refused, FIX]
    result = run(ctx, sequence(reds, blues))
    states = [r.job.state for r in result.runs]
    assert states == [State.MERGE_REVIEW, State.INTERRUPTED, State.MERGE_REVIEW]
    assert len(prs(ctx["gh"])) == 2 and result.runs[1].verification is None
    (entry,) = audit(ctx, "provider.refused")
    assert entry["last_error"] == "model refused" and entry["reason"] == "the model refused"
    assert audit(ctx, "provider.unavailable") == []
    assert "Interrupted: the model refused" in result.runs[1].notes


@pytest.mark.usefixtures("docker")
def test_a_refusal_during_a_group_fix_opens_no_pr(ctx: dict[str, Any]) -> None:  # noqa: F811
    result = run(ctx, sequence(REPROS, [[NoCall.REFUSED]]), GROUPED)
    assert [r.job.state for r in result.runs] == [State.INTERRUPTED] * 3
    assert prs(ctx["gh"]) == [] and len(audit(ctx, "provider.refused")) == 3


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("answer", RECOVERABLE)
def test_unusable_answers_to_the_end_are_never_a_verified_fix(
    ctx: dict[str, Any],  # noqa: F811
    answer: NoCall,
) -> None:
    half: list[Any] = [*FIX[:2], *[answer] * MAX_STEPS]
    result = run(ctx, sequence([[answer] * MAX_STEPS, REPROS[1], REPROS[2]], [half, FIX]))
    states = [r.job.state for r in result.runs]
    assert states == [State.CLOSED_INCONCLUSIVE, State.ESCALATED, State.MERGE_REVIEW]
    assert len(prs(ctx["gh"])) == 1
    assert answer.value in " ".join(result.runs[0].notes)
    assert answer.value in " ".join(result.runs[1].notes)
    report = json.loads(result.runs[1].report_paths[1].read_text("utf-8"))
    assert answer.value in json.dumps(report)


@pytest.mark.usefixtures("docker")
def test_a_refused_recommendation_keeps_the_outcome(ctx: dict[str, Any]) -> None:  # noqa: F811
    refused: list[Any] = [NoCall.REFUSED]
    result = run(ctx, sequence([PASSING] * 3, [], [refused] * 3), advise=True)
    assert [r.job.state for r in result.runs] == [State.CLOSED_INCONCLUSIVE] * 3
    assert any("the model refused" in n for n in result.runs[0].notes)
