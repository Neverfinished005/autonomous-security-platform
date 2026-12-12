from pathlib import Path

import pytest

from autosp.agents.blue import remediate
from autosp.agents.model_client import FakeModelClient
from autosp.agents.red import reproduce
from autosp.cost import (
    CostLedger,
    ModelPrice,
    PriceTable,
    assessment_summary,
    load_prices,
)
from autosp.models import FindingStatus
from autosp.state_machine import Job, State
from autosp.usage import LlmUsage, SandboxUsage, UsageLog
from tests.test_blue import fake_runner as blue_runner
from tests.test_blue import patch_script
from tests.test_red import APP, REPRO_TEST, script_for, sqli_finding
from tests.test_red import fake_runner as red_runner

PRICES = PriceTable(
    as_of="test",
    models={("fake", "fake-model"): ModelPrice(2.0, 10.0, 0.1)},
    sandbox_vcpu_hour_usd=3.6,  # 0.001 USD per vCPU-second, easy arithmetic
    human_hour_usd=60.0,  # 1 USD per minute
)


def test_shipped_price_file_loads() -> None:
    table = load_prices()
    assert table.as_of
    assert ("anthropic", "claude-sonnet-5-5") in table.models
    assert table.sandbox_vcpu_hour_usd > 0


def test_price_change_needs_no_code_change(tmp_path: Path) -> None:
    p = tmp_path / "prices.toml"
    p.write_text(
        'as_of = "x"\n[[model]]\nprovider = "p"\nmodel = "m"\ninput_per_m = 1\noutput_per_m = 1\n'
        "[sandbox]\nvcpu_hour_usd = 1\n[human]\nhour_usd = 1\n",
        "utf-8",
    )
    assert load_prices(p).models[("p", "m")].input_per_m == 1.0


def test_llm_and_sandbox_pricing() -> None:
    ledger = CostLedger(PRICES)
    llm = ledger.add_usage(
        LlmUsage("j", "f", "red", "fake", "fake-model", 1_000_000, 100_000, 500_000)
    )
    sbx = ledger.add_usage(SandboxUsage("j", "f", "red", wall_seconds=10.0, cpus=2.0))
    assert llm.usd == pytest.approx(2.0 + 1.0 + 0.05)
    assert sbx.usd == pytest.approx(0.02)


def test_unknown_model_is_flagged_never_zero() -> None:
    ledger = CostLedger(PRICES)
    entry = ledger.add_usage(LlmUsage("j", "f", "blue", "acme", "mystery", 10, 10))
    assert entry.usd is None and entry.unpriced
    s = ledger.summary("f")
    assert s.unpriced_entries == 1 and not s.complete


def test_cost_to_close_only_at_terminal_and_only_when_complete() -> None:
    f = sqli_finding()
    ledger = CostLedger(PRICES)
    ledger.add_usage(LlmUsage("j", f.finding_id, "red", "fake", "fake-model", 1000, 100))
    with pytest.raises(ValueError, match="not terminal"):
        ledger.close_finding(f)
    f.status = FindingStatus.UNRESOLVED
    ledger.add_usage(LlmUsage("j", f.finding_id, "blue", "acme", "mystery", 1, 1))
    s = ledger.close_finding(f)
    assert not s.complete
    assert f.cost_to_close is None  # never understated


def test_human_review_minutes() -> None:
    ledger = CostLedger(PRICES)
    assert ledger.add_human_review("f", "j", "merge_review", 7.5).usd == pytest.approx(7.5)
    with pytest.raises(ValueError):
        ledger.add_human_review("f", "j", "merge_review", -1)


def test_replay_of_red_and_blue_fake_run(tmp_path: Path) -> None:
    usage = UsageLog()
    finding = sqli_finding()
    r_runner, _ = red_runner()
    reproduce(
        finding,
        APP,
        client=FakeModelClient(script_for(REPRO_TEST), tokens=(1000, 200)),
        usage=usage,
        job_id="j1",
        artifact_dir=tmp_path,
        runner=r_runner,
    )
    finding.status = FindingStatus.CONFIRMED  # fake runner output does not prove E2 by itself
    b_runner, _ = blue_runner()
    remediate(
        finding,
        Job("j1", state=State.REMEDIATION, remediation_attempts=1),
        APP,
        client=FakeModelClient(patch_script(), tokens=(2000, 500)),
        usage=usage,
        runner=b_runner,
    )
    ledger = CostLedger(PRICES)
    ledger.add_usage_log(usage.events)
    s = ledger.summary(finding.finding_id)

    # RED: 4 model calls x (1000 in, 200 out); BLUE: 4 calls x (2000 in, 500 out).
    red_llm = 4 * (1000 * 2.0 + 200 * 10.0) / 1e6
    blue_llm = 4 * (2000 * 2.0 + 500 * 10.0) / 1e6
    # Sandbox: RED 4 runs x 0.5s (2 of them traced, Task 059), BLUE 2 runs x 0.4s, 1 vCPU each,
    # 0.001 USD/vCPU-second.
    sandbox = (4 * 0.5 + 2 * 0.4) * 0.001
    assert s.by_component["llm"] == pytest.approx(red_llm + blue_llm)
    assert s.by_component["sandbox"] == pytest.approx(sandbox)
    assert s.total_usd == pytest.approx(red_llm + blue_llm + sandbox)
    assert s.complete and s.entries == 14

    finding.status = FindingStatus.UNRESOLVED
    ledger.add_human_review(finding.finding_id, "j1", "merge_review", 3)
    closed = ledger.close_finding(finding)
    assert finding.cost_to_close == pytest.approx(closed.total_usd)
    assert closed.by_component["human"] == pytest.approx(3.0)


def test_assessment_summary() -> None:
    ledger = CostLedger(PRICES)
    ledger.add_human_review("a", "j", "s", 1)
    ledger.add_human_review("b", "j", "s", 3)
    ledger.add_usage(LlmUsage("j", "c", "red", "acme", "mystery", 1, 1))
    summary = assessment_summary(ledger, ["a", "b", "c"])
    assert summary.findings == 3
    assert summary.total_usd == pytest.approx(4.0)
    assert summary.max_usd == pytest.approx(3.0)
    assert summary.mean_usd == pytest.approx(4.0 / 3)
    assert summary.incomplete_findings == 1
