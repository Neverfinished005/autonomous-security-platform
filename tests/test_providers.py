"""Task 022: provider selection, resilience, free-tier guard, dev-model cost labels (mocked)."""

import logging
from datetime import UTC, datetime
from pathlib import Path

import pytest

from autosp.agents.model_client import Message, ModelRequest, ToolCall
from autosp.agents.providers import (
    AuthError,
    DevRepoRefused,
    ProviderConfigError,
    ProviderUnavailable,
    RateLimited,
    ResilientModelClient,
    TransientError,
    TransportResult,
    check_dev_repo,
    classify_http_status,
    from_env,
)
from autosp.agents.red import reproduce
from autosp.cli import load_factory
from autosp.cost import DEV_MODEL_LABEL, CostLedger, ModelPrice, PriceTable, load_prices
from autosp.models import FindingStatus
from autosp.pipeline import PipelineConfig, PipelineDeps, run_pipeline
from autosp.usage import LlmUsage, UsageLog
from tests.test_red import APP, REPRO_TEST, fake_runner, script_for, sqli_finding

KEY = "AIza-TEST-KEY-should-never-appear"
ROOT = Path(__file__).resolve().parents[1]
REQ = ModelRequest("red", "system", (Message("user", "task"),), ("finish",))


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "MODEL_PROVIDER",
        "MODEL_NAME",
        "GEMINI_MODEL",
        "ANTHROPIC_MODEL",
        "GEMINI_API_KEY",
        "ANTHROPIC_API_KEY",
        "AUTOSP_DEV_REPO_ALLOWLIST",
        "AUTOSP_DEV_RETRY_BUDGET_S",
    ):
        monkeypatch.delenv(var, raising=False)


class ScriptedTransport:
    """Mock transport: raises or returns from a script, counts calls."""

    provider = "gemini"

    def __init__(self, script: list[object]) -> None:
        self.script = list(script)
        self.calls = 0

    def send(self, request: ModelRequest) -> TransportResult:
        self.calls += 1
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        assert isinstance(item, TransportResult)
        return item


def ok(call: ToolCall | None = None) -> TransportResult:
    return TransportResult(call or ToolCall("finish", {}), "gemini-flash-test", 120, 30, 0)


def client(script: list[object], sleeps: list[float], **kw: object) -> ResilientModelClient:
    return ResilientModelClient(
        ScriptedTransport(script),
        sleep=sleeps.append,
        jitter=lambda: 1.0,
        **kw,  # type: ignore[arg-type]
    )


# ---------- selection ----------


def test_unknown_or_missing_provider_is_a_clear_error(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ProviderConfigError, match="MODEL_PROVIDER must be one of"):
        from_env()
    monkeypatch.setenv("MODEL_PROVIDER", "openai")
    with pytest.raises(ProviderConfigError, match="MODEL_PROVIDER"):
        from_env()


def test_model_name_required_per_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MODEL_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", KEY)
    with pytest.raises(ProviderConfigError, match="GEMINI_MODEL"):
        from_env()
    monkeypatch.setenv("MODEL_NAME", "generic-name")
    assert from_env().model == "generic-name"
    monkeypatch.setenv("GEMINI_MODEL", "gemini-flash-specific")
    assert from_env().model == "gemini-flash-specific"  # provider-specific wins


def test_missing_anthropic_key_fails_clearly(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MODEL_PROVIDER", "anthropic")
    monkeypatch.setenv("ANTHROPIC_MODEL", "claude-test")
    with pytest.raises(ProviderConfigError, match="ANTHROPIC_API_KEY is not set"):
        from_env()


def test_factory_never_exposes_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MODEL_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-flash-test")
    monkeypatch.setenv("GEMINI_API_KEY", KEY)
    factory = load_factory("env")
    assert KEY not in repr(factory)
    transport = factory("red").transport  # type: ignore[attr-defined]
    assert KEY not in repr(transport)


# ---------- resilience ----------


def test_rate_limit_and_transient_errors_retry_with_backoff() -> None:
    sleeps: list[float] = []
    c = client([RateLimited(retry_after=3.0), TransientError("503"), ok()], sleeps)
    response = c.complete(REQ)
    assert c.transport.calls == 3  # type: ignore[attr-defined]
    assert sleeps == [3.0, 2.0]  # retry_after honored; then base*2^(n-1) with jitter=1.0
    assert (response.input_tokens, response.output_tokens) == (120, 30)
    assert response.provider == "gemini" and response.model == "gemini-flash-test"


def test_auth_error_is_never_retried(caplog: pytest.LogCaptureFixture) -> None:
    sleeps: list[float] = []
    c = client([AuthError("HTTP 401"), ok()], sleeps)
    with pytest.raises(AuthError):
        c.complete(REQ)
    assert c.transport.calls == 1 and sleeps == []  # type: ignore[attr-defined]


def test_retries_are_capped() -> None:
    sleeps: list[float] = []
    c = client([TransientError("x")] * 5, sleeps, max_attempts=3)
    with pytest.raises(ProviderUnavailable, match="attempts=3"):
        c.complete(REQ)
    assert c.transport.calls == 3  # type: ignore[attr-defined]


def test_total_wait_is_capped() -> None:
    sleeps: list[float] = []
    c = client([RateLimited(retry_after=500.0), ok()], sleeps, max_total_wait=60.0)
    with pytest.raises(ProviderUnavailable):
        c.complete(REQ)
    assert sleeps == []


def test_status_mapping() -> None:
    assert classify_http_status(200) is None
    rl = classify_http_status(429, "7")
    assert isinstance(rl, RateLimited) and rl.retry_after == 7.0
    assert isinstance(classify_http_status(401), AuthError)
    assert isinstance(classify_http_status(403), AuthError)
    assert isinstance(classify_http_status(503), TransientError)
    assert isinstance(classify_http_status(408), TransientError)


def test_one_usage_event_per_call_despite_retries(tmp_path: Path) -> None:
    usage = UsageLog()
    results = [ok(c) for c in script_for(REPRO_TEST)]
    script: list[object] = [TransientError("blip"), results[0], RateLimited(retry_after=0.0)]
    script += results[1:]
    rc = ResilientModelClient(ScriptedTransport(script), sleep=lambda _: None, jitter=lambda: 0.0)
    runner, _ = fake_runner()
    reproduce(
        sqli_finding(),
        APP,
        client=rc,
        usage=usage,
        job_id="j",
        artifact_dir=tmp_path,
        runner=runner,
    )
    llm = [e for e in usage.events if isinstance(e, LlmUsage)]
    assert len(llm) == 4  # four agent steps, two retries not counted
    assert all(e.provider == "gemini" and e.input_tokens == 120 for e in llm)


def test_no_key_or_prompt_in_retry_logs(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    secret_req = ModelRequest("red", f"system {KEY}", (Message("user", f"prompt {KEY}"),), ())
    c = client([TransientError("503"), ok()], [])
    c.complete(secret_req)
    assert "attempt=1" in caplog.text and KEY not in caplog.text and "prompt" not in caplog.text


# ---------- free-tier guard ----------


def test_free_tier_only_on_testapps_or_allowlist(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    check_dev_repo("gemini", ROOT / "testapps" / "sqli_app")
    with pytest.raises(DevRepoRefused):
        check_dev_repo("gemini", tmp_path)
    with pytest.raises(DevRepoRefused):
        check_dev_repo("gemini", ROOT)  # the platform repo itself is not a test repo
    monkeypatch.setenv("AUTOSP_DEV_REPO_ALLOWLIST", str(tmp_path))
    check_dev_repo("gemini", tmp_path / "sub")
    check_dev_repo("anthropic", ROOT)  # paid provider is not restricted by this guard


def test_pipeline_refuses_free_tier_outside_testapps_before_any_model_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MODEL_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-flash-test")
    monkeypatch.setenv("GEMINI_API_KEY", KEY)
    factory = from_env()
    calls: list[str] = []
    original = factory.__call__

    def spy(stage: str):  # type: ignore[no-untyped-def]
        calls.append(stage)
        return original(stage)

    monkeypatch.setattr(factory, "__call__", spy)
    cfg = PipelineConfig(
        tenant_id=__import__("uuid").uuid4(),
        project_id="p",
        assessment_id="a",
        repo=tmp_path,
        authorization_basis="scope",
        artifact_dir=tmp_path / "a",
        prices=load_prices(),
    )
    sarif = (ROOT / "tests/fixtures/sarif/semgrep_sqli.sarif").read_bytes()
    with pytest.raises(DevRepoRefused):
        run_pipeline(sarif, cfg, PipelineDeps("postgresql://never-used", factory))
    assert calls == []


# ---------- dev-model cost labeling ----------


def test_dev_provider_usage_is_unpriced_never_zero() -> None:
    table = load_prices()
    assert "gemini" in table.dev_providers
    ledger = CostLedger(table)
    entry = ledger.add_usage(LlmUsage("j", "f", "red", "gemini", "gemini-flash", 1000, 100))
    assert entry.usd is None and entry.detail.startswith(DEV_MODEL_LABEL)
    f = sqli_finding()
    f.status = FindingStatus.UNRESOLVED
    ledger.entries[0] = entry.__class__(**{**entry.__dict__, "finding_id": f.finding_id})
    assert ledger.close_finding(f).complete is False and f.cost_to_close is None


def test_paid_provider_priced_from_config() -> None:
    table = PriceTable("t", {("anthropic", "claude-x"): ModelPrice(2.0, 10.0, 0.1)}, 0.04, 60.0)
    entry = CostLedger(table).add_usage(
        LlmUsage("j", "f", "red", "anthropic", "claude-x", 1_000_000, 100_000, 0, datetime.now(UTC))
    )
    assert entry.usd == pytest.approx(3.0)


def _built(monkeypatch: pytest.MonkeyPatch, provider: str, budget: str | None):  # type: ignore[no-untyped-def]
    monkeypatch.setenv("MODEL_PROVIDER", provider)
    monkeypatch.setenv("MODEL_NAME", "m")
    monkeypatch.setenv(f"{provider.upper()}_API_KEY", KEY)
    if budget is not None:
        monkeypatch.setenv("AUTOSP_DEV_RETRY_BUDGET_S", budget)
    return from_env()("red")


def test_dev_retry_budget_defaults_to_120_s_and_8_attempts(monkeypatch: pytest.MonkeyPatch) -> None:
    c = _built(monkeypatch, "gemini", None)
    assert (c.max_total_wait, c.max_attempts) == (120.0, 8)


def test_dev_retry_budget_is_an_operator_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    c = _built(monkeypatch, "gemini", "600")
    assert c.max_total_wait == 600.0
    assert c.max_attempts == 16  # enough attempts that the budget, not the cap, ends retrying


def test_dev_retry_budget_never_touches_the_paid_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    c = _built(monkeypatch, "anthropic", "600")
    assert (c.max_total_wait, c.max_attempts, c.max_delay) == (120.0, 5, 30.0)


@pytest.mark.parametrize("bad", ["0", "-5", "abc", "3601", "nan"])
def test_bad_dev_retry_budget_is_refused(monkeypatch: pytest.MonkeyPatch, bad: str) -> None:
    with pytest.raises(ProviderConfigError, match="AUTOSP_DEV_RETRY_BUDGET_S"):
        _built(monkeypatch, "gemini", bad)
