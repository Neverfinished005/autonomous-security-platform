"""Task 205 (D-205): OpenRouter's free models. Free only, twice over; busy models fall through to
the next; the daily limit stops at once. The shared contract is in test_transport_contract.py."""

import json
from pathlib import Path
from typing import Any

import pytest

from autosp.agents.model_client import Message, ModelRequest, NoCall, ToolCall
from autosp.agents.providers import (
    DevRepoRefused,
    ProviderConfigError,
    ProviderUnavailable,
    TransientError,
    check_dev_repo,
    from_env,
)
from autosp.agents.transports import OpenRouterTransport

GOOD = json.loads(
    (Path(__file__).parent / "fixtures/providers/openrouter_success.json").read_text("utf-8")
)
REQ = ModelRequest("red", "system", (Message("user", "task"),), ("read_file", "finish"))


def transport(*answers: tuple[int, Any], model: str = "a:free,b:free") -> Any:
    queue, sent = list(answers), []

    def post(url: str, headers: dict[str, str], payload: dict[str, Any]) -> Any:
        sent.append(payload)
        status, body = queue.pop(0)
        return status, {}, body

    return OpenRouterTransport(model=model, api_key="k", http=post), sent


def answer(reason: str, **message: Any) -> tuple[int, Any]:
    return 200, {**GOOD, "choices": [{"finish_reason": reason, "message": message}]}


@pytest.mark.parametrize("name", ["a/b", "a/b:free,c/d", "a/b:nitro", " , "])
def test_a_model_that_can_charge_is_refused(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    monkeypatch.setenv("MODEL_PROVIDER", "openrouter")
    monkeypatch.setenv("OPENROUTER_API_KEY", "k")
    monkeypatch.setenv("OPENROUTER_MODEL", name)
    with pytest.raises(ProviderConfigError, match="free models"):
        from_env()
    monkeypatch.setenv("OPENROUTER_MODEL", "a/b:free, c/d:free")
    assert from_env().provider == "openrouter"


def test_every_request_accepts_only_a_price_of_zero() -> None:
    t, sent = transport((200, GOOD))
    t.send(REQ)
    assert sent[0]["provider"]["max_price"] == {"prompt": 0, "completion": 0}
    assert sent[0]["models"] == ["a:free", "b:free"]


def test_it_is_a_development_provider(tmp_path: Path) -> None:
    with pytest.raises(DevRepoRefused):
        check_dev_repo("openrouter", tmp_path)


def test_a_tool_result_is_paired_with_its_call() -> None:
    t, sent = transport((200, GOOD), (200, GOOD))
    assert t.send(REQ).tool_call == ToolCall("read_file", {"path": "app/db.py"})
    t.send(ModelRequest("red", "s", (*REQ.messages, Message("tool", "text")), REQ.tools))
    call, result = sent[1]["messages"][-2:]
    assert call["tool_calls"][0]["id"] == result["tool_call_id"] and result["content"] == "text"


def test_answers_without_a_usable_call() -> None:
    broken = {"id": "1", "type": "function", "function": {"name": "finish", "arguments": "{"}}
    t, _ = transport(
        answer("length", content="x"),
        answer("content_filter"),
        answer("stop", content="done"),
        answer("tool_calls", tool_calls=[broken]),
    )
    assert [t.send(REQ).tool_call for _ in range(4)] == [
        NoCall.CUT_OFF,
        NoCall.REFUSED,
        NoCall.NO_TOOL_CALL,
        NoCall.NO_TOOL_CALL,
    ]


def test_upstream_failures_and_the_daily_limit() -> None:
    daily = {"error": {"code": 429, "message": "Rate limit exceeded: free-models-per-day"}}
    t, _ = transport((200, {"error": {"code": 503, "message": "x"}}), (200, {}), (429, daily))
    for _ in range(2):
        with pytest.raises(TransientError):
            t.send(REQ)
    with pytest.raises(ProviderUnavailable, match="today are used up"):
        t.send(REQ)
