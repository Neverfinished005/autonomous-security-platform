"""Transport behavior beyond the shared contract: transcript pairing, fallbacks, network errors."""

import json
from pathlib import Path
from typing import Any

import httpx
import httpx2
import pytest

from autosp.agents.model_client import Message, ModelRequest, NoCall
from autosp.agents.providers import TransientError, unusable_answer
from autosp.agents.transports import ONE_TOOL_RULE, AnthropicTransport, GeminiTransport

FIXTURES = Path(__file__).parent / "fixtures" / "providers"
TOOLS = ("read_file", "finish")


def recorder(body: Any):  # type: ignore[no-untyped-def]
    payloads: list[dict[str, Any]] = []

    def post(url: str, headers: dict[str, str], payload: dict[str, Any]):  # type: ignore[no-untyped-def]
        payloads.append(payload)
        return 200, {}, body

    return post, payloads


def fixture(provider: str) -> Any:
    return json.loads((FIXTURES / f"{provider}_success.json").read_text("utf-8"))


def two_turns(transport: Any) -> None:
    first = (Message("user", "task"),)
    transport.send(ModelRequest("red", "system", first, TOOLS))
    transport.send(ModelRequest("red", "system", (*first, Message("tool", "file text")), TOOLS))


def test_anthropic_pairs_tool_result_with_its_tool_use() -> None:
    post, payloads = recorder(fixture("anthropic"))
    two_turns(AnthropicTransport(model="m", api_key="k", http=post))
    messages = payloads[1]["messages"]
    assert [m["role"] for m in messages] == ["user", "assistant", "user"]
    tool_use = messages[1]["content"][0]
    result = messages[2]["content"][0]
    assert tool_use["type"] == "tool_use" and tool_use["name"] == "read_file"
    assert result == {"type": "tool_result", "tool_use_id": tool_use["id"], "content": "file text"}
    assert payloads[1]["tool_choice"]["type"] == "auto"


def test_gemini_replays_model_turn_with_thought_signature() -> None:
    post, payloads = recorder(fixture("gemini"))
    two_turns(GeminiTransport(model="m", api_key="k", http=post))
    contents = payloads[1]["contents"]
    assert [c["role"] for c in contents] == ["user", "model", "user"]
    assert contents[1]["parts"][0]["thoughtSignature"]
    response = contents[2]["parts"][0]["functionResponse"]
    assert response["name"] == "read_file" and response["response"] == {"result": "file text"}


def test_gemini_output_tokens_include_thinking() -> None:
    post, _ = recorder(fixture("gemini"))
    result = GeminiTransport(model="m", api_key="k", http=post).send(
        ModelRequest("red", "system", (Message("user", "task"),), TOOLS)
    )
    assert (result.input_tokens, result.output_tokens) == (398, 21 + 64)


ASK = ModelRequest("red", "system", (Message("user", "task"),), TOOLS)


def answer(cls: Any, stop: str | None, *, call: bool, text: bool = True) -> Any:
    """What `cls` returns for a provider answer that stopped for `stop`, with or without a call."""
    body = fixture(cls.provider)
    if cls is AnthropicTransport:
        keep = {"text"} if text else set()
        keep |= {"tool_use"} if call else set()
        body["content"] = [b for b in body["content"] if b["type"] in keep]
        body["stop_reason"] = stop
    else:
        candidate = body["candidates"][0]
        candidate["finishReason"] = stop
        parts = candidate["content"]["parts"] if call else []
        candidate["content"]["parts"] = parts + ([{"text": "words"}] if text else [])
    post, _ = recorder(body)
    return cls(model="m", api_key="k", http=post).send(ASK)


@pytest.mark.parametrize(
    ("cls", "stop", "call", "expected"),
    [
        (AnthropicTransport, "end_turn", False, NoCall.NO_TOOL_CALL),
        (AnthropicTransport, "refusal", False, NoCall.REFUSED),
        (AnthropicTransport, "refusal", True, NoCall.REFUSED),
        (AnthropicTransport, "max_tokens", False, NoCall.CUT_OFF),
        (AnthropicTransport, "max_tokens", True, NoCall.CUT_OFF),
        (AnthropicTransport, "model_context_window_exceeded", True, NoCall.CUT_OFF),
        (AnthropicTransport, "schema_enforcement_failed", True, NoCall.NO_TOOL_CALL),
        (AnthropicTransport, "a_reason_added_later", True, NoCall.NO_TOOL_CALL),
        (AnthropicTransport, None, True, NoCall.NO_TOOL_CALL),
        (GeminiTransport, "STOP", False, NoCall.NO_TOOL_CALL),
        (GeminiTransport, "SAFETY", False, NoCall.REFUSED),
        (GeminiTransport, "PROHIBITED_CONTENT", True, NoCall.REFUSED),
        (GeminiTransport, "MAX_TOKENS", False, NoCall.CUT_OFF),
        (GeminiTransport, "MAX_TOKENS", True, NoCall.CUT_OFF),
        (GeminiTransport, "MALFORMED_FUNCTION_CALL", True, NoCall.NO_TOOL_CALL),
    ],
)
def test_an_unusable_answer_is_named_and_never_a_tool_call(
    cls: Any, stop: str | None, call: bool, expected: NoCall
) -> None:
    result = answer(cls, stop, call=call)
    assert result.tool_call is expected
    assert result.input_tokens > 0 and result.output_tokens > 0  # it was paid for all the same


def test_an_empty_refusal_is_a_refusal() -> None:
    assert answer(AnthropicTransport, "refusal", call=False, text=False).tool_call is NoCall.REFUSED


def test_a_blocked_gemini_prompt_is_a_refusal() -> None:
    body = fixture("gemini")
    del body["candidates"]
    body["promptFeedback"] = {"blockReason": "SAFETY"}
    post, _ = recorder(body)
    result = GeminiTransport(model="m", api_key="k", http=post).send(ASK)
    assert result.tool_call is NoCall.REFUSED


def test_claude_is_asked_for_a_tool_call_not_forced() -> None:
    post, payloads = recorder(fixture("anthropic"))
    AnthropicTransport(model="m", api_key="k", http=post).send(ASK)
    assert payloads[0]["tool_choice"] == {"type": "auto", "disable_parallel_tool_use": True}
    assert payloads[0]["system"] == "system" + ONE_TOOL_RULE


def test_the_next_answer_still_pairs_after_an_unusable_one() -> None:
    good = fixture("anthropic")
    cut = {**good, "stop_reason": "max_tokens"}
    bodies, payloads = [good, cut, good], []

    def post(url: str, headers: dict[str, str], payload: dict[str, Any]) -> Any:
        payloads.append(payload)
        return 200, {}, bodies[len(payloads) - 1]

    transport = AnthropicTransport(model="m", api_key="k", http=post)
    history = [Message("user", "task")]
    for reply in (Message("tool", "file text"), unusable_answer("red", NoCall.CUT_OFF)):
        transport.send(ModelRequest("red", "system", tuple(history), TOOLS))
        history.append(reply)
    transport.send(ModelRequest("red", "system", tuple(history), TOOLS))
    messages = payloads[2]["messages"]
    assert [m["role"] for m in messages] == ["user", "assistant", "user"]
    assert [b["type"] for b in messages[2]["content"]] == ["tool_result", "text"]
    assert "cut off" in messages[2]["content"][1]["text"]


@pytest.mark.parametrize(
    ("cls", "exc"),
    [
        (AnthropicTransport, httpx2.ConnectError("reset")),
        (GeminiTransport, httpx.ConnectError("reset")),
    ],
)
def test_connection_errors_are_transient(cls: Any, exc: Exception) -> None:
    def post(url: str, headers: dict[str, str], payload: dict[str, Any]) -> Any:
        raise exc

    with pytest.raises(TransientError):
        cls(model="m", api_key="k", http=post).send(
            ModelRequest("red", "system", (Message("user", "task"),), TOOLS)
        )
