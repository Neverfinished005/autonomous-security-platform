"""Transport behavior beyond the shared contract: transcript pairing, fallbacks, network errors."""

import json
from pathlib import Path
from typing import Any

import httpx
import httpx2
import pytest

from autosp.agents.model_client import Message, ModelRequest, ToolCall
from autosp.agents.providers import TransientError
from autosp.agents.transports import AnthropicTransport, GeminiTransport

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
    assert payloads[1]["tool_choice"]["type"] == "any"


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


@pytest.mark.parametrize("cls", [AnthropicTransport, GeminiTransport])
def test_no_tool_call_becomes_finish(cls: Any) -> None:
    body = fixture(cls.provider)
    if cls is AnthropicTransport:
        body["content"] = [{"type": "text", "text": "I decline."}]
    else:
        body["candidates"][0]["content"]["parts"] = [{"text": "I decline."}]
    post, _ = recorder(body)
    result = cls(model="m", api_key="k", http=post).send(
        ModelRequest("red", "system", (Message("user", "task"),), TOOLS)
    )
    assert result.tool_call == ToolCall("finish", {})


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
