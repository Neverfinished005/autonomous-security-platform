"""Contract every provider transport must satisfy (Task 022). Skipped while a transport is a stub.

When a transport sets IMPLEMENTED = True, it must also add
tests/fixtures/providers/<provider>_success.json:
the provider's raw JSON response for one tool call, used with the injected fake `http`.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from autosp.agents.model_client import Message, ModelRequest, ToolCall
from autosp.agents.providers import AuthError, RateLimited, TransientError, TransportResult
from autosp.agents.transports import TRANSPORTS

KEY = "contract-test-key-never-in-output"
FIXTURES = Path(__file__).parent / "fixtures" / "providers"
REQ = ModelRequest("red", "system", (Message("user", "task"),), ("read_file", "finish"))


def fake_http(status: int, body: Any, headers: dict[str, str] | None = None):  # type: ignore[no-untyped-def]
    calls: list[tuple[str, dict[str, str], dict[str, Any]]] = []

    def post(url: str, hdrs: dict[str, str], payload: dict[str, Any]):  # type: ignore[no-untyped-def]
        calls.append((url, hdrs, payload))
        return status, headers or {}, body

    return post, calls


@pytest.fixture(params=sorted(TRANSPORTS))
def transport_cls(request: pytest.FixtureRequest):  # type: ignore[no-untyped-def]
    cls = TRANSPORTS[request.param]
    if not getattr(cls, "IMPLEMENTED", False):
        pytest.skip(f"{cls.__name__} is a stub; contract runs once it is implemented")
    return cls


def test_stubs_fail_loudly_until_implemented() -> None:
    for cls in TRANSPORTS.values():
        if not getattr(cls, "IMPLEMENTED", False):
            t = cls(model="m", api_key=KEY)  # type: ignore[call-arg]
            with pytest.raises(NotImplementedError):
                t.send(REQ)
            assert KEY not in repr(t)


def test_success_returns_one_tool_call_and_token_counts(transport_cls) -> None:  # type: ignore[no-untyped-def]
    body = json.loads((FIXTURES / f"{transport_cls.provider}_success.json").read_text("utf-8"))
    post, calls = fake_http(200, body)
    result = transport_cls(model="m", api_key=KEY, http=post).send(REQ)
    assert isinstance(result, TransportResult)
    assert isinstance(result.tool_call, ToolCall) and result.tool_call.name in REQ.tools
    assert result.input_tokens > 0 and result.output_tokens > 0
    assert len(calls) == 1


@pytest.mark.parametrize(
    ("status", "error"),
    [
        (429, RateLimited),
        (401, AuthError),
        (403, AuthError),
        (500, TransientError),
        (503, TransientError),
    ],
)
def test_http_errors_map_to_provider_errors(transport_cls, status: int, error: type) -> None:  # type: ignore[no-untyped-def]
    post, _ = fake_http(status, {"error": {"message": f"echo {KEY}"}}, {"Retry-After": "2"})
    with pytest.raises(error) as info:
        transport_cls(model="m", api_key=KEY, http=post).send(REQ)
    assert KEY not in str(info.value)


def test_key_never_in_repr(transport_cls) -> None:  # type: ignore[no-untyped-def]
    assert KEY not in repr(transport_cls(model="m", api_key=KEY))
