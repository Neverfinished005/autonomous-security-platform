"""GeminiTransport with both key formats (AIza... and AQ....) and key-error mapping. Mocked only."""

import json
from pathlib import Path
from typing import Any

import pytest

from autosp.agents.model_client import Message, ModelRequest
from autosp.agents.providers import AuthError, ProviderError, ResilientModelClient
from autosp.agents.transports import GeminiTransport

FIXTURE = Path(__file__).parent / "fixtures" / "providers" / "gemini_success.json"
AIZA_KEY = "AIzaSyTEST-standard-format-key-000000000"
AQ_KEY = "AQ.TEST-authorization-format-key-0000000000000000000"
REQ = ModelRequest("red", "system", (Message("user", "task"),), ("read_file", "finish"))


def recorder(status: int, body: Any):  # type: ignore[no-untyped-def]
    calls: list[tuple[str, dict[str, str]]] = []

    def post(url: str, headers: dict[str, str], payload: dict[str, Any]):  # type: ignore[no-untyped-def]
        calls.append((url, {k.lower(): v for k, v in headers.items()}))
        return status, {"content-type": "application/json"}, body

    return post, calls


def key_error(status: int, reason: str, key: str) -> dict[str, Any]:
    return {
        "error": {
            "code": status,
            "message": f"API key not valid. (echo {key})",
            "status": "INVALID_ARGUMENT" if status == 400 else "UNAUTHENTICATED",
            "details": [{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": reason}],
        }
    }


@pytest.mark.parametrize("key", [AIZA_KEY, AQ_KEY], ids=["AIza", "AQ."])
def test_both_formats_use_developer_api_with_header(key: str) -> None:
    post, calls = recorder(200, json.loads(FIXTURE.read_text("utf-8")))
    result = GeminiTransport(model="gemini-flash-test", api_key=key, http=post).send(REQ)
    assert result.tool_call.name in REQ.tools
    ((url, headers),) = calls
    assert url.startswith("https://generativelanguage.googleapis.com/")
    assert "key=" not in url  # never in the URL (logs/proxies)
    assert headers["x-goog-api-key"] == key
    assert "authorization" not in headers  # Bearer is rejected for these keys


@pytest.mark.parametrize(
    ("status", "reason"),
    [(400, "API_KEY_INVALID"), (401, "API_KEY_SERVICE_BLOCKED")],
)
@pytest.mark.parametrize("key", [AIZA_KEY, AQ_KEY], ids=["AIza", "AQ."])
def test_rejected_key_is_auth_error_without_retry(status: int, reason: str, key: str) -> None:
    post, calls = recorder(status, key_error(status, reason, key))
    client = ResilientModelClient(
        GeminiTransport(model="m", api_key=key, http=post), sleep=lambda _: None
    )
    with pytest.raises(AuthError, match=reason) as info:
        client.complete(REQ)
    assert len(calls) == 1  # auth errors are never retried
    assert key not in str(info.value) and "GEMINI_API_KEY" in str(info.value)


def test_other_400_is_not_misreported_as_auth() -> None:
    body = {
        "error": {
            "code": 400,
            "message": "bad request",
            "status": "INVALID_ARGUMENT",
            "details": [{"reason": "SOMETHING_ELSE"}],
        }
    }
    post, _ = recorder(400, body)
    with pytest.raises(ProviderError) as info:
        GeminiTransport(model="m", api_key=AQ_KEY, http=post).send(REQ)
    assert not isinstance(info.value, AuthError)
