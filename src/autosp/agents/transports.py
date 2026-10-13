"""Provider transports. STUBS - to be implemented (Task 022 split of work).

Each class must implement the `ProviderTransport` interface in providers.py:

    class XTransport:
        provider: str        # "gemini" / "anthropic" (matches config/model_prices.toml)
        IMPLEMENTED: bool    # set True when filled in; enables the contract tests
        def __init__(self, *, model: str, api_key: str,
                     http: HttpPost | None = None) -> None: ...
        def send(self, request: ModelRequest) -> TransportResult: ...

`http` is an injectable POST function (url, headers, json body) -> (status, headers, json body),
so the contract tests can run without network. Use `classify_http_status` for error mapping.
Keep the key out of every log line, exception and repr. One instance serves one agent run,
so it may keep that run's transcript. Contract tests: tests/test_transport_contract.py
(skipped while these are stubs).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from autosp.agents.model_client import ModelRequest
from autosp.agents.providers import ProviderTransport, TransportResult

HttpPost = Callable[[str, dict[str, str], dict[str, Any]], tuple[int, dict[str, str], Any]]


class GeminiTransport:
    """STUB. Development provider (free tier). Model from GEMINI_MODEL / MODEL_NAME."""

    provider = "gemini"
    IMPLEMENTED = False

    def __init__(self, *, model: str, api_key: str, http: HttpPost | None = None) -> None:
        self.model = model
        self._api_key = api_key
        self._http = http

    def __repr__(self) -> str:
        return f"GeminiTransport(model={self.model!r}, key=<redacted>)"

    def send(self, request: ModelRequest) -> TransportResult:
        raise NotImplementedError(
            "GeminiTransport is a stub: implement send() per src/autosp/agents/transports.py"
        )


class AnthropicTransport:
    """STUB. Production provider. Model from ANTHROPIC_MODEL / MODEL_NAME."""

    provider = "anthropic"
    IMPLEMENTED = False

    def __init__(self, *, model: str, api_key: str, http: HttpPost | None = None) -> None:
        self.model = model
        self._api_key = api_key
        self._http = http

    def __repr__(self) -> str:
        return f"AnthropicTransport(model={self.model!r}, key=<redacted>)"

    def send(self, request: ModelRequest) -> TransportResult:
        raise NotImplementedError(
            "AnthropicTransport is a stub: implement send() per src/autosp/agents/transports.py"
        )


TRANSPORTS: dict[str, type[ProviderTransport]] = {
    "gemini": GeminiTransport,
    "anthropic": AnthropicTransport,
}
