"""Provider transports over the official SDKs (`google-genai`, `anthropic`).

Each class implements the `ProviderTransport` interface in providers.py:

    class XTransport:
        provider: str        # "gemini", "openrouter" or "anthropic" (as in model_prices.toml)
        IMPLEMENTED: bool    # True: tests/test_transport_contract.py runs against it
        def __init__(self, *, model: str, api_key: str,
                     http: HttpPost | None = None) -> None: ...
        def send(self, request: ModelRequest) -> TransportResult: ...

`http` is an injectable POST function (url, headers, json body) -> (status, headers, json body).
When given, it replaces the SDK's network layer through an httpx transport, so the contract tests
run the real SDK code path without network. SDK retries are disabled: `ResilientModelClient` owns
retries. Errors are mapped with `classify_http_status`; SDK exceptions (which can echo response
bodies) are never chained or re-raised. The key stays out of every log line, exception and repr.

One instance serves one agent run. Agents send tool results as plain `tool` messages, so each
transport keeps the run's own tool calls and pairs the n-th `tool` message with the n-th call
(Gemini also needs the exact model turn back, including thought signatures).

Tools are declared with explicit per-stage argument schemas (agents/tool_schemas.py); the agents'
code-side checks remain the real defense.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from typing import Any, cast

import anthropic
import httpx
import httpx2
from anthropic.types import MessageParam, ToolChoiceAutoParam, ToolParam
from google import genai
from google.genai import errors as genai_errors
from google.genai import types as gt

from autosp.agents.model_client import MAX_OUTPUT_TOKENS, ModelRequest, NoCall, ToolCall
from autosp.agents.providers import (
    AuthError,
    ProviderError,
    ProviderTransport,
    ProviderUnavailable,
    TransientError,
    TransportResult,
    classify_http_status,
    model_list,
)
from autosp.agents.tool_schemas import schema_for

HttpPost = Callable[[str, dict[str, str], dict[str, Any]], tuple[int, dict[str, str], Any]]

# D-117: current Claude models reject a forced tool choice, so the rule is stated instead.
ONE_TOOL_RULE = (
    "\n\nAnswer every turn with exactly one tool call. Text without a tool call is ignored; when "
    "you are done, call finish."
)
CLAUDE_CUT_OFF = frozenset({"max_tokens", "model_context_window_exceeded"})
GEMINI_REFUSED = frozenset(
    {
        gt.FinishReason.SAFETY,
        gt.FinishReason.RECITATION,
        gt.FinishReason.BLOCKLIST,
        gt.FinishReason.PROHIBITED_CONTENT,
        gt.FinishReason.SPII,
    }
)


def _post_args(url: str, headers: Any, content: bytes) -> tuple[str, dict[str, str], Any]:
    return url, dict(headers.items()), json.loads(content) if content else {}


class _HttpxBridge(httpx.BaseTransport):
    """Routes google-genai's httpx requests through an injected `HttpPost`."""

    def __init__(self, post: HttpPost) -> None:
        self._post = post

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        status, headers, body = self._post(
            *_post_args(str(request.url), request.headers, request.read())
        )
        return httpx.Response(status, headers=headers, json=body, request=request)


class _Httpx2Bridge(httpx2.BaseTransport):
    """Routes anthropic's httpx2 requests through an injected `HttpPost`."""

    def __init__(self, post: HttpPost) -> None:
        self._post = post

    def handle_request(self, request: httpx2.Request) -> httpx2.Response:
        status, headers, body = self._post(
            *_post_args(str(request.url), request.headers, request.read())
        )
        return httpx2.Response(status, headers=headers, json=body, request=request)


GEMINI_KEY_REASONS = frozenset({"API_KEY_INVALID", "API_KEY_SERVICE_BLOCKED"})


def _gemini_reason(exc: genai_errors.APIError) -> str | None:
    """The google.rpc ErrorInfo reason (e.g. API_KEY_INVALID), never the message text."""
    details = exc.details if isinstance(exc.details, dict) else {}
    for item in (details.get("error") or {}).get("details") or []:
        if isinstance(item, dict) and isinstance(item.get("reason"), str):
            return str(item["reason"])
    return None


def _status_error(status: int, headers: Any) -> ProviderError:
    retry_after = headers.get("retry-after") if headers is not None else None
    return classify_http_status(status, retry_after) or ProviderError(f"HTTP {status}")


def _tool_messages(request: ModelRequest) -> Iterator[tuple[str, str, int | None]]:
    """Yield (role, content, index of the paired earlier call or None) per request message."""
    n = 0
    for message in request.messages:
        if message.role == "tool":
            yield "tool", message.content, n
            n += 1
        else:
            yield message.role, message.content, None


class GeminiTransport:
    """Development provider (free tier). Model from GEMINI_MODEL / MODEL_NAME."""

    provider = "gemini"
    IMPLEMENTED = True

    def __init__(self, *, model: str, api_key: str, http: HttpPost | None = None) -> None:
        self.model = model
        options = gt.HttpOptions(
            retry_options=gt.HttpRetryOptions(attempts=1),
            httpx_client=httpx.Client(transport=_HttpxBridge(http)) if http else None,
        )
        self._client = genai.Client(api_key=api_key, http_options=options)
        self._turns: list[gt.Content] = []  # this run's model turns, one per returned tool call

    def __repr__(self) -> str:
        return f"GeminiTransport(model={self.model!r}, key=<redacted>)"

    def _contents(self, request: ModelRequest) -> list[gt.Content]:
        contents: list[gt.Content] = []
        for role, text, idx in _tool_messages(request):
            if idx is not None and idx < len(self._turns):
                turn = self._turns[idx]
                call = next(p.function_call for p in turn.parts or [] if p.function_call)
                contents.append(turn)
                response = gt.FunctionResponse(
                    id=call.id, name=call.name, response={"result": text}
                )
                contents.append(
                    gt.Content(role="user", parts=[gt.Part(function_response=response)])
                )
            else:
                gemini_role = "model" if role == "assistant" else "user"
                contents.append(gt.Content(role=gemini_role, parts=[gt.Part(text=text)]))
        return contents

    def send(self, request: ModelRequest) -> TransportResult:
        config = gt.GenerateContentConfig(
            system_instruction=request.system,
            max_output_tokens=MAX_OUTPUT_TOKENS,
            tools=[
                gt.Tool(
                    function_declarations=[
                        gt.FunctionDeclaration(
                            name=n,
                            parameters_json_schema=schema_for(request.stage, n, request.language),
                        )
                        for n in request.tools
                    ]
                )
            ],
            tool_config=gt.ToolConfig(
                function_calling_config=gt.FunctionCallingConfig(
                    mode=gt.FunctionCallingConfigMode.ANY,
                    allowed_function_names=list(request.tools),
                )
            ),
            automatic_function_calling=gt.AutomaticFunctionCallingConfig(disable=True),
        )
        try:
            resp = self._client.models.generate_content(
                model=self.model, contents=self._contents(request), config=config
            )
        except genai_errors.APIError as exc:
            reason = _gemini_reason(exc)
            if reason in GEMINI_KEY_REASONS:
                # Google reports a bad/blocked key as 400/401 with a reason, not always 401.
                raise AuthError(
                    f"Gemini rejected the API key ({reason}): check GEMINI_API_KEY"
                ) from None
            headers = exc.response.headers if exc.response is not None else None
            raise _status_error(exc.code, headers) from None
        except (httpx.TransportError, httpx2.TransportError):
            raise TransientError("connection error or timeout") from None

        tool_call: ToolCall | NoCall = NoCall.NO_TOOL_CALL
        candidate = resp.candidates[0] if resp.candidates else None
        reason = candidate.finish_reason if candidate else None
        content = candidate.content if candidate else None
        blocked = resp.prompt_feedback is not None and resp.prompt_feedback.block_reason is not None
        if blocked or reason in GEMINI_REFUSED:
            tool_call = NoCall.REFUSED
        elif reason is gt.FinishReason.MAX_TOKENS:
            tool_call = NoCall.CUT_OFF
        elif reason is gt.FinishReason.STOP and content is not None and content.parts:
            first = next((i for i, p in enumerate(content.parts) if p.function_call), None)
            if first is not None:
                fc = content.parts[first].function_call
                assert fc is not None
                tool_call = ToolCall(fc.name or "", dict(fc.args or {}))
                # keep thoughts/text, drop any further parallel calls (only one is answered)
                parts = [
                    p for i, p in enumerate(content.parts) if i <= first or not p.function_call
                ]
                self._turns.append(gt.Content(role="model", parts=parts))

        usage = resp.usage_metadata
        cached = (usage.cached_content_token_count or 0) if usage else 0
        prompt = (usage.prompt_token_count or 0) if usage else 0
        output = (
            ((usage.candidates_token_count or 0) + (usage.thoughts_token_count or 0))
            if usage
            else 0
        )
        return TransportResult(
            tool_call=tool_call,
            model=resp.model_version or self.model,
            input_tokens=prompt - cached,
            output_tokens=output,
            cached_tokens=cached,
        )


class AnthropicTransport:
    """Production provider. Model from ANTHROPIC_MODEL / MODEL_NAME."""

    provider = "anthropic"
    IMPLEMENTED = True

    def __init__(self, *, model: str, api_key: str, http: HttpPost | None = None) -> None:
        self.model = model
        self._client = anthropic.Anthropic(
            api_key=api_key,
            max_retries=0,
            http_client=httpx2.Client(transport=_Httpx2Bridge(http)) if http else None,
        )
        self._calls: list[dict[str, Any]] = []  # this run's tool_use blocks, one per send

    def __repr__(self) -> str:
        return f"AnthropicTransport(model={self.model!r}, key=<redacted>)"

    def _messages(self, request: ModelRequest) -> list[dict[str, Any]]:
        messages: list[dict[str, Any]] = []

        def add(role: str, block: dict[str, Any]) -> None:
            if messages and messages[-1]["role"] == role:
                messages[-1]["content"].append(block)
            else:
                messages.append({"role": role, "content": [block]})

        for role, text, idx in _tool_messages(request):
            if idx is not None and idx < len(self._calls):
                call = self._calls[idx]
                add("assistant", call)
                add("user", {"type": "tool_result", "tool_use_id": call["id"], "content": text})
            else:
                add("assistant" if role == "assistant" else "user", {"type": "text", "text": text})
        return messages

    def send(self, request: ModelRequest) -> TransportResult:
        tools: list[ToolParam] = [
            {
                "name": n,
                "description": n,
                "input_schema": schema_for(request.stage, n, request.language),
            }
            for n in request.tools
        ]
        choice: ToolChoiceAutoParam = {"type": "auto", "disable_parallel_tool_use": True}
        try:
            resp = self._client.messages.create(
                model=self.model,
                max_tokens=MAX_OUTPUT_TOKENS,
                system=request.system + ONE_TOOL_RULE,
                messages=cast(list[MessageParam], self._messages(request)),
                tools=tools,
                tool_choice=choice,
            )
        except anthropic.APIStatusError as exc:
            raise _status_error(exc.status_code, exc.response.headers) from None
        except anthropic.APIConnectionError:  # includes APITimeoutError
            raise TransientError("connection error or timeout") from None

        tool_call: ToolCall | NoCall = NoCall.NO_TOOL_CALL
        if resp.stop_reason == "refusal":
            tool_call = NoCall.REFUSED
        elif resp.stop_reason in CLAUDE_CUT_OFF:
            tool_call = NoCall.CUT_OFF
        for block in resp.content:
            # a call in an answer that stopped for any other reason may be incomplete: never run it
            if block.type == "tool_use" and resp.stop_reason == "tool_use":
                args = dict(block.input) if isinstance(block.input, dict) else {}
                tool_call = ToolCall(block.name, args)
                self._calls.append(
                    {"type": "tool_use", "id": block.id, "name": block.name, "input": args}
                )
                break

        usage = resp.usage
        return TransportResult(
            tool_call=tool_call,
            model=resp.model or self.model,
            input_tokens=usage.input_tokens + (usage.cache_creation_input_tokens or 0),
            output_tokens=usage.output_tokens,
            cached_tokens=usage.cache_read_input_tokens or 0,
        )


class OpenRouterTransport:
    """Development provider (D-205): OpenRouter's free models over its chat completions API.

    `model` is one name or several, comma separated: OpenRouter tries the next when one is busy.
    Every request also sets the highest price it accepts to zero, so the account can't be charged
    whatever the names say. Upstreams may keep what they are sent: public or test code only
    (`check_dev_repo`).
    """

    provider = "openrouter"
    IMPLEMENTED = True
    URL = "https://openrouter.ai/api/v1/chat/completions"
    TIMEOUT_S = 300.0  # free models can take minutes

    def __init__(self, *, model: str, api_key: str, http: HttpPost | None = None) -> None:
        self.model = model
        self._key = api_key
        self._client = httpx.Client(
            timeout=self.TIMEOUT_S, transport=_HttpxBridge(http) if http else None
        )
        self._turns: list[dict[str, Any]] = []  # this run's model turns, one per returned call

    def __repr__(self) -> str:
        return f"OpenRouterTransport(model={self.model!r}, key=<redacted>)"

    def _messages(self, request: ModelRequest) -> list[dict[str, Any]]:
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": request.system + ONE_TOOL_RULE}
        ]
        for role, text, idx in _tool_messages(request):
            if idx is not None and idx < len(self._turns):
                turn = self._turns[idx]
                messages.append(turn)
                call_id = turn["tool_calls"][0]["id"]
                messages.append({"role": "tool", "tool_call_id": call_id, "content": text})
            else:
                messages.append(
                    {"role": "assistant" if role == "assistant" else "user", "content": text}
                )
        return messages

    def send(self, request: ModelRequest) -> TransportResult:
        names = model_list(self.model)
        payload = {
            "model": names[0],
            **({"models": names} if len(names) > 1 else {}),
            "messages": self._messages(request),
            "tools": [
                {
                    "type": "function",
                    "function": {
                        "name": n,
                        "parameters": schema_for(request.stage, n, request.language),
                    },
                }
                for n in request.tools
            ],
            "max_tokens": MAX_OUTPUT_TOKENS,
            "provider": {"max_price": {"prompt": 0, "completion": 0}, "require_parameters": True},
        }
        try:
            resp = self._client.post(
                self.URL, json=payload, headers={"Authorization": f"Bearer {self._key}"}
            )
        except httpx.TransportError:
            raise TransientError("connection error or timeout") from None
        try:
            body = resp.json()
        except ValueError:
            body = None
        error = body.get("error") if isinstance(body, dict) else None
        if resp.status_code >= 400 or error:
            # an upstream failure can also arrive as an error inside a 200 answer
            code = error.get("code") if isinstance(error, dict) else None
            status = resp.status_code
            if status < 400:
                status = code if isinstance(code, int) and code >= 400 else 502
            if status == 429 and "free-models-per-day" in json.dumps(error):
                # waiting minutes can't help, and every retry counts against the same limit
                raise ProviderUnavailable(
                    "OpenRouter's free requests for today are used up", "HTTP 429 daily limit", 1
                )
            raise _status_error(status, resp.headers)
        if not isinstance(body, dict) or not body.get("choices"):
            raise TransientError("no answer in the response")

        choice = body["choices"][0]
        message = choice.get("message") or {}
        reason = choice.get("finish_reason")
        tool_call: ToolCall | NoCall = NoCall.NO_TOOL_CALL
        calls = message.get("tool_calls") or []
        if reason == "content_filter" or message.get("refusal"):
            tool_call = NoCall.REFUSED
        elif reason == "length":
            tool_call = NoCall.CUT_OFF
        elif reason == "error":
            raise TransientError("the model stopped with an error")
        elif calls:
            tool_call = self._call(message, calls[0])
        usage = body.get("usage") or {}
        cached = (usage.get("prompt_tokens_details") or {}).get("cached_tokens") or 0
        return TransportResult(
            tool_call=tool_call,
            model=str(body.get("model") or names[0]),
            input_tokens=max(0, int(usage.get("prompt_tokens") or 0) - cached),
            output_tokens=int(usage.get("completion_tokens") or 0),
            cached_tokens=cached,
        )

    def _call(self, message: dict[str, Any], call: dict[str, Any]) -> ToolCall | NoCall:
        """The first call only (one is answered per turn); broken arguments are no call at all."""
        function = call.get("function") or {}
        try:
            args = json.loads(function.get("arguments") or "{}")
        except ValueError:
            return NoCall.NO_TOOL_CALL
        if not isinstance(args, dict) or not function.get("name"):
            return NoCall.NO_TOOL_CALL
        kept = {
            "id": call.get("id") or f"call_{len(self._turns)}",
            "type": "function",
            "function": {
                "name": function["name"],
                "arguments": function.get("arguments") or "{}",
            },
        }
        turn = {"role": "assistant", "content": message.get("content") or "", "tool_calls": [kept]}
        if message.get("reasoning_details"):  # some models need their own reasoning back
            turn["reasoning_details"] = message["reasoning_details"]
        self._turns.append(turn)
        return ToolCall(str(function["name"]), args)


TRANSPORTS: dict[str, type[ProviderTransport]] = {
    "gemini": GeminiTransport,
    "openrouter": OpenRouterTransport,
    "anthropic": AnthropicTransport,
}
