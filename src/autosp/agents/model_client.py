"""Provider-neutral model interface (D-003: no model names or prices hard-coded in logic).

A real provider adapter (Anthropic API or Bedrock) will implement `ModelClient`; it is deferred
until a commercial API key exists and is never exercised by verify.sh. Tests use scripted fakes.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol

MAX_OUTPUT_TOKENS = 8192  # every transport asks for at most this many output tokens per call


@dataclass(frozen=True)
class ToolCall:
    name: str
    args: dict[str, Any] = field(default_factory=dict)


class NoCall(StrEnum):
    """D-117: an answer autosp can't act on. Never a `finish`, never a result about the code."""

    NO_TOOL_CALL = "no tool call"
    CUT_OFF = "answer cut off at the output limit"
    REFUSED = "model refused"


@dataclass(frozen=True)
class Message:
    role: str  # "user" | "assistant" | "tool"
    content: str


@dataclass(frozen=True)
class ModelRequest:
    stage: str
    system: str
    messages: tuple[Message, ...]
    tools: tuple[str, ...]
    language: str = "python"  # Task 100: picks RED's write_test schema (tool_schemas.schema_for)


@dataclass(frozen=True)
class ModelResponse:
    tool_call: ToolCall | NoCall
    provider: str
    model: str
    input_tokens: int
    output_tokens: int
    cached_tokens: int = 0


class ModelClient(Protocol):
    def complete(self, request: ModelRequest) -> ModelResponse: ...


class FakeModelClient:
    """Replays scripted tool calls in order and records every request it received."""

    def __init__(
        self, script: Sequence[ToolCall | NoCall], tokens: tuple[int, int] = (1000, 200)
    ) -> None:
        self._script = list(script)
        self._tokens = tokens
        self.requests: list[ModelRequest] = []

    def complete(self, request: ModelRequest) -> ModelResponse:
        self.requests.append(request)
        call = self._script.pop(0) if self._script else ToolCall("finish", {})
        return ModelResponse(
            tool_call=call,
            provider="fake",
            model="fake-model",
            input_tokens=self._tokens[0],
            output_tokens=self._tokens[1],
        )
