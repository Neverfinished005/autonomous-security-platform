"""Provider-agnostic model layer (Task 022).

`from_env()` selects the provider (MODEL_PROVIDER = gemini | openrouter | anthropic), the model name
(GEMINI_MODEL / OPENROUTER_MODEL / ANTHROPIC_MODEL, falling back to MODEL_NAME) and the key
(GEMINI_API_KEY / OPENROUTER_API_KEY / ANTHROPIC_API_KEY). OpenRouter runs free models only (D-205).
Each agent run gets a fresh transport wrapped in `ResilientModelClient`, which adds backoff on rate limits / transient errors and never retries auth errors. Free-tier providers
may only be pointed at `testapps/` or an explicit allowlist of our own test repos.

Never logged: API keys, prompts, model output. Logged: provider, stage, attempt, wait, and the HTTP
status or error type, so a 429 can be told from a 5xx (Task 048).
"""

from __future__ import annotations

import logging
import math
import os
import random
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from autosp.agents.model_client import (
    Message,
    ModelClient,
    ModelRequest,
    ModelResponse,
    NoCall,
    ToolCall,
)

log = logging.getLogger("autosp.agents.providers")
REPO_ROOT = Path(__file__).resolve().parents[3]
TESTAPPS = REPO_ROOT / "testapps"
DEV_PROVIDERS = frozenset({"gemini", "openrouter"})  # free tiers: development only (D-036, D-205)
DEV_MAX_ATTEMPTS = 8  # enough to outlast a per-minute limit, within max_total_wait (Task 048)
DEV_MAX_DELAY_S = 60.0
# Task 058: operator setting for the free dev provider only (overloaded free endpoints); the paid
# path keeps ResilientModelClient's own defaults.
DEV_RETRY_BUDGET_VAR = "AUTOSP_DEV_RETRY_BUDGET_S"
DEV_RETRY_BUDGET_S = 120.0
MAX_DEV_RETRY_BUDGET_S = 3600.0
KEY_VARS = {
    "gemini": "GEMINI_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
}
MODEL_VARS = {
    "gemini": "GEMINI_MODEL",
    "openrouter": "OPENROUTER_MODEL",
    "anthropic": "ANTHROPIC_MODEL",
}
FREE_SUFFIX = ":free"  # how OpenRouter marks a model that costs nothing


# ---------- errors a transport raises ----------


class ProviderError(Exception):
    """Base class. Messages must never contain keys, prompts or response bodies."""


class RateLimited(ProviderError):
    def __init__(self, message: str = "rate limited", retry_after: float | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


class TransientError(ProviderError):
    """Timeouts, connection resets, 408 and 5xx: safe to retry."""


class AuthError(ProviderError):
    """401/403 or an invalid key: never retried."""


class ProviderUnavailable(ProviderError):
    """Retries exhausted. `last_error` is the HTTP status or error type, never a body."""

    def __init__(
        self, message: str, last_error: str = "", attempts: int = 0, waited: float = 0.0
    ) -> None:
        super().__init__(message)
        self.last_error = last_error
        self.attempts = attempts
        self.waited = waited


class ModelRefused(ProviderUnavailable):
    """D-117: the model declined. It stops this finding only, like an outage: it says nothing about
    the code. Raised by the agent after the call's usage is recorded, so its cost still counts."""

    def __init__(self, stage: str) -> None:
        super().__init__(f"the model refused the {stage} request", NoCall.REFUSED.value, 1)


def unusable_answer(stage: str, answer: NoCall) -> Message:
    """What the agent tells the model after an answer without a usable tool call. A refusal is not
    argued with: it raises ModelRefused."""
    if answer is NoCall.REFUSED:
        raise ModelRefused(stage)
    if answer is NoCall.CUT_OFF:
        text = "Your last answer was cut off at the output limit and nothing in it was run. "
        return Message("user", text + "Send one shorter tool call.")
    return Message("user", "Your last answer had no tool call, so nothing was run. Send one.")


class ProviderConfigError(ValueError):
    """Missing or invalid provider configuration (names the variable, never its value)."""


class DevRepoRefused(PermissionError):
    """A free-tier provider was pointed at a repository outside the allowed set."""


def classify_http_status(
    status: int, retry_after_header: str | None = None
) -> ProviderError | None:
    """Shared mapping for transports: None for 2xx, else the error to raise."""
    if 200 <= status < 300:
        return None
    if status == 429:
        try:
            retry_after = float(retry_after_header) if retry_after_header else None
        except ValueError:
            retry_after = None
        return RateLimited(f"HTTP {status}", retry_after)
    if status in (401, 403):
        return AuthError(f"HTTP {status}: check the API key and its permissions")
    if status == 408 or status >= 500:
        return TransientError(f"HTTP {status}")
    return ProviderError(f"HTTP {status}")


# ---------- transport interface ----------


@dataclass(frozen=True)
class TransportResult:
    tool_call: ToolCall | NoCall
    model: str
    input_tokens: int
    output_tokens: int
    cached_tokens: int = 0


class ProviderTransport(Protocol):
    """One instance per agent run. `send` makes one provider call for one ModelRequest.

    Contract (README "Model provider interface"):
    - return exactly one ToolCall, and only from an answer the model completed; otherwise the NoCall
      that says why (no tool call, cut off, refused), never a made-up `finish` (D-117);
    - report real token counts from the provider response;
    - raise RateLimited / TransientError / AuthError (use `classify_http_status`) and never put the
      key, prompt or response body in an exception message.
    """

    provider: str

    def send(self, request: ModelRequest) -> TransportResult: ...


# ---------- resilient client ----------


class ResilientModelClient:
    """ModelClient over a transport: backoff + jitter, no retry on auth, one response per call."""

    def __init__(
        self,
        transport: ProviderTransport,
        *,
        max_attempts: int = 5,
        base_delay: float = 1.0,
        max_delay: float = 30.0,
        max_total_wait: float = 120.0,
        sleep: Callable[[float], None] = time.sleep,
        jitter: Callable[[], float] = random.random,
    ) -> None:
        self.transport = transport
        self.max_attempts = max_attempts
        self.base_delay = base_delay
        self.max_delay = max_delay
        self.max_total_wait = max_total_wait
        self._sleep = sleep
        self._jitter = jitter
        self.on_retry: Callable[[dict[str, Any]], None] | None = None  # the pipeline audits these

    def complete(self, request: ModelRequest) -> ModelResponse:
        waited = 0.0
        last_error = ""
        for attempt in range(1, self.max_attempts + 1):
            try:
                result = self.transport.send(request)
            except AuthError:
                log.error("provider=%s auth error: not retrying", self.transport.provider)
                raise
            except (RateLimited, TransientError) as exc:
                last_error = str(exc)  # by contract a status or error type, never a body
                if attempt == self.max_attempts:
                    break
                backoff = min(self.max_delay, self.base_delay * 2 ** (attempt - 1))
                delay = backoff * (0.5 + self._jitter() / 2)
                if isinstance(exc, RateLimited) and exc.retry_after is not None:
                    delay = max(delay, exc.retry_after)
                if waited + delay > self.max_total_wait:
                    break
                honoured = isinstance(exc, RateLimited) and exc.retry_after is not None
                log.warning(
                    "provider=%s stage=%s %s (%s) attempt=%d waiting %.1fs",
                    self.transport.provider,
                    request.stage,
                    type(exc).__name__,
                    last_error,
                    attempt,
                    delay,
                )
                if self.on_retry is not None:
                    self.on_retry(
                        {
                            "provider": self.transport.provider,
                            "stage": request.stage,
                            "attempt": attempt,
                            "error": last_error,
                            "wait_s": round(delay, 1),
                            "retry_after_honoured": honoured,
                        }
                    )
                self._sleep(delay)
                waited += delay
                continue
            return ModelResponse(
                tool_call=result.tool_call,
                provider=self.transport.provider,
                model=result.model,
                input_tokens=result.input_tokens,
                output_tokens=result.output_tokens,
                cached_tokens=result.cached_tokens,
            )
        raise ProviderUnavailable(
            f"provider {self.transport.provider} unavailable after retries "
            f"(attempts={self.max_attempts}, waited={waited:.1f}s)",
            last_error,
            self.max_attempts,
            waited,
        )


# ---------- free-tier guard ----------


def _allowlist() -> list[Path]:
    raw = os.environ.get("AUTOSP_DEV_REPO_ALLOWLIST", "")
    return [Path(p).resolve() for p in raw.split(os.pathsep) if p.strip()]


def check_dev_repo(provider: str, repo: Path) -> None:
    """Refuse a free-tier provider outside testapps/ or AUTOSP_DEV_REPO_ALLOWLIST."""
    if provider not in DEV_PROVIDERS:
        return
    target = repo.resolve()
    allowed = [TESTAPPS.resolve(), *_allowlist()]
    if any(target == a or a in target.parents for a in allowed):
        return
    raise DevRepoRefused(
        f"{provider} is a development-only provider; it may only run on testapps/ or repos "
        "listed in AUTOSP_DEV_REPO_ALLOWLIST"
    )


# ---------- selection ----------


class ProviderFactory:
    """`factory(stage)` -> fresh ResilientModelClient. Exposes `provider` and `check_repo`."""

    def __init__(
        self,
        provider: str,
        model: str,
        api_key: str,
        transport_cls: type[ProviderTransport],
        dev_retry_budget: float = DEV_RETRY_BUDGET_S,
    ) -> None:
        self.provider = provider
        self.model = model
        self._api_key = api_key
        self._transport_cls = transport_cls
        self.dev_retry_budget = dev_retry_budget

    def __repr__(self) -> str:
        return f"ProviderFactory(provider={self.provider!r}, model={self.model!r}, key=<redacted>)"

    def __call__(self, stage: str) -> ModelClient:
        transport = self._transport_cls(model=self.model, api_key=self._api_key)  # type: ignore[call-arg]
        if self.provider in DEV_PROVIDERS:
            # a longer budget also needs more attempts, or the attempt cap ends it first
            longer = max(0.0, self.dev_retry_budget - DEV_RETRY_BUDGET_S)
            extra = math.ceil(longer / DEV_MAX_DELAY_S)
            return ResilientModelClient(
                transport,
                max_attempts=DEV_MAX_ATTEMPTS + extra,
                max_delay=DEV_MAX_DELAY_S,
                max_total_wait=self.dev_retry_budget,
            )
        return ResilientModelClient(transport)

    def check_repo(self, repo: Path) -> None:
        check_dev_repo(self.provider, repo)


def from_env() -> ProviderFactory:
    from autosp.agents.transports import TRANSPORTS

    provider = os.environ.get("MODEL_PROVIDER", "").strip().lower()
    if provider not in TRANSPORTS:
        raise ProviderConfigError(
            f"MODEL_PROVIDER must be one of {sorted(TRANSPORTS)} (got {provider or 'nothing'})"
        )
    model_var = MODEL_VARS[provider]
    model = os.environ.get(model_var, "").strip() or os.environ.get("MODEL_NAME", "").strip()
    if not model:
        raise ProviderConfigError(f"{model_var} (or MODEL_NAME) is not set")
    if provider == "openrouter":  # D-205: never a model that can charge the account
        paid = [m for m in model_list(model) if not m.endswith(FREE_SUFFIX)]
        if paid or not model_list(model):
            raise ProviderConfigError(
                f"{model_var} may only name free models (ending in {FREE_SUFFIX}), comma separated"
            )
    key_var = KEY_VARS[provider]
    key = os.environ.get(key_var, "").strip()
    if not key:
        raise ProviderConfigError(f"{key_var} is not set; it is required for {provider}")
    return ProviderFactory(provider, model, key, TRANSPORTS[provider], _dev_retry_budget())


def model_list(model: str) -> list[str]:
    """OPENROUTER_MODEL's names in order: the next one is tried when one is busy."""
    return [m.strip() for m in model.split(",") if m.strip()]


def _dev_retry_budget() -> float:
    raw = os.environ.get(DEV_RETRY_BUDGET_VAR, "").strip()
    if not raw:
        return DEV_RETRY_BUDGET_S
    try:
        value = float(raw)
    except ValueError:
        value = -1.0
    if not 1.0 <= value <= MAX_DEV_RETRY_BUDGET_S:
        raise ProviderConfigError(
            f"{DEV_RETRY_BUDGET_VAR} must be seconds between 1 and {MAX_DEV_RETRY_BUDGET_S:.0f}"
        )
    return value
