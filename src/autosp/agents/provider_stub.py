"""Placeholder for the real model provider adapter (see README "Model provider interface").

Replace `ProviderModelClient.complete` with a real implementation, or point the CLI at your own
factory with `--model-factory your.module:factory`. Until then, any real run fails loudly here
instead of silently using a fake.
"""

from __future__ import annotations

from autosp.agents.model_client import ModelClient, ModelRequest, ModelResponse


class ProviderModelClient:
    """One instance per agent run (RED or BLUE). Must satisfy the ModelClient protocol."""

    def __init__(self, stage: str) -> None:
        self.stage = stage

    def complete(self, request: ModelRequest) -> ModelResponse:
        raise NotImplementedError(
            "No model provider configured. Implement ProviderModelClient.complete "
            "(see README: Model provider interface)."
        )


def factory(stage: str) -> ModelClient:
    """CLI entry point: `--model-factory autosp.agents.provider_stub:factory`."""
    return ProviderModelClient(stage)
