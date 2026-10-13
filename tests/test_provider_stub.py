import pytest

from autosp.agents.model_client import Message, ModelRequest
from autosp.agents.provider_stub import ProviderModelClient, factory
from autosp.cli import load_factory


def test_stub_fails_loudly_until_implemented() -> None:
    client = factory("red")
    assert isinstance(client, ProviderModelClient)
    with pytest.raises(NotImplementedError, match="No model provider configured"):
        client.complete(ModelRequest("red", "sys", (Message("user", "task"),), ("finish",)))


def test_stub_factory_is_loadable_from_cli() -> None:
    assert load_factory("autosp.agents.provider_stub:factory") is factory
