"""Per-tool argument schemas: coverage, shape, and that both transports send them (mocked)."""

import json
import re
from pathlib import Path
from typing import Any

import pytest

from autosp.agents.advisor import ADVISOR_TOOLS
from autosp.agents.blue import BLUE_TOOLS
from autosp.agents.model_client import Message, ModelRequest
from autosp.agents.red import RED_TOOLS
from autosp.agents.tool_schemas import TOOL_SCHEMAS, schema_for
from autosp.agents.transports import AnthropicTransport, GeminiTransport

FIXTURES = Path(__file__).parent / "fixtures" / "providers"


@pytest.mark.parametrize(
    ("stage", "tools"),
    [("red", RED_TOOLS), ("blue", BLUE_TOOLS), ("advisor", ADVISOR_TOOLS)],
)
def test_every_allowed_tool_has_a_closed_schema(stage: str, tools: tuple[str, ...]) -> None:
    assert set(TOOL_SCHEMAS[stage]) == set(tools)
    for tool in tools:
        s = schema_for(stage, tool)
        assert s["type"] == "object" and s["additionalProperties"] is False
        assert set(s["required"]) <= set(s["properties"])


def test_required_arguments_match_the_proposal() -> None:
    req = {
        (st, t): set(s["required"]) for st, tools in TOOL_SCHEMAS.items() for t, s in tools.items()
    }
    assert req[("red", "read_file")] == {"path"}
    assert req[("red", "write_test")] == {"filename", "content"}
    assert req[("red", "run_tests")] == set()
    assert req[("red", "finish")] == {"hypothesis", "confidence"}
    assert req[("blue", "write_file")] == {"path", "content"}
    assert req[("blue", "finish")] == {"root_cause"}
    assert req[("advisor", "finish")] == {"what_is_wrong", "why_it_matters", "change", "confidence"}


def test_filename_pattern_matches_red_code_side_check() -> None:
    from autosp.lang.python import PYTHON  # the real defense

    pattern = re.compile(TOOL_SCHEMAS["red"]["write_test"]["properties"]["filename"]["pattern"])
    for name in (
        "test_repro.py",
        "../x.py",
        "test_x.sh",
        "conftest.py",
        "test_" + "a" * 60 + ".py",
    ):
        assert bool(pattern.match(name)) == bool(PYTHON.test_name.match(name))


def test_unknown_tool_gets_closed_empty_schema() -> None:
    s = schema_for("red", "shell")
    assert s["properties"] == {} and s["additionalProperties"] is False


def recorder(body: Any):  # type: ignore[no-untyped-def]
    payloads: list[dict[str, Any]] = []

    def post(url: str, headers: dict[str, str], payload: dict[str, Any]):  # type: ignore[no-untyped-def]
        payloads.append(payload)
        return 200, {"content-type": "application/json"}, body

    return post, payloads


@pytest.mark.parametrize("stage", ["red", "blue"])
def test_gemini_sends_schemas(stage: str) -> None:
    tools = RED_TOOLS if stage == "red" else BLUE_TOOLS
    post, payloads = recorder(json.loads((FIXTURES / "gemini_success.json").read_text("utf-8")))
    req = ModelRequest(stage, "sys", (Message("user", "task"),), tools)
    GeminiTransport(model="m", api_key="k", http=post).send(req)
    decls = payloads[0]["tools"][0]["functionDeclarations"]
    sent = {d["name"]: d["parameters_json_schema"] for d in decls}  # SDK wire field name
    assert sent == {t: schema_for(stage, t) for t in tools}


@pytest.mark.parametrize("stage", ["red", "blue"])
def test_anthropic_sends_schemas(stage: str) -> None:
    tools = RED_TOOLS if stage == "red" else BLUE_TOOLS
    post, payloads = recorder(json.loads((FIXTURES / "anthropic_success.json").read_text("utf-8")))
    req = ModelRequest(stage, "sys", (Message("user", "task"),), tools)
    AnthropicTransport(model="m", api_key="k", http=post).send(req)
    sent = {t["name"]: t["input_schema"] for t in payloads[0]["tools"]}
    assert sent == {t: schema_for(stage, t) for t in tools}


def test_every_model_stage_has_tool_schemas() -> None:
    # Task 040 lesson: a stage without schemas gets closed empty objects, so a real model cannot
    # pass any arguments (fake-model tests never notice). Every prompted stage must be covered.
    from autosp.pipeline import PROMPT_VERSIONS

    assert set(PROMPT_VERSIONS) <= set(TOOL_SCHEMAS)
