"""Explicit argument schemas per stage and tool, sent to model providers (Task 022 follow-up).

These only help the model fill arguments correctly. The agents' code-side checks (allowlists, path
containment, filename pattern, protected paths) remain the real defense and run regardless.
Keyed by stage because `finish` takes different arguments in RED, BLUE and ADVISOR.
"""

from __future__ import annotations

from typing import Any

_STRING: dict[str, Any] = {"type": "string"}


def _obj(properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }


_PATH = {"type": "string", "description": "Repository-relative path, e.g. app/db.py"}
_FOLDER = {
    "type": "string",
    "description": "Repository-relative folder; leave empty for the whole repository",
}
_LIST_FILES = _obj({"path": _FOLDER}, [])
_SEARCH = _obj(
    {
        "query": {
            "type": "string",
            "minLength": 2,
            "maxLength": 100,
            "description": "Text to look for (plain text, not a pattern; case-insensitive)",
        },
        "path": _FOLDER,
    },
    ["query"],
)
_NO_ARGS = _obj({}, [])

TOOL_SCHEMAS: dict[str, dict[str, dict[str, Any]]] = {
    "red": {
        "read_file": _obj({"path": _PATH}, ["path"]),
        "list_files": _LIST_FILES,
        "search": _SEARCH,
        "write_test": _obj(
            {
                "filename": {
                    "type": "string",
                    "pattern": r"^test_[a-z0-9_]{1,40}\.py$",
                    "description": "Test file name, e.g. test_repro.py",
                },
                "content": {"type": "string", "description": "Full Python unittest source"},
            },
            ["filename", "content"],
        ),
        "run_tests": _NO_ARGS,
        "finish": _obj(
            {
                "hypothesis": _STRING,
                "confidence": {"type": "number", "minimum": 0, "maximum": 1},
                "prerequisites": _STRING,
                "expected_result": _STRING,
            },
            ["hypothesis", "confidence"],
        ),
    },
    "blue": {
        "read_file": _obj({"path": _PATH}, ["path"]),
        "list_files": _LIST_FILES,
        "search": _SEARCH,
        "edit_file": _obj(
            {
                "path": _PATH,
                "old": {
                    "type": "string",
                    "description": "Exact current text to replace; must occur once in the file",
                },
                "new": {"type": "string", "description": "The text to put in its place"},
            },
            ["path", "old", "new"],
        ),
        "write_file": _obj(
            {"path": _PATH, "content": {"type": "string", "description": "Full new file content"}},
            ["path", "content"],
        ),
        "run_tests": _NO_ARGS,
        "finish": _obj({"root_cause": _STRING, "residual_concerns": _STRING}, ["root_cause"]),
    },
    "advisor": {  # Task 040: read-only; confidence/priority ceilings are applied in code
        "read_file": _obj({"path": _PATH}, ["path"]),
        "finish": _obj(
            {
                "what_is_wrong": _STRING,
                "why_it_matters": _STRING,
                "change": {
                    "type": "string",
                    "description": "The specific file or function and the approach to change",
                },
                "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
                "same_as_attempt": {
                    "type": "boolean",
                    "description": "true if the change is the same as autosp's attempted fix",
                },
            },
            ["what_is_wrong", "why_it_matters", "change", "confidence"],
        ),
    },
}


def schema_for(stage: str, tool: str, language: str = "python") -> dict[str, Any]:
    """Schema for a tool in a stage; unknown pairs get a closed empty object (no free-form args).
    RED's write_test names the language's test file and kind (Task 100); Python's is as above."""
    if stage == "red" and tool == "write_test" and language != "python":
        from autosp.lang import get_pack

        pack = get_pack(language)
        return _obj(
            {
                "filename": {
                    "type": "string",
                    "pattern": pack.test_name.pattern,
                    "description": f"Test file name, e.g. {pack.test_file('repro')}",
                },
                "content": {"type": "string", "description": f"Full {pack.red_test_kind} source"},
            },
            ["filename", "content"],
        )
    return TOOL_SCHEMAS.get(stage, {}).get(tool, _NO_ARGS)
