import dataclasses

import pytest

from autosp.models import Finding, FindingStatus, ModelProvenance

C7_FIELDS = [
    "finding_id",
    "source_tool",
    "assessment_id",
    "title",
    "category",
    "location",
    "severity",
    "confidence",
    "status",
    "suppression_reason",
    "evidence_refs",
    "reproduction",
    "root_cause",
    "patch_ref",
    "verification_record",
    "cost_to_close",
    "model_provenance",
    "created_at",
    "updated_at",
]


def make_finding(**overrides: object) -> Finding:
    kwargs: dict[str, object] = dict(
        finding_id="f1",
        source_tool="semgrep",
        assessment_id="a1",
        title="SQL injection",
        category="CWE-89",
        location="app/db.py:10",
        severity="high",
        confidence=0.5,
    )
    kwargs.update(overrides)
    return Finding(**kwargs)  # type: ignore[arg-type]


def test_finding_has_every_blueprint_c7_field() -> None:
    names = [f.name for f in dataclasses.fields(Finding)]
    assert names == C7_FIELDS


def test_model_provenance_is_typed() -> None:
    p = ModelProvenance(stage="blue", provider="anthropic", model="m", prompt_template_version="v1")
    f = make_finding(model_provenance=[p])
    assert f.model_provenance[0].stage == "blue"
    with pytest.raises(dataclasses.FrozenInstanceError):
        p.model = "other"  # type: ignore[misc]


def test_cost_to_close_defaults_none_and_rejects_negative() -> None:
    f = make_finding()
    assert f.cost_to_close is None
    with pytest.raises(ValueError):
        f.cost_to_close = -0.01
    with pytest.raises(ValueError):
        make_finding(cost_to_close=-1.0)
    f.cost_to_close = 1.25
    assert f.cost_to_close == 1.25


def test_suppressed_only_reachable_with_reason() -> None:
    f = make_finding()
    with pytest.raises(ValueError):
        f.status = FindingStatus.SUPPRESSED
    with pytest.raises(ValueError):
        make_finding(status=FindingStatus.SUPPRESSED)
    with pytest.raises(ValueError):
        f.suppress("")
    f.suppress("out of scope path")
    assert f.status is FindingStatus.SUPPRESSED
    assert f.suppression_reason == "out of scope path"
