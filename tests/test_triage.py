from autosp.models import Finding, FindingStatus
from autosp.triage import ACCEPTED, TriagePolicy, triage


def f(
    fid: str, category: str = "CWE-89", location: str = "app/db.py:10", severity: str = "high"
) -> Finding:
    return Finding(
        finding_id=fid,
        source_tool="semgrep",
        assessment_id="a1",
        title="t",
        category=category,
        location=location,
        severity=severity,
        confidence=0.5,
    )


def test_mixed_batch_nothing_disappears() -> None:
    batch = [
        f("keep"),
        f("dup-id", location="app/db.py:20"),
        f("dup-id", location="app/db.py:20"),  # same id as previous
        f("dup-loc", location="app/db.py:10"),  # same category+location as "keep"
        f("xss", category="CWE-79", location="app/views.py:3"),
        f("vendored", location="vendor/lib.py:1"),
        f("outside", location="other/x.py:1"),
        f("info", location="app/db.py:99", severity="info"),
    ]
    policy = TriagePolicy(allow_globs=("app/*", "vendor/*"), deny_globs=("vendor/*",))
    result = triage(batch, policy)

    assert len(result.proceed) + len(result.suppressed) == len(batch)
    assert len(result.decisions) == len(batch)
    assert [x.finding_id for x in result.proceed] == ["keep", "dup-id"]

    reasons = {x.finding_id + str(i): x.suppression_reason for i, x in enumerate(result.suppressed)}
    for finding in result.suppressed:
        assert finding.status is FindingStatus.SUPPRESSED
        assert finding.suppression_reason

    rules = [d.rule for d in result.decisions]
    assert rules == [
        ACCEPTED,
        ACCEPTED,
        "duplicate",
        "duplicate",
        "unsupported_class",
        "out_of_scope",
        "out_of_scope",
        "below_severity_floor",
    ]
    assert any("duplicate of dup-id" in (r or "") for r in reasons.values())
    assert any("duplicate of keep" in (r or "") for r in reasons.values())


def test_suppression_reason_names_rule() -> None:
    result = triage([f("x", category="CWE-79")])
    (s,) = result.suppressed
    assert s.suppression_reason is not None
    assert s.suppression_reason.startswith("unsupported_class:")
    assert result.decisions[0].proceed is False


def test_scope_checked_before_duplicates() -> None:
    policy = TriagePolicy(allow_globs=("app/*",))
    result = triage([f("a", location="lib/x.py:1"), f("a", location="lib/x.py:1")], policy)
    assert [d.rule for d in result.decisions] == ["out_of_scope", "out_of_scope"]


def test_windows_style_paths_are_normalized() -> None:
    policy = TriagePolicy(allow_globs=("app/*",))
    result = triage([f("w", location="app\\db.py:4")], policy)
    assert [x.finding_id for x in result.proceed] == ["w"]


def test_findings_without_location_are_not_location_deduped() -> None:
    result = triage([f("a", location="<none>"), f("b", location="<none>")])
    assert [x.finding_id for x in result.proceed] == ["a", "b"]


def test_empty_input() -> None:
    result = triage([])
    assert result.proceed == [] and result.suppressed == [] and result.decisions == []
