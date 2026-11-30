"""Task 051: the dashboard view is built from recorded data only and never upgrades a result."""

from __future__ import annotations

import json
from typing import Any

from autosp.dashboard.view import assessment_view, outcome, variants
from autosp.report import LIMITATIONS

CORPUS = (["a", "b", "c"], "cwe89.txt:sha256:abc")


def corpus(cwe: str) -> tuple[list[str], str]:
    return CORPUS if cwe == "CWE-89" else ([], "none")


def record(gate2: list[str], status: str = "pass", version: str = CORPUS[1]) -> dict[str, Any]:
    return {
        "outcome": "VERIFIED_FIXED",
        "corpus_version": version,
        "patch_sha256": "p" * 64,
        "gates": [
            {"gate": "gate1", "status": "pass", "outcome": "VERIFIED_FIXED",
             "details": ["original: ran=1 failures=1 errors=0",
                         "patched: ran=1 failures=0 errors=0"]},
            {"gate": "gate2", "status": status, "outcome": "VERIFIED_FIXED", "details": gate2},
            {"gate": "gate3", "status": "pass", "outcome": "VERIFIED_FIXED",
             "details": ["regression=pass"]},
        ],
    }  # fmt: skip


def test_all_held_only_when_every_variant_ran_and_passed() -> None:
    v = variants("CWE-89", record(["variants=3 ran=3 failures=0 errors=0", "rule=r1"]), corpus)
    assert (v["result"], v["expected"], v["rule"], v["payloads"]) == (
        "held",
        3,
        "r1",
        ["a", "b", "c"],
    )


def test_all_failed_is_breached_and_some_failed_is_mixed() -> None:
    gone = variants("CWE-89", record(["variants=3 ran=3 failures=3 errors=0"], "fail"), corpus)
    some = variants("CWE-89", record(["variants=3 ran=3 failures=1 errors=0"], "fail"), corpus)
    assert gone["result"] == "breached"
    assert some["result"] == "mixed"  # totals only: the view must not claim which payload failed


def test_short_or_inconclusive_runs_never_count_as_held() -> None:
    short = variants("CWE-89", record(["variants=3 ran=2 failures=0 errors=0"]), corpus)
    unsure = variants(
        "CWE-89", record(["variants=3 ran=3 failures=0 errors=0"], "inconclusive"), corpus
    )
    errored = variants("CWE-89", record(["variants=3 ran=3 failures=0 errors=1"], "fail"), corpus)
    assert short["result"] == unsure["result"] == "mixed"
    assert errored["result"] == "mixed"


def test_payload_text_is_dropped_when_the_corpus_changed_since_the_run() -> None:
    v = variants("CWE-89", record(["variants=3 ran=3 failures=0 errors=0"], version="old"), corpus)
    assert v["payloads"] == [] and v["corpus_matches"] is False


def test_outcomes_come_from_job_state_and_approvals() -> None:
    f = {"status": "verified"}
    review = outcome(f, {"state": "MERGE_REVIEW", "verification": "VERIFIED_FIXED"}, {}, False)
    merged = outcome(f, {"state": "COMPLETED", "verification": "VERIFIED_FIXED"}, {}, True)
    unproven = outcome(f, {"state": "COMPLETED", "verification": "VERIFIED_FIXED"}, {}, False)
    hard = outcome(f, {"state": "ESCALATED", "verification": "NOT_FIXED"}, {}, False)
    suppressed = outcome(
        {"status": "suppressed", "suppression_reason": "test file"}, None, {}, False
    )
    assert (review["key"], review["needs_you"]) == ("review", True)
    assert merged["label"] == "Verified and merged"
    assert unproven["label"] == "Completed" and "no merge approval" in unproven["reason"]
    assert (hard["key"], hard["tone"], hard["reason"]) == (
        "escalated",
        "bad",
        "Not fixed after the retry budget",
    )
    assert (suppressed["key"], suppressed["reason"]) == ("suppressed", "test file")


def test_assessment_view_joins_titles_prs_and_keeps_the_limitations() -> None:
    data = {
        "assessment": {"assessment_id": "a1", "project_id": "p", "created_at": "2026-11-30"},
        "findings": [
            {"finding_id": "f1", "source_tool": "semgrep", "category": "CWE-89",
             "location": "app/db.py:15",
             "severity": "high", "status": "verified", "suppression_reason": None,
             "verification_record": json.dumps(record(["variants=3 ran=3 failures=0 errors=0"])),
             "record_source": "live"},
            {"finding_id": "f2", "source_tool": "semgrep", "category": "CWE-89",
             "location": "app/db.py:31",
             "severity": "high", "status": "suppressed", "suppression_reason": "test fixture",
             "verification_record": None, "record_source": None},
        ],
        "jobs": [{"job_id": "job-a1-f1", "finding_id": "f1", "state": "MERGE_REVIEW",
                  "verification": "VERIFIED_FIXED", "remediation_attempts": 1}],
        "approvals": [],
        "audit_entries": [{"seq": 1, "at": "t", "kind": "pr.opened", "hash": "h",
                           "entry": {"finding_id": "f1", "job_id": "job-a1-f1"}}],
        "integrity": {"chain_ok": True},
    }  # fmt: skip
    prs = {"job-a1-f1": {"url": "https://example.invalid/pull/1", "repo": "o/r", "number": 1}}
    view = assessment_view(data, {"f1": "SQL injection in find_user"}, prs, corpus)
    first, second = view["findings"]
    assert first["title"] == "SQL injection in find_user" and first["pull_request"]["number"] == 1
    assert first["outcome"]["key"] == "review" and first["audit"][0]["kind"] == "pr.opened"
    assert "autosp never merges" in first["explain"]["next"]
    assert second["title"] == "CWE-89 in app/db.py:31" and second["outcome"]["key"] == "suppressed"
    assert view["summary"] == {
        "total": 2,
        "needs_you": 1,
        "by_outcome": {"review": 1, "suppressed": 1},
    }
    assert view["limitations"] == list(LIMITATIONS)


def test_dependency_upgrades_name_their_gates_for_what_they_check() -> None:
    from autosp.dashboard.view import gates

    shown = gates({"profile": "dependency-upgrade", "gates": [{"gate": "gate1", "status": "pass"}]})
    assert shown[0]["title"] == "Advisories on the new pin"
