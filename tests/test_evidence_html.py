"""Task 050 (Phase A5): executive summary, assessment filter, static page, REJECTED status fix."""

import hashlib
import json
import re
import uuid
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest

from autosp import backfill, evidence_pack
from autosp.db import (
    append_job_record,
    latest_job_record,
    load_finding,
    record_usage,
    tenant_session,
    verify_chain,
)
from autosp.evidence_html import render_html
from autosp.evidence_pack import generate
from autosp.models import FindingStatus
from autosp.notify import PR_URL
from autosp.usage import LlmUsage
from tests.test_evidence_pack import seed
from tests.test_github_service import deliver
from tests.test_grouping import complete, event, gh, seeded, states  # noqa: F401

FORBIDDEN_TAGS = {
    "script",
    "form",
    "button",
    "input",
    "select",
    "textarea",
    "iframe",
    "object",
    "embed",
    "img",
    "link",
    "video",
    "audio",
    "base",
    "meta-refresh",
}


class Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: set[str] = set()
        self.attrs: list[tuple[str, str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.add(tag)
        self.attrs += [(tag, k, v or "") for k, v in attrs]


def parse(page: str) -> Page:
    parser = Page()
    parser.feed(page)
    return parser


@pytest.fixture
def pack(postgres_dsn: str, tmp_path: Path) -> dict[str, Any]:
    tenant = uuid.uuid4()
    ids = seed(postgres_dsn, tenant)
    seed(postgres_dsn, uuid.uuid4(), "other")
    result = generate(postgres_dsn, tenant, tmp_path)
    return {
        "dsn": postgres_dsn,
        "tenant": tenant,
        "ids": ids,
        "tmp": tmp_path,
        "result": result,
        "data": json.loads(result.json_path.read_text("utf-8")),
        "md": result.md_path.read_text("utf-8"),
        "page": result.html_path.read_text("utf-8"),
    }


# ---------- the executive summary ----------


def test_summary_opens_the_pack_and_adds_up(pack: dict[str, Any]) -> None:
    assert pack["md"].index("## Executive summary") < pack["md"].index("## Scope")
    s, head = pack["data"]["summary"], pack["data"]["headline"]
    assert s["findings_in"] == sum(h["ingested"] for h in head.values())
    counted = sum(n for _, n in s["outcomes"])
    assert counted == s["findings_in"]  # every finding is in exactly one outcome


def test_headline_table_has_interrupted_and_each_row_accounts_for_every_attempt(
    pack: dict[str, Any],
) -> None:
    assert "| Rolled back | Interrupted | In progress |" in pack["md"]
    for h in pack["data"]["headline"].values():
        parts = (
            "verified_merged",
            "verified_awaiting_review",
            "escalated",
            "closed_inconclusive",
            "rejected",
            "rolled_back",
            "interrupted",
            "in_progress",
        )
        assert sum(h[k] for k in parts) == h["attempted"]


# ---------- the filter ----------


def test_filter_limits_the_pack_and_says_so(pack: dict[str, Any], tmp_path: Path) -> None:
    only = pack["data"]["assessments"][0]["assessment_id"]
    other = pack["data"]["assessments"][1]["assessment_id"]
    result = generate(pack["dsn"], pack["tenant"], tmp_path, only=(only,))
    data = json.loads(result.json_path.read_text("utf-8"))
    assert [a["assessment_id"] for a in data["assessments"]] == [only] and data["filter"] == [only]
    page, md = result.html_path.read_text("utf-8"), result.md_path.read_text("utf-8")
    assert f"Filtered to: {only}" in page and "not the whole tenant" in page
    assert "not the whole tenant" in md and other not in page
    assert only in result.md_path.name  # never replaces the whole-tenant pack
    assert data["summary"]["findings_in"] < pack["data"]["summary"]["findings_in"]
    measured = data["speed"]["completed"] + sum(data["speed"]["not_completed"].values())
    jobs = sum(h["attempted"] for h in data["headline"].values())
    assert measured + len(data["speed"]["incomplete_timelines"]) == jobs  # speed is filtered too


def test_unknown_or_other_tenants_assessment_is_refused(
    pack: dict[str, Any], tmp_path: Path
) -> None:
    with pytest.raises(ValueError, match="no such assessment"):
        generate(pack["dsn"], pack["tenant"], tmp_path, only=("pilot-other-1",))


# ---------- the page ----------


def test_page_has_no_script_no_action_and_no_network(pack: dict[str, Any]) -> None:
    parsed = parse(pack["page"])
    assert not parsed.tags & FORBIDDEN_TAGS, parsed.tags & FORBIDDEN_TAGS
    assert parsed.tags <= {
        "html",
        "head",
        "meta",
        "title",
        "style",
        "body",
        "main",
        "h1",
        "h2",
        "p",
        "div",
        "span",
        "b",
        "ul",
        "li",
        "table",
        "thead",
        "tbody",
        "tr",
        "th",
        "td",
        "code",
        "a",
    }
    for tag, name, value in parsed.attrs:
        assert not name.startswith("on"), (tag, name)
        assert name != "src" and name != "style"
        if name == "href":
            assert PR_URL.fullmatch(value), value
    style = pack["page"][pack["page"].index("<style>") : pack["page"].index("</style>")]
    assert "url(" not in style and "@import" not in style


def test_page_numbers_match_the_pack(pack: dict[str, Any]) -> None:
    s = pack["data"]["summary"]
    tiles = re.findall(r'class="tile"><b>(\d+)</b><span>([^<]+)', pack["page"])
    assert dict((label, int(n)) for n, label in tiles) == {
        "Findings in": s["findings_in"],
        "PRs opened": s["prs_opened"],
        "Verified and merged": s["verified_merged"],
        "Verified, awaiting review": s["awaiting_review"],
    }
    for label, n in s["outcomes"]:
        assert f"<li>{label}: {n}</li>" in pack["page"].replace("&#x27;", "'")
    rows = pack["page"].count('data-label="Outcome"')
    assert rows == sum(h["attempted"] for h in pack["data"]["headline"].values())


def test_page_shows_each_finding_with_its_gates_and_chain(pack: dict[str, Any]) -> None:
    page = pack["page"]
    assert "Gate 1 pass" in page and "Gate 3 pass" in page
    assert pack["data"]["integrity"]["chain_head_sha256"] in page
    assert f"verified: {pack['data']['integrity']['chain_rows']} rows" in page


PLANTED = "<script>alert(1)</script>"


def test_hostile_values_are_escaped_and_a_bad_link_is_left_out(pack: dict[str, Any]) -> None:
    data = json.loads(json.dumps(pack["data"]))
    rows = data["fixes_verified"] + data["verified_awaiting_review"] + data["not_fixed"]
    assert rows
    for row in rows:
        row["location"] = PLANTED
        row["class"] = PLANTED
        row["group"] = PLANTED
        row["measured"] = PLANTED
        row["pr_url"] = "javascript:alert(1)"
        row["gates"] = {"gate1": PLANTED}
    data["limitations"].append(PLANTED)
    data["filter"] = [PLANTED]
    data["rolled_back"] = [
        {
            **rows[0],
            "reason": PLANTED,
            "merged_by": PLANTED,
            "revert_url": "https://evil.example/x",
            "rolled_back_at": PLANTED,
        }
    ]
    page = render_html(data)
    parsed = parse(page)
    assert "script" not in parsed.tags and PLANTED not in page
    assert "javascript:" not in page.replace("&", "") or 'href="javascript' not in page
    assert not [v for _, k, v in parsed.attrs if k == "href"]
    assert "link left out" in page


def test_broken_chain_banner_comes_first(pack: dict[str, Any]) -> None:
    data = json.loads(json.dumps(pack["data"]))
    data["integrity"] |= {"chain_ok": False, "broken_at_seq": 12, "reason": "hash mismatch"}
    page = render_html(data)
    assert page.index("AUDIT CHAIN BROKEN") < page.index("<h1>")
    assert "Do not rely on this pack" in page and "BROKEN: " in page


def test_dev_model_and_unrecoverable_are_labelled_and_never_read_as_zero(
    pack: dict[str, Any],
) -> None:
    data = json.loads(json.dumps(pack["data"]))
    data["summary"]["dev_model"] = True
    data["summary"]["cost"] = "Not priced: these runs used a dev model."
    fix = (data["fixes_verified"] + data["verified_awaiting_review"])[0]
    fix["cost"] = {"usd": 0.0, "unpriced": 2, "dev_model": True}
    fix["gates"] = {}
    fix["record_note"] = "gate details not recoverable for this job"
    page = render_html(data)
    assert "not priced (dev model)" in page and "Dev model: free-tier" in page
    assert "gate details not recoverable" in page and "$0.0000" not in page


def test_dev_usage_on_a_job_still_in_review_is_labelled_not_shown_as_zero(
    seeded: dict[str, Any],  # noqa: F811
) -> None:
    """Found on a real page: no cost entries yet, so a free-tier run read as $0.0000 priced."""
    job, fid = seeded["runs"][0]
    with tenant_session(seeded["dsn"], seeded["tenant"]) as conn:
        record_usage(
            conn, seeded["tenant"], [LlmUsage(job, fid, "red", "gemini", "any-model", 10, 5)]
        )
        data = evidence_pack.collect(conn, seeded["tenant"])
    page = render_html(json.loads(json.dumps(data, default=str)))
    assert data["summary"]["dev_model"] is True
    assert "Dev model: free-tier" in page and "not priced (dev model)" in page
    assert "$0.0000" not in page


def test_nothing_closed_yet_is_not_shown_as_zero(seeded: dict[str, Any]) -> None:  # noqa: F811
    with tenant_session(seeded["dsn"], seeded["tenant"]) as conn:
        data = evidence_pack.collect(conn, seeded["tenant"])
    assert data["summary"]["cost"] == "No cost closed yet."
    assert "$0.0000" not in render_html(json.loads(json.dumps(data, default=str)))


def test_report_file_records_are_labelled(pack: dict[str, Any]) -> None:
    data = json.loads(json.dumps(pack["data"]))
    (data["fixes_verified"] + data["verified_awaiting_review"])[0]["record_source"] = "report-file"
    assert "not hash-chained" in render_html(data)


def test_page_makes_no_claim_of_security_or_certification(pack: dict[str, Any]) -> None:
    text = re.sub(r"<[^>]+>", " ", pack["page"]).lower()
    assert "certif" not in text and "satisf" not in text
    assert [m for m in re.findall(r"[^.]*\bsecure\b[^.]*", text) if "not a" not in m] == []
    assert "supports evidence for" in text


def test_generation_records_the_page_hash(pack: dict[str, Any]) -> None:
    with tenant_session(pack["dsn"], pack["tenant"]) as conn:
        row = conn.execute(
            "SELECT entry FROM audit_log WHERE kind = 'evidence_pack.generated' ORDER BY seq DESC"
        ).fetchone()
    assert row is not None
    assert row[0]["html_sha256"] == hashlib.sha256(pack["page"].encode()).hexdigest()


# ---------- a rejected job's own record ----------


def test_prs_opened_counts_every_fix_pr_whatever_happened_later(
    seeded: dict[str, Any],  # noqa: F811
) -> None:
    payload = event(seeded, action="closed", pr={"merged": False})
    assert deliver(seeded["service"], "pull_request", payload) == (200, "rejected")
    with tenant_session(seeded["dsn"], seeded["tenant"]) as conn:
        data = evidence_pack.collect(conn, seeded["tenant"])
    assert data["summary"]["prs_opened"] == 1  # the PR existed, though nothing is verified now
    assert data["prs_vs_findings"] == {"prs_opened": 1, "findings_fixed": 0}


def test_unmerged_close_marks_every_member_unresolved(seeded: dict[str, Any]) -> None:  # noqa: F811
    payload = event(seeded, action="closed", pr={"merged": False})
    assert deliver(seeded["service"], "pull_request", payload) == (200, "rejected")
    assert states(seeded) == ["REJECTED"] * 3
    with tenant_session(seeded["dsn"], seeded["tenant"]) as conn:
        for job, fid in seeded["runs"]:
            own = latest_job_record(conn, job)
            assert own is not None and own.finding_status == "unresolved"
            assert json.loads(own.verification_record or "{}")["outcome"] == "VERIFIED_FIXED"
            shared = load_finding(conn, fid)
            assert shared is not None and shared.status is FindingStatus.UNRESOLVED
        assert verify_chain(conn, seeded["tenant"]).ok


def test_a_merge_does_not_mark_anything_unresolved(seeded: dict[str, Any]) -> None:  # noqa: F811
    complete(seeded)
    with tenant_session(seeded["dsn"], seeded["tenant"]) as conn:
        statuses = {latest_job_record(conn, j).finding_status for j, _ in seeded["runs"]}  # type: ignore[union-attr]
    assert statuses == {"verified"}


def test_repair_changes_only_stale_rejected_jobs_and_is_safe_to_re_run(
    seeded: dict[str, Any],  # noqa: F811
) -> None:
    dsn, tenant = seeded["dsn"], seeded["tenant"]
    stale_job, stale_fid = seeded["runs"][0]
    with tenant_session(dsn, tenant) as conn:
        conn.execute("UPDATE jobs SET state = 'REJECTED' WHERE job_id = %s", (stale_job,))
        before = latest_job_record(conn, stale_job)
    assert backfill.repair_rejected(dsn, tenant, dry_run=True) == [stale_job]
    with tenant_session(dsn, tenant) as conn:
        assert latest_job_record(conn, stale_job) == before  # a dry run writes nothing
    assert backfill.repair_rejected(dsn, tenant, dry_run=False) == [stale_job]
    with tenant_session(dsn, tenant) as conn:
        after = latest_job_record(conn, stale_job)
        count = conn.execute(
            "SELECT count(*) FROM audit_log WHERE kind = 'job_record.repaired'"
        ).fetchone()
        waiting = latest_job_record(conn, seeded["runs"][1][0])
        chain = verify_chain(conn, tenant)
    assert after is not None and after.finding_status == "unresolved"
    assert after.verification_record == before.verification_record  # type: ignore[union-attr]
    assert after.record_source == before.record_source  # type: ignore[union-attr]
    assert count == (1,) and chain.ok
    assert waiting is not None and waiting.finding_status == "remediation-ready"  # not REJECTED
    assert backfill.repair_rejected(dsn, tenant, dry_run=False) == []


def test_repair_leaves_a_null_status_null(seeded: dict[str, Any]) -> None:  # noqa: F811
    dsn, tenant = seeded["dsn"], seeded["tenant"]
    job, fid = seeded["runs"][0]
    with tenant_session(dsn, tenant) as conn:
        conn.execute("UPDATE jobs SET state = 'REJECTED' WHERE job_id = %s", (job,))
        append_job_record(
            conn,
            tenant,
            job_id=job,
            finding_id=fid,
            finding_status=None,
            verification_record=None,
            source="not-recoverable",
        )
    assert backfill.repair_rejected(dsn, tenant, dry_run=False) == []
