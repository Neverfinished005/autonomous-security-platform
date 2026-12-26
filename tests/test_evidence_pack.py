"""Task 034: pilot evidence pack across a tenant's assessments (real Postgres, synthetic jobs)."""

import dataclasses
import hashlib
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psycopg
import pytest

from autosp.cli import main
from autosp.db import (
    append_audit,
    create_tenant,
    link_findings,
    record_merge_approval,
    save_finding,
    save_job,
    save_job_record,
    save_pull_request,
    tenant_session,
)
from autosp.evidence_html import render_html
from autosp.evidence_pack import (
    BUDGET,
    HUMAN_REVIEW,
    NO_PATCH,
    NO_REPRO,
    NOT_FIXED,
    REGRESSION,
    REJECTED,
    generate,
)
from autosp.false_closure import SAMPLED
from autosp.models import FindingStatus, VerificationOutcome
from autosp.state_machine import Job, State
from tests.test_red import REPRO_TEST, sqli_finding

pytestmark = pytest.mark.usefixtures("postgres_dsn")
VO = VerificationOutcome
PAYLOAD = "x' OR '1'='1"


# Task 061 (D-052): a lock upgrade's record, as verify_dependency_upgrade writes it.
UPGRADE = {
    "package": "setuptools", "from": "65.5.0", "to": "70.0.0",
    "lock": {"tool": "uv 0.11.8", "image": "autosp-uv:x", "lock": "uv.lock",
             "command": ["uv", "lock", "--no-build"], "old_sha256": "a" * 64,
             "new_sha256": "b" * 64,
             "changes": [{"package": "setuptools", "from": "65.5.0", "to": "70.0.0"}]},
    "installed": {"wheels": [{"file": "setuptools-70.0.0-py3-none-any.whl", "sha256": "c" * 64}],
                  "python": "3.11", "platform": "manylinux_2_36_x86_64", "sources": []},
}  # fmt: skip


def verified_record(gate2_rule: str = "sqli-queryshape-v1", upgrade: Any = None) -> str:
    gates = [{"gate": g, "status": "pass"} for g in ("gate1", "gate2", "gate3")]
    return json.dumps({"outcome": "VERIFIED_FIXED", "gates": gates, "gate2_rule": gate2_rule,
                       "rescan": {"status": "pass"}, "upgrade": upgrade})  # fmt: skip


# (finding suffix, class, final state, verification, audit entries, notes)
JOBS: list[tuple[str, str, State, VO | None, dict[str, dict[str, Any]], list[str]]] = [
    ("merged", "CWE-89", State.COMPLETED, VO.VERIFIED_FIXED, {}, []),
    ("fallback", "CWE-89", State.COMPLETED, VO.VERIFIED_FIXED, {}, []),
    ("review", "CWE-79", State.MERGE_REVIEW, VO.VERIFIED_FIXED, {}, []),
    ("e1", "CWE-89", State.CLOSED_INCONCLUSIVE, None,
     {"red.completed": {"evidence_tier": "E1", "tool_log": ["run_tests: ran=1 failures=0 errors=0",
                                                            "tier: E1"]}},
     ["No executable reproduction (tier E1); not remediated."]),
    ("blue", "CWE-79", State.ESCALATED, None,
     {"blue.completed": {"escalation": "touched a protected path"}},
     ["BLUE produced no acceptable patch: touched a protected path"]),
    ("notfixed", "CWE-639", State.ESCALATED, VO.NOT_FIXED, {}, []),
    ("regress", "CWE-639", State.ESCALATED, VO.REGRESSION, {}, []),
    ("review2", "SCA", State.ESCALATED, VO.NEEDS_HUMAN_REVIEW, {},
     ["Needs a human to choose the version: no single version clears every advisory"]),
    ("budget", "CWE-89", State.ESCALATED, None, {}, ["cost budget exceeded: $26.0 > $25.0"]),
    ("rejected", "CWE-79", State.REJECTED, VO.VERIFIED_FIXED,
     {"job.rejected_overstated": {"reason": "verified result overstated what was fixed"}}, []),
    ("running", "CWE-89", State.REMEDIATION, None, {}, []),
]  # fmt: skip


def seed(dsn: str, tenant: uuid.UUID, name: str = "pack") -> dict[str, str]:
    """Two assessments, one suppressed finding, ten jobs covering every outcome category."""
    base = sqli_finding()
    a1, a2 = f"pilot-{name}-1", f"pilot-{name}-2"
    ids: dict[str, str] = {}
    with tenant_session(dsn, tenant) as conn:
        create_tenant(conn, tenant, name)
        conn.execute("INSERT INTO projects (tenant_id, project_id, name) VALUES (%s, 'shop', "
                     "'shop')", (str(tenant),))  # fmt: skip
        for a in (a1, a2):
            conn.execute(
                "INSERT INTO assessments (tenant_id, assessment_id, project_id, scope) VALUES "
                "(%s, %s, 'shop', jsonb_build_object('authorization_basis', 'scope-doc-7'))",
                (str(tenant), a),
            )
            raw = hashlib.sha256(a.encode()).hexdigest()
            append_audit(
                conn, tenant, "assessment.ingested", {"assessment_id": a, "raw_sha256": raw}
            )
        for i, (suffix, cls, state, verification, audits, notes) in enumerate(JOBS):
            a = a1 if i < 5 else a2
            f = dataclasses.replace(base, finding_id=f"f-{name}-{suffix}", category=cls,
                                    location=f"app/{suffix}.py:3", evidence_refs=[],
                                    model_provenance=[])  # fmt: skip
            f.status = (
                FindingStatus.VERIFIED if state is State.COMPLETED else FindingStatus.UNRESOLVED
            )
            if verification is VO.VERIFIED_FIXED:
                rule = (
                    "red-assertions (no observable SQL)"
                    if suffix == "fallback"
                    else "sqli-queryshape-v1"
                )
                f.verification_record = verified_record(
                    rule, UPGRADE if suffix == "review" else None
                )
            save_finding(conn, tenant, f)
            link_findings(conn, tenant, a, [f.finding_id])
            job_id = f"job-{a}-{f.finding_id}"
            ids[suffix] = job_id
            save_job(conn, tenant, Job(job_id, state=state, verification=verification),
                     finding_id=f.finding_id)  # fmt: skip
            save_job_record(conn, tenant, job_id, f)
            for kind, entry in audits.items():
                append_audit(conn, tenant, kind, {"job_id": job_id, "finding_id": f.finding_id,
                                                  **entry})  # fmt: skip
            if state in (State.ESCALATED, State.CLOSED_INCONCLUSIVE):
                closed = {"job_id": job_id, "finding_id": f.finding_id, "state": state.value}
                append_audit(conn, tenant, "finding.closed", {**closed, "notes": notes})
            if verification is VO.VERIFIED_FIXED:
                save_pull_request(conn, tenant, repo="acme/shop", number=10 + i, job_id=job_id,
                                  finding_id=f.finding_id, url=f"https://github.test/pr/{10 + i}",
                                  branch=f"autosp/fix/{a}/{f.finding_id}", head_sha=f"h{i}",
                                  patch_sha256="p" * 64, check_run_id=i)  # fmt: skip
            if state is State.COMPLETED:
                record_merge_approval(conn, tenant, job_id=job_id, finding_id=f.finding_id,
                                      approver="alice", source="github:review:1",
                                      patch_sha256="p" * 64)  # fmt: skip
                append_audit(conn, tenant, SAMPLED, {"job_id": job_id, "finding_id": f.finding_id})
        # one finding suppressed in triage (no job)
        sup = dataclasses.replace(base, finding_id=f"f-{name}-dup", evidence_refs=[],
                                  model_provenance=[])  # fmt: skip
        save_finding(conn, tenant, sup)
        link_findings(conn, tenant, a1, [sup.finding_id])
        conn.execute(
            "INSERT INTO triage_decisions (tenant_id, finding_id, rule, reason, proceed, "
            "decided_at, assessment_id) VALUES (%s, %s, 'duplicate', 'same as f-merged', false, "
            "%s, %s)",
            (str(tenant), sup.finding_id, datetime.now(UTC), a1),
        )
        conn.execute(
            "INSERT INTO cost_entries (tenant_id, job_id, finding_id, kind, stage, usd, detail, "
            "at) VALUES (%s, %s, 'f', 'llm', 'red', NULL, 'dev model, not for pricing: x', now())",
            (str(tenant), ids["merged"]),
        )
    return ids


@pytest.fixture
def pack(
    postgres_dsn: str, tmp_path: Path
) -> tuple[uuid.UUID, dict[str, str], dict[str, Any], str]:
    tenant = uuid.uuid4()
    ids = seed(postgres_dsn, tenant)
    seed(postgres_dsn, uuid.uuid4(), "other")  # another tenant: must never appear
    result = generate(postgres_dsn, tenant, tmp_path)
    data = json.loads(result.json_path.read_text("utf-8"))
    return tenant, ids, data, result.md_path.read_text("utf-8")


def test_every_job_appears_once_in_the_right_section(pack) -> None:  # type: ignore[no-untyped-def]
    _, ids, data, _ = pack
    sections = {
        "fixes_verified": [r["job_id"] for r in data["fixes_verified"]],
        "verified_awaiting_review": [r["job_id"] for r in data["verified_awaiting_review"]],
        "not_fixed": [r["job_id"] for r in data["not_fixed"]],
        "in_progress": [r["job_id"] for r in data["in_progress"]],
    }
    everything = [j for jobs in sections.values() for j in jobs]
    assert sorted(everything) == sorted(ids.values())  # each exactly once
    assert sorted(sections["fixes_verified"]) == sorted([ids["merged"], ids["fallback"]])
    assert sections["verified_awaiting_review"] == [ids["review"]]
    assert sections["in_progress"] == [ids["running"]]
    category = {r["job_id"]: r["category"] for r in data["not_fixed"]}
    assert category == {
        ids["e1"]: NO_REPRO, ids["blue"]: NO_PATCH, ids["notfixed"]: NOT_FIXED,
        ids["regress"]: REGRESSION, ids["review2"]: HUMAN_REVIEW, ids["budget"]: BUDGET,
        ids["rejected"]: REJECTED,
    }  # fmt: skip


def test_lock_upgrades_list_every_change(pack) -> None:  # type: ignore[no-untyped-def]
    _, ids, data, md = pack
    assert "### Lock upgrades (D-052: every package the new lock changed)" in md
    assert "`uv.lock` rewritten by uv 0.11.8: `uv lock --no-build`" in md
    assert "  - setuptools: 65.5.0 -> 70.0.0" in md
    assert "installed 1 hash-checked wheel(s) from the patched lock" in md
    review = data["verified_awaiting_review"][0]
    assert review["job_id"] == ids["review"] and review["upgrade"]["lock"]["changes"]
    page = render_html(data)  # the HTML pack lists the same changes
    assert "<h2>Lock upgrades</h2>" in page and "setuptools: 65.5.0 -&gt; 70.0.0" in page


def test_counts_add_up_to_findings_ingested(pack) -> None:  # type: ignore[no-untyped-def]
    _, _, data, md = pack
    total = {k: sum(h[k] for h in data["headline"].values()) for k in
             ("ingested", "suppressed", "attempted")}  # fmt: skip
    assert total == {"ingested": 12, "suppressed": 1, "attempted": 11}
    assert total["ingested"] == total["suppressed"] + total["attempted"]
    assert "| SQLi | 6 | 1 of 6 (17%) | 5 | 2 of 5 (40%) |" in md
    assert "## In progress or interrupted" in md


def test_reasons_and_tool_log_are_shown(pack) -> None:  # type: ignore[no-untyped-def]
    _, ids, _, md = pack
    assert f"### {NO_REPRO} (1)" in md and "touched a protected path" in md
    assert "no single version clears every advisory" in md
    e1 = next(r for r in pack[2]["not_fixed"] if r["job_id"] == ids["e1"])
    assert e1["red_tool_log"][-1] == "tier: E1"
    rejected = next(r for r in pack[2]["not_fixed"] if r["job_id"] == ids["rejected"])
    assert rejected["reasons"] == [
        "verified result overstated what was fixed; verification outcome VERIFIED_FIXED "
        "(details not recorded: job closed before Task 034)"
    ]


def test_other_tenant_never_appears(pack) -> None:  # type: ignore[no-untyped-def]
    _, _, data, md = pack
    assert "pilot-other" not in md and "f-other-" not in md
    assert all(not a["assessment_id"].startswith("pilot-other") for a in data["assessments"])


def test_fallback_audit_status_and_cost_are_honest(pack) -> None:  # type: ignore[no-untyped-def]
    _, ids, data, md = pack
    fallback = next(r for r in data["fixes_verified"] if r["job_id"] == ids["fallback"])
    assert fallback["gate2_rule"] == "red-assertions (no observable SQL)"
    assert any("1 verified SQLi fix(es) used the weaker mutation check" in x
               for x in data["limitations"])  # fmt: skip
    fc = data["false_closure"]
    assert fc["rate"] is None and sorted(fc["pending_jobs"]) == sorted(
        [ids["merged"], ids["fallback"]]
    )
    assert "sample too small" in md and "Not yet audited" in md
    assert data["cost"]["jobs_with_unpriced_usage"] == [ids["merged"]]
    assert "(dev model, not for pricing)" in md and "never counted as $0" in md
    assert (
        "Python repositories (3.10-3.14" in md
        and "JavaScript repositories" in md
        and "regression-test PRs run with node --test" in md  # Task 103 shipped them
        and "not a guarantee" in md
    )


def test_no_file_contents_or_payloads(pack) -> None:  # type: ignore[no-untyped-def]
    _, _, data, md = pack
    blob = md + json.dumps(data)
    assert REPRO_TEST not in blob and PAYLOAD not in blob and "SELECT" not in md


def test_generation_is_audited_with_the_content_hash(postgres_dsn: str, tmp_path: Path) -> None:
    tenant = uuid.uuid4()
    seed(postgres_dsn, tenant, "audited")
    result = generate(postgres_dsn, tenant, tmp_path)
    with tenant_session(postgres_dsn, tenant) as conn:
        (entry,) = conn.execute(
            "SELECT entry FROM audit_log WHERE kind = 'evidence_pack.generated'"
        ).fetchone() or (None,)
    md = result.md_path.read_text("utf-8")
    assert entry["content_sha256"] == hashlib.sha256(md.encode()).hexdigest()
    assert entry["assessments"] == 2 and result.chain_ok


def test_broken_chain_is_first_and_cli_exits_nonzero(
    postgres_dsn: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tenant = uuid.uuid4()
    seed(postgres_dsn, tenant, "broken")
    with psycopg.connect(postgres_dsn) as conn, conn.transaction():
        conn.execute("ALTER TABLE audit_log DISABLE TRIGGER audit_log_append_only")
        conn.execute(
            "UPDATE audit_log SET entry = jsonb_set(entry, '{state}', '\"COMPLETED\"') "
            "WHERE tenant_id = %s AND kind = 'finding.closed'",
            (str(tenant),),
        )
        conn.execute("ALTER TABLE audit_log ENABLE TRIGGER audit_log_append_only")
    monkeypatch.setenv("AUTOSP_DATABASE_URL", postgres_dsn)
    assert main(["evidence-pack", "--tenant", str(tenant), "--out", str(tmp_path)]) == 4
    (md_path,) = tmp_path.glob("*.md")
    assert md_path.read_text("utf-8").splitlines()[2].startswith("**AUDIT CHAIN BROKEN**")


def test_date_range_filters_assessments(postgres_dsn: str, tmp_path: Path) -> None:
    tenant = uuid.uuid4()
    seed(postgres_dsn, tenant, "range")
    result = generate(postgres_dsn, tenant, tmp_path, since=datetime(2099, 1, 1).date())
    data = json.loads(result.json_path.read_text("utf-8"))
    assert data["assessments"] == [] and data["range"]["since"] == "2099-01-01"
