"""SAMPLE data for the dashboard: one assessment with five findings, one of each kind of outcome.

Used by the dashboard tests and by scripts/dashboard-sample.py for a local preview. Every value is
made up to look like a real run; nothing here comes from a scan. Rows are written through the
normal repository functions and a tenant session, so the audit chain is real and verifiable.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from autosp.db import (
    append_audit,
    append_job_record,
    create_tenant,
    link_findings,
    record_merge_approval,
    save_finding,
    save_job,
    save_pull_request,
    tenant_session,
)
from autosp.models import Finding, FindingStatus, VerificationOutcome
from autosp.state_machine import Job, State
from autosp.verifier.trigate import load_corpus

ASSESSMENT = "sample-2026-11-30"
PROJECT = "autosp-testapp"
REPO = "example/autosp-testapp"
START = datetime(2026, 11, 30, 13, 48, tzinfo=UTC)


def _gate(gate: str, status: str, outcome: str, *details: str) -> dict[str, Any]:
    return {"gate": gate, "status": status, "outcome": outcome, "details": list(details)}


def _record(cwe: str, outcome: str, gates: list[dict[str, Any]], **extra: Any) -> str:
    _, version = load_corpus(cwe) if cwe.startswith("CWE") else ([], "none")
    body = {
        "outcome": outcome,
        "gates": gates,
        "corpus_version": version,
        "red_test_sha256": "41be9a7c0d22e5f1b8a3c6d4e7f90a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d607c2",
        "patch_sha256": "c88a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c35e19",
        "at": (START + timedelta(minutes=14)).isoformat(),
        "profile": "tri-gate",
        "rescan": None,
        "upgrade": None,
        "gate2_rule": None,
    }
    body.update(extra)
    return json.dumps(body, sort_keys=True)


PASS3 = _gate(
    "gate3", "pass", "VERIFIED_FIXED", "regression=pass", "diff audit: 1 file changed",
    "re-scan: the original rule no longer matches",
)  # fmt: skip

SAMPLE: list[dict[str, Any]] = [
    {
        "id": "f-sqli-find-user", "title": "SQL injection in find_user", "category": "CWE-89",
        "location": "app/db.py:15", "severity": "high", "state": State.MERGE_REVIEW,
        "verification": VerificationOutcome.VERIFIED_FIXED, "status": FindingStatus.VERIFIED,
        "pr": 12,
        "record": _record("CWE-89", "VERIFIED_FIXED", [
            _gate("gate1", "pass", "VERIFIED_FIXED", "original: ran=1 failures=1 errors=0",
                  "patched: ran=1 failures=0 errors=0"),
            _gate("gate2", "pass", "VERIFIED_FIXED", "variants=18 ran=18 failures=0 errors=0",
                  "rule=sqli-query-shape-v1"),
            PASS3,
        ]),
        "events": ["red.completed", "blue.completed", "regression.completed",
                   "verification.completed", "pr.opened"],
    },
    {
        "id": "f-sqli-lookup", "title": "SQL injection in lookup", "category": "CWE-89",
        "location": "app/db.py:31", "severity": "high", "state": State.ESCALATED,
        "verification": VerificationOutcome.NOT_FIXED, "status": FindingStatus.UNRESOLVED,
        "attempts": 3,
        "record": _record("CWE-89", "NOT_FIXED", [
            _gate("gate1", "pass", "VERIFIED_FIXED", "original: ran=1 failures=1 errors=0",
                  "patched: ran=1 failures=0 errors=0"),
            _gate("gate2", "fail", "NOT_FIXED", "variants=18 ran=18 failures=18 errors=0",
                  "rule=sqli-query-shape-v1"),
            _gate("gate3", "fail", "NOT_FIXED", "regression=pass",
                  "diff audit: SQL is still built from strings"),
        ]),
        "events": ["red.completed", "blue.completed", "regression.completed",
                   "verification.completed"],
        "notes": ["not fixed after 3 attempts: every variant changed the query's shape"],
    },
    {
        "id": "f-sca-setuptools", "title": "Vulnerable setuptools 65.5.0", "category": "SCA",
        "location": "requirements.txt", "severity": "high", "state": State.ESCALATED,
        "verification": VerificationOutcome.NEEDS_HUMAN_REVIEW, "status": FindingStatus.UNRESOLVED,
        "record": _record("SCA", "NEEDS_HUMAN_REVIEW", [
            _gate("gate1", "pass", "VERIFIED_FIXED", "the new pin is unaffected by 4 advisories"),
            _gate("gate3", "inconclusive", "NEEDS_HUMAN_REVIEW", "no test imports setuptools"),
        ], profile="dependency-upgrade", red_test_sha256=None, patch_sha256=None,
           upgrade={"package": "setuptools", "from": "65.5.0", "to": "83.0.0", "major_jump": 18}),
        "events": ["upgrade.planned", "regression.completed", "verification.completed"],
        "notes": ["no test exercises the upgraded package"],
    },
    {
        "id": "f-xss-greeting", "title": "XSS in render_greeting", "category": "CWE-79",
        "location": "app/views.py:9", "severity": "medium", "state": State.COMPLETED,
        "verification": VerificationOutcome.VERIFIED_FIXED, "status": FindingStatus.VERIFIED,
        "pr": 13, "approver": "reviewer-1",
        "record": _record("CWE-79", "VERIFIED_FIXED", [
            _gate("gate1", "pass", "VERIFIED_FIXED", "original: ran=1 failures=1 errors=0",
                  "patched: ran=1 failures=0 errors=0"),
            _gate("gate2", "pass", "VERIFIED_FIXED", "variants=16 ran=16 failures=0 errors=0",
                  "rule=xss-context-v1"),
            PASS3,
        ]),
        "events": ["red.completed", "blue.completed", "regression.completed",
                   "verification.completed", "pr.opened"],
    },
    {
        "id": "f-idor-get-record", "title": "Object access in get_record", "category": "CWE-639",
        "location": "app/records.py:22", "severity": "medium", "state": State.CLOSED_INCONCLUSIVE,
        "verification": VerificationOutcome.INCONCLUSIVE, "status": FindingStatus.INCONCLUSIVE,
        "record": None,
        "events": ["red.completed"], "red_tier": "E1",
        "notes": ["RED could not write a failing test"],
    },
]  # fmt: skip


def seed(dsn: str, tenant_id: uuid.UUID, name: str = "Sample tenant") -> str:
    """Write the SAMPLE assessment for a new tenant. Returns the assessment id."""
    with tenant_session(dsn, tenant_id) as conn:
        create_tenant(conn, tenant_id, name)
        conn.execute(
            "INSERT INTO projects (tenant_id, project_id, name) VALUES (%s, %s, %s)",
            (str(tenant_id), PROJECT, PROJECT),
        )
        conn.execute(
            "INSERT INTO assessments (tenant_id, assessment_id, project_id, created_at) "
            "VALUES (%s, %s, %s, %s)",
            (str(tenant_id), ASSESSMENT, PROJECT, START),
        )
        append_audit(conn, tenant_id, "assessment.ingested", {
            "assessment_id": ASSESSMENT, "raw_sha256": "9f3c" + "0" * 56 + "a1d4", "findings": 5,
        })  # fmt: skip
        for i, s in enumerate(SAMPLE):
            tool = "osv-scanner" if s["category"] == "SCA" else "semgrep"
            f = Finding(
                finding_id=s["id"], source_tool=tool,
                assessment_id=ASSESSMENT, title=s["title"], category=s["category"],
                location=s["location"], severity=s["severity"], confidence=0.9,
                created_at=START, updated_at=START + timedelta(minutes=20 + i),
            )  # fmt: skip
            f.status = s["status"]
            save_finding(conn, tenant_id, f)
            link_findings(conn, tenant_id, ASSESSMENT, [f.finding_id])
            job = Job(f"job-{ASSESSMENT}-{f.finding_id}", s["state"], s["verification"],
                      s.get("attempts", 1))  # fmt: skip
            save_job(conn, tenant_id, job, f.finding_id)
            ids = {"finding_id": f.finding_id, "job_id": job.job_id}
            for kind in s["events"]:
                extra = (
                    {"evidence_tier": s["red_tier"]}
                    if kind == "red.completed" and "red_tier" in s
                    else {}
                )
                append_audit(conn, tenant_id, kind, {**ids, **extra})
            append_job_record(
                conn, tenant_id, job_id=job.job_id, finding_id=f.finding_id,
                finding_status=s["status"].value, verification_record=s["record"],
            )  # fmt: skip
            if "pr" in s:
                url = f"https://github.example.invalid/{REPO}/pull/{s['pr']}"
                save_pull_request(
                    conn, tenant_id, repo=REPO, number=s["pr"], job_id=job.job_id,
                    finding_id=f.finding_id, url=url, branch=f"autosp/{f.finding_id}",
                    head_sha="e5b9" + "0" * 36, patch_sha256="c88a" + "0" * 60,
                    check_run_id=s["pr"],
                )  # fmt: skip
            if "approver" in s:
                record_merge_approval(
                    conn, tenant_id, job_id=job.job_id, finding_id=f.finding_id,
                    approver=s["approver"], source="github:pull_request_review:1",
                    patch_sha256="c88a" + "0" * 60,
                )  # fmt: skip
            if s["state"] in (State.ESCALATED, State.CLOSED_INCONCLUSIVE, State.COMPLETED):
                append_audit(conn, tenant_id, "finding.closed", {
                    **ids, "status": s["status"].value, "state": s["state"].value,
                    "notes": s.get("notes", []),
                })  # fmt: skip
    return ASSESSMENT
