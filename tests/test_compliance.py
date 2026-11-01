"""Task 042 (Phase B1): compliance evidence bundle. Supporting evidence only, config-driven."""

import dataclasses
import hashlib
import json
import re
import uuid
from pathlib import Path

import psycopg
import pytest

from autosp.cli import main
from autosp.compliance import DEFAULT_PATH, MappingError, export, load_mapping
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
from autosp.models import VerificationOutcome
from autosp.state_machine import Job, State
from tests.test_red import sqli_finding

pytestmark = pytest.mark.usefixtures("postgres_dsn")
VO = VerificationOutcome
# Claims a bundle must never make (outside the disclaimer's own negations).
FORBIDDEN = re.compile(r"\b(certified|is compliant|satisfies|attests|is secure|guarantee)\b", re.I)


def seed(dsn: str, tenant: uuid.UUID, name: str) -> dict[str, str]:
    """One merged fix with full evidence, one merged fix whose finding record is a later run's,
    one fix awaiting review, one rejected job, and one recommendation."""
    a = f"b1-{name}"
    ids: dict[str, str] = {}
    with tenant_session(dsn, tenant) as conn:
        create_tenant(conn, tenant, name)
        conn.execute(
            "INSERT INTO projects (tenant_id, project_id, name) VALUES (%s, 'p', 'p')",
            (str(tenant),),
        )
        conn.execute(
            "INSERT INTO assessments (tenant_id, assessment_id, project_id) VALUES (%s, %s, 'p')",
            (str(tenant), a),
        )
        raw = hashlib.sha256(a.encode()).hexdigest()
        append_audit(conn, tenant, "assessment.ingested", {"assessment_id": a, "raw_sha256": raw})
        for suffix, state, patch in [
            ("merged", State.COMPLETED, "p" * 64),
            ("stale", State.COMPLETED, "q" * 64),
            ("review", State.MERGE_REVIEW, "r" * 64),
            ("rejected", State.REJECTED, "s" * 64),
        ]:
            f = dataclasses.replace(
                sqli_finding(),
                finding_id=f"f-{name}-{suffix}",
                evidence_refs=[],
                model_provenance=[],
            )
            # "stale": the job's record is for another patch than the one a human approved
            record_patch = "z" * 64 if suffix == "stale" else patch
            f.verification_record = json.dumps(
                {"outcome": "VERIFIED_FIXED", "patch_sha256": record_patch, "gates": []}
            )
            save_finding(conn, tenant, f)
            link_findings(conn, tenant, a, [f.finding_id])
            job_id = f"job-{a}-{f.finding_id}"
            ids[suffix] = job_id
            save_job(
                conn,
                tenant,
                Job(job_id, state=state, verification=VO.VERIFIED_FIXED),
                finding_id=f.finding_id,
            )
            save_job_record(conn, tenant, job_id, f)
            base = {"job_id": job_id, "finding_id": f.finding_id}
            append_audit(conn, tenant, "red.completed", {**base, "evidence_tier": "E2"})
            append_audit(
                conn, tenant, "verification.completed", {**base, "outcome": "VERIFIED_FIXED"}
            )
            save_pull_request(
                conn,
                tenant,
                repo="o/r",
                number=len(ids),
                job_id=job_id,
                finding_id=f.finding_id,
                url=f"https://github.test/pr/{len(ids)}",
                branch=f"autosp/fix/{a}/{f.finding_id}",
                head_sha=f"h{len(ids)}",
                patch_sha256=patch,
                check_run_id=1,
            )
            if state is State.COMPLETED:
                record_merge_approval(
                    conn,
                    tenant,
                    job_id=job_id,
                    finding_id=f.finding_id,
                    approver="alice",
                    source="github:review:1",
                    patch_sha256=patch,
                )
        append_audit(conn, tenant, "recommendation.created", {"assessment_id": a, "job_id": None})
    return ids


def bundle(tmp_path: Path, dsn: str, name: str = "acme"):  # type: ignore[no-untyped-def]
    tenant = uuid.uuid4()
    ids = seed(dsn, tenant, f"{name}-{tenant.hex[:6]}")
    seed(dsn, uuid.uuid4(), f"other-{tenant.hex[:6]}")  # another tenant: must never appear
    result = export(dsn, tenant, tmp_path)
    return tenant, ids, result, json.loads((result.directory / "bundle.json").read_text("utf-8"))


# ---------- config ----------


def test_mapping_loads_and_is_pending_review() -> None:
    m = load_mapping()
    assert m.pending and m.status == "pending compliance-advisor review"
    assert {c.id for c in m.controls} >= {
        "SOC2-CC7.1",
        "SOC2-CC8.1",
        "ISO27001-A.8.8",
        "ISO27001-A.8.28",
        "ISO27001-A.8.32",
    }


@pytest.mark.parametrize(
    "edit, error",
    [
        (
            lambda s: s.replace('status = "pending compliance-advisor review"', 'status = ""'),
            "status is required",
        ),
        (
            lambda s: s.replace('"reproduced"]', '"reproduced", "pentest_passed"]', 1),
            "unknown evidence",
        ),
        (
            lambda s: s.replace(
                'status = "pending compliance-advisor review"', 'status = "advisor-reviewed"'
            ),
            "reviewed_by",
        ),
    ],
    ids=["no-status", "unknown-kind", "reviewed-without-reviewer"],
)
def test_bad_mapping_is_refused(tmp_path: Path, edit, error: str) -> None:  # type: ignore[no-untyped-def]
    bad = tmp_path / "controls.toml"
    bad.write_text(edit(DEFAULT_PATH.read_text("utf-8")), "utf-8")
    with pytest.raises(MappingError, match=error):
        load_mapping(bad)


# ---------- the bundle ----------


def test_only_verified_merged_fixes_are_included(tmp_path: Path, postgres_dsn: str) -> None:
    _, ids, _, data = bundle(tmp_path, postgres_dsn)
    assert sorted(f["job_id"] for f in data["fixes"]) == sorted([ids["merged"], ids["stale"]])
    excluded = data["excluded"]["jobs_not_completed_by_state"]
    assert excluded == {"MERGE_REVIEW": 1, "REJECTED": 1}
    assert data["excluded"]["recommendations"] == 1
    assert "other-" not in json.dumps(data)


def test_evidence_is_per_job_and_never_borrowed(tmp_path: Path, postgres_dsn: str) -> None:
    _, ids, _, data = bundle(tmp_path, postgres_dsn)
    fixes = {f["job_id"]: f for f in data["fixes"]}
    merged = fixes[ids["merged"]]
    assert merged["evidence_kinds"] == [
        "finding_detected",
        "human_approved",
        "merged",
        "reproduced",
        "verified",
    ]
    assert merged["verification_record"] is not None
    stale = fixes[ids["stale"]]
    assert stale["verification_record"] is None  # the hash cross-check still holds
    assert "not recoverable" in stale["verification_record_note"]
    a828 = next(c for c in data["controls"] if c["id"] == "ISO27001-A.8.28")
    assert all(f["missing"] == ["regression_test_retained"] for f in a828["fixes"])


def test_every_file_carries_the_disclaimer_and_no_claims(tmp_path: Path, postgres_dsn: str) -> None:
    _, _, result, data = bundle(tmp_path, postgres_dsn)
    disclaimer = data["disclaimer"]
    assert "not a certification, attestation or audit opinion" in disclaimer
    assert "does not show that the application is secure" in disclaimer
    for path in result.directory.rglob("*"):
        if path.is_file() and path.suffix in (".md", ".json"):
            text = path.read_text("utf-8")
            assert disclaimer in text, path.name
            assert not FORBIDDEN.search(text.replace(disclaimer, "")), path.name
    for name in ("README.md", "controls.md"):
        assert "MAPPING PENDING COMPLIANCE-ADVISOR REVIEW" in (result.directory / name).read_text()


def test_manifest_matches_files_and_generation_is_audited(
    tmp_path: Path, postgres_dsn: str
) -> None:
    tenant, _, result, _ = bundle(tmp_path, postgres_dsn)
    manifest = json.loads((result.directory / "manifest.json").read_text("utf-8"))
    for rel, digest in manifest["files"].items():
        assert hashlib.sha256((result.directory / rel).read_bytes()).hexdigest() == digest, rel
    assert result.zip_path.is_file()
    with tenant_session(postgres_dsn, tenant) as conn:
        (entry,) = conn.execute(
            "SELECT entry FROM audit_log WHERE kind = 'compliance_export.generated'"
        ).fetchone() or (None,)
    text = (result.directory / "manifest.json").read_text("utf-8")
    assert entry["manifest_sha256"] == hashlib.sha256(text.encode()).hexdigest()
    assert entry["mapping_status"] == "pending compliance-advisor review"


def test_controls_come_from_the_config_file(tmp_path: Path, postgres_dsn: str) -> None:
    tenant = uuid.uuid4()
    seed(postgres_dsn, tenant, f"cfg-{tenant.hex[:6]}")
    custom = tmp_path / "controls.toml"
    custom.write_text(
        DEFAULT_PATH.read_text("utf-8").replace(
            'title = "Secure coding"', 'title = "Secure coding (custom title from config)"'
        ),
        "utf-8",
    )
    result = export(postgres_dsn, tenant, tmp_path / "out", mapping_path=custom)
    assert "custom title from config" in (result.directory / "controls.md").read_text("utf-8")


def test_broken_chain_is_first_and_cli_exits_4(
    tmp_path: Path, postgres_dsn: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    tenant = uuid.uuid4()
    seed(postgres_dsn, tenant, f"broken-{tenant.hex[:6]}")
    with psycopg.connect(postgres_dsn) as conn, conn.transaction():
        conn.execute("ALTER TABLE audit_log DISABLE TRIGGER audit_log_append_only")
        conn.execute(
            "UPDATE audit_log SET entry = jsonb_set(entry, '{outcome}', '\"NOT_FIXED\"') "
            "WHERE tenant_id = %s AND kind = 'verification.completed'",
            (str(tenant),),
        )
        conn.execute("ALTER TABLE audit_log ENABLE TRIGGER audit_log_append_only")
    monkeypatch.setenv("AUTOSP_DATABASE_URL", postgres_dsn)
    assert main(["compliance-export", "--tenant", str(tenant), "--out", str(tmp_path)]) == 4
    (readme,) = tmp_path.glob("compliance-*/README.md")
    assert readme.read_text("utf-8").splitlines()[2].startswith("**AUDIT CHAIN BROKEN**")
