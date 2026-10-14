"""Webhook service (Task 019) against real Postgres with signed, mocked GitHub webhooks."""

import hashlib
import hmac
import json
import logging
import urllib.error
import urllib.request
import uuid
from pathlib import Path

import psycopg
import pytest

from autosp.cost import ModelPrice, PriceTable
from autosp.db import (
    create_tenant,
    record_usage,
    save_finding,
    save_job,
    save_pull_request,
    tenant_session,
    transition_and_persist,
    verify_chain,
)
from autosp.github.service import ServiceConfig, WebhookService, make_server, serve_in_thread
from autosp.models import FindingStatus, VerificationOutcome
from autosp.state_machine import Job, State
from autosp.usage import LlmUsage, SandboxUsage
from tests.test_red import sqli_finding

pytestmark = pytest.mark.usefixtures("postgres_dsn")
SECRET = "whsec-service-test"
PRICES = PriceTable("t", {("fake", "fake-model"): ModelPrice(2.0, 10.0, 0.1)}, 0.04, 60.0)


def sign(body: bytes, secret: str = SECRET) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


@pytest.fixture
def ctx(postgres_dsn: str, tmp_path: Path):  # type: ignore[no-untyped-def]
    tenant = uuid.uuid4()
    installation = int(uuid.uuid4().int % 10**9)
    finding = sqli_finding()
    finding.status = FindingStatus.REMEDIATION_READY
    finding.verification_record = json.dumps(
        {"outcome": "VERIFIED_FIXED", "patch_sha256": "p" * 64, "gates": []}
    )
    job = Job(
        f"job-{uuid.uuid4().hex[:6]}",
        state=State.VERIFICATION,
        verification=VerificationOutcome.VERIFIED_FIXED,
    )
    with tenant_session(postgres_dsn, tenant) as conn:
        create_tenant(conn, tenant, "svc")
        save_finding(conn, tenant, finding)
        save_job(conn, tenant, job, finding_id=finding.finding_id)
        transition_and_persist(conn, tenant, job, State.MERGE_REVIEW)
        save_pull_request(
            conn,
            tenant,
            repo="acme/shop",
            number=7,
            job_id=job.job_id,
            finding_id=finding.finding_id,
            url="https://github.test/acme/shop/pull/7",
            branch=f"autosp/fix/{finding.finding_id}",
            head_sha="commit111",
            patch_sha256="p" * 64,
            check_run_id=99,
        )
        record_usage(
            conn,
            tenant,
            [
                LlmUsage(job.job_id, finding.finding_id, "red", "fake", "fake-model", 1000, 100),
                SandboxUsage(job.job_id, finding.finding_id, "testing", 10.0, 1.0),
            ],
        )
    with psycopg.connect(postgres_dsn) as conn:  # operator registers the installation
        conn.execute(
            "INSERT INTO github_installations (installation_id, tenant_id) VALUES (%s, %s)",
            (installation, str(tenant)),
        )
    cfg = ServiceConfig(postgres_dsn, SECRET, "autosp[bot]", PRICES, tmp_path / "artifacts")
    return {
        "tenant": tenant,
        "installation": installation,
        "job": job,
        "finding": finding,
        "cfg": cfg,
    }


def deliver(
    service: WebhookService,
    event: str,
    payload: dict[str, object],
    delivery: str | None = None,
    secret: str = SECRET,
) -> tuple[int, str]:
    body = json.dumps(payload).encode()
    headers = {
        "X-GitHub-Event": event,
        "X-GitHub-Delivery": delivery or uuid.uuid4().hex,
        "X-Hub-Signature-256": sign(body, secret),
    }
    return service.handle(headers, body)


def review(ctx, commit: str = "commit111", login: str = "alice") -> dict[str, object]:  # type: ignore[no-untyped-def]
    return {
        "action": "submitted",
        "installation": {"id": ctx["installation"]},
        "repository": {"full_name": "acme/shop"},
        "pull_request": {"number": 7},
        "review": {
            "id": 31,
            "state": "approved",
            "commit_id": commit,
            "user": {"login": login, "type": "User"},
        },
    }


def merged(ctx, head: str = "commit111") -> dict[str, object]:  # type: ignore[no-untyped-def]
    return {
        "action": "closed",
        "installation": {"id": ctx["installation"]},
        "repository": {"full_name": "acme/shop"},
        "pull_request": {"number": 7, "merged": True, "head": {"sha": head}},
    }


def test_approval_then_merge_completes_and_finalizes(ctx) -> None:  # type: ignore[no-untyped-def]
    service = WebhookService(ctx["cfg"])
    assert deliver(service, "pull_request_review", review(ctx)) == (200, "approval_recorded")
    assert deliver(service, "pull_request", merged(ctx)) == (200, "completed")
    tenant, fid = ctx["tenant"], ctx["finding"].finding_id
    with tenant_session(ctx["cfg"].dsn, tenant) as conn:
        state = conn.execute("SELECT state FROM jobs WHERE job_id = %s", (ctx["job"].job_id,))
        assert state.fetchone() == ("COMPLETED",)
        row = conn.execute(
            "SELECT status, cost_to_close FROM findings WHERE finding_id = %s", (fid,)
        ).fetchone()
        assert row is not None and row[0] == "verified" and row[1] is not None
        assert verify_chain(conn, tenant).ok
    report_path = ctx["cfg"].artifact_dir / "reports" / f"{ctx['job'].job_id}.json"
    report = json.loads(report_path.read_text())
    assert report["approver"] == "alice" and report["final_state"] == "COMPLETED"
    assert report["cost"]["complete"] is True


def test_replay_rejected_across_restart(ctx) -> None:  # type: ignore[no-untyped-def]
    assert (
        deliver(WebhookService(ctx["cfg"]), "pull_request_review", review(ctx), "dup-1")[0] == 200
    )
    restarted = WebhookService(ctx["cfg"])
    assert deliver(restarted, "pull_request_review", review(ctx), "dup-1") == (
        409,
        "replayed delivery",
    )


def test_bad_signature_rejected_before_parsing(ctx) -> None:  # type: ignore[no-untyped-def]
    service = WebhookService(ctx["cfg"])
    headers = {
        "X-GitHub-Event": "x",
        "X-GitHub-Delivery": "bad-1",
        "X-Hub-Signature-256": "sha256=00",
    }
    assert service.handle(headers, b"not json at all {") == (401, "invalid signature")
    with psycopg.connect(ctx["cfg"].dsn) as conn:  # not even recorded as a delivery
        row = conn.execute(
            "SELECT 1 FROM webhook_deliveries WHERE delivery_id = 'bad-1'"
        ).fetchone()
    assert row is None


def test_unknown_pr_and_installation_are_ignored(ctx) -> None:  # type: ignore[no-untyped-def]
    service = WebhookService(ctx["cfg"])
    other_pr = review(ctx)
    other_pr["pull_request"] = {"number": 999}
    assert deliver(service, "pull_request_review", other_pr) == (202, "ignored")
    stranger = review(ctx)
    stranger["installation"] = {"id": 1}
    assert deliver(service, "pull_request_review", stranger) == (202, "unknown installation")


def test_logs_never_contain_secret_or_body(ctx, caplog: pytest.LogCaptureFixture) -> None:  # type: ignore[no-untyped-def]
    caplog.set_level(logging.DEBUG, logger="autosp.github.service")
    service = WebhookService(ctx["cfg"])
    deliver(service, "pull_request_review", review(ctx), "log-1")
    deliver(service, "pull_request_review", review(ctx), "log-2", secret="wrong")
    text = caplog.text
    assert "log-1" in text and "outcome=" in text
    assert SECRET not in text and "acme/shop" not in text and "alice" not in text


def test_http_endpoint_wiring(ctx) -> None:  # type: ignore[no-untyped-def]
    server = make_server(WebhookService(ctx["cfg"]), port=0)
    serve_in_thread(server)
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/github/webhook"
        body = json.dumps(review(ctx)).encode()
        ok = urllib.request.Request(
            url,
            data=body,
            method="POST",
            headers={
                "X-GitHub-Event": "pull_request_review",
                "X-GitHub-Delivery": "http-1",
                "X-Hub-Signature-256": sign(body),
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(ok, timeout=10) as resp:
            assert resp.status == 200 and resp.read() == b"approval_recorded"
        bad = urllib.request.Request(
            url,
            data=body,
            method="POST",
            headers={"X-GitHub-Delivery": "http-2", "X-Hub-Signature-256": "sha256=00"},
        )
        with pytest.raises(urllib.error.HTTPError) as info:
            urllib.request.urlopen(bad, timeout=10)
        assert info.value.code == 401
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize(
    "sql",
    [
        "INSERT INTO github_installations (installation_id, tenant_id) "
        "VALUES (424242, '00000000-0000-0000-0000-000000000000')",
        "UPDATE github_installations SET tenant_id = tenant_id",
        "DELETE FROM github_installations",
    ],
    ids=["insert", "update", "delete"],
)
def test_app_role_cannot_write_installation_routing(ctx, sql: str) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with tenant_session(ctx["cfg"].dsn, ctx["tenant"]) as conn:
            conn.execute(sql)


def test_unknown_installation_is_not_routed_anywhere(ctx) -> None:  # type: ignore[no-untyped-def]
    service = WebhookService(ctx["cfg"])
    with tenant_session(ctx["cfg"].dsn, ctx["tenant"]) as conn:
        before = conn.execute("SELECT count(*) FROM audit_log").fetchone()
    stranger = review(ctx)
    stranger["installation"] = {"id": 987654321}
    assert deliver(service, "pull_request_review", stranger) == (202, "unknown installation")
    with tenant_session(ctx["cfg"].dsn, ctx["tenant"]) as conn:
        assert conn.execute("SELECT count(*) FROM audit_log").fetchone() == before
        assert conn.execute("SELECT count(*) FROM merge_approvals").fetchone() == (0,)
        state = conn.execute("SELECT state FROM jobs WHERE job_id = %s", (ctx["job"].job_id,))
        assert state.fetchone() == ("MERGE_REVIEW",)
