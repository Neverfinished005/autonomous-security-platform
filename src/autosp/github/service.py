"""GitHub webhook service for design partners (Task 019).

POST /github/webhook. Order of checks: signature (before any parsing) -> persistent replay guard ->
installation -> tenant -> stored PR record -> job -> github.pr_flow.handle_event. On COMPLETED the
finding is finalized from database state. Logs carry delivery id, event and outcome only - never
tokens, secrets or payload bodies. stdlib http.server only (no web framework in v1).
"""

from __future__ import annotations

import json
import logging
import threading
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import psycopg

from autosp.cost import CostLedger, PriceTable
from autosp.db import (
    append_audit,
    load_evidence_tier,
    load_finding,
    load_job,
    load_pull_request,
    load_usage,
    record_cost_entries,
    record_delivery,
    save_finding,
    tenant_for_installation,
    tenant_session,
)
from autosp.false_closure import SamplingPolicy, decide, load_policy
from autosp.false_closure import summary as audit_summary
from autosp.github.pr_flow import PullRequestRecord, WebhookOutcome, handle_event
from autosp.github.webhooks import WebhookRejected, verify_signature
from autosp.models import FindingStatus
from autosp.report import audit_status, cost_block, write_report

log = logging.getLogger("autosp.github.service")
MAX_BODY_BYTES = 5 * 1024 * 1024
WEBHOOK_PATH = "/github/webhook"


@dataclass(frozen=True)
class ServiceConfig:
    dsn: str
    webhook_secret: str
    bot_login: str
    prices: PriceTable
    artifact_dir: Path
    false_closure: SamplingPolicy = field(default_factory=load_policy)


class WebhookService:
    def __init__(self, cfg: ServiceConfig) -> None:
        self.cfg = cfg

    def _app_conn(self) -> psycopg.Connection:
        return psycopg.connect(self.cfg.dsn)

    def handle(self, headers: dict[str, str], body: bytes) -> tuple[int, str]:
        h = {k.lower(): v for k, v in headers.items()}
        delivery = h.get("x-github-delivery", "")
        event = h.get("x-github-event", "")
        try:
            verify_signature(self.cfg.webhook_secret, body, h.get("x-hub-signature-256"))
        except WebhookRejected:
            log.warning("delivery=%s event=%s outcome=rejected_signature", delivery, event)
            return 401, "invalid signature"
        if not delivery:
            return 400, "missing delivery id"

        with self._app_conn() as conn, conn.transaction():
            conn.execute("SET LOCAL ROLE autosp_app")
            fresh = record_delivery(conn, delivery, event)
        if not fresh:
            log.warning("delivery=%s event=%s outcome=replayed", delivery, event)
            return 409, "replayed delivery"

        try:
            payload: Any = json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return 400, "body is not JSON"
        if not isinstance(payload, dict):
            return 400, "payload is not an object"

        installation = (payload.get("installation") or {}).get("id")
        repo = (payload.get("repository") or {}).get("full_name")
        number = (payload.get("pull_request") or {}).get("number")
        if not isinstance(installation, int) or not isinstance(number, int) or not repo:
            log.info("delivery=%s event=%s outcome=ignored_shape", delivery, event)
            return 202, "ignored"

        with self._app_conn() as conn, conn.transaction():
            conn.execute("SET LOCAL ROLE autosp_app")
            tenant = tenant_for_installation(conn, installation)
        if tenant is None:
            log.info("delivery=%s event=%s outcome=unknown_installation", delivery, event)
            return 202, "unknown installation"

        with tenant_session(self.cfg.dsn, tenant) as conn:
            pr_row = load_pull_request(conn, str(repo), number)
            if pr_row is None:
                append_audit(conn, tenant, "webhook.unknown_pr", {"repo": repo, "number": number})
                log.info("delivery=%s event=%s outcome=unknown_pr", delivery, event)
                return 202, "ignored"
            job = load_job(conn, pr_row["job_id"])
            if job is None:
                return 202, "ignored"
            record = PullRequestRecord(
                repo=pr_row["repo"],
                number=pr_row["number"],
                url=pr_row["url"],
                branch=pr_row["branch"],
                head_sha=pr_row["head_sha"],
                patch_sha256=pr_row["patch_sha256"],
                check_run_id=pr_row["check_run_id"],
            )
            outcome = handle_event(
                conn,
                tenant,
                job,
                pr_row["finding_id"],
                record,
                event,
                payload,
                bot_login=self.cfg.bot_login,
            )
        if outcome is WebhookOutcome.COMPLETED:
            self.finalize(tenant, pr_row["job_id"], pr_row["finding_id"], record.url)
        log.info("delivery=%s event=%s outcome=%s", delivery, event, outcome.value)
        return 200, outcome.value

    def finalize(self, tenant: uuid.UUID, job_id: str, finding_id: str, pr_url: str) -> None:
        """Mark the finding verified, close its cost, write its report - all from DB state."""
        with tenant_session(self.cfg.dsn, tenant) as conn:
            finding = load_finding(conn, finding_id)
            job = load_job(conn, job_id)
            usage = load_usage(conn, job_id)
            evidence_tier = load_evidence_tier(conn, job_id)
            row = conn.execute(
                "SELECT approver FROM merge_approvals WHERE job_id = %s ORDER BY id DESC LIMIT 1",
                (job_id,),
            ).fetchone()
        if finding is None or job is None:
            return
        finding.status = FindingStatus.VERIFIED
        ledger = CostLedger(self.cfg.prices)
        ledger.add_usage_log(usage)
        summary = ledger.close_finding(finding)
        with tenant_session(self.cfg.dsn, tenant) as conn:
            record_cost_entries(conn, tenant, ledger.entries)
            save_finding(conn, tenant, finding)
            append_audit(
                conn, tenant, "finding.closed", {"finding_id": finding_id, "status": "verified"}
            )
            sampled = decide(conn, tenant, job_id, finding_id, self.cfg.false_closure)
            audited = audit_summary(conn, self.cfg.false_closure).audited
        record = json.loads(finding.verification_record or "{}")
        write_report(
            {
                "job_id": job_id,
                "finding_id": finding.finding_id,
                "source_tool": finding.source_tool,
                "category": finding.category,
                "location": finding.location,
                "final_state": job.state.value,
                "finding_status": finding.status.value,
                "evidence_tier": evidence_tier,
                "red_test_sha256": record.get("red_test_sha256"),
                "patch_sha256": record.get("patch_sha256"),
                "verification_outcome": record.get("outcome"),
                "gates": record.get("gates", []),
                "profile": record.get("profile"),
                "upgrade": record.get("upgrade"),
                "rescan": record.get("rescan"),
                "gate2_rule": record.get("gate2_rule"),
                "pr_url": pr_url,
                "approver": row[0] if row else None,
                "cost": cost_block(summary, usage, self.cfg.prices.dev_providers),
                "false_closure_audit": audit_status(sampled, audited),
                "notes": [],
                "generated_at": datetime.now(UTC).isoformat(),
            },
            self.cfg.artifact_dir / "reports",
        )


def make_server(
    service: WebhookService, host: str = "127.0.0.1", port: int = 8080
) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:  # request lines could leak paths; stay quiet
            return

        def _reply(self, status: int, text: str) -> None:
            data = text.encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self) -> None:
            if self.path != WEBHOOK_PATH:
                return self._reply(404, "not found")
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY_BYTES:
                return self._reply(413, "body size not accepted")
            body = self.rfile.read(length)
            status, text = service.handle(dict(self.headers.items()), body)
            return self._reply(status, text)

    return ThreadingHTTPServer((host, port), Handler)


def serve_in_thread(server: ThreadingHTTPServer) -> threading.Thread:
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread


def run_until_stopped(server: ThreadingHTTPServer, stop: threading.Event) -> None:
    """Serve until `stop` is set, then shut down cleanly (in-flight requests finish first)."""
    thread = serve_in_thread(server)
    host, port = str(server.server_address[0]), int(server.server_address[1])
    log.info("listening on http://%s:%s%s", host, port, WEBHOOK_PATH)
    try:
        while not stop.wait(0.5):
            pass
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=10)
        log.info("stopped")
