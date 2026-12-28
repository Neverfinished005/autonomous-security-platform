"""GitHub webhook service for design partners (Task 019).

POST /github/webhook. Order of checks: signature (before any parsing) -> persistent replay guard ->
installation -> tenant -> stored PR record -> job -> github.pr_flow.handle_event. On COMPLETED the
finding is finalized from database state, then the retention loop (Task 032) runs in the background
(after the reply, so GitHub's 10 s timeout is never at risk). Regression-test PRs are routed to
retention.handle_regression_event and never touch the fix job; revert PRs (Task 045) go to
rollback.handle_rollback_event; lock-refresh PRs (Task 107), which have no job, to
lock_refresh.handle_event. Logs carry delivery id, event and
outcome only - never tokens, secrets or payload bodies. stdlib http.server only (no web framework
in v1).
"""

from __future__ import annotations

import json
import logging
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import psycopg

from autosp import lock_refresh
from autosp.cost import CostLedger, PriceTable
from autosp.db import (
    UNRECOVERABLE,
    append_audit,
    group_members,
    job_group,
    latest_job_record,
    load_evidence_tier,
    load_job,
    load_job_finding,
    load_pull_request,
    load_usage,
    record_cost_entries,
    record_delivery,
    save_finding,
    save_job_record,
    save_pull_request,
    tenant_for_installation,
    tenant_session,
)
from autosp.false_closure import SamplingPolicy, decide, load_policy
from autosp.false_closure import summary as audit_summary
from autosp.github.client import GitHubClient
from autosp.github.pr_flow import (
    PullRequestRecord,
    WebhookOutcome,
    group_of_branch,
    handle_event,
)
from autosp.github.webhooks import WebhookRejected, verify_signature
from autosp.models import FindingStatus
from autosp.notify import Event, Notification, dispatch
from autosp.report import audit_status, cost_block, write_report
from autosp.retention import (
    RetentionRequest,
    RetentionResult,
    existing_regression_pr,
    handle_regression_event,
    is_regression_branch,
    open_regression_pr,
    prepare_group,
    regression_branch,
)
from autosp.rollback import RollbackOutcome, handle_rollback_event, is_rollback_branch
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.sandbox import run as sandbox_run
from autosp.speed import job_line
from autosp.tenant_policy import DEFAULT_PATH as TENANT_POLICY_PATH
from autosp.tenant_policy import load_tenant_policy
from autosp.usage import UsageLog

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
    # (installation id, "owner/repo") -> client with a repo-scoped installation token; None means
    # no App credentials, so the retention loop records why it opened nothing.
    github: Callable[[int, str], GitHubClient] | None = None
    runner: Callable[[SandboxSpec], SandboxResult] = sandbox_run
    tenant_policy_path: Path = TENANT_POLICY_PATH


def run_inline(work: Callable[[], object]) -> None:
    work()


def run_in_thread(work: Callable[[], object]) -> None:
    threading.Thread(target=work, daemon=True).start()


class WebhookService:
    def __init__(
        self, cfg: ServiceConfig, background: Callable[[Callable[[], object]], None] = run_inline
    ) -> None:
        self.cfg = cfg
        self.background = background  # the server passes run_in_thread; tests run inline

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
                refreshed = lock_refresh.handle_event(  # Task 107: a PR with no job
                    conn, tenant, str(repo), number, event, payload
                )
                if refreshed is not None:
                    log.info("delivery=%s event=%s outcome=%s", delivery, event, refreshed.value)
                    return 200, refreshed.value
                append_audit(conn, tenant, "webhook.unknown_pr", {"repo": repo, "number": number})
                log.info("delivery=%s event=%s outcome=unknown_pr", delivery, event)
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
            group = group_of_branch(record.branch)  # Task 046: one PR, every member's job
            members = group_members(conn, group) if group else []
            members = members or [(pr_row["job_id"], pr_row["finding_id"])]
        if is_rollback_branch(record.branch):  # Task 045
            with tenant_session(self.cfg.dsn, tenant) as conn:
                rolled = [
                    handle_rollback_event(
                        conn, tenant, record, job_id, finding_id, event, payload,
                        bot_login=self.cfg.bot_login,
                    )
                    for job_id, finding_id in members
                ]  # fmt: skip
            log.info("delivery=%s event=%s outcome=%s", delivery, event, rolled[0].value)
            if (
                rolled[0] is RollbackOutcome.MERGED
            ):  # after the commit: it audits in its own session
                self._notify(tenant, Event.ROLLED_BACK, len(members), members, record)
            return 200, rolled[0].value
        with tenant_session(self.cfg.dsn, tenant) as conn:
            if is_regression_branch(record.branch):
                kept = [
                    handle_regression_event(
                        conn, tenant, record, job_id, event, payload,
                        bot_login=self.cfg.bot_login,
                    )
                    for job_id, _ in members
                ]  # fmt: skip
                log.info("delivery=%s event=%s outcome=%s", delivery, event, kept[0].value)
                return 200, kept[0].value
            outcomes: list[tuple[str, str, WebhookOutcome]] = []
            for job_id, finding_id in members:
                job = load_job(conn, job_id)
                if job is None:
                    continue
                result = handle_event(
                    conn,
                    tenant,
                    job,
                    finding_id,
                    record,
                    event,
                    payload,
                    bot_login=self.cfg.bot_login,
                )
                outcomes.append((job_id, finding_id, result))
            if not outcomes:
                return 202, "ignored"
        completed = [(j, f) for j, f, o in outcomes if o is WebhookOutcome.COMPLETED]
        outcome = outcomes[0][2]
        if len(completed) != len(outcomes):  # a group never reads as done unless every member is
            outcome = next(o for _, _, o in outcomes if o is not WebhookOutcome.COMPLETED)
        if completed:
            reports = [self.finalize(tenant, j, f, record.url) for j, f in completed]
            report = reports[0]
            self._notify(tenant, Event.COMPLETED, len(completed), completed, record)
            pr_payload = payload.get("pull_request") or {}
            merge_sha = str(pr_payload.get("merge_commit_sha") or "")
            base = str((pr_payload.get("base") or {}).get("ref") or "main")
            self.background(
                lambda: self.retain(
                    tenant,
                    installation,
                    pr_row["finding_id"],
                    record,
                    merge_sha,
                    base,
                    report,
                    job_id=pr_row["job_id"],
                    members=completed,
                    more_reports=reports[1:],
                )  # fmt: skip
            )
        log.info("delivery=%s event=%s outcome=%s", delivery, event, outcome.value)
        return 200, outcome.value

    def _notify(
        self,
        tenant: uuid.UUID,
        event: Event,
        count: int,
        members: list[tuple[str, str]],
        pr: PullRequestRecord,
    ) -> None:
        """Task 047: one message per PR, off the webhook's reply path (GitHub allows 10 s)."""
        job_id, finding_id = members[0]
        ref = group_of_branch(pr.branch) or job_id
        with tenant_session(self.cfg.dsn, tenant) as conn:
            finding = load_job_finding(conn, job_id, finding_id)
        category = finding.category if finding else ""
        note = Notification(event, category, count, ref, pr.url)
        path = self.cfg.tenant_policy_path
        self.background(lambda: dispatch(self.cfg.dsn, tenant, note, policy_path=path))

    def finalize(
        self, tenant: uuid.UUID, job_id: str, finding_id: str, pr_url: str
    ) -> dict[str, Any] | None:
        """Mark the finding verified, close its cost, write its report - all from DB state.
        Returns the report data, so the retention loop can add its outcome to the same report."""
        with tenant_session(self.cfg.dsn, tenant) as conn:
            finding = load_job_finding(conn, job_id, finding_id)  # Task 049: this job's own
            job = load_job(conn, job_id)
            own = latest_job_record(conn, job_id)
            usage = load_usage(conn, job_id)
            evidence_tier = load_evidence_tier(conn, job_id)
            group = job_group(conn, job_id)  # Task 046
            shared = load_usage(conn, group) if group else []
            sharers = len(group_members(conn, group, include_split=True)) if group else 0
            covered = len(group_members(conn, group)) if group else 0
            row = conn.execute(
                "SELECT approver FROM merge_approvals WHERE job_id = %s ORDER BY id DESC LIMIT 1",
                (job_id,),
            ).fetchone()
            found = conn.execute(  # Task 038: the job's assessment ran autosp's own scanners
                "SELECT entry FROM audit_log WHERE kind = 'discovery.completed' "
                "AND 'job-' || (entry->>'assessment_id') || '-' || %s = %s "
                "ORDER BY seq DESC LIMIT 1",
                (finding_id, job_id),
            ).fetchone()
        if finding is None or job is None:
            return None
        finding.status = FindingStatus.VERIFIED
        ledger = CostLedger(self.cfg.prices)
        ledger.add_usage_log(usage)
        if group:
            ledger.add_shared(shared, finding_id, job_id, sharers, group)
        summary = ledger.close_finding(finding)
        with tenant_session(self.cfg.dsn, tenant) as conn:
            record_cost_entries(conn, tenant, ledger.entries)
            save_finding(conn, tenant, finding)  # the latest event anywhere
            save_job_record(conn, tenant, job_id, finding)
            append_audit(
                conn,
                tenant,
                "finding.closed",
                {"finding_id": finding_id, "job_id": job_id, "status": "verified"},
            )
            sampled = decide(conn, tenant, job_id, finding_id, self.cfg.false_closure)
            audited = audit_summary(conn, self.cfg.false_closure).audited
            speed = job_line(conn, job_id, finding_id, finding.category)  # Task 044
        record = json.loads(finding.verification_record or "{}")
        discovery = found[0] if found else None
        notes = [] if record else [UNRECOVERABLE]
        if own is not None and own.record_source == "report-file":
            notes.append("Gate details copied from this job's report file (not hash-chained).")
        outcome = record.get("outcome") or (job.verification.value if job.verification else None)
        data: dict[str, Any] = {
            "speed": speed,
            "group": {"id": group, "findings": covered} if group else None,
            "discovery": (
                {"scanners": discovery["scanners"], "coverage": discovery["coverage"]}
                if discovery
                else None
            ),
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
            "verification_outcome": outcome,
            "gates": record.get("gates", []),
            "profile": record.get("profile"),
            "upgrade": record.get("upgrade"),
            "rescan": record.get("rescan"),
            "gate2_rule": record.get("gate2_rule"),
            "pr_url": pr_url,
            "approver": row[0] if row else None,
            "cost": cost_block(summary, usage, self.cfg.prices.dev_providers),
            "false_closure_audit": audit_status(sampled, audited),
            "notes": notes,
            "generated_at": datetime.now(UTC).isoformat(),
        }
        write_report(data, self.cfg.artifact_dir / "reports")
        return data

    def retain(
        self,
        tenant: uuid.UUID,
        installation: int,
        finding_id: str,
        fix_pr: PullRequestRecord,
        merge_commit_sha: str,
        base_branch: str,
        report: dict[str, Any] | None,
        *,
        job_id: str,
        members: list[tuple[str, str]] | None = None,
        more_reports: list[dict[str, Any] | None] | None = None,
    ) -> RetentionResult:
        """Task 032: offer RED's test as a regression test. Never raises; every outcome audited.
        Task 046: a group's members all go in one follow-up PR."""
        try:
            result = self._retain(
                tenant, installation, finding_id, fix_pr, merge_commit_sha, base_branch, job_id,
                members or [(job_id, finding_id)],
            )  # fmt: skip
        except Exception as exc:  # GitHub, tarball or sandbox failure: record it, never crash
            result = RetentionResult("skipped", f"error while preparing: {type(exc).__name__}")
            with tenant_session(self.cfg.dsn, tenant) as conn:
                append_audit(
                    conn, tenant, "retention.skipped", {"job_id": job_id, "reason": result.reason}
                )
        log.info("retention job=%s outcome=%s", job_id, result.status)
        for data in [report, *(more_reports or [])]:
            if data is not None:
                data["retention"] = result.as_dict()
                write_report(data, self.cfg.artifact_dir / "reports")
        return result

    def _retain(
        self,
        tenant: uuid.UUID,
        installation: int,
        finding_id: str,
        fix_pr: PullRequestRecord,
        merge_commit_sha: str,
        base_branch: str,
        job_id: str,
        members: list[tuple[str, str]],
    ) -> RetentionResult:
        policy = load_tenant_policy(tenant, self.cfg.tenant_policy_path).retention
        with tenant_session(self.cfg.dsn, tenant) as conn:
            if policy == "off":
                append_audit(conn, tenant, "retention.off", {"job_id": job_id})
                return RetentionResult("off", "tenant policy: retention = off")
            existing = existing_regression_pr(conn, job_id)
            if existing is not None:
                append_audit(conn, tenant, "retention.duplicate_ignored", {"job_id": job_id})
                return RetentionResult("opened", "regression-test PR already opened", existing)
            found = [load_job_finding(conn, j, f) for j, f in members]
            kept_in = dict(
                conn.execute(
                    "SELECT entry->>'job_id', entry->>'artifact_dir' FROM audit_log "
                    "WHERE kind = 'red.completed' AND entry->>'job_id' = ANY(%s) ORDER BY seq",
                    ([j for j, _ in members],),
                ).fetchall()
            )  # latest run per job wins; the hash check still decides whether a test is used
        reqs = [
            RetentionRequest(
                job_id=member_job,
                finding_id=member_finding,
                repo=fix_pr.repo,
                base_branch=base_branch,
                merge_commit_sha=merge_commit_sha,
                fix_pr_url=fix_pr.url,
                red_test_sha256=str(
                    json.loads((f.verification_record if f else None) or "{}").get(
                        "red_test_sha256"
                    )
                    or ""
                ),
                patch_sha256=fix_pr.patch_sha256,
                artifact_dir=Path(kept_in[member_job]) if kept_in.get(member_job) else None,
            )
            for (member_job, member_finding), f in zip(members, found, strict=True)
        ]
        if self.cfg.github is None:
            reason = "no GitHub App credentials configured for the webhook service"
            files = run = None
            left_out: list[str] = []
        else:
            client = self.cfg.github(installation, fix_pr.repo)
            files, run, reason, left_out = prepare_group(
                reqs, client, self.cfg.artifact_dir, self.cfg.runner, UsageLog(), tenant
            )
        if files is None or run is None:
            with tenant_session(self.cfg.dsn, tenant) as conn:
                append_audit(
                    conn,
                    tenant,
                    "retention.skipped",
                    {"job_id": job_id, "reason": reason, "left_out": left_out},
                )
            return RetentionResult("skipped", reason)
        group = group_of_branch(fix_pr.branch)
        req = replace(reqs[0], job_id=job_id, finding_id=group or finding_id)
        branch = regression_branch(fix_pr.branch)
        pr = open_regression_pr(client, req, branch, files, run, tuple(left_out))
        with tenant_session(self.cfg.dsn, tenant) as conn:
            save_pull_request(
                conn,
                tenant,
                repo=pr.repo,
                number=pr.number,
                job_id=job_id,
                finding_id=finding_id,
                url=pr.url,
                branch=pr.branch,
                head_sha=pr.head_sha,
                patch_sha256=pr.patch_sha256,
                check_run_id=pr.check_run_id,
            )
            append_audit(
                conn,
                tenant,
                "retention.opened",
                {
                    "job_id": job_id,
                    "pr": pr.number,
                    "branch": pr.branch,
                    "test_sha256": pr.patch_sha256,
                    "merge_commit": merge_commit_sha,
                    "rerun": f"ran={run.ran} failures={run.failures} errors={run.errors}",
                    "left_out": left_out,
                },
            )
        path = ", ".join(sorted(p for p in files if not p.endswith("__init__.py")))
        return RetentionResult("opened", reason, pr.url, path, pr.patch_sha256)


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
