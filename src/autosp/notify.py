"""Notifications (Task 047, Phase A2): a short summary and a link, per-tenant opt-in.

Messages come only from the fixed templates below. Every value is checked against a strict pattern
before it goes in, and a value that fails is left out, so code, payloads, scanner text and notes
cannot reach a channel. A message never carries an approve or merge action: approval stays on
GitHub. Delivery runs after the state is saved and never raises into the pipeline; each attempt is
audited with the event and an HTTP status or error type, never the webhook URL.

`Notifier` is the only thing the pipeline depends on, so another channel adds an adapter here.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Protocol

from autosp.db import append_audit, tenant_session
from autosp.tenant_policy import DEFAULT_PATH, TenantPolicy, load_tenant_policy

log = logging.getLogger("autosp.notify")
SLACK_URL = re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9_/-]+")
REF = re.compile(r"g-[0-9a-f]{16}|job-[A-Za-z0-9._-]{1,64}-f-[0-9a-f]{20}")  # generated ids only
CATEGORY = re.compile(r"CWE-\d{1,5}|SCA")
PR_URL = re.compile(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/pull/\d{1,9}")
TIMEOUT_S = 5.0
RETRY_DELAY_S = 1.0


class Event(StrEnum):
    PR_OPENED = "pr_opened"
    ESCALATED = "escalated"
    INCONCLUSIVE = "inconclusive"
    COMPLETED = "completed"
    REVERT_OPENED = "revert_opened"
    ROLLED_BACK = "rolled_back"


HEADLINES = {
    Event.PR_OPENED: "autosp opened a verified fix for human review",
    Event.ESCALATED: "autosp could not fix this and needs a human",
    Event.INCONCLUSIVE: "autosp could not reach a result",
    Event.COMPLETED: "A verified autosp fix was merged",
    Event.REVERT_OPENED: "autosp opened a revert PR. Merging it reintroduces the vulnerability",
    Event.ROLLED_BACK: "An autosp fix was rolled back. The vulnerability is open again",
}


class NotifyError(Exception):
    """Delivery failed. The message is a status or error type, never a URL."""


@dataclass(frozen=True)
class Notification:
    event: Event
    category: str
    count: int  # findings covered; a group's PR is one message with its count
    ref: str  # group id or job id
    pr_url: str | None = None


def render(n: Notification) -> str:
    """The whole message. Nothing outside this function decides what a channel sees."""
    parts = [f"{HEADLINES[n.event]}."]
    details = []
    if CATEGORY.fullmatch(n.category):
        details.append(n.category)
    details.append(f"{n.count} finding{'' if n.count == 1 else 's'}")
    if REF.fullmatch(n.ref):
        details.append(n.ref)
    parts.append(" | ".join(details))
    if n.pr_url is None:
        pass
    elif PR_URL.fullmatch(n.pr_url):
        parts.append(n.pr_url)
    else:
        parts.append("(link left out: it did not pass the format check)")
    return "\n".join(parts)


class Notifier(Protocol):
    def send(self, notification: Notification) -> None: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None  # urllib then raises the 3xx as an HTTPError


def _post(url: str, body: bytes) -> int:
    opener = urllib.request.build_opener(_NoRedirect)
    request = urllib.request.Request(  # noqa: S310 - the URL matched SLACK_URL
        url, data=body, method="POST", headers={"Content-Type": "application/json"}
    )
    try:
        with opener.open(request, timeout=TIMEOUT_S) as response:
            return int(response.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)


class SlackNotifier:
    """Slack incoming webhook. One retry on a failure that might pass; never follows a redirect."""

    def __init__(
        self,
        url: str,
        post: Callable[[str, bytes], int] = _post,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if not SLACK_URL.fullmatch(url):
            raise NotifyError("the webhook is not a https://hooks.slack.com/services/ URL")
        self._url = url
        self._post = post
        self._sleep = sleep

    def __repr__(self) -> str:
        return "SlackNotifier(<redacted>)"

    def send(self, notification: Notification) -> None:
        body = json.dumps({"text": render(notification)}).encode()
        failure = "not sent"
        for attempt in (1, 2):
            try:
                status = self._post(self._url, body)
            except OSError as exc:
                failure = type(exc).__name__  # never str(exc): it can quote the URL
            else:
                if status == 200:
                    return
                failure = f"HTTP {status}"
                if status != 429 and status < 500:
                    break
            if attempt == 1:
                self._sleep(RETRY_DELAY_S)
        raise NotifyError(failure)


def build_notifier(policy: TenantPolicy, environ: Mapping[str, str]) -> Notifier | None:
    """None when the tenant has not opted in. Raises NotifyError when opted in but unusable."""
    if policy.notifications == "off":
        return None
    url = environ.get(policy.slack_webhook_env, "")
    if not url:
        raise NotifyError(f"{policy.slack_webhook_env} is not set")
    return SlackNotifier(url)


def dispatch(
    dsn: str,
    tenant_id: uuid.UUID,
    notification: Notification,
    *,
    policy: TenantPolicy | None = None,
    policy_path: Path = DEFAULT_PATH,
) -> None:
    """Send and audit one notification. Never raises: a channel can't change an outcome."""
    entry = {"event": notification.event.value, "ref": notification.ref}
    try:
        chosen = policy or load_tenant_policy(tenant_id, policy_path)
        kind, detail = "notification.sent", {"channel": chosen.notifications}
        try:
            notifier = build_notifier(chosen, os.environ)
            if notifier is None:
                return
            notifier.send(notification)
        except NotifyError as exc:
            kind, detail = (
                "notification.failed",
                {"channel": chosen.notifications, "error": str(exc)},
            )
        except Exception as exc:  # any adapter fault stays here
            kind = "notification.failed"
            detail = {"channel": chosen.notifications, "error": type(exc).__name__}
        with tenant_session(dsn, tenant_id) as conn:
            append_audit(conn, tenant_id, kind, {**entry, **detail})
    except Exception as exc:
        log.warning("notification event=%s not recorded: %s", entry["event"], type(exc).__name__)
