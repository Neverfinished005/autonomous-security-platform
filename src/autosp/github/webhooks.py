"""Webhook signature verification and replay protection. Verify BEFORE parsing anything."""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, field
from typing import Any


class WebhookRejected(Exception):
    pass


def verify_signature(secret: str, body: bytes, signature_header: str | None) -> None:
    if not signature_header or not signature_header.startswith("sha256="):
        raise WebhookRejected("missing or malformed X-Hub-Signature-256")
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature_header):
        raise WebhookRejected("signature mismatch")


@dataclass
class ReplayGuard:
    """Rejects a delivery id seen before. In-memory for now; persisted with the webhook service."""

    seen: set[str] = field(default_factory=set)

    def check(self, delivery_id: str | None) -> None:
        if not delivery_id:
            raise WebhookRejected("missing X-GitHub-Delivery")
        if delivery_id in self.seen:
            raise WebhookRejected(f"replayed delivery {delivery_id}")
        self.seen.add(delivery_id)


def parse_verified(
    secret: str,
    body: bytes,
    headers: dict[str, str],
    guard: ReplayGuard,
) -> tuple[str, dict[str, Any]]:
    """Return (event, payload) only after signature and replay checks pass."""
    lower = {k.lower(): v for k, v in headers.items()}
    verify_signature(secret, body, lower.get("x-hub-signature-256"))
    guard.check(lower.get("x-github-delivery"))
    event = lower.get("x-github-event", "")
    payload = json.loads(body)
    if not isinstance(payload, dict):
        raise WebhookRejected("payload is not an object")
    return event, payload
