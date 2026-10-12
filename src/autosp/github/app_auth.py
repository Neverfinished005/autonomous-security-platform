"""GitHub App authentication: RS256 app JWT -> short-lived, repo-scoped installation token.

Tokens are requested per job, limited to one repository and the minimum permissions in
config/github_app.json, and are never stored or logged. The App must never hold Administration
permission (an admin app can bypass branch protection).
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import jwt

from autosp.github.client import GitHubClient

APP_CONFIG = Path(__file__).resolve().parents[3] / "config" / "github_app.json"
FORBIDDEN_PERMISSIONS = frozenset({"administration", "organization_administration"})


def load_app_permissions(path: Path = APP_CONFIG) -> dict[str, str]:
    perms: dict[str, str] = json.loads(path.read_text("utf-8"))["default_permissions"]
    bad = FORBIDDEN_PERMISSIONS & set(perms)
    if bad:
        raise ValueError(f"forbidden GitHub App permissions configured: {sorted(bad)}")
    return perms


def make_app_jwt(app_id: str, private_key_pem: str, now: int | None = None) -> str:
    issued = int(now if now is not None else time.time()) - 60  # tolerate clock drift
    payload = {"iat": issued, "exp": issued + 9 * 60, "iss": app_id}
    return jwt.encode(payload, private_key_pem, algorithm="RS256")


def installation_token(
    base_url: str,
    app_id: str,
    private_key_pem: str,
    installation_id: int,
    repository: str,
    permissions: dict[str, str] | None = None,
) -> str:
    """Request a token scoped to one repo (name only, e.g. "demo") and minimum permissions."""
    perms = permissions if permissions is not None else load_app_permissions()
    bad = FORBIDDEN_PERMISSIONS & set(perms)
    if bad:
        raise ValueError(f"refusing to request forbidden permissions: {sorted(bad)}")
    app = GitHubClient(base_url, make_app_jwt(app_id, private_key_pem))
    body: dict[str, Any] = {"repositories": [repository], "permissions": perms}
    resp = app.request("POST", f"/app/installations/{installation_id}/access_tokens", body)
    return str(resp["token"])
