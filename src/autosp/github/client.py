"""Minimal GitHub REST client over stdlib urllib. Tokens are never logged or put in errors."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

API_VERSION = "2022-11-28"


class GitHubError(Exception):
    def __init__(self, method: str, path: str, status: int, message: str) -> None:
        super().__init__(f"{method} {path} -> {status}: {message[:300]}")
        self.status = status


class GitHubClient:
    def __init__(self, base_url: str, token: str, timeout: float = 30.0) -> None:
        self._base = base_url.rstrip("/")
        self._token = token
        self._timeout = timeout

    def __repr__(self) -> str:
        return f"GitHubClient(base_url={self._base!r}, token=<redacted>)"

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            self._base + path,
            data=data,
            method=method,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {self._token}",
                "X-GitHub-Api-Version": API_VERSION,
                "Content-Type": "application/json",
                "User-Agent": "autosp",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:  # noqa: S310
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace").replace(self._token, "<redacted>")
            raise GitHubError(method, path, exc.code, detail) from None
        return json.loads(raw) if raw else None

    def download(self, path: str, max_bytes: int) -> bytes:
        """GET raw bytes (a tarball; GitHub redirects to codeload). Refuses oversized bodies."""
        req = urllib.request.Request(
            self._base + path,
            method="GET",
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {self._token}",
                "X-GitHub-Api-Version": API_VERSION,
                "User-Agent": "autosp",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:  # noqa: S310
                raw: bytes = resp.read(max_bytes + 1)
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace").replace(self._token, "<redacted>")
            raise GitHubError("GET", path, exc.code, detail) from None
        if len(raw) > max_bytes:
            raise GitHubError("GET", path, 413, f"body larger than {max_bytes} bytes")
        return raw
