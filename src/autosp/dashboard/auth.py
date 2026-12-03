"""GitHub sign-in for the dashboard (Task 052): the GitHub App web flow, with state and PKCE.

A user may read a tenant's dashboard when `GET /user/installations`, asked with their own token,
returns an installation mapped to that tenant. The token is used for that one check and then
dropped. Sessions are random ids held in this process, so a restart signs everyone out.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import secrets
import threading
import time
import urllib.request
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import parse_qs, urlencode, urlsplit

import psycopg

from autosp.github.client import GitHubClient, GitHubError

SESSION_COOKIE = "autosp_session"
LOGIN_COOKIE = "autosp_login"
LOGIN_SECONDS = 600
_PAGE = 100
_MAX_PAGES = 20


class AuthConfigError(ValueError):
    pass


class SignInError(Exception):
    """GitHub did not confirm who the user is. The message never holds a secret or a token."""


@dataclass(frozen=True)
class AuthConfig:
    client_id: str
    client_secret: str = field(repr=False)
    public_url: str  # the address people open, without a trailing slash
    web_url: str = "https://github.com"
    api_url: str = "https://api.github.com"
    session_seconds: int = 3600

    @property
    def callback_url(self) -> str:
        return self.public_url + "/auth/callback"

    @property
    def secure(self) -> bool:
        return self.public_url.startswith("https://")


def config_from_env(env: Mapping[str, str], default_url: str) -> AuthConfig | None:
    """None when sign-in is not configured. A half-set or invalid configuration is an error."""
    client_id = env.get("AUTOSP_GITHUB_CLIENT_ID", "").strip()
    client_secret = env.get("AUTOSP_GITHUB_CLIENT_SECRET", "").strip()
    if not client_id and not client_secret:
        return None
    if not client_id or not client_secret:
        raise AuthConfigError(
            "set both AUTOSP_GITHUB_CLIENT_ID and AUTOSP_GITHUB_CLIENT_SECRET, or neither"
        )
    url = env.get("AUTOSP_DASHBOARD_URL", "").strip() or default_url
    parts = urlsplit(url)
    if (
        parts.scheme not in ("http", "https")
        or not parts.netloc
        or parts.path not in ("", "/")
        or parts.query
        or parts.fragment
    ):
        raise AuthConfigError(
            "AUTOSP_DASHBOARD_URL must be an http(s) address with no path, "
            "like http://127.0.0.1:8787"
        )
    return AuthConfig(
        client_id,
        client_secret,
        f"{parts.scheme}://{parts.netloc}",
        api_url=env.get("AUTOSP_GITHUB_API", "").strip() or "https://api.github.com",
    )


@dataclass(frozen=True)
class GitHubUser:
    login: str
    installations: frozenset[int]


class Identity(Protocol):
    def identify(self, code: str, verifier: str) -> GitHubUser: ...


def _post_form(url: str, fields: dict[str, str], timeout: float) -> Any:
    req = urllib.request.Request(
        url,
        data=urlencode(fields).encode(),
        method="POST",
        headers={"Accept": "application/json", "User-Agent": "autosp"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return json.loads(resp.read())


class GitHubOAuth:
    def __init__(self, config: AuthConfig, timeout: float = 15.0) -> None:
        self._config = config
        self._timeout = timeout

    def identify(self, code: str, verifier: str) -> GitHubUser:
        config = self._config
        try:
            answer = _post_form(
                config.web_url + "/login/oauth/access_token",
                {
                    "client_id": config.client_id,
                    "client_secret": config.client_secret,
                    "code": code,
                    "redirect_uri": config.callback_url,
                    "code_verifier": verifier,
                },
                self._timeout,
            )
            token = answer.get("access_token")
            if not isinstance(token, str) or not token:
                # GitHub reports a refused code as 200 with an `error` field
                raise SignInError(f"GitHub refused the sign-in: {answer.get('error', 'no token')}")
            client = GitHubClient(config.api_url, token, self._timeout)
            login = str(client.request("GET", "/user")["login"])
            return GitHubUser(login, self._installations(client))
        except SignInError:
            raise
        except (
            GitHubError,
            OSError,
            http.client.HTTPException,
            AttributeError,
            KeyError,
            TypeError,
            ValueError,
        ) as exc:
            raise SignInError(f"GitHub could not be asked: {type(exc).__name__}") from None

    def _installations(self, client: GitHubClient) -> frozenset[int]:
        found: set[int] = set()
        for page in range(1, _MAX_PAGES + 1):
            rows = client.request("GET", f"/user/installations?per_page={_PAGE}&page={page}")[
                "installations"
            ]
            found.update(int(r["id"]) for r in rows if not r.get("suspended_at"))
            if len(rows) < _PAGE:
                break
        return frozenset(found)


def mapped_installations(conn: psycopg.Connection, tenant_id: uuid.UUID) -> set[int]:
    rows = conn.execute(
        "SELECT installation_id FROM github_installations WHERE tenant_id = %s", (tenant_id,)
    ).fetchall()
    return {int(r[0]) for r in rows}


class Sessions:
    def __init__(self, seconds: int, clock: Callable[[], float]) -> None:
        self._seconds = seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._items: dict[str, tuple[float, GitHubUser]] = {}

    def create(self, user: GitHubUser) -> str:
        token = secrets.token_urlsafe(32)
        now = self._clock()
        with self._lock:
            self._items = {k: v for k, v in self._items.items() if v[0] > now}
            self._items[token] = (now + self._seconds, user)
        return token

    def get(self, token: str) -> GitHubUser | None:
        with self._lock:
            item = self._items.get(token)
            if item is None:
                return None
            if item[0] <= self._clock():
                del self._items[token]
                return None
            return item[1]

    def drop(self, token: str) -> None:
        with self._lock:
            self._items.pop(token, None)


def read_cookie(header: str | None, name: str) -> str:
    # parsed by hand: SimpleCookie drops the whole header when any other cookie on the host is odd
    for part in (header or "").split(";"):
        key, _, value = part.strip().partition("=")
        if key == name:
            return value
    return ""


def _challenge(verifier: str) -> str:
    return (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    )


class Auth:
    """The sign-in flow, kept apart from HTTP plumbing: it returns addresses and cookie lines."""

    def __init__(
        self,
        config: AuthConfig,
        github: Identity | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.config = config
        self._github = github or GitHubOAuth(config)
        self.sessions = Sessions(config.session_seconds, clock)

    def _cookie(self, name: str, value: str, max_age: int, path: str = "/") -> str:
        flags = f"Path={path}; Max-Age={max_age}; HttpOnly; SameSite=Lax"
        return f"{name}={value}; {flags}" + ("; Secure" if self.config.secure else "")

    def begin(self, host: str | None, canonical: bool) -> tuple[str, str | None]:
        """Where to send the browser, and the cookie that ties the answer to this browser."""
        expected = urlsplit(self.config.public_url).netloc
        if not canonical and (host or "").lower() != expected.lower():
            return self.config.public_url + "/auth/login?canonical=1", None
        state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
        query = urlencode(
            {
                "client_id": self.config.client_id,
                "redirect_uri": self.config.callback_url,
                "state": state,
                "code_challenge": _challenge(verifier),
                "code_challenge_method": "S256",
            }
        )
        cookie = self._cookie(LOGIN_COOKIE, f"{state}.{verifier}", LOGIN_SECONDS, "/auth")
        return f"{self.config.web_url}/login/oauth/authorize?{query}", cookie

    def finish(
        self, query: str, cookie_header: str | None, mapped: Callable[[], set[int]]
    ) -> tuple[str, list[str]]:
        """Handle GitHub's answer. Returns the page to open and the cookies to set."""
        spent = self._cookie(LOGIN_COOKIE, "", 0, "/auth")

        def refused(reason: str) -> tuple[str, list[str]]:
            return f"/?signin={reason}", [spent]

        params = {k: v[0] for k, v in parse_qs(query).items()}
        state, _, verifier = read_cookie(cookie_header, LOGIN_COOKIE).partition(".")
        given = params.get("state", "")
        if not state or not verifier or not hmac.compare_digest(state.encode(), given.encode()):
            return refused("expired")
        if "error" in params:
            return refused("cancelled" if params["error"] == "access_denied" else "failed")
        if not params.get("code"):
            return refused("failed")
        try:
            user = self._github.identify(params["code"], verifier)
            allowed = user.installations & mapped()
        except (SignInError, psycopg.Error):
            return refused("failed")
        if not allowed:
            return refused("no-access")
        token = self.sessions.create(GitHubUser(user.login, frozenset(allowed)))
        return "/", [spent, self._cookie(SESSION_COOKIE, token, self.config.session_seconds)]

    def user(self, cookie_header: str | None, mapped: set[int]) -> GitHubUser | None:
        """The signed-in user, while their installation is still mapped to this tenant."""
        user = self.sessions.get(read_cookie(cookie_header, SESSION_COOKIE))
        return user if user and user.installations & mapped else None

    def has_session(self, cookie_header: str | None) -> bool:
        return self.sessions.get(read_cookie(cookie_header, SESSION_COOKIE)) is not None

    def end(self, cookie_header: str | None) -> str:
        self.sessions.drop(read_cookie(cookie_header, SESSION_COOKIE))
        return self._cookie(SESSION_COOKIE, "", 0)

    def same_origin(self, fetch_site: str | None, origin: str | None) -> bool:
        if fetch_site is not None:
            return fetch_site in ("same-origin", "none")
        return origin is None or origin == self.config.public_url
