"""Task 052: only people with access to the tenant's GitHub App installation can read it."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import threading
import urllib.error
import urllib.request
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from autosp.dashboard import auth
from autosp.dashboard import server as dash
from autosp.db import tenant_session

TENANT = uuid.UUID("6f1d1c2e-0000-4000-8000-0000000000aa")
CONFIG = auth.AuthConfig("Iv1.client", "shh-secret", "http://127.0.0.1:8787")


class FakeGitHub:
    """Stands in for github.com: records what was asked, answers with a chosen user."""

    def __init__(self) -> None:
        self.user: auth.GitHubUser | None = auth.GitHubUser("octo", frozenset({111}))
        self.calls: list[tuple[str, str]] = []

    def identify(self, code: str, verifier: str) -> auth.GitHubUser:
        self.calls.append((code, verifier))
        if self.user is None:
            raise auth.SignInError("GitHub said no")
        return self.user


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class Site:
    def __init__(self, url: str, github: FakeGitHub, clock: Clock, mapped: set[int]) -> None:
        self.url, self.github, self.clock, self.mapped = url, github, clock, mapped


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def call(
    url: str, method: str = "GET", headers: dict[str, str] | None = None
) -> tuple[int, str, Any]:
    req = urllib.request.Request(url, method=method, headers=headers or {})
    try:
        with OPENER.open(req, timeout=10) as r:
            return r.status, r.read().decode(), r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), e.headers


@contextlib.contextmanager
def fake_session(dsn: str, tenant_id: uuid.UUID) -> Iterator[str]:
    assert tenant_id == TENANT
    yield "conn"


@pytest.fixture
def site(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Site]:
    (tmp_path / "index.html").write_text("<!doctype html><title>app</title>")
    mapped = {111}
    github, clock = FakeGitHub(), Clock()
    monkeypatch.setattr(dash, "list_assessments", lambda conn: [{"id": "a1"}])
    monkeypatch.setattr(auth, "mapped_installations", lambda conn, tenant_id: set(mapped))
    srv = dash.make_server(
        "dsn",
        TENANT,
        port=0,
        static_dir=tmp_path,
        session=fake_session,
        auth_config=CONFIG,
        github=github,
        clock=clock,
    )
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    # the public URL is what the browser uses; point it at the port the test server got
    srv.auth.config = auth.AuthConfig("Iv1.client", "shh-secret", url)  # type: ignore[attr-defined]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield Site(url, github, clock, mapped)
    srv.shutdown()


def cookie(headers: Any, name: str) -> str:
    """The `name=value` pair a response set, ready to send back."""
    for line in headers.get_all("Set-Cookie") or []:
        if line.startswith(name + "="):
            return str(line.split(";", 1)[0])
    return ""


def start(site: Site) -> tuple[dict[str, list[str]], str]:
    status, _, headers = call(site.url + "/auth/login")
    assert status == 303
    return parse_qs(urlsplit(headers["Location"]).query), cookie(headers, auth.LOGIN_COOKIE)


def sign_in(site: Site) -> tuple[Any, str]:
    query, login = start(site)
    status, _, headers = call(
        f"{site.url}/auth/callback?code=c0de&state={query['state'][0]}", headers={"Cookie": login}
    )
    assert status == 303
    return headers, cookie(headers, auth.SESSION_COOKIE)


def test_api_is_closed_without_a_session(site: Site) -> None:
    for path in ("/api/assessments", "/api/assessments/a1", "/api/whatever"):
        status, body, _ = call(site.url + path)
        assert status == 401 and "a1" not in body
    status, body, _ = call(site.url + "/api/session")
    assert status == 200 and json.loads(body) == {"required": True, "user": None}
    assert call(site.url + "/")[0] == 200  # the app itself holds no data
    forged = {"Cookie": f"{auth.SESSION_COOKIE}=made-up"}
    assert call(site.url + "/api/assessments", headers=forged)[0] == 401


def test_login_sends_state_and_pkce_to_github(site: Site) -> None:
    status, _, headers = call(site.url + "/auth/login")
    target = urlsplit(headers["Location"])
    query = parse_qs(target.query)
    assert status == 303 and target.netloc == "github.com"
    assert target.path == "/login/oauth/authorize"
    assert query["client_id"] == ["Iv1.client"]
    assert query["redirect_uri"] == [site.url + "/auth/callback"]
    assert query["code_challenge_method"] == ["S256"]
    assert "shh-secret" not in headers["Location"]
    set_cookie = headers["Set-Cookie"]
    assert "HttpOnly" in set_cookie and "SameSite=Lax" in set_cookie

    state, verifier = cookie(headers, auth.LOGIN_COOKIE).split("=", 1)[1].split(".")
    digest = hashlib.sha256(verifier.encode()).digest()
    assert query["state"] == [state]
    assert query["code_challenge"] == [base64.urlsafe_b64encode(digest).rstrip(b"=").decode()]


def test_login_from_another_host_name_moves_to_the_public_address(site: Site) -> None:
    # cookies belong to one host name, and GitHub returns to the configured one
    other = site.url.replace("127.0.0.1", "localhost")
    status, _, headers = call(other + "/auth/login")
    assert status == 303 and headers["Location"] == site.url + "/auth/login?canonical=1"
    status, _, headers = call(other + "/auth/login?canonical=1")
    assert urlsplit(headers["Location"]).netloc == "github.com"  # never loops


def test_sign_in_opens_the_api_and_sign_out_closes_it(site: Site) -> None:
    headers, session = sign_in(site)
    assert headers["Location"] == "/"
    assert session and "HttpOnly" in " ".join(headers.get_all("Set-Cookie"))
    assert [c for c, _ in site.github.calls] == ["c0de"]
    sent = {"Cookie": session}
    assert call(site.url + "/api/assessments", headers=sent)[0] == 200
    body = call(site.url + "/api/session", headers=sent)[1]
    assert json.loads(body) == {"required": True, "user": {"login": "octo"}}

    status, _, headers = call(
        site.url + "/auth/logout", "POST", {**sent, "Sec-Fetch-Site": "same-origin"}
    )
    assert status == 204 and "Max-Age=0" in headers["Set-Cookie"]
    assert call(site.url + "/api/assessments", headers=sent)[0] == 401


def test_another_site_cannot_sign_you_out(site: Site) -> None:
    _, session = sign_in(site)
    for extra in ({"Sec-Fetch-Site": "cross-site"}, {"Origin": "https://evil.example"}):
        assert call(site.url + "/auth/logout", "POST", {"Cookie": session, **extra})[0] == 403
    assert call(site.url + "/auth/logout", headers={"Cookie": session})[0] == 405  # not by GET
    assert call(site.url + "/api/assessments", headers={"Cookie": session})[0] == 200


def test_writes_are_still_refused_when_signed_in(site: Site) -> None:
    _, session = sign_in(site)
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        status, _, _ = call(site.url + "/api/assessments", method, {"Cookie": session})
        assert status == 405


@pytest.mark.parametrize("state", ["", "wrong"])
def test_a_callback_with_the_wrong_state_never_reaches_github(site: Site, state: str) -> None:
    _, login = start(site)
    status, _, headers = call(
        f"{site.url}/auth/callback?code=c0de&state={state}", headers={"Cookie": login}
    )
    assert status == 303 and headers["Location"] == "/?signin=expired"
    assert not cookie(headers, auth.SESSION_COOKIE) and site.github.calls == []


def test_a_callback_without_the_login_cookie_is_refused(site: Site) -> None:
    query, _ = start(site)
    _, _, headers = call(f"{site.url}/auth/callback?code=c0de&state={query['state'][0]}")
    assert headers["Location"] == "/?signin=expired" and site.github.calls == []


@pytest.mark.parametrize(
    ("installations", "mapped"), [({222}, {111}), (set(), {111}), ({111}, set())]
)
def test_no_shared_installation_means_no_session(
    site: Site, installations: set[int], mapped: set[int]
) -> None:
    site.github.user = auth.GitHubUser("stranger", frozenset(installations))
    site.mapped.clear()
    site.mapped.update(mapped)
    headers, session = sign_in(site)
    assert headers["Location"] == "/?signin=no-access" and session == ""


def test_a_github_failure_or_a_cancel_gives_no_session(site: Site) -> None:
    site.github.user = None
    headers, session = sign_in(site)
    assert headers["Location"] == "/?signin=failed" and session == ""
    query, login = start(site)
    _, _, headers = call(
        f"{site.url}/auth/callback?error=access_denied&state={query['state'][0]}",
        headers={"Cookie": login},
    )
    assert headers["Location"] == "/?signin=cancelled"


def test_a_session_expires(site: Site) -> None:
    _, session = sign_in(site)
    site.clock.now += CONFIG.session_seconds - 1
    assert call(site.url + "/api/assessments", headers={"Cookie": session})[0] == 200
    site.clock.now += 2
    assert call(site.url + "/api/assessments", headers={"Cookie": session})[0] == 401


def test_unmapping_the_installation_ends_the_session(site: Site) -> None:
    _, session = sign_in(site)
    site.mapped.clear()
    assert call(site.url + "/api/assessments", headers={"Cookie": session})[0] == 401


def test_with_sign_in_off_nothing_changes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dash, "list_assessments", lambda conn: [])
    srv = dash.make_server("dsn", TENANT, port=0, static_dir=tmp_path, session=fake_session)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        assert call(url + "/api/assessments")[0] == 200
        assert json.loads(call(url + "/api/session")[1]) == {"required": False, "user": None}
        assert call(url + "/auth/logout", "POST")[0] == 405
    finally:
        srv.shutdown()


def test_config_needs_both_secrets_or_neither() -> None:
    default = "http://127.0.0.1:8787"
    assert auth.config_from_env({}, default) is None
    assert auth.config_from_env({"AUTOSP_GITHUB_CLIENT_ID": " "}, default) is None
    for partial in ({"AUTOSP_GITHUB_CLIENT_ID": "x"}, {"AUTOSP_GITHUB_CLIENT_SECRET": "y"}):
        with pytest.raises(auth.AuthConfigError):
            auth.config_from_env(partial, default)
    both = {"AUTOSP_GITHUB_CLIENT_ID": "x", "AUTOSP_GITHUB_CLIENT_SECRET": "y"}
    config = auth.config_from_env(both, default)
    assert config is not None and config.public_url == default
    assert "y" not in repr(config).replace("api.github.com", "")
    config = auth.config_from_env({**both, "AUTOSP_DASHBOARD_URL": "https://d.example/"}, default)
    assert config is not None and config.public_url == "https://d.example" and config.secure
    for bad in ("d.example", "ftp://d.example", "https://d.example/app", "https://d.example?x=1"):
        with pytest.raises(auth.AuthConfigError):
            auth.config_from_env({**both, "AUTOSP_DASHBOARD_URL": bad}, default)


class FakeClient:
    """Replaces GitHubClient: serves /user and two pages of /user/installations."""

    seen: list[str] = []

    def __init__(self, base_url: str, token: str, timeout: float = 30.0) -> None:
        assert token == "ghu_t0ken"

    def request(self, method: str, path: str) -> Any:
        FakeClient.seen.append(path)
        if path == "/user":
            return {"login": "octo"}
        if path.endswith("&page=1"):
            return {"installations": [{"id": i, "suspended_at": None} for i in range(100)]}
        return {"installations": [{"id": 500}, {"id": 501, "suspended_at": "2026-01-01T00:00:00Z"}]}


def test_identify_exchanges_the_code_and_reads_every_page(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: dict[str, str] = {}

    def post(url: str, fields: dict[str, str], timeout: float) -> dict[str, Any]:
        assert url == "https://github.com/login/oauth/access_token"
        sent.update(fields)
        return {"access_token": "ghu_t0ken", "token_type": "bearer"}

    FakeClient.seen = []
    monkeypatch.setattr(auth, "_post_form", post)
    monkeypatch.setattr(auth, "GitHubClient", FakeClient)
    user = auth.GitHubOAuth(CONFIG).identify("c0de", "verifier")
    assert user.login == "octo"
    assert 500 in user.installations and 501 not in user.installations
    assert len(user.installations) == 101 and len(FakeClient.seen) == 3
    assert sent == {
        "client_id": "Iv1.client",
        "client_secret": "shh-secret",
        "code": "c0de",
        "redirect_uri": "http://127.0.0.1:8787/auth/callback",
        "code_verifier": "verifier",
    }


def test_a_refused_code_is_a_sign_in_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(auth, "_post_form", lambda *a: {"error": "bad_verification_code"})
    with pytest.raises(auth.SignInError) as caught:
        auth.GitHubOAuth(CONFIG).identify("c0de", "verifier")
    assert "shh-secret" not in str(caught.value)


def test_mapped_installations_are_per_tenant(postgres_dsn: str) -> None:
    import psycopg

    mine, theirs = uuid.uuid4(), uuid.uuid4()
    first = uuid.uuid4().int % 10**12
    with psycopg.connect(postgres_dsn) as conn:
        for tenant, installation in ((mine, first), (theirs, first + 1)):
            conn.execute("INSERT INTO tenants (id, name) VALUES (%s, %s)", (tenant, str(tenant)))
            conn.execute(
                "INSERT INTO github_installations (installation_id, tenant_id) VALUES (%s, %s)",
                (installation, tenant),
            )
    with tenant_session(postgres_dsn, mine) as conn:
        assert auth.mapped_installations(conn, mine) == {first}
