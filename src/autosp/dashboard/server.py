"""Read-only dashboard server: JSON for one tenant's assessments, plus the built web app.

Stdlib only, like the webhook service. Every request reads through a tenant session (RLS), and
nothing in the dashboard can change a finding, a job or the audit log. The one write method is
`POST /auth/logout`, which ends the caller's own session in memory.

With GitHub sign-in configured (Task 052) every `/api/*` route except `/api/session` needs a
session. Without it there is no login: the server binds to 127.0.0.1 by default and must not be
exposed.
"""

from __future__ import annotations

import json
import mimetypes
import time
import uuid
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

import psycopg

from autosp.dashboard import auth as signin
from autosp.dashboard.view import assessment_view
from autosp.db import tenant_session
from autosp.export import collect
from autosp.verifier.trigate import load_corpus

STATIC_DIR = Path(__file__).resolve().parents[3] / "dashboard" / "dist"
API = "/api/"
_SAFE_ID = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.:")
# Windows resolves mimetypes through the registry, where entries are often missing or wrong, and
# `.webmanifest` predates most installs. A browser refuses the manifest unless it arrives as
# JSON, and refuses the module script unless it arrives as JavaScript, so the types the app
# depends on are answered from here rather than guessed per machine.
_TYPES = {
    ".css": "text/css",
    ".html": "text/html",
    ".js": "text/javascript",
    ".json": "application/json",
    ".mjs": "text/javascript",
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".webmanifest": "application/manifest+json",
    ".woff2": "font/woff2",
}
# The app is served from this process only; nothing is fetched from elsewhere.
_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
    ),
}


class NotFound(Exception):
    pass


def list_assessments(conn: psycopg.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT a.assessment_id, a.project_id, a.created_at, count(l.finding_id) "
        "FROM assessments a LEFT JOIN finding_assessments l ON l.assessment_id = a.assessment_id "
        "GROUP BY a.assessment_id, a.project_id, a.created_at ORDER BY a.created_at DESC"
    ).fetchall()
    return [
        {"id": r[0], "project": r[1], "created_at": r[2].isoformat(), "findings": int(r[3])}
        for r in rows
    ]


def load_assessment(
    conn: psycopg.Connection, tenant_id: uuid.UUID, assessment_id: str
) -> dict[str, Any]:
    data = collect(conn, tenant_id, assessment_id)
    if data["assessment"] is None:
        raise NotFound(assessment_id)
    fids = [f["finding_id"] for f in data["findings"]]
    titles = {
        r[0]: r[1]
        for r in conn.execute(
            "SELECT finding_id, data->>'title' FROM findings WHERE finding_id = ANY(%s)", (fids,)
        ).fetchall()
        if r[1]
    }
    jids = [j["job_id"] for j in data["jobs"]]
    prs = {
        r[0]: {"url": r[1], "repo": r[2], "number": r[3]}
        for r in conn.execute(
            "SELECT job_id, url, repo, number FROM pull_requests WHERE job_id = ANY(%s) "
            "ORDER BY created_at",
            (jids,),
        ).fetchall()
    }
    return assessment_view(data, titles, prs, load_corpus)


def make_server(
    dsn: str,
    tenant_id: uuid.UUID,
    host: str = "127.0.0.1",
    port: int = 8787,
    static_dir: Path = STATIC_DIR,
    session: Callable[[str, uuid.UUID], Any] = tenant_session,
    auth_config: signin.AuthConfig | None = None,
    github: signin.Identity | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> ThreadingHTTPServer:
    root = static_dir.resolve()
    auth = signin.Auth(auth_config, github, clock) if auth_config else None

    def mapped() -> set[int]:
        with session(dsn, tenant_id) as conn:
            return signin.mapped_installations(conn, tenant_id)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:  # request lines could leak ids; stay quiet
            return

        def _send(self, status: int, body: bytes, kind: str, head: bool = False) -> None:
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header(
                "Cache-Control", "no-store" if kind.startswith("application/json") else "no-cache"
            )
            for k, v in _HEADERS.items():
                self.send_header(k, v)
            self.end_headers()
            if not head:
                self.wfile.write(body)

        def _json(self, status: int, value: Any, head: bool) -> None:
            body = json.dumps(value, default=str).encode()
            self._send(status, body, "application/json; charset=utf-8", head)

        def _api(self, path: str, head: bool) -> None:
            parts = [unquote(p) for p in path[len(API) :].split("/") if p]
            if parts == ["session"]:
                return self._session(head)
            cookies = self.headers.get("Cookie")
            if auth and not auth.has_session(cookies):
                return self._json(401, {"error": "sign in with GitHub"}, head)
            try:
                with session(dsn, tenant_id) as conn:
                    if auth and not auth.user(
                        cookies, signin.mapped_installations(conn, tenant_id)
                    ):
                        return self._json(401, {"error": "sign in with GitHub"}, head)
                    if parts == ["assessments"]:
                        return self._json(200, {"assessments": list_assessments(conn)}, head)
                    if len(parts) == 2 and parts[0] == "assessments" and set(parts[1]) <= _SAFE_ID:
                        return self._json(200, load_assessment(conn, tenant_id, parts[1]), head)
            except NotFound:
                return self._json(404, {"error": "assessment not found for this tenant"}, head)
            except psycopg.Error:
                return self._json(503, {"error": "the database could not be read"}, head)
            return self._json(404, {"error": "no such endpoint"}, head)

        def _session(self, head: bool) -> None:
            if not auth:
                return self._json(200, {"required": False, "user": None}, head)
            cookies = self.headers.get("Cookie")
            user = None
            if auth.has_session(cookies):
                try:
                    user = auth.user(cookies, mapped())
                except psycopg.Error:
                    return self._json(503, {"error": "the database could not be read"}, head)
            who = {"login": user.login} if user else None
            return self._json(200, {"required": True, "user": who}, head)

        def _redirect(self, location: str, cookies: list[str]) -> None:
            self.send_response(303)
            self.send_header("Location", location)
            for cookie in cookies:
                self.send_header("Set-Cookie", cookie)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", "0")
            for k, v in _HEADERS.items():
                self.send_header(k, v)
            self.end_headers()

        def _auth(self, flow: signin.Auth, path: str, query: str, head: bool) -> None:
            if head or path == "/auth/logout":  # HEAD must not start or finish a sign-in
                return self._refuse()
            if path == "/auth/login":
                canonical = "canonical" in parse_qs(query)
                location, cookie = flow.begin(self.headers.get("Host"), canonical)
                return self._redirect(location, [cookie] if cookie else [])
            if path == "/auth/callback":
                location, cookies = flow.finish(query, self.headers.get("Cookie"), mapped)
                return self._redirect(location, cookies)
            return self._json(404, {"error": "no such endpoint"}, head)

        def _static(self, path: str, head: bool) -> None:
            target = (root / path.lstrip("/")).resolve()
            if not target.is_relative_to(root) or not target.is_file():
                target = root / "index.html"  # client-side routes fall back to the app
            if not target.is_file():
                msg = b"dashboard not built: run `npm install && npm run build` in dashboard/"
                return self._send(503, msg, "text/plain; charset=utf-8", head)
            kind = (
                _TYPES.get(target.suffix.lower())
                or mimetypes.guess_type(target.name)[0]
                or "application/octet-stream"
            )
            if kind.startswith("text/") or kind in (
                "application/javascript",
                "application/manifest+json",
                "image/svg+xml",
            ):
                kind += "; charset=utf-8"
            return self._send(200, target.read_bytes(), kind, head)

        def _route(self, head: bool) -> None:
            url = urlsplit(self.path)
            if url.path.startswith(API):
                return self._api(url.path, head)
            if auth and url.path.startswith("/auth/"):
                return self._auth(auth, url.path, url.query, head)
            return self._static(url.path, head)

        def do_GET(self) -> None:
            self._route(False)

        def do_HEAD(self) -> None:
            self._route(True)

        def _refuse(self) -> None:
            self.send_response(405)
            self.send_header("Allow", "GET, HEAD")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self) -> None:
            if not auth or urlsplit(self.path).path != "/auth/logout":
                return self._refuse()
            if not auth.same_origin(self.headers.get("Sec-Fetch-Site"), self.headers.get("Origin")):
                return self._json(403, {"error": "sign out from the dashboard itself"}, False)
            self.send_response(204)
            self.send_header("Set-Cookie", auth.end(self.headers.get("Cookie")))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()

        do_PUT = do_PATCH = do_DELETE = _refuse  # noqa: N815

    server = ThreadingHTTPServer((host, port), Handler)
    server.auth = auth  # type: ignore[attr-defined]
    return server
