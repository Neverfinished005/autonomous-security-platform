"""Read-only dashboard server: JSON for one tenant's assessments, plus the built web app.

Stdlib only, like the webhook service. Every request reads through a tenant session (RLS) and the
server answers GET and HEAD alone, so nothing in the dashboard can change a finding, a job or the
audit log. It binds to 127.0.0.1 by default; there is no login, so do not expose it.
"""

from __future__ import annotations

import json
import mimetypes
import uuid
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

import psycopg

from autosp.dashboard.view import assessment_view
from autosp.db import tenant_session
from autosp.export import collect
from autosp.verifier.trigate import load_corpus

STATIC_DIR = Path(__file__).resolve().parents[3] / "dashboard" / "dist"
API = "/api/"
_SAFE_ID = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.:")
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
) -> ThreadingHTTPServer:
    root = static_dir.resolve()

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
            try:
                with session(dsn, tenant_id) as conn:
                    if parts == ["assessments"]:
                        return self._json(200, {"assessments": list_assessments(conn)}, head)
                    if len(parts) == 2 and parts[0] == "assessments" and set(parts[1]) <= _SAFE_ID:
                        return self._json(200, load_assessment(conn, tenant_id, parts[1]), head)
            except NotFound:
                return self._json(404, {"error": "assessment not found for this tenant"}, head)
            except psycopg.Error:
                return self._json(503, {"error": "the database could not be read"}, head)
            return self._json(404, {"error": "no such endpoint"}, head)

        def _static(self, path: str, head: bool) -> None:
            target = (root / path.lstrip("/")).resolve()
            if not target.is_relative_to(root) or not target.is_file():
                target = root / "index.html"  # client-side routes fall back to the app
            if not target.is_file():
                msg = b"dashboard not built: run `npm install && npm run build` in dashboard/"
                return self._send(503, msg, "text/plain; charset=utf-8", head)
            kind = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
            if kind.startswith("text/") or kind in ("application/javascript", "image/svg+xml"):
                kind += "; charset=utf-8"
            return self._send(200, target.read_bytes(), kind, head)

        def _route(self, head: bool) -> None:
            path = urlsplit(self.path).path
            if path.startswith(API):
                return self._api(path, head)
            return self._static(path, head)

        def do_GET(self) -> None:
            self._route(False)

        def do_HEAD(self) -> None:
            self._route(True)

        def _refuse(self) -> None:
            self.send_response(405)
            self.send_header("Allow", "GET, HEAD")
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_POST = do_PUT = do_PATCH = do_DELETE = _refuse  # noqa: N815

    return ThreadingHTTPServer((host, port), Handler)
