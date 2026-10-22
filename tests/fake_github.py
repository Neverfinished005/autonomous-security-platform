"""A tiny local fake of the GitHub REST endpoints autosp uses. No network beyond 127.0.0.1."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


@dataclass
class Recorded:
    method: str
    path: str
    headers: dict[str, str]
    body: Any


@dataclass
class FakeGitHub:
    base_url: str = ""
    requests: list[Recorded] = field(default_factory=list)
    installation_token: str = "ghs_FAKE_SECRET_TOKEN"
    refs: set[str] = field(default_factory=set)  # created branches, like GitHub rejects repeats
    next_pr: int = 7
    tarball: bytes = b""  # served for GET /repos/{repo}/tarball/{ref} (Task 032)
    issues_allowed: bool = False  # Task 040: off = the App lacks Issues: write (GitHub answers 404)

    def paths(self, method: str | None = None) -> list[str]:
        return [r.path for r in self.requests if method is None or r.method == method]

    def body_of(self, method: str, suffix: str) -> Any:
        for r in self.requests:
            if r.method == method and r.path.endswith(suffix):
                return r.body
        raise KeyError(suffix)


def _handler(state: FakeGitHub) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:  # keep test output quiet
            return

        def _reply(self, status: int, payload: Any) -> None:
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _handle(self, method: str) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            body = json.loads(raw) if raw else None
            state.requests.append(Recorded(method, self.path, dict(self.headers.items()), body))
            p = self.path
            if method == "GET" and "/tarball/" in p:
                self.send_response(200)
                self.send_header("Content-Type", "application/x-gzip")
                self.send_header("Content-Length", str(len(state.tarball)))
                self.end_headers()
                self.wfile.write(state.tarball)
                return
            if method == "GET" and "/git/commits/" in p and not p.endswith("/base000"):
                sha = p.rsplit("/", 1)[-1]
                return self._reply(200, {"sha": sha, "tree": {"sha": "tree-" + sha[:7]}})
            routes: dict[tuple[str, str], Any] = {
                ("GET", "/git/ref/heads/main"): {"object": {"sha": "base000"}},
                ("GET", "/git/commits/base000"): {"sha": "base000", "tree": {"sha": "tree000"}},
                ("POST", "/git/trees"): {"sha": "tree111"},
                ("POST", "/git/commits"): {"sha": "commit111"},
                ("POST", "/git/refs"): {"ref": "refs/heads/x", "object": {"sha": "commit111"}},
                ("POST", "/check-runs"): {"id": 99},
                ("GET", "/app/installations"): [{"id": 4242}],
                ("GET", "/app"): {"slug": "autosp-dev-test"},
            }
            if method == "POST" and p.endswith("/git/refs") and isinstance(body, dict):
                if body.get("ref") in state.refs:
                    return self._reply(422, {"message": "Reference already exists"})
                state.refs.add(str(body.get("ref")))
            if method == "POST" and p.endswith("/issues") and state.issues_allowed:
                return self._reply(
                    201, {"number": 1, "html_url": "https://github.test/o/r/issues/1"}
                )
            if method == "POST" and p.endswith("/pulls"):
                number, state.next_pr = state.next_pr, state.next_pr + 1
                return self._reply(
                    201, {"number": number, "html_url": f"https://github.test/o/r/pull/{number}"}
                )
            if (
                method == "POST"
                and p.startswith("/app/installations/")
                and p.endswith("/access_tokens")
            ):
                return self._reply(201, {"token": state.installation_token})
            for (m, suffix), payload in routes.items():
                if m == method and p.endswith(suffix):
                    return self._reply(201 if method == "POST" else 200, payload)
            # Echo the auth header so tests can prove the client redacts it from errors.
            auth = self.headers.get("Authorization", "")
            return self._reply(404, {"message": f"Not Found ({auth})"})

        def do_GET(self) -> None:
            self._handle("GET")

        def do_POST(self) -> None:
            self._handle("POST")

        def do_PUT(self) -> None:
            self._handle("PUT")

    return Handler


@contextmanager
def fake_github() -> Iterator[FakeGitHub]:
    state = FakeGitHub()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(state))
    state.base_url = f"http://127.0.0.1:{server.server_address[1]}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield state
    finally:
        server.shutdown()
        server.server_close()
