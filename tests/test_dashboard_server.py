"""Task 051: the dashboard server is read-only, tenant-scoped and serves only its own files."""

from __future__ import annotations

import contextlib
import json
import threading
import urllib.error
import urllib.request
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from autosp.dashboard import server as dash
from autosp.db import tenant_session
from tests.dashboard_sample import seed

TENANT = uuid.UUID("6f1d1c2e-0000-4000-8000-0000000000aa")


@contextlib.contextmanager
def fake_session(dsn: str, tenant_id: uuid.UUID) -> Iterator[str]:
    assert tenant_id == TENANT
    yield "conn"


@pytest.fixture
def running(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    (tmp_path / "index.html").write_text("<!doctype html><title>app</title>")
    (tmp_path / "app.js").write_text("console.log(1)")
    (tmp_path.parent / "secret.txt").write_text("outside")
    monkeypatch.setattr(dash, "list_assessments", lambda conn: [{"id": "a1"}])

    def load(conn: Any, tenant_id: uuid.UUID, assessment_id: str) -> dict[str, Any]:
        if assessment_id != "a1":
            raise dash.NotFound(assessment_id)
        return {"assessment": {"id": "a1"}}

    monkeypatch.setattr(dash, "load_assessment", load)
    srv = dash.make_server("dsn", TENANT, port=0, static_dir=tmp_path, session=fake_session)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def get(url: str, method: str = "GET") -> tuple[int, str, dict[str, str]]:
    req = urllib.request.Request(url, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), dict(e.headers)


def test_api_lists_and_loads_assessments(running: str) -> None:
    status, body, headers = get(running + "/api/assessments")
    assert status == 200 and json.loads(body) == {"assessments": [{"id": "a1"}]}
    assert headers["Cache-Control"] == "no-store"
    assert get(running + "/api/assessments/a1")[0] == 200
    assert get(running + "/api/assessments/nope")[0] == 404
    assert get(running + "/api/assessments/a1%27%3B")[0] == 404  # ids outside the safe set
    assert get(running + "/api/whatever")[0] == 404


def test_every_write_method_is_refused(running: str) -> None:
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        status, _, headers = get(running + "/api/assessments", method)
        assert status == 405 and headers["Allow"] == "GET, HEAD"


def test_static_files_stay_inside_the_app_folder(running: str) -> None:
    status, body, headers = get(running + "/app.js")
    assert status == 200 and "console.log" in body
    assert "default-src 'self'" in headers["Content-Security-Policy"]
    assert "title>app" in get(running + "/findings/f1")[1]  # client routes fall back to the app
    assert "outside" not in get(running + "/../secret.txt")[1]
    assert "outside" not in get(running + "/%2e%2e/secret.txt")[1]


def test_unbuilt_app_says_how_to_build_it(tmp_path: Path) -> None:
    srv = dash.make_server(
        "dsn", TENANT, port=0, static_dir=tmp_path / "missing", session=fake_session
    )
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        status, body, _ = get(f"http://127.0.0.1:{srv.server_address[1]}/")
    finally:
        srv.shutdown()
    assert status == 503 and "npm run build" in body


def test_sample_assessment_through_a_real_database(postgres_dsn: str) -> None:
    tenant = uuid.uuid4()
    assessment = seed(postgres_dsn, tenant)
    with tenant_session(postgres_dsn, tenant) as conn:
        listed = dash.list_assessments(conn)
        view = dash.load_assessment(conn, tenant, assessment)
    with tenant_session(postgres_dsn, uuid.uuid4()) as conn:  # another tenant sees nothing
        assert dash.list_assessments(conn) == []
        with pytest.raises(dash.NotFound):
            dash.load_assessment(conn, tenant, assessment)
    assert listed[0]["id"] == assessment and listed[0]["findings"] == 5
    assert view["integrity"]["chain_ok"] is True
    by_id = {f["id"]: f for f in view["findings"]}
    assert by_id["f-sqli-find-user"]["outcome"]["key"] == "review"
    assert by_id["f-sqli-find-user"]["variants"]["result"] == "held"
    assert by_id["f-sqli-lookup"]["variants"]["result"] == "breached"
    assert by_id["f-xss-greeting"]["outcome"]["label"] == "Verified and merged"
    assert by_id["f-idor-get-record"]["outcome"]["key"] == "inconclusive"
    assert view["summary"]["needs_you"] == 3
