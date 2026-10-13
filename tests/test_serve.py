"""`python -m autosp serve` (webhook service runner): binding, clean shutdown, no secrets logged."""

import argparse
import logging
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from autosp.cli import _serve, build_parser, main

SECRET = "whsec-serve-SECRET-value"


def test_defaults_bind_localhost_8080() -> None:
    args = build_parser().parse_args(["serve"])
    assert args.host == "127.0.0.1" and args.port == 8080


def test_refuses_without_secret_or_bot_login(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("AUTOSP_DATABASE_URL", "postgresql://unused")
    monkeypatch.delenv("AUTOSP_GITHUB_WEBHOOK_SECRET", raising=False)
    monkeypatch.setenv("AUTOSP_GITHUB_BOT_LOGIN", "autosp-dev[bot]")
    monkeypatch.setenv("AUTOSP_ENV_FILE", "does-not-exist.env")
    assert main(["serve", "--port", "0"]) == 2
    assert "AUTOSP_GITHUB_WEBHOOK_SECRET" in capsys.readouterr().err


def test_serves_and_shuts_down_cleanly_without_logging_secrets(
    postgres_dsn: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    monkeypatch.setenv("AUTOSP_GITHUB_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("AUTOSP_GITHUB_BOT_LOGIN", "autosp-dev[bot]")
    args = argparse.Namespace(host="127.0.0.1", port=0, artifacts=tmp_path)
    stop = threading.Event()
    result: list[int] = []
    thread = threading.Thread(target=lambda: result.append(_serve(args, postgres_dsn, stop)))
    thread.start()

    port = None
    for _ in range(50):  # wait for the "listening on" log line with the bound port
        for rec in caplog.records:
            if rec.getMessage().startswith("listening on http://127.0.0.1:"):
                port = int(rec.getMessage().rsplit(":", 1)[1].split("/")[0])
        if port:
            break
        time.sleep(0.1)
    assert port, "server did not start"

    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/github/webhook",
        data=b"{}",
        method="POST",
        headers={"X-GitHub-Delivery": "d", "X-Hub-Signature-256": "sha256=00"},
    )
    with pytest.raises(urllib.error.HTTPError) as info:
        urllib.request.urlopen(req, timeout=10)
    assert info.value.code == 401

    stop.set()
    thread.join(timeout=15)
    assert not thread.is_alive() and result == [0]
    out = capsys.readouterr()
    assert "stopped" in out.out
    for text in (out.out, out.err, caplog.text):
        assert SECRET not in text
    with pytest.raises(OSError):  # port released after shutdown
        urllib.request.urlopen(f"http://127.0.0.1:{port}/github/webhook", timeout=2)
