"""`autosp doctor` (no values printed; clear PASS/FAIL/SKIP per item)."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from autosp import doctor
from tests.fake_github import FakeGitHub, fake_github

GEMINI_KEY = "AIza-doctor-SECRET-never-printed"
WEBHOOK_SECRET = "whsec-doctor-SECRET-never-printed"


@pytest.fixture
def pem_file(tmp_path: Path) -> Path:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    p = tmp_path / "app.pem"
    p.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return p


@pytest.fixture
def gh() -> Iterator[FakeGitHub]:
    with fake_github() as state:
        yield state


@pytest.fixture
def good_env(monkeypatch: pytest.MonkeyPatch, postgres_dsn: str, pem_file: Path) -> None:
    values = {
        "AUTOSP_DATABASE_URL": postgres_dsn,
        "MODEL_PROVIDER": "gemini",
        "GEMINI_MODEL": "gemini-flash-test",
        "GEMINI_API_KEY": GEMINI_KEY,
        "AUTOSP_GITHUB_APP_ID": "123456",
        "AUTOSP_GITHUB_PRIVATE_KEY_PATH": str(pem_file),
        "AUTOSP_GITHUB_WEBHOOK_SECRET": WEBHOOK_SECRET,
        "AUTOSP_GITHUB_BOT_LOGIN": "autosp-dev-test[bot]",
    }
    for k, v in values.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("MODEL_NAME", raising=False)


def statuses(checks: list[doctor.Check]) -> dict[str, str]:
    return {c.name: c.status for c in checks}


def render(checks: list[doctor.Check]) -> tuple[int, str]:
    lines: list[str] = []
    code = doctor.report(checks, lines.append)
    return code, "\n".join(lines)


def test_all_good_passes_with_model_skipped(good_env: None, gh: FakeGitHub) -> None:
    local = [doctor.Check(n, "PASS", "ok") for n in ("docker", "osv database", "semgrep image")]
    checks = doctor.run_checks(api=gh.base_url, local=lambda: local, notifications=lambda: [])
    s = statuses(checks)
    assert all(v == "PASS" for k, v in s.items() if k != "model provider"), s
    assert s["model provider"] == "SKIP"
    model = next(c for c in checks if c.name == "model provider")
    assert model.detail == "transport present; live call not made by doctor"
    installation = next(c for c in checks if c.name == "github installation")
    assert "4242" in installation.detail
    code, text = render(checks)
    assert code == 0
    assert GEMINI_KEY not in text and WEBHOOK_SECRET not in text and "123456" not in text
    assert "/app" in gh.paths("GET") and "/app/installations" in gh.paths("GET")


def test_missing_env_fails_without_values(
    good_env: None, gh: FakeGitHub, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GEMINI_API_KEY")
    monkeypatch.delenv("AUTOSP_GITHUB_WEBHOOK_SECRET")
    checks = doctor.run_checks(api=gh.base_url)
    s = statuses(checks)
    assert s["env GEMINI_API_KEY"] == "FAIL" and s["env AUTOSP_GITHUB_WEBHOOK_SECRET"] == "FAIL"
    code, text = render(checks)
    assert code == 1 and "missing" in text


def test_bad_private_key_fails(
    good_env: None, gh: FakeGitHub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bad = tmp_path / "bad.pem"
    bad.write_text("-----BEGIN RSA PRIVATE KEY-----\nnot a key\n-----END RSA PRIVATE KEY-----\n")
    monkeypatch.setenv("AUTOSP_GITHUB_PRIVATE_KEY_PATH", str(bad))
    s = statuses(doctor.run_checks(api=gh.base_url))
    assert s["github private key"] == "FAIL" and s["github app auth"] == "SKIP"
    monkeypatch.setenv("AUTOSP_GITHUB_PRIVATE_KEY_PATH", str(tmp_path / "nope.pem"))
    assert statuses(doctor.run_checks(api=gh.base_url))["github private key"] == "FAIL"


def test_unreachable_database_and_github_fail(
    good_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AUTOSP_DATABASE_URL", "postgresql://x:y@127.0.0.1:1/none")
    s = statuses(doctor.run_checks(api="http://127.0.0.1:1"))
    assert s["database"] == "FAIL" and s["github app auth"] == "FAIL"
