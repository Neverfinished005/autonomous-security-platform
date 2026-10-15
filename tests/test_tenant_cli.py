"""Task 035: operator tenant setup (add, map-installation, list) through the CLI, real Postgres."""

import uuid
from pathlib import Path

import psycopg
import pytest

from autosp.cli import _run_client, main
from autosp.db import tenant_session
from tests.fake_github import fake_github
from tests.test_doctor import pem_file  # noqa: F401 (fixture)

pytestmark = pytest.mark.usefixtures("postgres_dsn")


@pytest.fixture
def cli(postgres_dsn: str, monkeypatch: pytest.MonkeyPatch):  # type: ignore[no-untyped-def]
    monkeypatch.setenv("AUTOSP_DATABASE_URL", postgres_dsn)
    return lambda *args: main(["tenant", *args])


def kinds(dsn: str, tenant: uuid.UUID) -> list[str]:
    with tenant_session(dsn, tenant) as conn:
        return [r[0] for r in conn.execute("SELECT kind FROM audit_log ORDER BY seq").fetchall()]


def test_add_map_and_list(cli, postgres_dsn: str, capsys: pytest.CaptureFixture[str]) -> None:  # type: ignore[no-untyped-def]
    tenant = uuid.uuid4()
    name = f"Acme {tenant.hex[:6]}"
    installation = int(uuid.uuid4().int % 10**9) + 1
    assert cli("add", "--name", name, "--id", str(tenant)) == 0
    assert (
        cli("map-installation", "--tenant", str(tenant), "--installation", str(installation)) == 0
    )
    assert kinds(postgres_dsn, tenant) == ["tenant.created", "installation.mapped"]
    capsys.readouterr()
    assert cli("list") == 0
    line = next(x for x in capsys.readouterr().out.splitlines() if x.startswith(str(tenant)))
    assert name in line and str(installation) in line


def test_duplicates_are_refused_and_change_nothing(  # type: ignore[no-untyped-def]
    cli, postgres_dsn: str, capsys: pytest.CaptureFixture[str]
) -> None:
    a, b = uuid.uuid4(), uuid.uuid4()
    name, other = f"Dup {a.hex[:6]}", f"Other {b.hex[:6]}"  # unique: the test DB persists
    installation = int(uuid.uuid4().int % 10**9) + 1
    assert cli("add", "--name", name, "--id", str(a)) == 0
    assert cli("add", "--name", name.upper(), "--id", str(b)) == 6  # same name, any case
    assert cli("add", "--name", other, "--id", str(a)) == 6  # same id
    assert cli("add", "--name", other, "--id", str(b)) == 0
    assert cli("map-installation", "--tenant", str(a), "--installation", str(installation)) == 0
    assert cli("map-installation", "--tenant", str(b), "--installation", str(installation)) == 6
    assert "already mapped to another tenant" in capsys.readouterr().err
    with psycopg.connect(postgres_dsn) as conn:
        row = conn.execute(
            "SELECT tenant_id FROM github_installations WHERE installation_id = %s",
            (installation,),
        ).fetchone()
    assert row is not None and str(row[0]) == str(a)  # never re-routed


def test_bad_input_is_refused(cli, capsys: pytest.CaptureFixture[str]) -> None:  # type: ignore[no-untyped-def]
    assert cli("add", "--name", "   ") == 6
    missing = str(uuid.uuid4())
    assert cli("map-installation", "--tenant", missing, "--installation", "5") == 6
    assert "does not exist" in capsys.readouterr().err
    assert cli("map-installation", "--tenant", missing, "--installation", "0") == 6


def test_role_without_rls_bypass_is_refused(postgres_dsn: str) -> None:
    from autosp.tenant_admin import SetupRefused, add_tenant

    role = f"autosp_nobypass_{uuid.uuid4().hex[:8]}"
    with psycopg.connect(postgres_dsn, autocommit=True) as conn:
        conn.execute(f"CREATE ROLE {role} LOGIN PASSWORD 'x' NOSUPERUSER NOBYPASSRLS")
    try:
        dsn = psycopg.conninfo.make_conninfo(postgres_dsn, user=role, password="x")
        with pytest.raises(SetupRefused, match="bypasses RLS"):
            add_tenant(dsn, "should not exist")
    finally:
        with psycopg.connect(postgres_dsn, autocommit=True) as conn:
            conn.execute(f"DROP ROLE {role}")


def test_run_mints_a_token_for_the_tenants_installation(
    postgres_dsn: str,
    pem_file: Path,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    tenant = uuid.uuid4()
    installation = int(uuid.uuid4().int % 10**9) + 1
    monkeypatch.setenv("AUTOSP_DATABASE_URL", postgres_dsn)
    monkeypatch.delenv("AUTOSP_GITHUB_TOKEN", raising=False)
    assert main(["tenant", "add", "--name", f"Mint {tenant.hex[:6]}", "--id", str(tenant)]) == 0
    with fake_github() as gh:
        monkeypatch.setenv("AUTOSP_GITHUB_API", gh.base_url)
        monkeypatch.setenv("AUTOSP_GITHUB_APP_ID", "123")
        monkeypatch.setenv("AUTOSP_GITHUB_PRIVATE_KEY_PATH", str(pem_file))
        assert _run_client(postgres_dsn, tenant, "acme/shop") is None  # nothing mapped yet
        assert "0 mapped installations" in capsys.readouterr().err
        args = ["tenant", "map-installation", "--tenant", str(tenant)]
        assert main([*args, "--installation", str(installation)]) == 0
        assert _run_client(postgres_dsn, tenant, "acme/shop") is not None
        (minted,) = [r for r in gh.requests if r.path.endswith("/access_tokens")]
        assert minted.path == f"/app/installations/{installation}/access_tokens"
        assert minted.body["repositories"] == ["shop"]  # scoped to the one repository
