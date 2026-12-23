"""Task 060 Part A (D-051): a test run's own Postgres on its own --internal network.
Task 100 (D-105): MySQL 8.4 with the same controls, so the Docker tests run for both."""

import subprocess
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from autosp.sandbox import (
    SandboxPolicyError,
    SandboxResult,
    SandboxSpec,
    docker_runner,
    job_workspace,
    run,
)
from autosp.sandbox.docker_runner import service_image, validate
from autosp.testplan import TestPlan, TestSetupError, plan_for

PG = TestPlan(services=("postgres",))
MYSQL = TestPlan(services=("mysql",))
# service: (plan, its URL variable, port, the URL's host/db part, readiness wait setting)
Svc = tuple[str, TestPlan, str, int, str, str]
SERVICES = {
    "postgres": (PG, "DATABASE_URL", 5432, "db:5432/postgres", "SERVICE_READY_S"),
    "mysql": (MYSQL, "MYSQL_URL", 3306, "db:3306/autosp", "MYSQL_READY_S"),
}


@pytest.fixture(params=sorted(SERVICES))
def svc(request: pytest.FixtureRequest) -> Svc:
    return (request.param, *SERVICES[request.param])


@pytest.fixture
def ws() -> Iterator[Path]:
    with job_workspace() as path:
        yield path


def py(ws: Path, script: str, timeout_s: float = 60.0, plan: TestPlan = PG) -> SandboxSpec:
    return plan.sandbox_spec(ws, ("python", "-c", script), timeout_s)


# ---------- policy, no Docker ----------


def test_only_a_test_run_may_have_a_service(ws: Path) -> None:
    base = dict(image="x", command=("true",), workspace=ws)
    with pytest.raises(SandboxPolicyError, match="for test runs"):
        validate(SandboxSpec(**base, service="postgres", service_env="DATABASE_URL"))  # type: ignore[arg-type]
    copy = dict(base, workspace_copy=True)
    with pytest.raises(SandboxPolicyError, match="for test runs"):
        validate(SandboxSpec(**copy, service="redis", service_env="DATABASE_URL"))  # type: ignore[arg-type]
    for bad in ("PATH", "AUTOSP_X", "lower", ""):
        with pytest.raises(SandboxPolicyError, match="variable"):
            validate(SandboxSpec(**copy, service="postgres", service_env=bad))  # type: ignore[arg-type]
    # a spec can never name the network itself, service or not
    with pytest.raises(SandboxPolicyError, match="no network"):
        validate(SandboxSpec(**copy, network="autosp-int-x", service="postgres"))  # type: ignore[arg-type]


def test_plan_sets_the_service_and_never_a_network(ws: Path) -> None:
    with_db = py(ws, "pass")
    assert with_db.service == "postgres" and with_db.service_env == "DATABASE_URL"
    assert with_db.network == "none"
    plain = py(ws, "pass", plan=TestPlan())
    assert plain.service is None and plain.network == "none"


def test_plan_refuses_bad_service_settings(tmp_path: Path) -> None:
    for kw in (
        {"services": ("redis",)},
        {"services": ("postgres", "mysql")},
        {"services": ("postgres", "postgres")},
        {"services": ("postgres",), "postgres_url_env": "PYTHONPATH"},
        {"services": ("postgres",), "test_env": (("DATABASE_URL", "x"),)},
    ):
        with pytest.raises(TestSetupError):
            TestPlan(**kw)
    policy = tmp_path / "p.toml"
    policy.write_text('[default]\nservices = ["postgres"]\npostgres_url_env = "PG_URL"\n')
    plan = plan_for(tmp_path, None, None, path=policy)
    assert plan.services == ("postgres",) and plan.postgres_url_env == "PG_URL"
    policy.write_text('[default]\nservices = "postgres"\n')
    with pytest.raises(TestSetupError, match="services"):
        plan_for(tmp_path, None, None, path=policy)


def test_service_image_must_be_pinned(tmp_path: Path) -> None:
    assert "@sha256:" in service_image("postgres")
    cfg = tmp_path / "s.toml"
    cfg.write_text('[images]\npostgres = "postgres:16"\n')
    with pytest.raises(SandboxPolicyError, match="digest"):
        service_image("postgres", cfg)


# ---------- real Docker ----------


def _left_behind(result: SandboxResult) -> tuple[str, str]:
    tag = result.container_name.removeprefix("autosp-job-")
    out = []
    for cmd in (
        ["docker", "ps", "-a", "-q", "--filter", f"name=autosp-svc-{tag}"],
        ["docker", "network", "ls", "-q", "--filter", f"name=svc-{tag}"],
    ):
        out.append(subprocess.run(cmd, capture_output=True, text=True, check=False).stdout.strip())
    return out[0], out[1]


REACH = """
import os, socket
url = os.environ["{env}"]
print("url", url.split("@")[1])
def tcp(host, port):
    try:
        socket.create_connection((host, port), timeout=3).close()
        return "open"
    except OSError:
        return "closed"
print("db", tcp("db", {port}))
print("internet", tcp("1.1.1.1", 443))
print("metadata", tcp("169.254.169.254", 80))
try:
    socket.getaddrinfo("example.com", 443)
    print("dns resolved")
except OSError:
    print("dns failed")
"""


@pytest.mark.usefixtures("docker")
def test_test_run_reaches_its_database_but_not_the_internet(ws: Path, svc: Svc) -> None:
    _, plan, env, port, url, _ = svc
    r = run(py(ws, REACH.format(env=env, port=port), plan=plan))
    assert r.exit_code == 0, r.stderr
    lines = set(r.stdout.split("\n"))
    assert {f"url {url}", "db open"} <= lines, r.stdout
    assert {"internet closed", "metadata closed", "dns failed"} <= lines, r.stdout
    assert _left_behind(r) == ("", "")


def _service_ip(before: set[str]) -> str:
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        ps = ["docker", "ps", "-q", "--filter", "name=autosp-svc-"]
        new = set(subprocess.run(ps, capture_output=True, text=True).stdout.split()) - before
        if new:
            fmt = "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}"
            inspect = ["docker", "inspect", "-f", fmt, new.pop()]
            return subprocess.run(inspect, capture_output=True, text=True).stdout.strip()
        time.sleep(0.5)
    raise AssertionError("the first run's database never started")


@pytest.mark.usefixtures("docker")
def test_a_run_cannot_reach_another_runs_database(ws: Path, svc: Svc) -> None:
    _, plan, _, port, _, _ = svc
    ps = ["docker", "ps", "-q", "--filter", "name=autosp-svc-"]
    before = set(subprocess.run(ps, capture_output=True, text=True).stdout.split())
    first: list[SandboxResult] = []
    holder = threading.Thread(
        target=lambda: first.append(run(py(ws, "import time; time.sleep(60)", 120, plan)))
    )
    holder.start()
    try:
        other_ip = _service_ip(before)
        assert other_ip
        probe = (
            "import socket\n"
            f"for host in ('db', {other_ip!r}):\n"
            "    try:\n"
            f"        socket.create_connection((host, {port}), timeout=3).close()\n"
            "        print(host, 'open')\n"
            "    except OSError:\n"
            "        print(host, 'closed')\n"
        )
        with job_workspace() as ws2:
            second = run(py(ws2, probe, plan=plan))
    finally:
        holder.join()
    assert second.exit_code == 0, second.stderr
    assert "db open" in second.stdout and f"{other_ip} closed" in second.stdout, second.stdout
    assert first[0].exit_code == 0


@pytest.mark.usefixtures("docker")
def test_database_and_network_are_removed_after_pass_fail_and_timeout(ws: Path, svc: Svc) -> None:
    plan = svc[1]
    passed = run(py(ws, "pass", plan=plan))
    failed = run(py(ws, "raise SystemExit(1)", plan=plan))
    timed_out = run(py(ws, "import time; time.sleep(60)", timeout_s=8, plan=plan))
    assert passed.exit_code == 0 and failed.exit_code == 1 and timed_out.timed_out
    for r in (passed, failed, timed_out):
        assert _left_behind(r) == ("", ""), r.container_name


@pytest.mark.usefixtures("docker")
def test_a_database_that_is_not_ready_is_an_error_never_a_pass(
    ws: Path, monkeypatch: pytest.MonkeyPatch, svc: Svc
) -> None:
    name, plan, _, _, _, ready = svc
    monkeypatch.setattr(docker_runner, ready, 0.0)
    r = run(py(ws, "print('ran')", plan=plan))
    assert r.exit_code == 125 and "ran" not in r.stdout
    assert f"{name} service failed" in r.stderr
    assert _left_behind(r) == ("", "")
