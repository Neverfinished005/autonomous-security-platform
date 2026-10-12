"""Integration tests against a real Docker daemon.

Skipped locally (with a visible reason) when Docker is unavailable. In CI (CI=true) a missing Docker
daemon is a failure, so these tests can never silently pass there.
"""

import os
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest

from autosp.sandbox import (
    SandboxSpec,
    internal_network,
    job_workspace,
    run,
    start_target,
    stop_container,
)

IMAGE = "busybox:1.36.1"


def _docker_available() -> bool:
    try:
        out = subprocess.run(["docker", "info"], capture_output=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return out.returncode == 0


@pytest.fixture(scope="module", autouse=True)
def require_docker() -> None:
    if _docker_available():
        subprocess.run(["docker", "pull", "-q", IMAGE], capture_output=True, check=False)
        return
    if os.environ.get("CI") == "true":
        pytest.fail("Docker is required in CI for sandbox integration tests")
    pytest.skip("Docker daemon not available; sandbox integration tests not run")


@pytest.fixture
def ws() -> Iterator[Path]:
    with job_workspace() as path:
        yield path


def sh(ws: Path, script: str, **kw: object) -> SandboxSpec:
    base: dict[str, object] = dict(image=IMAGE, command=("sh", "-c", script), workspace=ws)
    base.update(kw)
    return SandboxSpec(**base)  # type: ignore[arg-type]


def test_runs_as_non_root(ws: Path) -> None:
    r = run(sh(ws, "id -u"))
    assert r.exit_code == 0, r.stderr
    assert r.stdout.strip() == "65532"


def test_no_docker_socket(ws: Path) -> None:
    r = run(sh(ws, "test ! -e /var/run/docker.sock && test ! -e /run/docker.sock"))
    assert r.exit_code == 0


def test_root_fs_read_only_and_workspace_read_only(ws: Path) -> None:
    assert run(sh(ws, "touch /etc/pwned")).exit_code != 0
    assert run(sh(ws, "touch /workspace/pwned")).exit_code != 0
    assert run(sh(ws, "echo ok > /tmp/x && cat /tmp/x")).exit_code == 0


def test_metadata_endpoint_and_internet_unreachable(ws: Path) -> None:
    r1 = run(sh(ws, "wget -T 3 -q -O- http://169.254.169.254/latest/meta-data/"))
    r2 = run(sh(ws, "wget -T 3 -q -O- http://example.com/"))
    assert r1.exit_code != 0
    assert r2.exit_code != 0


def test_pid_limit_contains_fork_storm(ws: Path) -> None:
    script = "i=0; while [ $i -lt 300 ]; do sleep 5 & i=$((i+1)); done; echo spawned-all"
    r = run(sh(ws, script, pids_limit=32, timeout_s=30))
    assert "spawned-all" not in r.stdout or "fork" in r.stderr.lower()
    assert "fork" in r.stderr.lower() or r.exit_code != 0


def test_memory_limit_kills_hog(ws: Path) -> None:
    r = run(sh(ws, "head -c 400m /dev/zero | tail > /dev/null", memory="64m", timeout_s=60))
    assert r.exit_code != 0


def test_timeout_kills_container(ws: Path) -> None:
    r = run(sh(ws, "sleep 60", timeout_s=3))
    assert r.timed_out
    ps = subprocess.run(
        ["docker", "ps", "-a", "--filter", f"name={r.container_name}", "-q"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ps.stdout.strip() == ""


def test_internal_network_reaches_target_but_not_outside(ws: Path) -> None:
    with internal_network("itest") as net:
        target = start_target(
            sh(
                ws,
                "echo ok > /tmp/index.html && httpd -f -p 8080 -h /tmp",
                network=net,
                network_alias="target",
                timeout_s=60,
            )
        )
        try:
            probe = (
                "for i in 1 2 3 4 5; do wget -T 2 -q -O- http://target:8080/ && exit 0;"
                " sleep 1; done; exit 1"
            )
            ok = run(sh(ws, probe, network=net))
            meta = run(sh(ws, "wget -T 3 -q -O- http://169.254.169.254/", network=net))
            out = run(sh(ws, "wget -T 3 -q -O- http://example.com/", network=net))
        finally:
            stop_container(target)
    assert ok.exit_code == 0, ok.stderr
    assert ok.stdout.strip() == "ok"
    assert meta.exit_code != 0
    assert out.exit_code != 0
