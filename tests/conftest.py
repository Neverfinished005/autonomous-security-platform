import os
import subprocess

import pytest

SANDBOX_IMAGES = ("busybox:1.36.1", "python:3.11.9-slim-bookworm")


def _docker_available() -> bool:
    try:
        out = subprocess.run(["docker", "info"], capture_output=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return out.returncode == 0


@pytest.fixture(scope="session")
def docker() -> None:
    """Require a Docker daemon. Skips locally when absent; fails in CI (CI=true)."""
    if _docker_available():
        for image in SANDBOX_IMAGES:
            subprocess.run(["docker", "pull", "-q", image], capture_output=True, check=False)
        return
    if os.environ.get("CI") == "true":
        pytest.fail("Docker is required in CI for sandbox integration tests")
    pytest.skip("Docker daemon not available; sandbox integration tests not run")
