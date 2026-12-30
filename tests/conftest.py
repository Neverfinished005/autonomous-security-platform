import os
import subprocess
import time
import uuid
from collections.abc import Iterator

import pytest

from autosp.sandbox.docker_runner import service_image
from autosp.testplan import DEFAULT_PYTHON, build_image
from tests.images import pull_image

SANDBOX_IMAGES = (
    "busybox:1.36.1",
    service_image("postgres"),
    service_image("mysql"),
    service_image("redis"),  # Task 116, D-123
    service_image("mongodb"),
)  # --pull never
POSTGRES_IMAGE = "postgres:16.4"

# Git exports these to hooks (githooks(5)). When the pre-push hook runs the suite, a test's own
# `git -C <tmp> init/add/commit` would follow GIT_DIR and act on this repository instead: on
# 2026-12-23 one committed onto the branch being pushed and set core.bare in the shared config.
# Cleared at import, before any fixture or test, so every git a test starts finds its own repo.
GIT_HOOK_VARIABLES = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_PREFIX",
)
for _name in GIT_HOOK_VARIABLES:
    os.environ.pop(_name, None)


def _docker_available() -> bool:
    try:
        out = subprocess.run(["docker", "info"], capture_output=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return out.returncode == 0


@pytest.fixture(scope="session")
def docker() -> None:
    """Require a Docker daemon. Skips when run by hand; fails in CI and under scripts/verify.sh."""
    if _docker_available():
        for image in SANDBOX_IMAGES:
            pull_image(image)
        build_image(DEFAULT_PYTHON)  # Task 053: the autosp test image every sandboxed run uses
        return
    if os.environ.get("CI") == "true" or os.environ.get("AUTOSP_REQUIRE_DOCKER") == "1":
        pytest.fail("Docker is required here for sandbox integration tests")
    pytest.skip("Docker daemon not available; sandbox integration tests not run")


@pytest.fixture(scope="session")
def postgres_dsn(docker: None) -> Iterator[str]:
    """A migrated throwaway PostgreSQL (owner DSN). Uses AUTOSP_TEST_DATABASE_URL if set."""
    import psycopg

    from autosp.db import migrate

    existing = os.environ.get("AUTOSP_TEST_DATABASE_URL")
    if existing:
        migrate(existing)
        yield existing
        return

    pull_image(POSTGRES_IMAGE)
    name = f"autosp-pg-{uuid.uuid4().hex[:8]}"
    subprocess.run(
        [
            "docker", "run", "-d", "--rm", "--name", name,
            "-e", "POSTGRES_PASSWORD=autosp-test",
            "-p", "127.0.0.1::5432",
            POSTGRES_IMAGE,
        ],
        check=True,
        capture_output=True,
    )  # fmt: skip
    try:
        port_out = subprocess.run(
            ["docker", "port", name, "5432/tcp"], capture_output=True, text=True, check=True
        ).stdout
        port = port_out.splitlines()[0].rsplit(":", 1)[1].strip()
        dsn = f"postgresql://postgres:autosp-test@127.0.0.1:{port}/postgres"
        # Generous on purpose: with 8 workers and other Docker work, startup has passed 90 seconds.
        deadline = time.monotonic() + 240
        while True:
            try:
                with psycopg.connect(dsn, connect_timeout=10) as conn:
                    conn.execute("SELECT 1")
                break
            except psycopg.OperationalError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(1)
        migrate(dsn)
        yield dsn
    finally:
        subprocess.run(["docker", "rm", "--force", name], capture_output=True, check=False)
