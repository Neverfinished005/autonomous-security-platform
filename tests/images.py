"""Images the test setup downloads (tests/conftest.py)."""

import subprocess
import time
from collections.abc import Callable

import pytest

PULL_ATTEMPTS = 3
PULL_WAIT_S = 5  # then twice that: a short registry failure, not an outage


def pull_image(image: str, sleep: Callable[[float], None] = time.sleep) -> None:
    """Have `image` here, or fail the setup with docker's own error (verify.sh stops there).

    Sandbox runs use --pull never, so an image missed here used to surface much later as an
    unrelated failure (main's CI, 2026-12-27: a MySQL gate "inconclusive"). An image already
    present is not downloaded again."""
    if _docker("image", "inspect", image).returncode == 0:
        return
    error = ""
    for attempt in range(1, PULL_ATTEMPTS + 1):
        pulled = _docker("pull", "-q", image)
        if pulled.returncode == 0:
            return
        error = (pulled.stderr or pulled.stdout).strip() or f"exit code {pulled.returncode}"
        if attempt < PULL_ATTEMPTS:
            sleep(PULL_WAIT_S * attempt)
    # fail, not pytest.exit: exit in a parallel worker crashes pytest-xdist and hides the reason
    pytest.fail(
        f"test setup: docker pull {image} failed {PULL_ATTEMPTS} times: {error}", pytrace=False
    )


def _docker(*args: str) -> "subprocess.CompletedProcess[str]":
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=False)
