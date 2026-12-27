"""The test setup's image downloads (tests/images.py) and scripts/setup-scanners.sh."""

import os
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

from tests import images

ROOT = Path(__file__).resolve().parents[1]
BASH = shutil.which("bash") or "bash"  # full path: see tests/test_push.py


class FakeDocker:
    """`docker image inspect` says missing; `docker pull` gives each result in turn."""

    def __init__(self, *pulls: tuple[int, str], present: bool = False) -> None:
        self.pulls, self.present = list(pulls), present
        self.calls: list[tuple[str, ...]] = []

    def __call__(self, *args: str) -> "subprocess.CompletedProcess[str]":
        self.calls.append(args)
        if args[:2] == ("image", "inspect"):
            return subprocess.CompletedProcess(args, 0 if self.present else 1, "", "")
        code, err = self.pulls.pop(0)
        return subprocess.CompletedProcess(args, code, "", err)


def test_a_failed_download_is_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    docker = FakeDocker((1, "toomanyrequests"), (0, ""))
    waits: list[float] = []
    monkeypatch.setattr(images, "_docker", docker)
    images.pull_image("mysql:8.4", waits.append)
    assert docker.calls[1:] == [("pull", "-q", "mysql:8.4")] * 2 and waits == [5]


def test_a_download_that_keeps_failing_fails_with_the_real_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    docker = FakeDocker(*[(1, "Error: toomanyrequests: rate limit")] * 9)
    waits: list[float] = []
    monkeypatch.setattr(images, "_docker", docker)
    with pytest.raises(pytest.fail.Exception) as stop:
        images.pull_image("mysql:8.4", waits.append)
    assert "docker pull mysql:8.4 failed 3 times: Error: toomanyrequests: rate limit" in str(
        stop.value
    )
    assert len(docker.calls) == 1 + 3 and waits == [5, 10]


def test_an_image_already_here_is_not_downloaded(monkeypatch: pytest.MonkeyPatch) -> None:
    docker = FakeDocker(present=True)
    monkeypatch.setattr(images, "_docker", docker)
    images.pull_image("mysql:8.4")
    assert docker.calls == [("image", "inspect", "mysql:8.4")]


@pytest.mark.parametrize("reported", ["pinned", "0.0.1"])
def test_setup_scanners_pulls_only_the_semgrep_image(tmp_path: Path, reported: str) -> None:
    """config/scanners.toml also has osv-scanner's image and version (Task 107's follow-up)."""
    semgrep = tomllib.loads((ROOT / "config/scanners.toml").read_text("utf-8"))["semgrep"]
    version = semgrep["version"] if reported == "pinned" else reported
    fake = tmp_path / "docker"
    fake.write_text(
        '#!/usr/bin/env bash\nprintf "%s\\n" "$@" >> "$DOCKER_LOG"\n'
        f'if [ "$1" = run ]; then echo "{version}"; fi\n',
        newline="\n",
    )
    fake.chmod(0o755)
    log = tmp_path / "log"
    env = {**os.environ, "DOCKER_LOG": log.as_posix()}
    env["PATH"] = f"{tmp_path}{os.pathsep}{env['PATH']}"
    done = subprocess.run(
        [BASH, (ROOT / "scripts/setup-scanners.sh").as_posix()],
        env=env, capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert log.read_text("utf-8").splitlines()[:2] == ["pull", semgrep["image"]]
    assert done.returncode == (0 if reported == "pinned" else 1), done.stderr
