"""The suite run from a git hook must not touch the repository being pushed (tests/conftest.py)."""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _git(repo: Path, *args: str) -> str:
    out = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=True
    )
    return out.stdout.strip()


def test_a_test_that_runs_git_leaves_the_hook_repository_alone(tmp_path: Path) -> None:
    """As in a pre-push hook: GIT_DIR and GIT_INDEX_FILE name the repository being pushed."""
    pushed = tmp_path / "pushed"
    pushed.mkdir()
    _git(pushed, "init", "-q")
    _git(pushed, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty",
         "-m", "the branch being pushed")  # fmt: skip
    head = _git(pushed, "rev-parse", "HEAD")
    git_dir = pushed / ".git"
    env = {**os.environ, "GIT_DIR": str(git_dir), "GIT_INDEX_FILE": str(git_dir / "index")}
    env.pop("PYTEST_XDIST_WORKER", None)
    run = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "no:xdist",
         "tests/test_codeql.py::test_real_git_checkout_clean_and_dirty"],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=300, check=False,
    )  # fmt: skip
    assert run.returncode == 0, run.stdout[-2000:] + run.stderr[-2000:]
    assert _git(pushed, "rev-parse", "HEAD") == head  # no commit added to the pushed branch
    assert _git(pushed, "config", "--get", "core.bare") == "false"  # config untouched
    assert _git(pushed, "ls-files") == ""  # nothing staged in its index
