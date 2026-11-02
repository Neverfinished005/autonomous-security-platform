"""scripts/push.sh: only a pure docs change may skip local verify, and CI is always watched."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
# Full path: on Windows a bare "bash" can resolve to WSL (System32 is searched before PATH).
BASH = shutil.which("bash") or "bash"
GIT_ID = ("-c", "user.name=t", "-c", "user.email=t@example.com")
STUB = '#!/usr/bin/env bash\necho "$0" >> "$PUSH_TEST_LOG"\n'


def env_for(log: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    return {**env, "PUSH_TEST_LOG": log.as_posix()}


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *GIT_ID, *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=True,
        env=env_for(repo.parent / "unused"),
    ).stdout.strip()


def change(repo: Path, *paths: str) -> None:
    for path in paths:
        target = repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("changed\n", newline="\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "change")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A clone of a bare origin, with the real push.sh, docs-only.sh and pre-push hook."""
    origin = tmp_path / "origin.git"
    work = tmp_path / "work"
    git(tmp_path, "init", "-q", "--bare", "-b", "main", origin.as_posix())
    git(tmp_path, "init", "-q", "-b", "main", work.as_posix())
    (work / "scripts").mkdir()
    (work / ".githooks").mkdir()
    (work / ".gitattributes").write_text("* text eol=lf\n", newline="\n")
    (work / "src.py").write_text("x = 1\n", newline="\n")
    for name in ("scripts/push.sh", "scripts/docs-only.sh", ".githooks/pre-push"):
        shutil.copyfile(ROOT / name, work / name)
    (work / ".githooks/pre-push").chmod(0o755)  # Linux git ignores a hook without the bit
    for name in ("scripts/verify.sh", "scripts/ci-watch.sh"):
        (work / name).write_text(STUB, newline="\n")
    git(work, "config", "core.hooksPath", ".githooks")
    git(work, "remote", "add", "origin", origin.as_posix())
    git(work, "add", "-A")
    git(work, "commit", "-q", "-m", "start")
    git(work, "push", "-q", "--no-verify", "origin", "main")
    return work


def docs_only(repo: Path, base: str = "origin/main", head: str = "HEAD") -> bool:
    proc = subprocess.run(
        [BASH, "scripts/docs-only.sh", base, head],
        cwd=repo,
        capture_output=True,
        text=True,
        env=env_for(repo.parent / "unused"),
        check=False,
    )
    return proc.returncode == 0


def push(repo: Path, *args: str) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    log = repo.parent / "ran.log"
    proc = subprocess.run(
        [BASH, "scripts/push.sh", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        env=env_for(log),
        check=False,
        timeout=60,
    )
    ran = log.read_text().split() if log.exists() else []
    return proc, [Path(line).name for line in ran]


@pytest.mark.parametrize(
    "paths",
    [["docs/a.md"], ["tasks/050-x.md"], ["docs/reliability/run.md", "tasks/050-x.md"]],
)
def test_docs_and_tasks_markdown_is_docs_only(repo: Path, paths: list[str]) -> None:
    change(repo, *paths)
    assert docs_only(repo)


@pytest.mark.parametrize(
    "paths",
    [
        ["docs/a.md", "src.py"],  # a mixed push
        ["docs/a.txt"],  # not markdown
        ["skills/x/SKILL.md"],  # steers behaviour
        ["AGENTS.md"],
        ["CLAUDE.md"],
        ["README.md"],
        ["src/autosp/verifier/rules/a.md"],
    ],
)
def test_anything_else_is_not_docs_only(repo: Path, paths: list[str]) -> None:
    change(repo, *paths)
    assert not docs_only(repo)


def test_moving_code_into_docs_is_not_docs_only(repo: Path) -> None:
    git(repo, "mv", "src.py", "a.md")
    (repo / "docs").mkdir()
    git(repo, "mv", "a.md", "docs/a.md")
    git(repo, "commit", "-q", "-m", "move")
    assert not docs_only(repo)


def test_no_changes_is_not_docs_only(repo: Path) -> None:
    assert not docs_only(repo)


def test_unreadable_diff_is_not_docs_only(repo: Path) -> None:
    change(repo, "docs/a.md")
    assert not docs_only(repo, base="origin/no-such-branch")


def test_plain_git_push_is_refused_by_the_hook(repo: Path) -> None:
    change(repo, "docs/a.md")
    proc = subprocess.run(
        ["git", "push", "origin", "main"],
        cwd=repo,
        capture_output=True,
        text=True,
        env=env_for(repo.parent / "unused"),
        check=False,
    )
    assert proc.returncode != 0 and "REFUSED" in proc.stderr


def test_docs_push_skips_verify_passes_the_hook_and_still_watches_ci(repo: Path) -> None:
    change(repo, "tasks/050-x.md")
    proc, ran = push(repo)
    assert proc.returncode == 0, proc.stderr
    assert "local verify SKIPPED" in proc.stderr
    assert ran == ["ci-watch.sh"]
    assert git(repo, "rev-parse", "origin/main") == git(repo, "rev-parse", "HEAD")


def test_mixed_push_runs_verify_once(repo: Path) -> None:
    change(repo, "docs/a.md", "src.py")
    proc, ran = push(repo)
    assert proc.returncode == 0, proc.stderr
    assert "SKIPPED" not in proc.stderr
    assert ran == ["verify.sh", "ci-watch.sh"]


def test_custom_push_arguments_run_verify(repo: Path) -> None:
    change(repo, "docs/a.md")
    proc, ran = push(repo, "origin", "main")
    assert proc.returncode == 0, proc.stderr
    assert ran == ["verify.sh", "ci-watch.sh"]


def test_failed_verify_stops_the_push(repo: Path) -> None:
    (repo / "scripts/verify.sh").write_text("#!/usr/bin/env bash\nexit 1\n", newline="\n")
    change(repo, "src.py")
    before = git(repo, "rev-parse", "origin/main")
    proc, ran = push(repo)
    assert proc.returncode != 0
    assert ran == []
    assert git(repo, "rev-parse", "origin/main") == before


def test_uncommitted_changes_are_refused_even_for_docs(repo: Path) -> None:
    change(repo, "docs/a.md")
    (repo / "src.py").write_text("x = 2\n", newline="\n")
    proc, ran = push(repo)
    assert proc.returncode == 1 and "REFUSED" in proc.stderr
    assert ran == []
