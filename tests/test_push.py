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
    git(work, "checkout", "-q", "-b", "work")  # main changes only through a pull request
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
    [
        ["docs/a.md"],
        ["tasks/050-x.md"],
        ["PROGRESS.md", "tasks/050-x.md"],
        ["docs/reliability/run.md", "tasks/050-x.md"],
    ],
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
        ["git", "push", "origin", "work"],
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
    assert git(repo, "rev-parse", "origin/work") == git(repo, "rev-parse", "HEAD")


def test_mixed_push_runs_verify_once(repo: Path) -> None:
    change(repo, "docs/a.md", "src.py")
    proc, ran = push(repo)
    assert proc.returncode == 0, proc.stderr
    assert "SKIPPED" not in proc.stderr
    assert ran == ["verify.sh", "ci-watch.sh"]


def test_custom_push_arguments_run_verify(repo: Path) -> None:
    change(repo, "docs/a.md")
    proc, ran = push(repo, "origin", "work")
    assert proc.returncode == 0, proc.stderr
    assert ran == ["verify.sh", "ci-watch.sh"]


def test_failed_verify_stops_the_push(repo: Path) -> None:
    (repo / "scripts/verify.sh").write_text("#!/usr/bin/env bash\nexit 1\n", newline="\n")
    change(repo, "src.py")
    proc, ran = push(repo)
    assert proc.returncode != 0
    assert ran == []
    assert git(repo, "ls-remote", "origin", "work") == ""


def test_the_default_push_from_main_is_refused_before_verify(repo: Path) -> None:
    git(repo, "checkout", "-q", "main")
    change(repo, "src.py")
    before = git(repo, "rev-parse", "origin/main")
    proc, ran = push(repo)
    assert proc.returncode == 1 and "pull request" in proc.stderr
    assert ran == []
    git(repo, "checkout", "-q", "--detach")
    proc, ran = push(repo)
    assert proc.returncode == 1 and "detached HEAD" in proc.stderr
    assert ran == []
    assert git(repo, "ls-remote", "origin", "main").split()[0] == before


def test_the_real_hook_is_executable_in_git() -> None:
    # Linux and macOS git ignore a hook without the bit, so the push guard would silently be off
    mode = git(ROOT, "ls-files", "--stage", ".githooks/pre-push").split()[0]
    assert mode == "100755"


def record_pass(repo: Path) -> None:
    """What verify.sh does after passing on a clean tree."""
    git_dir = repo / git(repo, "rev-parse", "--git-dir")
    (git_dir / "autosp-verify-pass").write_text(git(repo, "rev-parse", "HEAD") + "\n")


def test_a_commit_verify_passed_is_not_verified_again(repo: Path) -> None:
    change(repo, "src.py")
    record_pass(repo)
    proc, ran = push(repo)
    assert proc.returncode == 0, proc.stderr
    assert "already passed" in proc.stderr
    assert ran == ["ci-watch.sh"]
    assert git(repo, "rev-parse", "origin/work") == git(repo, "rev-parse", "HEAD")


def test_docs_committed_after_a_pass_reuse_it(repo: Path) -> None:
    change(repo, "src.py")
    record_pass(repo)
    change(repo, "tasks/051-x.md")
    proc, ran = push(repo)
    assert proc.returncode == 0, proc.stderr
    assert ran == ["ci-watch.sh"]


def test_code_committed_after_a_pass_is_verified(repo: Path) -> None:
    change(repo, "docs/a.md")
    record_pass(repo)
    change(repo, "src.py")
    proc, ran = push(repo)
    assert proc.returncode == 0, proc.stderr
    assert ran == ["verify.sh", "ci-watch.sh"]


def on_branch(repo: Path, name: str = "java-x") -> None:
    git(repo, "checkout", "-q", "-b", name)


def test_own_branch_push_reuses_a_pass_on_the_exact_commit(repo: Path) -> None:
    on_branch(repo)
    change(repo, "src.py")
    record_pass(repo)
    proc, ran = push(repo, "-u", "origin", "java-x")
    assert proc.returncode == 0, proc.stderr
    assert "already passed on this exact commit" in proc.stderr
    assert ran == ["ci-watch.sh"]
    assert git(repo, "rev-parse", "origin/java-x") == git(repo, "rev-parse", "HEAD")


@pytest.mark.parametrize(
    "args",
    [
        ["origin", "main"],  # on main: not the -u form
        ["origin", "java-x"],  # no -u
        ["--set-upstream", "origin", "java-x"],  # same push, other spelling
        ["-u", "origin", "java-x:java-x"],  # a refspec, not the bare branch
        ["-u", "origin", "java-x", "--tags"],  # anything extra
    ],
)
def test_custom_push_arguments_never_reuse_a_pass(repo: Path, args: list[str]) -> None:
    if args[-1] == "main":
        git(repo, "checkout", "-q", "main")
    else:
        on_branch(repo)
    change(repo, "src.py")
    record_pass(repo)
    proc, ran = push(repo, *args)
    assert proc.returncode == 0, proc.stderr
    assert "SKIPPED" not in proc.stderr
    assert ran == ["verify.sh", "ci-watch.sh"]


def test_own_branch_form_naming_another_branch_runs_verify(repo: Path) -> None:
    on_branch(repo)
    change(repo, "src.py")
    git(repo, "branch", "other")  # same commit, but not the branch checked out
    record_pass(repo)
    proc, ran = push(repo, "-u", "origin", "other")
    assert proc.returncode == 0, proc.stderr
    assert "SKIPPED" not in proc.stderr
    assert ran == ["verify.sh", "ci-watch.sh"]


def test_own_branch_push_of_a_later_commit_runs_verify(repo: Path) -> None:
    on_branch(repo)
    change(repo, "src.py")
    record_pass(repo)
    change(repo, "tasks/051-x.md")  # docs only, yet not the exact commit that passed
    proc, ran = push(repo, "-u", "origin", "java-x")
    assert proc.returncode == 0, proc.stderr
    assert "SKIPPED" not in proc.stderr
    assert ran == ["verify.sh", "ci-watch.sh"]


def test_own_branch_push_from_a_detached_head_runs_verify(repo: Path) -> None:
    on_branch(repo)
    change(repo, "src.py")
    record_pass(repo)
    git(repo, "checkout", "-q", "--detach")
    git(repo, "branch", "-f", "java-x", "HEAD")
    proc, ran = push(repo, "-u", "origin", "java-x")
    assert proc.returncode == 0, proc.stderr
    assert "SKIPPED" not in proc.stderr
    assert ran == ["verify.sh", "ci-watch.sh"]


@pytest.mark.parametrize(
    "dirty", [("src.py", "x = 2\n"), ("new.py", "y = 1\n")], ids=["modified", "untracked"]
)
def test_own_branch_push_from_an_unclean_tree_is_refused(
    repo: Path, dirty: tuple[str, str]
) -> None:
    on_branch(repo)
    change(repo, "src.py")
    record_pass(repo)
    (repo / dirty[0]).write_text(dirty[1], newline="\n")
    proc, ran = push(repo, "-u", "origin", "java-x")
    assert proc.returncode == 1 and "REFUSED" in proc.stderr
    assert ran == []
    with pytest.raises(subprocess.CalledProcessError):
        git(repo, "rev-parse", "--verify", "origin/java-x")


def clean_sha(repo: Path) -> str:
    return subprocess.run(
        [BASH, (ROOT / "scripts/clean-sha.sh").as_posix()],
        cwd=repo,
        capture_output=True,
        text=True,
        env=env_for(repo.parent / "unused"),
        check=True,
    ).stdout.strip()


def test_clean_sha_names_head_only_on_a_clean_tree(repo: Path) -> None:
    assert clean_sha(repo) == git(repo, "rev-parse", "HEAD")
    (repo / "src.py").write_text("x = 2\n", newline="\n")
    assert clean_sha(repo) == ""
    git(repo, "checkout", "--", "src.py")
    (repo / "new.py").write_text("y = 1\n", newline="\n")
    assert clean_sha(repo) == ""


def test_uncommitted_changes_are_refused_even_for_docs(repo: Path) -> None:
    change(repo, "docs/a.md")
    (repo / "src.py").write_text("x = 2\n", newline="\n")
    proc, ran = push(repo)
    assert proc.returncode == 1 and "REFUSED" in proc.stderr
    assert ran == []
