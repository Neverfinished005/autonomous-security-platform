"""Onboarding dry run fixes (2026-10-29): `run` refuses a stale or modified checkout, and `doctor`
checks Docker, the OSV database's age and the Semgrep image."""

import subprocess
from pathlib import Path

from autosp import doctor
from autosp.cli import checkout_mismatch
from autosp.github.client import GitHubClient
from tests.fake_github import fake_github
from tests.osv_support import TEST_OSV

REMOTE = "base000"  # the fake GitHub's main head


def fake_git(head: str | None, status: str = ""):  # type: ignore[no-untyped-def]
    def git(repo: Path, *args: str) -> str | None:
        return head if args[0] == "rev-parse" else status

    return git


def test_checkout_must_match_the_remote_default_branch() -> None:
    with fake_github() as gh:
        client = GitHubClient(gh.base_url, "t")
        assert checkout_mismatch(Path("x"), client, "o/r", "main", fake_git(REMOTE)) is None
        stale = checkout_mismatch(Path("x"), client, "o/r", "main", fake_git("abc1234"))
        assert stale and "abc1234" in stale and "base000" in stale and "pull" in stale
        dirty = checkout_mismatch(Path("x"), client, "o/r", "main", fake_git(REMOTE, " M a.py"))
        assert dirty and "uncommitted changes" in dirty
        assert "not a git checkout" in str(
            checkout_mismatch(Path("x"), client, "o/r", "main", fake_git(None))
        )


def test_real_git_checkout_is_compared(tmp_path: Path) -> None:
    git = ["git", "-C", str(tmp_path), "-c", "user.email=t@t", "-c", "user.name=t"]
    subprocess.run([*git, "init", "-q"], check=True)
    (tmp_path / "a.py").write_text("x = 1\n")
    subprocess.run([*git, "add", "a.py"], check=True)
    subprocess.run([*git, "commit", "-qm", "init"], check=True)
    with fake_github() as gh:
        msg = checkout_mismatch(tmp_path, GitHubClient(gh.base_url, "t"), "o/r", "main")
    assert msg and "base000 on GitHub" in msg  # a real local sha never equals the fake remote


def docker(up: bool, image: bool):  # type: ignore[no-untyped-def]
    def run(args: list[str]) -> subprocess.CompletedProcess[str]:
        ok = up if args[0] == "info" else image
        return subprocess.CompletedProcess(args, 0 if ok else 1, "", "")

    return run


def statuses(checks: list[doctor.Check]) -> dict[str, str]:
    return {c.name: c.status for c in checks}


def test_doctor_checks_docker_osv_and_semgrep(tmp_path: Path) -> None:
    assert statuses(doctor.check_local_tools(docker(True, True), TEST_OSV)) == {
        "docker": "PASS",
        "osv database": "PASS",
        "semgrep image": "PASS",
        "test images": "PASS",
        "node test images": "PASS",
        "java test images": "PASS",
    }
    down = statuses(doctor.check_local_tools(docker(False, False), TEST_OSV))
    assert down["docker"] == "FAIL" and down["semgrep image"] == down["test images"] == "SKIP"
    missing = statuses(doctor.check_local_tools(docker(True, False), TEST_OSV))
    assert missing["semgrep image"] == missing["test images"] == "FAIL"
    assert missing["node test images"] == "SKIP"  # Task 100: only JavaScript repos need them
    assert missing["java test images"] == "SKIP"  # Task 302: only Java repos need them
    no_db = type(TEST_OSV)(
        TEST_OSV.image,
        TEST_OSV.version,
        TEST_OSV.timeout_s,
        TEST_OSV.memory,
        tmp_path / "none",
        7.0,
    )
    (db,) = [
        c for c in doctor.check_local_tools(docker(True, True), no_db) if c.name == "osv database"
    ]
    assert db.status == "FAIL" and "update-osv-db" in db.detail
