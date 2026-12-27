"""Task 107 (D-113): the lock-refresh pull request, its command and its webhook audit. GitHub is the
local fake; the registry is test_node_refresh's."""

from __future__ import annotations

import subprocess
import uuid
from pathlib import Path
from typing import Any

import psycopg
import pytest

from autosp import cli, lock_refresh
from autosp.cost import PriceTable
from autosp.db import create_tenant, tenant_session, verify_chain
from autosp.github.client import GitHubClient
from autosp.github.service import ServiceConfig, WebhookService
from autosp.node import refresh as refresh_module
from autosp.node.refresh import Refresh, refresh
from tests.fake_github import FakeGitHub, fake_github
from tests.test_github_service import SECRET, deliver
from tests.test_node_refresh import never, npm_doc, registry, write_npm

REPO = "acme/shop"


def git(repo: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        capture_output=True, text=True, check=True,
    )  # fmt: skip
    return done.stdout.strip()


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    path = tmp_path / "repo"
    path.mkdir()
    write_npm(path, npm_doc())
    git(path, "init", "-q")
    git(path, "add", ".")
    git(path, "commit", "-q", "-m", "x")
    return path


def refreshed(repo: Path) -> Refresh:
    r = refresh(repo, fetcher=registry())
    assert r is not None
    return r


@pytest.fixture
def tenant(postgres_dsn: str) -> uuid.UUID:
    t = uuid.uuid4()
    with tenant_session(postgres_dsn, t) as conn:
        create_tenant(conn, t, f"refresh-{t}")
    return t


def audit(dsn: str, tenant: uuid.UUID) -> list[tuple[str, dict[str, Any]]]:
    with tenant_session(dsn, tenant) as conn:
        assert verify_chain(conn, tenant)
        rows = conn.execute("SELECT kind, entry FROM audit_log ORDER BY seq").fetchall()
    return [(str(k), e) for k, e in rows if str(k).startswith(("lock_refresh.", "webhook."))]


# ---------- the text ----------


def test_the_pr_text_claims_only_what_was_checked(repo: Path) -> None:
    text = lock_refresh.pr_body(refreshed(repo), "c" * 40)
    assert "**No package version changes.**" in text
    assert "For 1 of 2 packages, that file also matches the hash" in text
    assert "**Look at these 1:** the lock had no hash for them" in text
    assert "not a private one of the same name" in text
    assert "| `a@1.0.0` | matches sha1 |" in text and "| `b@2.0.0` | **none** |" in text
    assert "not a security fix" in text and "did not run this repo's tests" in text
    assert "reviewed and merged by a human" in text
    assert "VERIFIED_FIXED" not in text and "READY" not in text


def test_a_long_list_stays_under_github_s_limit() -> None:
    packages = tuple(
        refresh_module.Refreshed(f"@some-scope/package-number-{i}", "10.20.30", "sha512-x", ())
        for i in range(2500)
    )
    text = lock_refresh.pr_body(Refresh("yarn.lock", b"a", b"b", 2500, packages), "c" * 40)
    assert len(text) < 65536 and "and 2200 more" in text


# ---------- the checkout ----------


def test_only_the_committed_bytes_are_offered(repo: Path, tmp_path: Path) -> None:
    r = refreshed(repo)
    assert lock_refresh.committed_head(repo, r) == git(repo, "rev-parse", "HEAD")
    crlf = Refresh(r.lock, r.old.replace(b"\n", b"\r\n"), r.new, r.entries, r.packages)
    with pytest.raises(lock_refresh.LockRefreshRefused, match="byte for byte"):
        lock_refresh.committed_head(repo, crlf)
    git(repo, "update-index", "--chmod=+x", r.lock)
    git(repo, "commit", "-q", "-m", "mode")  # the PR would change the mode too
    with pytest.raises(lock_refresh.LockRefreshRefused, match="plain file"):
        lock_refresh.committed_head(repo, r)
    (repo / "sub").mkdir()
    for where in (repo / "sub", tmp_path):
        with pytest.raises(lock_refresh.LockRefreshRefused, match="not the root of a git"):
            lock_refresh.committed_head(where, r)


# ---------- the command ----------


def test_the_command_alone_changes_nothing(
    repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(refresh_module, "refresh", lambda path: refreshed(path))
    monkeypatch.setattr(cli, "_run_client", never)  # no GitHub without --open-pr
    out = tmp_path / "new.json"
    args = ["refresh-lock", "--repo", str(repo), "--authorization", "scope-1"]
    assert cli.main([*args, "--out", str(out)]) == 0
    said = capsys.readouterr().out
    assert "2 old entries refreshed, no version changed" in said
    assert "a@1.0.0: matches the lock's sha1" in said and "b@2.0.0: NO EARLIER HASH" in said
    assert git(repo, "status", "--porcelain") == ""
    (repo / "package-lock.json").write_bytes(out.read_bytes())
    monkeypatch.setattr(refresh_module, "refresh", lambda path: refresh(path, fetcher=never))
    assert cli.main(args) == 0
    assert "nothing to refresh" in capsys.readouterr().out


def test_the_command_refuses_without_authorization_or_a_target(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(refresh_module, "refresh", never)
    base = ["refresh-lock", "--repo", str(repo), "--authorization"]
    assert cli.main([*base, " "]) == 3
    assert "no authorization basis" in capsys.readouterr().err
    assert cli.main([*base, "scope-1", "--open-pr"]) == 3
    assert "needs --tenant and --github-repo" in capsys.readouterr().err


def open_pr(
    dsn: str, tenant: uuid.UUID, repo: Path, gh: FakeGitHub, monkeypatch: pytest.MonkeyPatch,
    fetcher: Any = None, stale: str | None = None,
) -> int:  # fmt: skip
    """The command with --open-pr. The fake GitHub's head isn't this checkout's, so the (separately
    tested) checkout check is replaced; its answer is `stale`."""
    monkeypatch.setenv("AUTOSP_DATABASE_URL", dsn)
    monkeypatch.setattr(cli, "_run_client", lambda *a: GitHubClient(gh.base_url, "t"))
    monkeypatch.setattr(cli, "checkout_mismatch", lambda *a: stale)
    fetch = fetcher or registry()
    monkeypatch.setattr(refresh_module, "refresh", lambda path: refresh(path, fetcher=fetch))
    return cli.main(
        ["refresh-lock", "--repo", str(repo), "--authorization", "scope-1", "--open-pr",
         "--tenant", str(tenant), "--github-repo", REPO]
    )  # fmt: skip


def test_open_pr_offers_one_file_from_the_commit_that_was_read(
    repo: Path, tenant: uuid.UUID, postgres_dsn: str, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    r, head = refreshed(repo), git(repo, "rev-parse", "HEAD")
    with fake_github() as gh:
        assert open_pr(postgres_dsn, tenant, repo, gh, monkeypatch) == 0
        assert "pull request opened: https://github.test/o/r/pull/7" in capsys.readouterr().out
        tree = gh.body_of("POST", "/git/trees")
        assert tree["base_tree"] == f"tree-{head[:7]}"
        assert [(t["path"], t["content"]) for t in tree["tree"]] == [
            ("package-lock.json", r.new.decode())
        ]
        assert gh.body_of("POST", "/git/commits")["parents"] == [head]
        assert gh.body_of("POST", "/git/refs")["ref"] == (
            f"refs/heads/autosp/lock-refresh/{r.new_sha256[:12]}"
        )
        pr = gh.body_of("POST", "/pulls")
        assert pr["base"] == "main" and "no version changes" in pr["title"]
        check = gh.body_of("POST", "/check-runs")
        assert check["name"] == "autosp lock refresh"
        assert "Tests were not run" in check["output"]["summary"]
        assert not [p for p in gh.paths() if "merge" in p]

        before = len(gh.requests)  # the same refresh again: not offered twice
        assert open_pr(postgres_dsn, tenant, repo, gh, monkeypatch) == 0
        assert "pull request existing" in capsys.readouterr().out
        assert len(gh.requests) == before
    ((kind, entry),) = audit(postgres_dsn, tenant)
    assert kind == "lock_refresh.opened"
    assert entry["authorization"] == "scope-1" and entry["base_commit"] == head
    assert (entry["old_sha256"], entry["new_sha256"]) == (r.old_sha256, r.new_sha256)
    assert entry["packages"] == [
        {"package": "a@1.0.0", "matched": ["sha1"]},
        {"package": "b@2.0.0", "matched": []},
    ]


def test_a_refusal_opens_nothing_and_is_audited(
    repo: Path, tenant: uuid.UUID, postgres_dsn: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    with fake_github() as gh:
        wrong = registry(tarball=lambda url, data: b"evil")
        assert open_pr(postgres_dsn, tenant, repo, gh, monkeypatch, wrong) == 3
        assert open_pr(postgres_dsn, tenant, repo, gh, monkeypatch, never, "stale checkout") == 3
        assert gh.requests == []
        r = refreshed(repo)
        gh.refs.add(f"refs/heads/{lock_refresh.branch_name(r)}")  # GitHub refuses the branch
        assert open_pr(postgres_dsn, tenant, repo, gh, monkeypatch) == 3
        assert not [p for p in gh.paths("POST") if p.endswith("/pulls")]
    entries = audit(postgres_dsn, tenant)
    assert [k for k, _ in entries] == ["lock_refresh.refused"] * 3
    assert "doesn't match the lock's sha1" in entries[0][1]["reason"]
    assert entries[1][1] == {
        "repo": REPO, "authorization": "scope-1", "reason": "stale checkout",
    }  # fmt: skip
    assert "/git/refs -> 422" in entries[2][1]["reason"]


# ---------- the webhook ----------


@pytest.mark.parametrize(
    ("merged", "sha", "outcome"),
    [
        (True, "commit111", "lock_refresh_merged"),
        (True, "other", "lock_refresh_merged"),
        (False, "commit111", "lock_refresh_closed"),
    ],
)
def test_the_human_s_answer_is_audited(
    repo: Path, tenant: uuid.UUID, postgres_dsn: str, monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path, merged: bool, sha: str, outcome: str,
) -> None:  # fmt: skip
    installation = uuid.uuid4().int % 10**9
    with psycopg.connect(postgres_dsn) as conn:
        conn.execute(
            "INSERT INTO github_installations (installation_id, tenant_id) VALUES (%s, %s)",
            (installation, str(tenant)),
        )
    with fake_github() as gh:
        assert open_pr(postgres_dsn, tenant, repo, gh, monkeypatch) == 0
    prices = PriceTable("t", {}, 0.04, 60.0)
    service = WebhookService(ServiceConfig(postgres_dsn, SECRET, "autosp[bot]", prices, tmp_path))
    pr = {
        "number": 7, "merged": merged, "head": {"sha": sha}, "merged_by": {"login": "dana"},
    }  # fmt: skip
    payload: dict[str, object] = {
        "action": "opened", "installation": {"id": installation},
        "repository": {"full_name": REPO}, "pull_request": pr,
    }  # fmt: skip
    assert deliver(service, "pull_request", payload) == (200, "ignored")
    assert deliver(service, "pull_request", payload | {"action": "closed"}) == (200, outcome)
    other = payload | {"pull_request": {**pr, "number": 8}}
    assert deliver(service, "pull_request", other) == (202, "ignored")
    _, (kind, entry), (unknown, _) = audit(postgres_dsn, tenant)
    assert unknown == "webhook.unknown_pr"
    if merged:
        assert kind == "lock_refresh.merged" and entry["merged_by"] == "dana"
        assert entry["head_matches"] is (sha == "commit111")
    else:
        assert kind == "lock_refresh.closed_unmerged"
    with tenant_session(postgres_dsn, tenant) as conn:
        assert conn.execute("SELECT count(*) FROM jobs").fetchone() == (0,)
