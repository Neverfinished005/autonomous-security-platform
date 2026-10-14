"""GitHub App PR flow against a local fake GitHub (Task 012). No live GitHub calls."""

import hashlib
import hmac
import json
import uuid
from collections.abc import Iterator
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from autosp.db import create_tenant, save_job, tenant_session, transition_and_persist, verify_chain
from autosp.github.app_auth import installation_token, load_app_permissions, make_app_jwt
from autosp.github.client import GitHubClient, GitHubError
from autosp.github.pr_flow import (
    CHECK_NAME,
    PullRequestRecord,
    WebhookOutcome,
    handle_event,
    open_fix_pr,
)
from autosp.github.webhooks import ReplayGuard, WebhookRejected, parse_verified, verify_signature
from autosp.models import VerificationOutcome
from autosp.state_machine import Job, State
from tests.fake_github import FakeGitHub, fake_github
from tests.test_blue import PATCHED_DB
from tests.test_red import sqli_finding
from tests.test_testing import patch_with

SECRET = "whsec-test"
BOT = "autosp[bot]"


@pytest.fixture(scope="module")
def rsa_key() -> tuple[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    public = (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    return private, public


@pytest.fixture
def gh() -> Iterator[FakeGitHub]:
    with fake_github() as state:
        yield state


def sign(body: bytes, secret: str = SECRET) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


# ---------- permissions and auth ----------


def test_app_permissions_are_minimal_and_never_admin() -> None:
    perms = load_app_permissions()
    assert perms == {
        "contents": "write",
        "pull_requests": "write",
        "checks": "write",
        "metadata": "read",
    }


def test_admin_permission_in_config_is_refused(tmp_path: Path) -> None:
    cfg = tmp_path / "app.json"
    cfg.write_text(json.dumps({"default_permissions": {"administration": "write"}}))
    with pytest.raises(ValueError, match="forbidden"):
        load_app_permissions(cfg)


def test_app_jwt_is_rs256_and_short_lived(rsa_key: tuple[str, str]) -> None:
    private, public = rsa_key
    token = make_app_jwt("12345", private, now=1_800_000_000)
    claims = jwt.decode(
        token, public, algorithms=["RS256"], options={"verify_exp": False, "verify_iat": False}
    )
    assert claims["iss"] == "12345"
    assert claims["exp"] - claims["iat"] == 540


def test_installation_token_is_repo_scoped(gh: FakeGitHub, rsa_key: tuple[str, str]) -> None:
    token = installation_token(gh.base_url, "12345", rsa_key[0], 42, "demo")
    assert token == gh.installation_token
    body = gh.body_of("POST", "/app/installations/42/access_tokens")
    assert body["repositories"] == ["demo"]
    assert "administration" not in body["permissions"]


def test_installation_token_refuses_admin(gh: FakeGitHub, rsa_key: tuple[str, str]) -> None:
    with pytest.raises(ValueError, match="forbidden"):
        installation_token(gh.base_url, "1", rsa_key[0], 42, "demo", {"administration": "write"})
    assert gh.requests == []


def test_client_errors_redact_token(gh: FakeGitHub) -> None:
    client = GitHubClient(gh.base_url, "ghs_TOP_SECRET")
    with pytest.raises(GitHubError) as info:
        client.request("GET", "/nope")
    assert "ghs_TOP_SECRET" not in str(info.value)
    assert "<redacted>" in str(info.value)
    assert "ghs_TOP_SECRET" not in repr(client)


# ---------- webhooks ----------


def test_signature_and_replay_checks() -> None:
    body = b'{"action":"submitted"}'
    verify_signature(SECRET, body, sign(body))
    for bad in (None, "sha1=abc", sign(body, "other"), sign(body + b" ")):
        with pytest.raises(WebhookRejected):
            verify_signature(SECRET, body, bad)
    guard = ReplayGuard()
    headers = {"X-Hub-Signature-256": sign(body), "X-GitHub-Delivery": "d1", "X-GitHub-Event": "x"}
    assert parse_verified(SECRET, body, headers, guard)[0] == "x"
    with pytest.raises(WebhookRejected, match="replayed"):
        parse_verified(SECRET, body, headers, guard)


def test_unsigned_payload_is_never_parsed() -> None:
    with pytest.raises(WebhookRejected):
        parse_verified(SECRET, b"not json at all", {"X-GitHub-Delivery": "d"}, ReplayGuard())


# ---------- opening the PR ----------


def open_pr(gh: FakeGitHub) -> PullRequestRecord:
    client = GitHubClient(gh.base_url, gh.installation_token)
    patch = patch_with({"app/db.py": PATCHED_DB})
    return open_fix_pr(
        client,
        "o/r",
        "main",
        sqli_finding(),
        patch,
        VerificationOutcome.VERIFIED_FIXED,
        '{"outcome": "VERIFIED_FIXED"}',
        cost_usd=0.42,
        assessment_id="a1",
    )


def test_open_fix_pr_creates_branch_commit_pr_and_check(gh: FakeGitHub) -> None:
    pr = open_pr(gh)
    finding = sqli_finding()
    assert pr.branch == f"autosp/fix/a1/{finding.finding_id}"
    assert pr.head_sha == "commit111" and pr.number == 7 and pr.check_run_id == 99
    tree = gh.body_of("POST", "/git/trees")
    assert tree["base_tree"] == "tree000"
    assert tree["tree"] == [
        {"path": "app/db.py", "mode": "100644", "type": "blob", "content": PATCHED_DB}
    ]
    assert gh.body_of("POST", "/git/refs") == {
        "ref": f"refs/heads/{pr.branch}",
        "sha": "commit111",
    }
    check = gh.body_of("POST", "/check-runs")
    assert check["name"] == CHECK_NAME and check["head_sha"] == "commit111"
    body = gh.body_of("POST", "/pulls")["body"]
    assert pr.patch_sha256 in body and "human" in body.lower()
    assert "satisf" not in body.lower() and "soc 2" not in body.lower()
    assert not any("/merge" in p for p in gh.paths())  # autosp never merges


def test_only_verified_patches_become_prs(gh: FakeGitHub) -> None:
    client = GitHubClient(gh.base_url, "t")
    with pytest.raises(ValueError):
        open_fix_pr(
            client,
            "o/r",
            "main",
            sqli_finding(),
            patch_with({"app/db.py": PATCHED_DB}),
            VerificationOutcome.NEEDS_HUMAN_REVIEW,
            "{}",
            assessment_id="a1",
        )
    assert gh.requests == []


# ---------- webhook handling against Postgres ----------


@pytest.fixture
def merge_ctx(postgres_dsn: str, gh: FakeGitHub):  # type: ignore[no-untyped-def]
    tenant = uuid.uuid4()
    job = Job("j-gh", state=State.VERIFICATION, verification=VerificationOutcome.VERIFIED_FIXED)
    with tenant_session(postgres_dsn, tenant) as conn:
        create_tenant(conn, tenant, "gh")
        save_job(conn, tenant, job, finding_id="f1")
        transition_and_persist(conn, tenant, job, State.MERGE_REVIEW)
    return postgres_dsn, tenant, job, open_pr(gh)


def review(state: str, login: str, commit: str, user_type: str = "User") -> dict[str, object]:
    return {
        "action": "submitted",
        "pull_request": {"number": 7},
        "review": {
            "id": 555,
            "state": state,
            "commit_id": commit,
            "user": {"login": login, "type": user_type},
        },
    }


def closed(merged: bool, head: str = "commit111") -> dict[str, object]:
    return {
        "action": "closed",
        "pull_request": {"number": 7, "merged": merged, "head": {"sha": head}},
    }


def apply(ctx, event: str, payload: dict[str, object]) -> WebhookOutcome:  # type: ignore[no-untyped-def]
    dsn, tenant, job, pr = ctx
    with tenant_session(dsn, tenant) as conn:
        return handle_event(conn, tenant, job, "f1", pr, event, payload, bot_login=BOT)


def test_full_happy_path_signed_webhooks(merge_ctx) -> None:  # type: ignore[no-untyped-def]
    dsn, tenant, job, pr = merge_ctx
    guard = ReplayGuard()
    for i, (event, payload) in enumerate(
        [
            ("pull_request_review", review("approved", "alice", pr.head_sha)),
            ("pull_request", closed(merged=True)),
        ]
    ):
        body = json.dumps(payload).encode()
        headers = {
            "X-Hub-Signature-256": sign(body),
            "X-GitHub-Delivery": f"d{i}",
            "X-GitHub-Event": event,
        }
        ev, data = parse_verified(SECRET, body, headers, guard)
        outcome = apply(merge_ctx, ev, data)
    assert outcome is WebhookOutcome.COMPLETED
    assert job.state is State.COMPLETED
    with tenant_session(dsn, tenant) as conn:
        row = conn.execute("SELECT approver, source, patch_sha256 FROM merge_approvals").fetchone()
        assert row == ("alice", "github:pull_request_review:555", pr.patch_sha256)
        assert verify_chain(conn, tenant).ok


@pytest.mark.parametrize(
    ("payload", "why"),
    [
        (review("approved", BOT, "commit111"), "bot login"),
        (review("approved", "dependabot", "commit111", user_type="Bot"), "bot type"),
        (review("approved", "alice", "someothercommit"), "stale commit"),
    ],
)
def test_invalid_approvals_are_ignored(merge_ctx, payload, why) -> None:  # type: ignore[no-untyped-def]
    assert apply(merge_ctx, "pull_request_review", payload) is WebhookOutcome.APPROVAL_IGNORED, why
    assert apply(merge_ctx, "pull_request", closed(True)) is (
        WebhookOutcome.MERGED_WITHOUT_VALID_APPROVAL
    )
    assert merge_ctx[2].state is State.MERGE_REVIEW


def test_non_approving_review_ignored(merge_ctx) -> None:  # type: ignore[no-untyped-def]
    assert apply(merge_ctx, "pull_request_review", review("commented", "alice", "commit111")) is (
        WebhookOutcome.IGNORED
    )


def test_merge_with_extra_commits_does_not_complete(merge_ctx) -> None:  # type: ignore[no-untyped-def]
    apply(merge_ctx, "pull_request_review", review("approved", "alice", "commit111"))
    outcome = apply(merge_ctx, "pull_request", closed(True, head="commit222"))
    assert outcome is WebhookOutcome.MERGED_WITHOUT_VALID_APPROVAL
    assert merge_ctx[2].state is State.MERGE_REVIEW


def test_closed_without_merge_rejects(merge_ctx) -> None:  # type: ignore[no-untyped-def]
    assert apply(merge_ctx, "pull_request", closed(False)) is WebhookOutcome.REJECTED
    assert merge_ctx[2].state is State.REJECTED


def test_other_pull_requests_ignored(merge_ctx) -> None:  # type: ignore[no-untyped-def]
    payload = review("approved", "alice", "commit111")
    payload["pull_request"] = {"number": 8}
    assert apply(merge_ctx, "pull_request_review", payload) is WebhookOutcome.IGNORED
