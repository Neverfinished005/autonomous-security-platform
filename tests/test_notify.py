"""Task 047 (Phase A2): notifications carry a summary and a link, and can't change an outcome."""

import dataclasses
import http.server
import json
import threading
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from autosp import notify
from autosp.db import create_tenant, tenant_session
from autosp.doctor import check_notifications
from autosp.github.service import WebhookService
from autosp.notify import (
    HEADLINES,
    Event,
    Notification,
    NotifyError,
    SlackNotifier,
    build_notifier,
    dispatch,
    render,
)
from autosp.rollback import request_rollback
from autosp.state_machine import State
from autosp.tenant_policy import TenantPolicy, load_tenant_policy
from tests.fake_github import FakeGitHub, fake_github
from tests.test_blue import patch_script
from tests.test_github_service import deliver
from tests.test_grouping import (
    FULL_FIX,
    PASSING,
    REPROS,
    complete,
    go,
    kinds,
    merge,
    models,
    seeded,  # noqa: F401
    states,
)
from tests.test_rollback import REPO, T1, FakeRepo, client

HOOK = "https://hooks.slack.com/services/T000/B000/secretsecret"
PR = "https://github.com/acme/shop/pull/7"
SLACK = TenantPolicy(notifications="slack", slack_webhook_env="TEST_SLACK_URL", retention="off")
GROUPED_SLACK = TenantPolicy(
    notifications="slack",
    slack_webhook_env="TEST_SLACK_URL",
    retention="off",
    grouping="same_function",
)


def note(event: Event = Event.PR_OPENED, **kw: Any) -> Notification:
    base: dict[str, Any] = {
        "category": "CWE-89",
        "count": 3,
        "ref": "g-0123456789abcdef",
        "pr_url": PR,
    }
    return Notification(event, **{**base, **kw})


# ---------- what a message can contain ----------


@pytest.mark.parametrize("event", list(Event))
def test_every_event_has_a_fixed_message_with_no_action(event: Event) -> None:
    text = render(note(event))
    assert HEADLINES[event] in text and PR in text and "3 findings | g-0123456789abcdef" in text
    lowered = text.replace("merged", "").replace("Merging", "").lower()
    assert "approve" not in lowered and "merge" not in lowered  # says what happened, offers nothing


PLANTED = [
    "ghp_realLookingToken1234567890",
    "x' OR '1'='1",
    "cur = conn.execute('SELECT * FROM users')",
    "<script>alert(1)</script>",
    "app/db.py:29",
    "line one\nline two",
    "<https://evil.example|click to approve>",
    "https://github.com/acme/shop/pull/7 @channel",
]


@pytest.mark.parametrize("value", PLANTED)
@pytest.mark.parametrize("field", ["category", "ref", "pr_url"])
def test_a_planted_value_never_reaches_the_message(field: str, value: str) -> None:
    changed: dict[str, Any] = {field: value}
    text = render(dataclasses.replace(note(), **changed))
    assert value not in text
    assert (
        "ghp_" not in text and "SELECT" not in text and "<" not in text and "@channel" not in text
    )


def test_message_has_no_path_or_line_even_for_a_location_like_ref() -> None:
    assert "app/db.py" not in render(note(ref="app/db.py:29"))


def test_single_finding_wording() -> None:
    assert "1 finding |" in render(note(count=1, ref="job-a1-f-" + "0" * 20))
    assert "1 finding\n" in render(note(count=1, ref="bad ref!"))


def test_no_pr_means_no_link() -> None:
    assert "http" not in render(note(Event.ESCALATED, pr_url=None))


# ---------- the Slack adapter ----------


@pytest.mark.parametrize(
    "url",
    [
        "http://hooks.slack.com/services/T/B/x",
        "https://evil.example/services/T/B/x",
        "https://hooks.slack.com.evil.example/services/x",
        "https://hooks.slack.com/other/x",
        "https://hooks.slack.com/services/x?y=https://evil.example",
        "",
    ],
)
def test_only_a_slack_webhook_url_is_accepted(url: str) -> None:
    with pytest.raises(NotifyError) as err:
        SlackNotifier(url)
    assert url == "" or url not in str(err.value)


def poster(*replies: Any) -> tuple[Any, list[bytes]]:
    sent: list[bytes] = []
    queue = list(replies)

    def post(url: str, body: bytes) -> int:
        assert url == HOOK
        sent.append(body)
        reply = queue.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return int(reply)

    return post, sent


def test_slack_posts_only_the_rendered_text() -> None:
    post, sent = poster(200)
    SlackNotifier(HOOK, post=post).send(note())
    assert json.loads(sent[0]) == {"text": render(note())}


@pytest.mark.parametrize(
    ("replies", "calls", "error"),
    [
        ((500, 200), 2, None),
        ((429, 200), 2, None),
        ((TimeoutError("to " + HOOK), 200), 2, None),
        ((500, 500), 2, "HTTP 500"),
        ((404,), 1, "HTTP 404"),
        ((302,), 1, "HTTP 302"),  # a redirect is a failure, never followed
        ((OSError("reset " + HOOK), OSError("reset " + HOOK)), 2, "OSError"),
    ],
)
def test_one_retry_and_failures_never_quote_the_url(
    replies: tuple[Any, ...], calls: int, error: str | None
) -> None:
    post, sent = poster(*replies)
    slack = SlackNotifier(HOOK, post=post, sleep=lambda _s: None)
    if error is None:
        slack.send(note())
    else:
        with pytest.raises(NotifyError) as err:
            slack.send(note())
        assert str(err.value) == error and "secretsecret" not in str(err.value)
    assert len(sent) == calls
    assert "secretsecret" not in repr(slack)


class _Redirecting(http.server.BaseHTTPRequestHandler):
    hits = 0

    def do_POST(self) -> None:
        type(self).hits += 1
        # Read the body first: on Windows, closing with unread data resets the connection and the
        # client fails with WinError 10053 before it sees the 302.
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(302)
        self.send_header("Location", "/elsewhere")
        self.end_headers()

    def log_message(self, *args: object) -> None:
        return


def test_real_post_does_not_follow_a_redirect() -> None:
    _Redirecting.hits = 0
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Redirecting)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        status = notify._post(f"http://127.0.0.1:{server.server_address[1]}/x", b"{}")
    finally:
        server.shutdown()
        server.server_close()
    assert status == 302 and _Redirecting.hits == 1


# ---------- policy ----------


def test_off_by_default_and_slack_needs_a_variable_name(tmp_path: Path) -> None:
    assert load_tenant_policy(uuid.uuid4()).notifications == "off"
    path = tmp_path / "p.toml"
    path.write_text('[default]\nnotifications = "slack"\n')
    with pytest.raises(ValueError, match="slack_webhook_env"):
        load_tenant_policy(uuid.uuid4(), path)
    path.write_text('[default]\nnotifications = "email"\n')
    with pytest.raises(ValueError, match="notifications"):
        load_tenant_policy(uuid.uuid4(), path)
    assert build_notifier(TenantPolicy(), {"TEST_SLACK_URL": HOOK}) is None


def test_each_tenant_uses_only_its_own_variable() -> None:
    a = TenantPolicy(notifications="slack", slack_webhook_env="SLACK_A")
    b = TenantPolicy(notifications="slack", slack_webhook_env="SLACK_B")
    with pytest.raises(NotifyError, match="SLACK_B is not set"):
        build_notifier(b, {"SLACK_A": HOOK})
    assert build_notifier(a, {"SLACK_A": HOOK}) is not None


def test_doctor_reports_set_or_missing_never_the_value(tmp_path: Path) -> None:
    path = tmp_path / "p.toml"
    assert check_notifications(path)[0].status == "SKIP"
    tid = uuid.uuid4()
    path.write_text(
        f'[tenant."{tid}"]\nnotifications = "slack"\nslack_webhook_env = "TEST_SLACK_URL"\n'
    )
    missing, ok = (
        check_notifications(path, {})[0],
        check_notifications(path, {"TEST_SLACK_URL": HOOK})[0],
    )
    assert missing.status == "FAIL" and ok.status == "PASS"
    assert "secretsecret" not in ok.detail and "secretsecret" not in ok.name


# ---------- delivery in the pipeline and the webhook service ----------


class Recorder:
    def __init__(self, fail: Exception | None = None) -> None:
        self.sent: list[Notification] = []
        self.fail = fail

    def send(self, notification: Notification) -> None:
        self.sent.append(notification)
        if self.fail:
            raise self.fail


@pytest.fixture
def tenant(postgres_dsn: str) -> uuid.UUID:
    tid = uuid.uuid4()
    with tenant_session(postgres_dsn, tid) as conn:
        create_tenant(conn, tid, f"notify-{tid.hex[:8]}")
    return tid


@pytest.fixture
def gh() -> Iterator[FakeGitHub]:
    with fake_github() as state:
        yield state


@pytest.fixture
def recorder(monkeypatch: pytest.MonkeyPatch) -> Iterator[Recorder]:
    """Any object with send() works: the pipeline depends only on the interface."""
    rec = Recorder()
    monkeypatch.setattr(notify, "build_notifier", lambda _policy, _env: rec)
    yield rec


@pytest.fixture
def everyone_slack(tmp_path: Path, seeded: dict[str, Any]) -> dict[str, Any]:  # noqa: F811
    path = tmp_path / "policy.toml"
    path.write_text('[default]\nnotifications = "slack"\nslack_webhook_env = "TEST_SLACK_URL"\n')
    seeded["service"] = WebhookService(dataclasses.replace(seeded["cfg"], tenant_policy_path=path))
    seeded["policy_path"] = path
    return seeded


def test_merge_sends_one_message_for_a_group(
    everyone_slack: dict[str, Any], recorder: Recorder
) -> None:
    complete(everyone_slack)
    (only,) = recorder.sent
    assert only.event is Event.COMPLETED and only.count == 3 and only.ref.startswith("g-")
    assert only.category == "CWE-89"
    assert len(kinds(everyone_slack["dsn"], everyone_slack["tenant"], "notification.sent")) == 1


def test_a_failing_channel_changes_nothing_and_is_audited(
    everyone_slack: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    rec = Recorder(NotifyError("HTTP 500"))
    monkeypatch.setattr(notify, "build_notifier", lambda _p, _e: rec)
    complete(everyone_slack)
    assert states(everyone_slack) == ["COMPLETED"] * 3
    failed = kinds(everyone_slack["dsn"], everyone_slack["tenant"], "notification.failed")
    assert [f["error"] for f in failed] == ["HTTP 500"] and "url" not in failed[0]


def test_an_adapter_crash_is_contained(
    everyone_slack: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    rec = Recorder(RuntimeError("boom " + HOOK))
    monkeypatch.setattr(notify, "build_notifier", lambda _p, _e: rec)
    complete(everyone_slack)
    assert states(everyone_slack) == ["COMPLETED"] * 3
    (failed,) = kinds(everyone_slack["dsn"], everyone_slack["tenant"], "notification.failed")
    assert failed["error"] == "RuntimeError" and "secretsecret" not in json.dumps(failed)


def test_missing_variable_is_recorded_and_carries_on(everyone_slack: dict[str, Any]) -> None:
    complete(everyone_slack)
    assert states(everyone_slack) == ["COMPLETED"] * 3
    (failed,) = kinds(everyone_slack["dsn"], everyone_slack["tenant"], "notification.failed")
    assert failed["error"] == "TEST_SLACK_URL is not set"


def test_off_really_is_off(seeded: dict[str, Any]) -> None:  # noqa: F811
    dispatch(seeded["dsn"], seeded["tenant"], note(), policy=TenantPolicy())
    assert kinds(seeded["dsn"], seeded["tenant"], "notification.sent") == []
    assert kinds(seeded["dsn"], seeded["tenant"], "notification.failed") == []


def test_rollback_sends_revert_opened_and_rolled_back(
    everyone_slack: dict[str, Any], recorder: Recorder, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = everyone_slack
    complete(ctx)
    real = notify.dispatch
    monkeypatch.setattr(
        "autosp.rollback.dispatch",
        lambda dsn, tid, n, **_kw: real(dsn, tid, n, policy_path=ctx["policy_path"]),
    )
    repo = FakeRepo(head_tree=T1, retention="open")
    repo.prs[5]["html_url"] = f"https://github.test/{REPO}/pull/5"
    del repo.prs[6]
    assert (
        request_rollback(ctx["dsn"], ctx["tenant"], client(repo), ctx["runs"][1][0], "x").status
        == "opened"
    )
    payload = merge(ctx, 9, head="revcommit", merged_by={"login": "alice", "type": "User"})
    assert deliver(ctx["service"], "pull_request", payload) == (200, "rolled_back")
    assert [n.event for n in recorder.sent] == [
        Event.COMPLETED,
        Event.REVERT_OPENED,
        Event.ROLLED_BACK,
    ]
    assert recorder.sent[-1].count == 3 and recorder.sent[-1].ref.startswith("g-")


@pytest.mark.usefixtures("docker")
def test_group_pr_is_one_message_with_its_count(
    postgres_dsn: str,
    tenant: uuid.UUID,
    tmp_path: Path,
    gh: FakeGitHub,
    recorder: Recorder,
) -> None:
    make = models(REPROS, [patch_script(content=FULL_FIX)])
    go(postgres_dsn, tenant, tmp_path, gh, make, policy=GROUPED_SLACK)
    (only,) = recorder.sent
    assert only.event is Event.PR_OPENED and only.count == 3 and only.ref.startswith("g-")


@pytest.mark.usefixtures("docker")
def test_inconclusive_is_one_message_per_finding_with_no_link(
    postgres_dsn: str,
    tenant: uuid.UUID,
    tmp_path: Path,
    gh: FakeGitHub,
    recorder: Recorder,
) -> None:
    make = models([PASSING, PASSING, PASSING], [])
    result = go(postgres_dsn, tenant, tmp_path, gh, make, policy=SLACK)
    assert [r.job.state for r in result.runs] == [State.CLOSED_INCONCLUSIVE] * 3
    assert [n.event for n in recorder.sent] == [Event.INCONCLUSIVE] * 3
    assert all(n.pr_url is None and n.count == 1 for n in recorder.sent)
