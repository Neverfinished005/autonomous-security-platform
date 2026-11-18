import io

import pytest

from autosp import banner


class _Tty(io.StringIO):
    def isatty(self) -> bool:
        return True


def test_hidden_when_not_a_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AUTOSP_NO_BANNER", raising=False)
    out = io.StringIO()
    banner.show("run", "testapps/sqli_app", "a1", stream=out)
    assert out.getvalue() == ""


def test_shown_on_a_terminal_and_can_be_turned_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AUTOSP_NO_BANNER", raising=False)
    monkeypatch.setenv("NO_COLOR", "1")
    out = _Tty()
    banner.show("run", "testapps/sqli_app", "a1", stream=out)
    text = out.getvalue()
    assert "N E X A R I S E" in text
    assert "testapps/sqli_app" in text and "a1" in text
    assert "a human approves, never autosp" in text
    assert "\033[" not in text  # NO_COLOR respected

    monkeypatch.setenv("AUTOSP_NO_BANNER", "1")
    off = _Tty()
    banner.show("run", stream=off)
    assert off.getvalue() == ""


def test_free_tier_is_labelled_dev_model(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MODEL_PROVIDER", "gemini")
    text = banner.render("scan", colour=False)
    assert "dev model" in text
    assert "Target" not in text  # no target row without a repo


def test_ascii_fallback_when_the_terminal_cannot_print_blocks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("AUTOSP_NO_BANNER", raising=False)
    monkeypatch.setenv("NO_COLOR", "1")
    raw = io.BytesIO()
    out = io.TextIOWrapper(raw, encoding="ascii")
    out.isatty = lambda: True  # type: ignore[method-assign]
    banner.show("scan", stream=out)
    assert "N E X A R I S E" in raw.getvalue().decode("ascii")
