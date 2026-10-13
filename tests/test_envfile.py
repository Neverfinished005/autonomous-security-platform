import logging
from pathlib import Path

import pytest

from autosp import envfile
from autosp.cli import main

SECRET = "sk-test-SUPERSECRET-0123456789"
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def isolated_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("AUTOSP_T_A", "AUTOSP_T_B", "AUTOSP_T_C", "AUTOSP_T_D", "AUTOSP_ENV_FILE"):
        monkeypatch.delenv(key, raising=False)


def write(tmp_path: Path, text: str) -> Path:
    p = tmp_path / ".env"
    p.write_text(text, "utf-8")
    return p


def test_parses_comments_quotes_export_and_inline_comments(tmp_path: Path) -> None:
    p = write(
        tmp_path,
        "# comment\n\nAUTOSP_T_A=plain\nexport AUTOSP_T_B='single # not a comment'\n"
        'AUTOSP_T_C="double"\nAUTOSP_T_D=value  # trailing comment\n',
    )
    assert envfile.parse(p.read_text()) == {
        "AUTOSP_T_A": "plain",
        "AUTOSP_T_B": "single # not a comment",
        "AUTOSP_T_C": "double",
        "AUTOSP_T_D": "value",
    }


def test_real_environment_wins(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AUTOSP_T_A", "from-real-env")
    applied = envfile.load(write(tmp_path, "AUTOSP_T_A=from-file\nAUTOSP_T_B=from-file\n"))
    import os

    assert os.environ["AUTOSP_T_A"] == "from-real-env"
    assert os.environ["AUTOSP_T_B"] == "from-file"
    assert applied == ["AUTOSP_T_B"]


def test_missing_file_is_silent(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    assert envfile.load(tmp_path / "nope.env") == []
    assert caplog.text == ""


@pytest.mark.parametrize(
    ("text", "match"),
    [
        ("AUTOSP_T_A=ok\nthis is not valid\n", "line 2: malformed"),
        ("1BAD=x\n", "line 1: malformed"),
        (f'AUTOSP_T_A="{SECRET}\n', "line 1: unterminated"),
        (f"AUTOSP_T_A='{SECRET}' trailing\n", "line 1: unexpected text"),
    ],
)
def test_malformed_lines_give_clear_errors_without_values(
    tmp_path: Path, text: str, match: str
) -> None:
    with pytest.raises(envfile.EnvFileError, match=match) as info:
        envfile.load(write(tmp_path, text))
    assert SECRET not in str(info.value)


def test_keys_are_never_logged_or_printed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    caplog.set_level(logging.DEBUG)
    env = write(tmp_path, f"AUTOSP_T_A={SECRET}\nAUTOSP_T_B=also-{SECRET}\n")
    monkeypatch.setenv("AUTOSP_ENV_FILE", str(env))
    monkeypatch.delenv("AUTOSP_DATABASE_URL", raising=False)
    # Full CLI startup path: loads .env, then stops at missing DSN.
    assert (
        main(
            [
                "export",
                "--tenant",
                "00000000-0000-0000-0000-000000000000",
                "--assessment",
                "a",
                "--out",
                str(tmp_path / "o"),
            ]
        )
        == 2
    )
    out = capsys.readouterr()
    assert SECRET not in caplog.text and SECRET not in out.out and SECRET not in out.err
    assert "AUTOSP_T_A" in caplog.text  # key names may be logged, values never


def test_malformed_env_stops_cli_with_config_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("AUTOSP_ENV_FILE", str(write(tmp_path, f"broken {SECRET}\n")))
    assert (
        main(
            [
                "export",
                "--tenant",
                "00000000-0000-0000-0000-000000000000",
                "--assessment",
                "a",
                "--out",
                str(tmp_path),
            ]
        )
        == 2
    )
    err = capsys.readouterr().err
    assert "config error: .env line 1: malformed" in err and SECRET not in err


def test_example_file_is_committed_with_placeholders_only() -> None:
    example = (ROOT / ".env.example").read_text("utf-8")
    values = envfile.parse(example)
    expected = {
        "MODEL_PROVIDER",
        "GEMINI_MODEL",
        "ANTHROPIC_MODEL",
        "GEMINI_API_KEY",
        "ANTHROPIC_API_KEY",
    }
    assert expected <= set(values)
    for key in ("GEMINI_API_KEY", "ANTHROPIC_API_KEY", "AUTOSP_GITHUB_WEBHOOK_SECRET"):
        assert values[key] == "replace-me"
