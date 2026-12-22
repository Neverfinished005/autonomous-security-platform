"""Task 061 pip-tools (D-052): requirements.in -> hashed requirements.txt, and hashed requirements
with no .in (hashes from PyPI's JSON API)."""

import json
import re
import shutil
from pathlib import Path
from typing import Any

import pytest

from autosp.relock import (
    PIP_COMPILE,
    Runner,
    _pip_needs,
    _rehash,
    pip_tools_input,
    rehash_from_pypi,
    relock_pip_tools,
)
from autosp.remediate_deps import NeedsHumanChoice, UpgradeRefused
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.testplan import build_tool_image

APP = Path(__file__).resolve().parents[1] / "testapps" / "pip_tools_upgrade_app"
OLD = (APP / "requirements.txt").read_text("utf-8")
HEADER_CMD = "pip-compile --allow-unsafe --generate-hashes requirements.in"
H = re.compile(r"--hash=sha256:([0-9a-f]{64})")
ST_OLD = H.findall(OLD.split("setuptools==65.5.0")[1])  # setuptools 65.5.0: wheel and sdist
SIX = H.findall(OLD.split("six==1.17.0")[1].split("# via")[0])
WHEEL, SDIST = "1" * 64, "2" * 64  # setuptools 70.0.0's two files on the fake PyPI


def ok(stdout: str = "") -> SandboxResult:
    return SandboxResult(0, stdout, "", False, 0.1, "fake")


def in_range(spec: SandboxSpec) -> SandboxResult:
    assert spec.network == "none"
    return ok(json.dumps([True] * (len(spec.command) - 4)))


def block(name: str, version: str, hashes: list[str], via: str = "-r requirements.in") -> str:
    lines = [f"{name}=={version}", *(f"    --hash=sha256:{h}" for h in hashes)]
    return " \\\n".join(lines) + f"\n    # via {via}\n"


def compiled(*blocks: str) -> str:
    """What pip-compile writes: the old header (CUSTOM_COMPILE_COMMAND), then the pins."""
    head = OLD.split("six==")[0]
    return head + "".join(blocks)


def tool_output(text: str, seen: list[SandboxSpec]) -> Runner:
    def run(spec: SandboxSpec) -> SandboxResult:
        seen.append(spec)
        # D-052: the resolver gets requirements.in and .txt, nothing else from the repo.
        assert sorted(p.name for p in spec.workspace.iterdir()) == [
            "requirements.in", "requirements.txt"
        ]  # fmt: skip
        (spec.workspace / "requirements.txt").write_text(text, "utf-8")
        return ok()

    return run


def pypi(files: dict[tuple[str, str], list[dict[str, Any]]], **info: Any) -> Any:
    def get(url: str) -> Any:
        m = re.fullmatch(r"https://pypi\.org/pypi/([^/]+)/([^/]+)/json", url)
        assert m, url
        return {"info": {"version": m[2], **info}, "urls": files[(m[1], m[2])]}

    return get


def file(digest: str, name: str = "x.whl") -> dict[str, Any]:
    return {
        "url": f"https://files.pythonhosted.org/packages/ab/{name}",
        "digests": {"sha256": digest},
    }


NEW_ST = {("setuptools", "70.0.0"): [file(WHEEL), file(SDIST, "x.tar.gz")]}
# pip-compile with --only-binary hashes the wheels only; unchanged six keeps one of its two.
UPGRADED = compiled(
    block("six", "1.17.0", SIX[:1]),
    "\n# The following packages are considered to be unsafe in a requirements file:\n",
    block("setuptools", "70.0.0", [WHEEL]),
)


@pytest.fixture(autouse=True)
def images_built(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("autosp.relock.image_present", lambda tag: True)


def run(text: str, get: Any = None, seen: list[SandboxSpec] | None = None, repo: Path = APP) -> Any:
    return relock_pip_tools(
        repo, "requirements.txt", "setuptools", "65.5.0", "70.0.0",
        runner=in_range, relocker=tool_output(text, [] if seen is None else seen),
        get_json=get or pypi(NEW_ST),
    )  # fmt: skip


def test_the_fixture_is_what_pip_compile_wrote() -> None:
    assert UPGRADED.count("# The following") == 1 and OLD.count("# The following") == 1
    assert pip_tools_input(APP, "requirements.txt") == "requirements.in"
    assert _rehash(OLD, {"six": tuple(SIX), "setuptools": tuple(ST_OLD)}) == OLD  # layout kept


def test_an_upgrade_that_changes_nothing_else_passes() -> None:
    """The founder's check: only setuptools changes; six keeps both its old hashes."""
    seen: list[SandboxSpec] = []
    result = run(UPGRADED, seen=seen)
    assert result.version == "70.0.0"
    assert result.record["changes"] == [{"package": "setuptools", "from": "65.5.0", "to": "70.0.0"}]
    assert result.record["tool"] == "pip-tools 7.7.0"
    assert result.text.split("six==")[0] == OLD.split("six==")[0]  # header unchanged
    six_old = OLD.split("six==")[1].split("\n\n")[0]
    assert result.text.split("six==")[1].split("\n\n")[0] == six_old  # both hashes back
    assert H.findall(result.text.split("setuptools==70.0.0")[1]) == [WHEEL, SDIST]  # all PyPI files
    assert result.record["hashes_from"]["packages"] == ["setuptools 70.0.0"]
    (spec,) = seen
    assert spec.command[: len(PIP_COMPILE)] == PIP_COMPILE
    assert "--no-emit-options" in spec.command and "--only-binary=:all:" in spec.command
    assert spec.command[len(PIP_COMPILE) :] == (
        "--allow-unsafe", "--generate-hashes", "--upgrade-package", "setuptools==70.0.0",
        "--output-file", "requirements.txt", "requirements.in",
    )  # fmt: skip
    assert ("CUSTOM_COMPILE_COMMAND", HEADER_CMD) in spec.env


def test_a_crlf_requirements_file_keeps_its_line_endings(tmp_path: Path) -> None:
    """A file saved on Windows: pip-compile writes LF, the PR keeps the repo's CRLF."""
    repo = tmp_path / "app"
    shutil.copytree(APP, repo)
    for name in ("requirements.in", "requirements.txt"):
        (repo / name).write_bytes((APP / name).read_bytes().replace(b"\n", b"\r\n"))
    lf = run(UPGRADED).text
    crlf = run(UPGRADED, repo=repo).text
    assert crlf == lf.replace("\n", "\r\n")
    assert "\n" not in crlf.replace("\r\n", "")


def test_a_new_dependency_of_the_package_may_be_added() -> None:
    text = UPGRADED + block("newdep", "1.0", [WHEEL], via="setuptools")
    files = {**NEW_ST, ("newdep", "1.0"): [file(WHEEL)]}
    changes = run(text, pypi(files)).record["changes"]
    assert {"package": "newdep", "from": None, "to": "1.0"} in changes


@pytest.mark.parametrize(
    ("text", "match"),
    [
        (UPGRADED.replace("six==1.17.0", "six==1.16.0"), "does not need: six"),
        (UPGRADED.replace(SIX[0], "3" * 64), "files the old requirements.txt doesn't list"),
        (UPGRADED.replace(f"sha256:{WHEEL}", "sha256:" + "4" * 64), "files PyPI doesn't list"),
        (UPGRADED.replace(block("six", "1.17.0", SIX[:1]), ""), "six 1.17.0 -> removed"),
        (UPGRADED + block("other", "1.0", [WHEEL], via="six"), "does not need: other"),
        (UPGRADED.replace("--allow-unsafe --generate", "--generate"), "changed the header"),
        (UPGRADED.replace("    --hash=sha256:" + WHEEL, "").replace("70.0.0 \\", "70.0.0"), "hash"),
        ("--index-url https://evil.example/simple\n" + UPGRADED, "options"),
    ],
)
def test_a_new_file_that_changes_more_is_refused(text: str, match: str) -> None:
    files = {**NEW_ST, ("other", "1.0"): [file(WHEEL)]}
    with pytest.raises(UpgradeRefused, match=match):
        run(text, pypi(files))


def test_pypi_files_must_be_on_pypi_and_not_yanked() -> None:
    off = {("setuptools", "70.0.0"): [{"url": "https://evil.example/x.whl",
                                        "digests": {"sha256": WHEEL}}]}  # fmt: skip
    with pytest.raises(UpgradeRefused, match="off https://files.pythonhosted.org/"):
        run(UPGRADED, pypi(off))
    with pytest.raises(UpgradeRefused, match="yanked"):
        run(UPGRADED, pypi(NEW_ST, yanked=True))


@pytest.mark.parametrize(
    ("old", "new", "match"),
    [
        (
            "--generate-hashes requirements.in",
            "--generate-hashes --index-url=x requirements.in",
            "option autosp doesn't pass on",
        ),
        (
            "pip-compile --allow-unsafe --generate-hashes",
            "pip-compile --allow-unsafe",
            "not `pip-compile --generate-hashes`",
        ),
        ("with Python 3.11", "with Python 2.7", "no image for"),
    ],
)
def test_the_old_header_is_checked_before_any_run(
    old: str, new: str, match: str, tmp_path: Path
) -> None:
    shutil.copytree(APP, tmp_path / "app")
    txt = tmp_path / "app" / "requirements.txt"
    txt.write_text(OLD.replace(old, new, 1), "utf-8")
    seen: list[SandboxSpec] = []
    with pytest.raises(UpgradeRefused, match=match):
        run(UPGRADED, seen=seen, repo=tmp_path / "app")
    assert not seen


@pytest.mark.parametrize("line", ["-r other.in", "-e .", "pkg @ https://x/y.whl", "--index-url x"])
def test_requirements_in_must_be_plain(line: str, tmp_path: Path) -> None:
    shutil.copytree(APP, tmp_path / "app")
    (tmp_path / "app" / "requirements.in").write_text(f"setuptools>=65\n{line}\n", "utf-8")
    with pytest.raises(UpgradeRefused, match="only plain requirements"):
        run(UPGRADED, repo=tmp_path / "app")


def test_a_target_outside_the_in_range_goes_to_a_human() -> None:
    seen: list[SandboxSpec] = []
    with pytest.raises(NeedsHumanChoice, match=r"outside the range >=65,<70.1 in requirements.in"):
        relock_pip_tools(
            APP, "requirements.txt", "setuptools", "65.5.0", "70.0.0",
            runner=lambda spec: ok("[false]"), relocker=tool_output(UPGRADED, seen),
        )  # fmt: skip
    assert not seen


def test_via_annotations_give_the_dependency_closure() -> None:
    text = (
        block("a", "1", [WHEEL], via="-r requirements.in") + block("b", "1", [WHEEL], via="a")
        + f"c==1 \\\n    --hash=sha256:{WHEEL}\n"
        + "    # via\n    #   b\n    #   -r requirements.in\n"
        + block("d", "1", [WHEEL])
    )  # fmt: skip
    assert _pip_needs(text, "a") == {"a", "b", "c"}


# ---------- hashed requirements with no .in: hashes from PyPI's JSON API ----------


def no_in(tmp_path: Path) -> Path:
    shutil.copytree(APP, tmp_path / "app")
    (tmp_path / "app" / "requirements.in").unlink()
    return tmp_path / "app"


def test_without_an_in_file_the_pin_and_all_pypi_hashes_are_replaced(tmp_path: Path) -> None:
    repo = no_in(tmp_path)
    assert pip_tools_input(repo, "requirements.txt") is None
    get = pypi(NEW_ST, requires_dist=["pytest; extra == 'testing'"])
    result = rehash_from_pypi(repo, "requirements.txt", "setuptools", "65.5.0", "70.0.0", get)
    expected = OLD.replace("setuptools==65.5.0", "setuptools==70.0.0").replace(
        f"--hash=sha256:{ST_OLD[0]} \\\n    --hash=sha256:{ST_OLD[1]}",
        f"--hash=sha256:{WHEEL} \\\n    --hash=sha256:{SDIST}",
    )
    assert result.text == expected  # nothing else in the file moved
    assert result.record["changes"] == [{"package": "setuptools", "from": "65.5.0", "to": "70.0.0"}]
    assert result.record["command"] == ["GET", "https://pypi.org/pypi/setuptools/70.0.0/json"]
    assert result.record["hashes_from"]["packages"] == ["setuptools 70.0.0"]


def test_without_an_in_file_a_new_requirement_goes_to_a_human(tmp_path: Path) -> None:
    with pytest.raises(NeedsHumanChoice, match="needs newdep, which requirements.txt doesn't pin"):
        rehash_from_pypi(no_in(tmp_path), "requirements.txt", "setuptools", "65.5.0", "70.0.0",
                         pypi(NEW_ST, requires_dist=["newdep>=1"]))  # fmt: skip


# ---------- real pip-compile (Docker and PyPI) ----------


@pytest.mark.usefixtures("docker")
def test_real_pip_compile_upgrade_keeps_the_rest(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.undo()
    build_tool_image("pip-tools")
    result = relock_pip_tools(APP, "requirements.txt", "setuptools", "65.5.0", "70.0.0")
    assert result.record["changes"] == [{"package": "setuptools", "from": "65.5.0", "to": "70.0.0"}]
    assert result.text.split("six==")[0] == OLD.split("six==")[0]
    assert "--only-binary" not in result.text
    assert len(H.findall(result.text.split("setuptools==70.0.0")[1])) == 2  # wheel and sdist
