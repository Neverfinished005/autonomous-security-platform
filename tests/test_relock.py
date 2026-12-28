"""Task 061 (D-052): lock upgrades with the project's own tool; the new lock is checked in code."""

import json
import shutil
from pathlib import Path

import pytest

from autosp import testplan
from autosp.agents.blue import BluePatch
from autosp.deps import WheelCache, prepared
from autosp.relock import (
    POETRY_UPDATE,
    UV_LOCK,
    Packages,
    Relock,
    Runner,
    compare,
    locked_version,
    relock_poetry,
    relock_uv,
    require_tool_image,
)
from autosp.remediate_deps import NeedsHumanChoice, UpgradeRefused
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.sandbox import run as sandbox_run
from autosp.testing import build_patched_tree
from autosp.testplan import TestPlan, TestSetupError, build_tool_image
from autosp.testplan import uv_image as tool_image

TESTAPPS = Path(__file__).resolve().parents[1] / "testapps"
UV_APP = TESTAPPS / "uv_upgrade_app"
OLD = (UV_APP / "uv.lock").read_text("utf-8")
NEW = OLD.replace('version = "65.5.0"', 'version = "83.0.0"')  # structure is all compare reads
POETRY_APP = TESTAPPS / "poetry_upgrade_app"
P_OLD = (POETRY_APP / "poetry.lock").read_text("utf-8")
P_NEW = P_OLD.replace('version = "65.5.0"', 'version = "70.0.0"')


def ok(stdout: str = "") -> SandboxResult:
    return SandboxResult(0, stdout, "", False, 0.1, "fake")


def in_range(spec: SandboxSpec) -> SandboxResult:
    """The range check run (no network): every range allows the target."""
    assert spec.network == "none"
    return ok(json.dumps([True] * (len(spec.command) - 4)))  # python -c SCRIPT target *ranges


def resolver(new_lock: str, seen: list[SandboxSpec], lock: str = "uv.lock") -> Runner:
    def run(spec: SandboxSpec) -> SandboxResult:
        seen.append(spec)
        # D-052: the resolver run gets the lock inputs and nothing else from the repo.
        assert sorted(p.name for p in spec.workspace.iterdir()) == sorted(["pyproject.toml", lock])
        (spec.workspace / lock).write_text(new_lock, "utf-8")
        return ok()

    return run


def upgrade(new_lock: str, seen: list[SandboxSpec] | None = None) -> Relock:
    return relock_uv(
        UV_APP, "uv.lock", "setuptools", "65.5.0", "83.0.0",
        runner=in_range, relocker=resolver(new_lock, [] if seen is None else seen),
    )  # fmt: skip


# ---------- checks on the new lock (no network) ----------


def pkgs(**versions: tuple[str, list[str]]) -> Packages:
    return {
        n: [{"name": n, "version": v, "dependencies": [{"name": d} for d in deps]}]
        for n, (v, deps) in versions.items()
    }


def test_the_package_and_what_its_new_version_needs_may_change() -> None:
    old = pkgs(a=("1.0", ["b"]), b=("1.0", []), c=("1.0", []))
    new = pkgs(a=("2.0", ["b", "d"]), b=("1.1", []), c=("1.0", []), d=("0.1", []))
    changes = compare(old, new, "a", "2.0", {"a", "b", "d"}, lambda e: True)
    assert changes == [
        {"package": "a", "from": "1.0", "to": "2.0"},
        {"package": "b", "from": "1.0", "to": "1.1"},
        {"package": "d", "from": None, "to": "0.1"},
    ]


@pytest.mark.parametrize(
    ("new", "refused"),
    [
        (pkgs(a=("2.0", ["b"]), b=("1.0", []), c=("1.1", [])), "c 1.0 -> 1.1"),  # not needed
        (pkgs(a=("2.0", ["b"]), b=("1.0", [])), "c 1.0 -> removed"),  # removed
    ],
)
def test_any_other_change_refuses_the_upgrade(new: Packages, refused: str) -> None:
    old = pkgs(a=("1.0", ["b"]), b=("1.0", []), c=("1.0", []))
    with pytest.raises(UpgradeRefused, match=refused):
        compare(old, new, "a", "2.0", {"a", "b"}, lambda e: True)


def test_the_package_must_land_on_the_target() -> None:
    old = pkgs(a=("1.0", []))
    with pytest.raises(UpgradeRefused, match="a at 1.5, not 2.0"):
        compare(old, pkgs(a=("1.5", [])), "a", "2.0", {"a"}, lambda e: True)


@pytest.mark.parametrize("python", ["3.11", "3.13"])
def test_the_lock_tool_runs_on_the_tests_python(python: str) -> None:
    """uv lock needs an interpreter inside requires-python and never downloads one: the re-lock
    and its range check run in the uv image for the Python the repo's tests use."""
    seen: list[SandboxSpec] = []
    images: list[str] = []

    def range_check(spec: SandboxSpec) -> SandboxResult:
        images.append(spec.image)
        return in_range(spec)

    result = relock_uv(
        UV_APP, "uv.lock", "setuptools", "65.5.0", "83.0.0", python=python,
        runner=range_check, relocker=resolver(NEW, seen),
    )  # fmt: skip
    assert [s.image for s in seen] == images == [tool_image(python)]
    assert result.record["image"] == tool_image(python)


def test_a_missing_tool_image_is_refused_in_words(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("autosp.relock.image_present", lambda tag: False)
    with pytest.raises(UpgradeRefused, match=r"setup-test-images.sh 3.13"):
        require_tool_image("3.13")
    with pytest.raises(TestSetupError, match="no uv image for Python 2.7"):
        tool_image("2.7")


def test_poetry_also_runs_on_the_tests_python(monkeypatch: pytest.MonkeyPatch) -> None:
    """poetry resolves with its image's own interpreter (no virtualenv): same rule as uv."""
    monkeypatch.setattr("autosp.relock.image_present", lambda tag: False)
    with pytest.raises(UpgradeRefused, match=r"the poetry image for Python 3.13 .*3\.13"):
        require_tool_image("3.13", "sub/poetry.lock")
    seen: list[SandboxSpec] = []
    relock_poetry(
        POETRY_APP, "poetry.lock", "setuptools", "65.5.0", "70.0.0", python="3.13",
        runner=in_range, relocker=resolver(P_NEW, seen, "poetry.lock"),
    )  # fmt: skip
    assert [s.image for s in seen] == [testplan.tool_image("poetry", "3.13")]


def test_resolver_gets_only_the_lock_inputs_and_a_fixed_command() -> None:
    seen: list[SandboxSpec] = []
    result = upgrade(NEW, seen)
    (spec,) = seen
    assert spec.command == (*UV_LOCK, "--upgrade-package", "setuptools==83.0.0")
    assert "--no-build" in spec.command and "--no-config" in spec.command
    assert spec.network == "none"  # run_relock alone switches it, after this check
    assert locked_version(result.text, "setuptools") == "83.0.0"
    record = result.record
    assert record["changes"] == [{"package": "setuptools", "from": "65.5.0", "to": "83.0.0"}]
    assert record["tool"] == "uv 0.13.17" and record["lock"] == "uv.lock"
    assert record["old_sha256"] != record["new_sha256"]


EXTRA = (
    '\n[[package]]\nname = "extra"\nversion = "1"\nsource = { registry = "https://pypi.org/simple" '
    '}\nwheels = [{ url = "https://files.pythonhosted.org/x.whl", hash = "sha256:'
    + "a" * 64
    + '" }]'
)
EVIL = "https://evil.example/"


@pytest.mark.parametrize(
    ("old", "new", "match"),
    [
        ("https://pypi.org/simple", f"{EVIL}simple", "not from PyPI"),  # another index
        ('hash = "sha256:', 'hash = "md5:', "without a sha256"),
        ("https://files.pythonhosted.org/", EVIL, "not on PyPI"),  # a file from elsewhere
        ('requires-python = ">=3.10"', 'requires-python = ">=3.9"', "lock settings"),
        ("\n[[package]]", f"{EXTRA}\n\n[[package]]", "extra - -> 1"),  # a package nothing needs
    ],
)
def test_untrusted_new_lock_is_refused(old: str, new: str, match: str) -> None:
    with pytest.raises(UpgradeRefused, match=match):
        upgrade(NEW.replace(old, new, 1))


def test_the_tools_own_failure_is_an_error_never_a_pass() -> None:
    def fails(spec: SandboxSpec) -> SandboxResult:
        return SandboxResult(1, "", "No solution found", False, 0.1, "fake")

    with pytest.raises(UpgradeRefused, match="`uv lock` failed: No solution found"):
        relock_uv(
            UV_APP, "uv.lock", "setuptools", "65.5.0", "83.0.0", runner=in_range, relocker=fails
        )


def test_finding_must_match_the_lock() -> None:
    with pytest.raises(UpgradeRefused, match="locks setuptools at 65.5.0"):
        relock_uv(UV_APP, "uv.lock", "setuptools", "64.0.0", "83.0.0", runner=in_range)


# ---------- poetry (no network) ----------


def poetry_upgrade(new_lock: str, seen: list[SandboxSpec] | None = None) -> Relock:
    return relock_poetry(
        POETRY_APP, "poetry.lock", "setuptools", "65.5.0", "70.0.0", runner=in_range,
        relocker=resolver(new_lock, [] if seen is None else seen, "poetry.lock"),
    )  # fmt: skip


def test_poetry_gets_only_the_lock_inputs_and_a_fixed_command() -> None:
    seen: list[SandboxSpec] = []
    result = poetry_upgrade(P_NEW, seen)
    (spec,) = seen
    assert spec.command == (*POETRY_UPDATE, "setuptools")
    assert spec.command[:2] == ("python", "/opt/autosp/autosp_poetry.py")  # builds switched off
    assert result.version == "70.0.0" and result.record["tool"] == "poetry 2.5.3"
    assert result.record["changes"] == [{"package": "setuptools", "from": "65.5.0", "to": "70.0.0"}]


WHEEL_LINE = next(line for line in P_NEW.splitlines(keepends=True) if ".whl" in line)


@pytest.mark.parametrize(
    ("old", "new", "match"),
    [
        ("\n[package.extras]", '\n[package.source]\ntype = "legacy"\nurl = "https://evil.example"'
         '\nreference = "x"\n\n[package.extras]', "not from PyPI"),
        ('hash = "sha256:', 'hash = "md5:', "without a sha256"),
        (WHEEL_LINE, "", "no wheel"),
        ('content-hash = "', 'content-hash = "0', "lock settings"),
    ],
)  # fmt: skip
def test_untrusted_new_poetry_lock_is_refused(old: str, new: str, match: str) -> None:
    with pytest.raises(UpgradeRefused, match=match):
        poetry_upgrade(P_NEW.replace(old, new, 1))


def test_poetry_landing_below_the_target_needs_a_human() -> None:
    with pytest.raises(NeedsHumanChoice, match="poetry locked setuptools at 69.0.0"):
        poetry_upgrade(P_OLD.replace('version = "65.5.0"', 'version = "69.0.0"'))


@pytest.mark.parametrize(
    "extra",
    [
        '\n[[tool.poetry.source]]\nname = "x"\nurl = "https://evil.example/simple"\n',
        '\n[tool.poetry.requires-plugins]\nevil = ">=1"\n',
        'evil = { git = "https://evil.example/evil.git" }\n',
    ],
)
def test_other_sources_and_plugins_are_refused_before_any_network(
    extra: str, tmp_path: Path
) -> None:
    shutil.copytree(POETRY_APP, tmp_path, dirs_exist_ok=True)
    with (tmp_path / "pyproject.toml").open("a", encoding="utf-8") as f:
        f.write(extra)
    with pytest.raises(UpgradeRefused, match="refused"):
        relock_poetry(
            tmp_path, "poetry.lock", "setuptools", "65.5.0", "70.0.0", runner=in_range,
            relocker=never,
        )  # fmt: skip


# ---------- Docker (the range check) and the real resolver (network) ----------


@pytest.fixture(scope="module")
def uv_image(docker: None) -> None:
    build_tool_image("uv")


def never(spec: SandboxSpec) -> SandboxResult:
    raise AssertionError("the resolver must not run")


@pytest.mark.usefixtures("uv_image")
def test_target_outside_the_pyproject_range_needs_a_human(tmp_path: Path) -> None:
    shutil.copytree(UV_APP, tmp_path, dirs_exist_ok=True)
    for name in ("pyproject.toml", "uv.lock"):
        path = tmp_path / name
        path.write_text(path.read_text("utf-8").replace(">=65", ">=65,<70"), "utf-8")
    with pytest.raises(NeedsHumanChoice, match=r"83.0.0 is outside the range >=65,<70"):
        relock_uv(tmp_path, "uv.lock", "setuptools", "65.5.0", "83.0.0", relocker=never)


@pytest.mark.usefixtures("uv_image")
def test_uv_never_builds_a_source_distribution(tmp_path: Path) -> None:
    shutil.copytree(UV_APP, tmp_path, dirs_exist_ok=True)
    pyproject = tmp_path / "pyproject.toml"
    text = pyproject.read_text("utf-8").replace('>=65"]', '>=65", "docopt"]')
    pyproject.write_text(text, "utf-8")  # docopt publishes only an sdist
    with pytest.raises(UpgradeRefused, match="(?s)uv lock.*docopt"):
        relock_uv(tmp_path, "uv.lock", "setuptools", "65.5.0", "83.0.0")


def installed_version(app: Path, lock: str, new: Relock, tmp_path: Path) -> str:
    """Install the new lock's wheels as the pipeline does (prepared on the patched tree) and
    import the package: the version the regression run would see."""
    tree = tmp_path / "tree"
    patch = BluePatch(
        diff="",
        root_cause_analysis="",
        affected_files=[lock],
        test_additions=[],
        patched_files={lock: new.text},
        test_commands=[],
        test_results="",
        residual_concerns="",
        rollback_instructions="",
    )
    build_patched_tree(app, patch, tree)
    plan = TestPlan(dependencies=("auto",))
    with prepared(tree, plan, cache=WheelCache(tmp_path / "cache")) as (ready, record):
        assert record is not None
        assert [w["file"] for w in record["wheels"]] == [
            f"setuptools-{new.version}-py3-none-any.whl"
        ]
        result = sandbox_run(
            SandboxSpec(
                image=ready.image,
                command=("python", "-c", "import setuptools; print(setuptools.__version__)"),
                workspace=tmp_path,
                env=ready.env,
                extra_mounts=ready.mounts,
            )
        )
    assert result.exit_code == 0, result.stderr
    return result.stdout.strip()


@pytest.mark.usefixtures("uv_image")
def test_real_uv_upgrade_installs_and_imports_the_new_version(tmp_path: Path) -> None:
    new = relock_uv(UV_APP, "uv.lock", "setuptools", "65.5.0", "83.0.0")
    assert new.record["changes"] == [{"package": "setuptools", "from": "65.5.0", "to": "83.0.0"}]
    assert locked_version(new.text, "setuptools") == "83.0.0"
    assert installed_version(UV_APP, "uv.lock", new, tmp_path) == "83.0.0"


# ---------- real poetry (network for the resolver only) ----------


@pytest.fixture(scope="module")
def poetry_image(docker: None) -> None:
    build_tool_image("poetry")


@pytest.mark.usefixtures("poetry_image")
def test_real_poetry_upgrade_installs_and_imports_the_new_version(tmp_path: Path) -> None:
    new = relock_poetry(POETRY_APP, "poetry.lock", "setuptools", "65.5.0", "70.0.0")
    assert new.record["changes"] == [{"package": "setuptools", "from": "65.5.0", "to": "70.0.0"}]
    assert new.version == "70.0.0"  # the newest version >=65,<70.1 allows
    assert installed_version(POETRY_APP, "poetry.lock", new, tmp_path) == "70.0.0"


@pytest.mark.usefixtures("poetry_image")
def test_poetry_target_outside_the_range_needs_a_human(tmp_path: Path) -> None:
    shutil.copytree(POETRY_APP, tmp_path, dirs_exist_ok=True)
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(pyproject.read_text("utf-8").replace("<70.1", "<66"), "utf-8")
    with pytest.raises(NeedsHumanChoice, match=r"70.0.0 is outside the range >=65,<66"):
        relock_poetry(tmp_path, "poetry.lock", "setuptools", "65.5.0", "70.0.0", relocker=never)


@pytest.mark.usefixtures("poetry_image")
def test_poetry_never_builds_a_source_distribution(tmp_path: Path) -> None:
    """poetry has no no-build option; autosp's entry point stops the build (D-052)."""
    shutil.copytree(POETRY_APP, tmp_path, dirs_exist_ok=True)
    with (tmp_path / "pyproject.toml").open("a", encoding="utf-8") as f:
        f.write('docopt = "0.6.2"\n')  # sdist only, and PyPI has no dependency metadata for it
    with pytest.raises(UpgradeRefused, match="docopt-0.6.2 from source; source builds are dis"):
        relock_poetry(tmp_path, "poetry.lock", "setuptools", "65.5.0", "70.0.0")
