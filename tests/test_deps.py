"""Task 054 (D-048): customer dependencies through a hash-checked wheel cache."""

import hashlib
import json
import shutil
import sys
import uuid
from dataclasses import replace
from pathlib import Path

import pytest

from autosp import deps
from autosp.deps import (
    CACHED_FLAGS,
    FETCH_FLAGS,
    FIX_HINT,
    PYPI,
    DepsError,
    Target,
    WheelCache,
    fetch_command,
    parse_requirements,
    prepared,
    read_requirements,
    target_from_probe,
)
from autosp.policy import is_dependency_file
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.sandbox import run as sandbox_run
from autosp.sandbox.docker_runner import run_fetch
from autosp.testplan import TestPlan, TestSetupError, build_tool_image, plan_for

TESTAPPS = Path(__file__).resolve().parents[1] / "testapps"
DEPS_APP = TESTAPPS / "deps_sqli_app"
UV_APP = TESTAPPS / "deps_uv_app"
POETRY_APP = TESTAPPS / "poetry_upgrade_app"
H1, H2 = "a" * 64, "b" * 64

# ---------- the parser ----------


def test_parses_hashed_pins_with_continuations_comments_and_markers() -> None:
    text = (
        "# compiled\n"
        f"six==1.17.0 \\\n    --hash=sha256:{H1} \\\n    --hash=sha256:{H2}\n"
        f"Foo_Bar[x, y]==2.0.post1 ; python_version >= '3.10' and sys_platform != 'win32' "
        f"--hash=sha256:{H1}  # trailing comment\n\n"
    )
    six, foo = parse_requirements(text, "r.txt")
    assert (six.name, six.version, six.hashes) == ("six", "1.17.0", (H1, H2))
    assert foo.extras == "[x, y]"
    assert foo.marker == "python_version >= '3.10' and sys_platform != 'win32'"
    assert six.render() == f"six==1.17.0 --hash=sha256:{H1} --hash=sha256:{H2}"
    assert parse_requirements(foo.render(), "again") == [foo]  # what pip reads parses the same


def test_the_test_app_lock_parses() -> None:
    reqs = parse_requirements((DEPS_APP / "requirements.txt").read_text("utf-8"), "r")
    assert [r.name for r in reqs] == ["markupsafe", "six"]


@pytest.mark.parametrize(
    ("line", "why"),
    [
        ("--index-url https://evil.example/simple", "pip options"),
        ("-e .", "pip options"),
        ("-r other.txt", "pip options"),
        (f"--extra-index-url https://evil.example --hash=sha256:{H1}", "pip options"),
        (f"git+https://evil.example/x.git --hash=sha256:{H1}", "URLs"),
        (f"six @ https://evil.example/six.whl --hash=sha256:{H1}", "URLs"),
        (f"./local_pkg --hash=sha256:{H1}", "URLs"),
        (f"six>=1.0 --hash=sha256:{H1}", "exact"),
        (f"six==1.17.0 --hash=md5:{'a' * 32}", "only sha256"),
        (f"six==1.17.0 --hash=sha256:{H1} --index-url https://evil.example", "only sha256"),
        (f"six==1.17.0 ; python_version == ' --index-url x' --hash=sha256:{H1}", "marker"),
        (f"six==1.17.0 ; __import__('os') --hash=sha256:{H1}", "marker"),
    ],
)
def test_refuses_anything_but_hashed_pypi_pins(line: str, why: str) -> None:
    with pytest.raises(DepsError, match=why):
        parse_requirements(line + "\n", "requirements.txt")


def test_unhashed_pins_are_refused_by_line_with_the_fix() -> None:
    text = f"six==1.17.0 --hash=sha256:{H1}\nflask==3.0.0\n# c\nclick==8.1.7\n"
    with pytest.raises(DepsError) as exc:
        parse_requirements(text, "requirements.txt")
    msg = str(exc.value)
    assert "line 2: flask==3.0.0" in msg and "line 4: click==8.1.7" in msg
    assert FIX_HINT in msg and "pip-compile --generate-hashes" in msg


# ---------- reading the repo's setting ----------


def test_auto_without_a_lock_is_refused(tmp_path: Path) -> None:
    with pytest.raises(DepsError, match="none of uv.lock, requirements.txt, poetry.lock"):
        read_requirements(tmp_path, TestPlan(dependencies=("auto",)), sandbox_run)


@pytest.mark.parametrize("rel", ["../outside.txt", "missing.txt"])
def test_files_outside_the_repo_or_missing_are_refused(tmp_path: Path, rel: str) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (tmp_path / "outside.txt").write_text(f"six==1.17.0 --hash=sha256:{H1}\n")
    with pytest.raises(DepsError, match="not a file inside"):
        read_requirements(repo, TestPlan(dependencies=(rel,)), sandbox_run)


@pytest.mark.parametrize(
    "source",
    ['{ git = "https://evil.example/x.git" }', '{ registry = "https://evil.example/simple" }'],
)
def test_uv_lock_from_anywhere_but_pypi_is_refused(tmp_path: Path, source: str) -> None:
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\nversion = "0"\n')
    (tmp_path / "uv.lock").write_text(
        f'version = 1\n[[package]]\nname = "evil"\nversion = "1"\nsource = {source}\n'
    )
    plan = TestPlan(dependencies=("uv.lock",))
    with pytest.raises(DepsError, match="not from PyPI"):
        read_requirements(tmp_path, plan, sandbox_run)  # refused before any container


def test_uv_export_takes_extras_and_groups_from_the_operator_only() -> None:
    cmd = deps.uv_export_command(TestPlan(extras=("test",), groups=("dev", "lint")))
    assert "--all-groups" not in cmd and "--no-default-groups" in cmd  # never the repo's choice
    assert cmd[-6:] == ("--extra", "test", "--group", "dev", "--group", "lint")


def test_extras_and_groups_need_a_uv_or_poetry_lock(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text(f"six==1.17.0 --hash=sha256:{H1}\n")
    plan = TestPlan(dependencies=("auto",), extras=("test",))
    with pytest.raises(DepsError, match="apply to uv.lock and poetry.lock"):
        read_requirements(tmp_path, plan, sandbox_run)


@pytest.mark.parametrize("name", ["", "-x", "a b", "--index-url=http://x", "a;b"])
def test_bad_extra_or_group_names_are_refused(name: str) -> None:
    with pytest.raises(TestSetupError, match="invalid names"):
        TestPlan(groups=(name,))


def test_plan_setting() -> None:
    assert plan_for(DEPS_APP, uuid.uuid4(), None, dependencies=("off",)).dependencies == ()
    assert plan_for(DEPS_APP, uuid.uuid4(), None, dependencies=("auto",)).dependencies == ("auto",)
    assert (
        plan_for(DEPS_APP, uuid.uuid4(), None).dependencies == ()
    )  # off unless the operator turns it on
    for bad in (("auto", "requirements.txt"), ("off", "x.txt"), ("",)):
        with pytest.raises(TestSetupError, match="dependencies"):
            TestPlan(dependencies=bad)


def test_the_plan_mounts_the_deps_dir_read_only() -> None:
    assert TestPlan().mounts == () and dict(TestPlan().env) == {"PYTHONDONTWRITEBYTECODE": "1"}
    plan = TestPlan(deps_dir="/tmp/autosp-deps-x/site")
    (m,) = plan.mounts
    assert (m.target, m.read_only) == ("/deps", True)
    assert dict(plan.env)["PYTHONPATH"] == "/deps"


# ---------- the image's tags, never the host's ----------

PROBE_313 = json.dumps(
    {
        "version": "3.13",
        "implementation": "cp",
        "abis": ["cp313", "abi3", "none"],
        "platforms": ["manylinux_2_36_x86_64", "manylinux2014_x86_64", "linux_x86_64"],
    }
)


def test_fetch_argv_uses_image_tags_and_fixed_pip_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")  # the host is Windows, the image is Linux 3.13
    argv = fetch_command(target_from_probe("pip noise\n" + PROBE_313))
    joined = " ".join(argv)
    assert "--python-version 3.13" in joined and "--implementation cp" in joined
    assert "--platform manylinux_2_36_x86_64" in joined and "--abi cp313" in joined
    assert "win" not in joined and "cp311" not in joined
    start = argv.index("download") + 1
    assert argv[start : start + len(FETCH_FLAGS)] == FETCH_FLAGS
    assert FETCH_FLAGS[:4] == ("--isolated", "--no-deps", "--only-binary=:all:", "--require-hashes")
    assert argv[argv.index("--index-url") + 1] == PYPI and "--find-links" not in argv


def test_cache_only_try_keeps_the_lock_down_and_has_no_index(tmp_path: Path) -> None:
    """The cache-first pip run: same fixed flags, --no-index --find-links <cache> for the index."""
    argv = fetch_command(TARGET, cached=True)
    start = argv.index("download") + 1
    assert argv[start : start + len(CACHED_FLAGS)] == CACHED_FLAGS
    assert CACHED_FLAGS[:4] == FETCH_FLAGS[:4]  # isolated, no-deps, only-binary, require-hashes
    assert argv[argv.index("--find-links") + 1] == "/workspace/have" and "--no-index" in argv
    assert "--index-url" not in argv and "--extra-index-url" not in argv
    # It runs through the ordinary sandbox (network none), never run_fetch.
    src, sha = _wheel(tmp_path)
    cache = WheelCache(tmp_path / "cache")
    cache.put(src, sha)
    reqs = parse_requirements(f"six==1.17.0 --hash=sha256:{sha}\n", "r")

    def no_network(spec: SandboxSpec) -> SandboxResult:
        raise AssertionError("the cache held everything; no networked fetch")

    chosen = deps.fetch(reqs, TestPlan(), TARGET, cache, no_network, _fetcher({src.name: b"wheel"}))
    assert chosen == [(src.name, sha)]


def test_odd_probe_output_is_refused() -> None:
    bad = json.loads(PROBE_313) | {"platforms": ["linux; rm -rf /"]}
    with pytest.raises(DepsError, match="unexpected wheel tags"):
        target_from_probe(json.dumps(bad))


# ---------- the shared cache ----------


def _wheel(tmp_path: Path, body: bytes = b"wheel") -> tuple[Path, str]:
    f = tmp_path / "six-1.17.0-py2.py3-none-any.whl"
    f.write_bytes(body)
    return f, hashlib.sha256(body).hexdigest()


def test_cache_put_is_atomic_and_checked(tmp_path: Path) -> None:
    cache = WheelCache(tmp_path / "cache")
    src, sha = _wheel(tmp_path)
    with pytest.raises(DepsError, match="hash"):
        cache.put(src, H1)
    cache.put(src, sha)
    assert [p.name for p in (cache.root / sha).iterdir()] == [src.name]  # no temp file left
    out = tmp_path / "out"
    out.mkdir()
    assert cache.copy_out(sha, out) == out / src.name


def test_cache_is_rehashed_on_every_read(tmp_path: Path) -> None:
    cache = WheelCache(tmp_path / "cache")
    src, sha = _wheel(tmp_path)
    cache.put(src, sha)
    (cache.root / sha / src.name).write_bytes(b"tampered")
    (cache.root / H1).mkdir()
    (cache.root / H1 / ".half-written.tmp").write_bytes(b"x")
    out = tmp_path / "out"
    out.mkdir()
    assert cache.copy_out(sha, out) is None
    assert not (cache.root / sha).exists() and list(out.iterdir()) == []
    assert cache.copy_out(H1, out) is None  # a temp file is never a wheel


def test_cache_location_follows_the_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("AUTOSP_WHEEL_CACHE", str(tmp_path))
    assert str(WheelCache().root).endswith(str(tmp_path.resolve()))


# ---------- fetch, with a fake sandbox ----------

TARGET = Target("3.11", "cp", ("cp311",), ("manylinux_2_36_x86_64",))


def _fetcher(files: dict[str, bytes], exit_code: int = 0, stderr: str = ""):  # type: ignore[no-untyped-def]
    def run(spec: SandboxSpec) -> SandboxResult:
        assert spec.network == "none"  # run_fetch alone switches it, after this check
        for name, body in files.items():
            (spec.workspace / "out" / name).write_bytes(body)
        return SandboxResult(exit_code, "", stderr, False, 0.1, "fake")

    return run


def test_a_downloaded_file_outside_the_lock_is_refused(tmp_path: Path) -> None:
    reqs = parse_requirements(f"six==1.17.0 --hash=sha256:{H1}\n", "r")
    with pytest.raises(DepsError, match="does not match any hash"):
        deps.fetch(reqs, TestPlan(), TARGET, WheelCache(tmp_path), _fetcher({"six.whl": b"evil"}))


def test_no_wheel_for_the_target_names_the_package(tmp_path: Path) -> None:
    reqs = parse_requirements(f"pywin32==311 --hash=sha256:{H1}\n", "r")
    pip_says = "ERROR: No matching distribution found for pywin32==311\n"
    with pytest.raises(DepsError, match=r"no wheel for pywin32==311 for Python 3\.11") as exc:
        deps.fetch(reqs, TestPlan(), TARGET, WheelCache(tmp_path), _fetcher({}, 1, pip_says))
    assert exc.value.fix.startswith("pin pywin32 to a version that publishes a wheel")
    assert "https://pypi.org/project/pywin32/#files" in exc.value.fix


# ---------- dependency files: BLUE may not edit them ----------


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("requirements.txt", True),
        ("Requirements-Dev.txt", True),
        ("requirements/base.txt", True),
        ("deploy/requirements/prod.txt", True),
        ("uv.lock", True),
        ("sub/poetry.lock", True),
        ("Pipfile", True),
        ("Pipfile.lock", True),
        ("app/requirements.py", False),
        ("docs/notes.txt", False),
        ("app/db.py", False),
    ],
)
def test_is_dependency_file(path: str, expected: bool) -> None:
    assert is_dependency_file(path) is expected


# ---------- Docker: real fetch, unpack, pip lock-down, uv export ----------


@pytest.mark.usefixtures("docker")
def test_fetch_and_unpack_into_a_read_only_deps_dir(tmp_path: Path) -> None:
    plan = TestPlan(dependencies=("requirements.txt",))
    with prepared(DEPS_APP, plan, cache=WheelCache(tmp_path)) as (ready, record):
        assert ready.deps_dir is not None and record is not None
        site = Path(ready.deps_dir)
        assert {"markupsafe", "six.py"} <= {p.name for p in site.iterdir()}
        assert record["platform"].startswith("manylinux") and record["python"] == "3.11"
        assert [w["file"].split("-")[0] for w in record["wheels"]] == ["markupsafe", "six"]
        result = sandbox_run(
            SandboxSpec(
                image=ready.image,
                command=("python", "-c", "import markupsafe._speedups, six; print('ok')"),
                workspace=tmp_path,
                env=ready.env,
                extra_mounts=ready.mounts,
            )
        )
        assert result.stdout.strip() == "ok", result.stderr  # the compiled extension loads
    assert not site.exists()


@pytest.mark.usefixtures("docker")
def test_pip_ignores_env_and_config_naming_another_index(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Founder 2026-12-10: --isolated and the fixed --index-url win over PIP_* and pip.conf."""
    (tmp_path / "pip.conf").write_text("[global]\nindex-url = http://127.0.0.1:9/simple\n")
    hostile = (
        ("PIP_INDEX_URL", "http://127.0.0.1:9/simple"),
        ("PIP_EXTRA_INDEX_URL", "http://127.0.0.1:9/extra"),
        ("PIP_CONFIG_FILE", "/workspace/conf/pip.conf"),
        ("PIP_NO_INDEX", "1"),
    )
    real = run_fetch

    def with_hostile_env(spec: SandboxSpec) -> SandboxResult:
        conf = spec.workspace / "conf"
        conf.mkdir()
        (conf / "pip.conf").write_text((tmp_path / "pip.conf").read_text())
        conf.chmod(0o755)
        (conf / "pip.conf").chmod(0o644)
        result = real(replace(spec, env=spec.env + hostile))
        assert "127.0.0.1:9" not in result.stdout + result.stderr
        return result

    reqs = parse_requirements((DEPS_APP / "requirements.txt").read_text("utf-8"), "r")
    target = deps.probe_target(TestPlan(), sandbox_run)
    chosen = deps.fetch(reqs, TestPlan(), target, WheelCache(tmp_path / "c"), with_hostile_env)
    assert [n.split("-")[0] for n, _ in chosen] == ["markupsafe", "six"]


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize(
    ("fixture", "pin"),
    [("pywin32.txt", "pywin32==311"), ("docopt-sdist.txt", "docopt==0.6.2")],
    ids=["no-wheel-for-this-platform", "sdist-only"],
)
def test_package_without_a_usable_wheel_is_refused_by_name(
    tmp_path: Path, fixture: str, pin: str
) -> None:
    lock = (Path(__file__).parent / "fixtures" / "deps" / fixture).read_text("utf-8")
    (tmp_path / "requirements.txt").write_text(lock)
    plan = TestPlan(dependencies=("requirements.txt",))
    with (
        pytest.raises(DepsError, match=rf"no wheel for {pin} .*does not build packages"),
        prepared(tmp_path, plan, cache=WheelCache(tmp_path / "c")),
    ):
        pass


@pytest.mark.usefixtures("docker")
def test_uv_lock_is_exported_offline_and_installed(tmp_path: Path) -> None:
    build_tool_image("uv")
    reqs, sources = read_requirements(UV_APP, TestPlan(dependencies=("auto",)), sandbox_run)
    assert [r.name for r in reqs] == ["six"]  # Task 057: no group unless the operator names it
    dev = TestPlan(dependencies=("auto",), groups=("dev",))
    assert [r.name for r in read_requirements(UV_APP, dev, sandbox_run)[0]] == ["markupsafe", "six"]
    with pytest.raises(DepsError, match="uv export"):
        read_requirements(UV_APP, replace(dev, groups=("nope",)), sandbox_run)
    assert sources[0]["path"] == "uv.lock"
    plan = TestPlan(dependencies=("auto",))
    with prepared(UV_APP, plan, cache=WheelCache(tmp_path)) as (ready, record):
        assert ready.deps_dir is not None and record is not None
        assert (Path(ready.deps_dir) / "six.py").is_file()


@pytest.mark.usefixtures("docker")
def test_poetry_lock_is_exported_offline(tmp_path: Path) -> None:
    """Task 061: poetry.lock is read through `poetry export` in the poetry image, network none."""
    build_tool_image("poetry")
    reqs, sources = read_requirements(POETRY_APP, TestPlan(dependencies=("auto",)), sandbox_run)
    assert [(r.name, r.version) for r in reqs] == [("setuptools", "65.5.0")]
    assert reqs[0].hashes and sources[0]["path"] == "poetry.lock"
    shutil.copytree(POETRY_APP, tmp_path / "app")
    lock = tmp_path / "app" / "poetry.lock"
    source = 'source = { type = "legacy", url = "https://example.org/simple" }\n'
    lock.write_text(lock.read_text("utf-8").replace("[[package]]\n", "[[package]]\n" + source))
    with pytest.raises(DepsError, match="packages not from PyPI are not supported"):
        read_requirements(tmp_path / "app", TestPlan(dependencies=("auto",)), sandbox_run)


def test_cache_put_tolerates_a_concurrent_writer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows refuses os.replace onto a wheel another run holds open (seen with parallel runs)."""
    wheel = tmp_path / "six-1.0-py3-none-any.whl"
    wheel.write_bytes(b"wheel")
    sha = hashlib.sha256(b"wheel").hexdigest()
    cache = WheelCache(tmp_path / "cache")
    cache.put(wheel, sha)  # the other run's copy is already there

    def busy(src: object, dst: object) -> None:
        raise PermissionError("in use")

    monkeypatch.setattr("autosp.deps.os.replace", busy)
    cache.put(wheel, sha)  # same content: accepted, temporary file removed
    entry = cache.root / sha
    assert sorted(p.name for p in entry.iterdir()) == [wheel.name]
    (entry / wheel.name).write_bytes(b"other")  # a wrong copy is never taken for this one
    with pytest.raises(PermissionError):
        cache.put(wheel, sha)
