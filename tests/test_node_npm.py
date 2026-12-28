"""Task 100 push 2 (D-102): npm dependencies, jest/vitest/mocha, and check-repo for JavaScript."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import shutil
import tarfile
import uuid
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from autosp import check_repo
from autosp.deps import DepsError, prepared
from autosp.evidence_pack import dependency_lines
from autosp.node import extract, npm, runners
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace
from autosp.sandbox.docker_runner import (
    DEPS_PREFIX,
    NODE_MODULES_TARGET,
    Mount,
    SandboxPolicyError,
    validate,
)
from autosp.testing import measure_baseline
from autosp.testplan import TestPlan, TestSetupError, plan_for
from autosp.unittest_output import UnitTestRun
from autosp.usage import UsageLog

ROOT = Path(__file__).resolve().parents[1]
RUNNERS_APP = ROOT / "testapps" / "node_runners_app"
JS = "javascript"
X64 = npm.Platform()
WATCHER = "@parcel/watcher@2.6.0"  # jest needs it; its install script only builds from source


def integrity(data: bytes) -> str:
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()


def entry(name: str, version: str = "1.0.0", **extra: Any) -> dict[str, Any]:
    url = npm.tarball_url(name, version)
    return {"version": version, "resolved": url, "integrity": integrity(name.encode()), **extra}


def write_lock(
    repo: Path, packages: dict[str, Any], name: str = "package-lock.json", version: int = 3
) -> Path:
    repo.mkdir(parents=True, exist_ok=True)
    root = {"": {"name": "app", "version": "1.0.0"}}
    data = {"name": "app", "lockfileVersion": version, "packages": root | packages}
    (repo / name).write_text(json.dumps(data), "utf-8")
    return repo


# ---------- the lock ----------


def test_the_runners_apps_lock_is_read_for_linux() -> None:
    lock = npm.read_lock(RUNNERS_APP, X64)
    specs = {p.spec for p in lock.packages}
    assert lock.path == "package-lock.json" and len(lock.packages) > 300
    assert WATCHER in specs and "@parcel/watcher-linux-x64-glibc@2.6.0" in specs
    assert any(s.startswith("fsevents@") for s in lock.skipped)  # macOS only, optional
    assert [p.spec for p in lock.packages if p.install_script] == [WATCHER]
    arm = {p.spec for p in npm.read_lock(RUNNERS_APP, npm.Platform(cpu="arm64")).packages}
    assert "@parcel/watcher-linux-arm64-glibc@2.6.0" in arm and specs != arm


def test_scoped_tarball_urls() -> None:
    url = npm.tarball_url("@parcel/watcher", "2.6.0")
    assert url == "https://registry.npmjs.org/@parcel/watcher/-/watcher-2.6.0.tgz"


def test_every_lock_problem_is_named_at_once(tmp_path: Path) -> None:
    bad_hash = entry("sha1-only") | {"integrity": "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA="}
    repo = write_lock(
        tmp_path / "app",
        {
            "node_modules/from-git": {"version": "1.0.0", "resolved": "git+ssh://x/y.git"},
            "node_modules/other-registry": entry("other-registry")
            | {"resolved": "https://registry.example.com/o/-/o-1.0.0.tgz"},
            "node_modules/sha1-only": bad_hash,
            "node_modules/linked": {"resolved": "../linked", "link": True},
            "packages/local": {"name": "local", "version": "1.0.0"},
            "node_modules/mac-only": entry("mac-only", os=["darwin"]),
            "node_modules/bad name": entry("bad name"),
        },
    )
    with pytest.raises(DepsError) as exc:
        npm.read_lock(repo, X64)
    words = ["from-git", "other-registry", "sha1-only", "linked", "packages/local", "mac-only"]
    assert "7 problem(s)" in str(exc.value) and all(w in str(exc.value) for w in words)
    assert "sha1-only@1.0.0: sha1 integrity only" in str(exc.value)
    assert exc.value.fix == f"{npm.LOCK_FIX}; then {npm.STALE_FIX}"


def test_entries_npm_keeps_on_regenerating_get_the_entry_fix(tmp_path: Path) -> None:
    """Task 105, two real locks: sha1 entries, and entries with neither resolved nor integrity."""
    repo = write_lock(
        tmp_path / "app",
        {
            "node_modules/old": entry("old") | {"integrity": "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA="},
            "node_modules/bare": {"version": "1.0.0", "license": "MIT"},
        },
    )
    with pytest.raises(DepsError) as exc:
        npm.read_lock(repo, X64)
    assert "old@1.0.0: sha1 integrity only" in str(exc.value)
    assert "bare@1.0.0: no resolved URL in the lock" in str(exc.value) and "None" not in str(
        exc.value
    )
    assert exc.value.fix == npm.STALE_FIX


@pytest.mark.parametrize(
    ("files", "words"),
    [
        ({}, "no lock file"),
        ({"yarn.lock": ""}, "no '# yarn lockfile v1' header"),  # Task 104: yarn 1 is read
        ({"bun.lock": ""}, "bun; autosp installs from npm, pnpm"),
        ({"package-lock.json": "{"}, "can't be read"),
        ({"package-lock.json": '{"lockfileVersion": 1, "dependencies": {}}'}, "reads 2 and 3"),
        ({"package-lock.json": '{"lockfileVersion": 3}'}, "no packages section"),
    ],
)
def test_locks_autosp_does_not_read_are_refused(
    tmp_path: Path, files: dict[str, str], words: str
) -> None:
    for name, text in files.items():
        (tmp_path / name).write_text(text, "utf-8")
    with pytest.raises(DepsError, match=words):
        npm.read_lock(tmp_path, X64)


def test_shrinkwrap_wins_and_bundled_and_aliased_entries(tmp_path: Path) -> None:
    write_lock(tmp_path, {"node_modules/ignored": entry("ignored")})
    write_lock(
        tmp_path,
        {
            "node_modules/a": entry("a"),
            "node_modules/a/node_modules/inside": {"version": "1.0.0", "inBundle": True},
            "node_modules/alias": entry("real-name") | {"name": "real-name"},
            "node_modules/opt-mac": entry("opt-mac", os=["darwin"], optional=True),
            "node_modules/not-musl": entry("not-musl", libc=["!glibc"], optional=True),
        },
        name="npm-shrinkwrap.json",
        version=2,
    )
    lock = npm.read_lock(tmp_path, X64)
    assert lock.path == "npm-shrinkwrap.json"
    assert [(p.path, p.spec) for p in lock.packages] == [
        ("node_modules/a", "a@1.0.0"),
        ("node_modules/alias", "real-name@1.0.0"),
    ]
    assert lock.skipped == ("opt-mac@1.0.0", "not-musl@1.0.0")


def test_package_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(npm, "MAX_PACKAGES", 2)
    repo = write_lock(tmp_path, {f"node_modules/p{i}": entry(f"p{i}") for i in range(3)})
    with pytest.raises(DepsError, match="at most 2"):
        npm.read_lock(repo, X64)


# ---------- install scripts ----------


def test_install_scripts_are_refused_by_name_with_the_setting_to_add() -> None:
    found = [("esbuild@0.25.0", "postinstall: node install.js"), ("core-js@3.40.0", "x")]
    with pytest.raises(DepsError) as exc:
        npm.refuse_scripts(found, ("core-js@3.40.0",))
    assert "esbuild@0.25.0 (postinstall: node install.js)" in str(exc.value)
    assert "core-js" not in str(exc.value)
    assert 'npm_skip_install_scripts = ["esbuild@0.25.0"]' in exc.value.fix
    assert "still never run" in exc.value.fix
    listed = ("esbuild@0.25.0", "core-js@3.40.0")
    assert npm.refuse_scripts(found, listed) == ["core-js@3.40.0", "esbuild@0.25.0"]
    with pytest.raises(DepsError):  # another version is another package
        npm.refuse_scripts(found, ("esbuild@0.25.1", "core-js@3.40.0"))


def scripted(result: SandboxResult | None = None) -> Any:
    def run(spec: SandboxSpec) -> SandboxResult:
        if result is None:
            raise AssertionError("no sandbox run expected")
        return result

    return run


def test_scripts_in_the_lock_are_refused_before_anything_is_fetched() -> None:
    plan = TestPlan("jest", language=JS, dependencies=("auto",))
    with pytest.raises(DepsError, match="install scripts") as exc:
        with npm.prepared(RUNNERS_APP, plan, runner=scripted(), fetcher=scripted(), platform=X64):
            pass
    assert WATCHER in str(exc.value) and WATCHER in exc.value.fix


def test_the_runner_must_be_in_the_lock(tmp_path: Path) -> None:
    repo = write_lock(tmp_path, {"node_modules/a": entry("a")})
    plan = TestPlan("vitest", language=JS, dependencies=("auto",))
    with pytest.raises(DepsError, match="vitest is not in package-lock.json"):
        with npm.prepared(repo, plan, runner=scripted(), fetcher=scripted(), platform=X64):
            pass


def tarball(members: list[tuple[str, bytes | None, str]]) -> bytes:
    """(name, data, kind): kind "file", "dir" or "symlink" (data is then the link target)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data, kind in members:
            info = tarfile.TarInfo(name)
            if kind == "dir":
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            elif kind == "symlink":
                info.type, info.linkname = tarfile.SYMTYPE, (data or b"").decode()
                tar.addfile(info)
            else:
                info.size = len(data or b"")
                tar.addfile(info, io.BytesIO(data or b""))
    return buf.getvalue()


def run_extract(root: Path, packages: dict[str, bytes]) -> dict[str, Any]:
    (root / "_tarballs").mkdir(parents=True)
    plan = []
    for i, (path, data) in enumerate(packages.items()):
        (root / "_tarballs" / f"{i}.tgz").write_bytes(data)
        spec = f"{path.rsplit('/', 1)[-1]}@1.0.0"
        plan.append({"path": path, "tarball": f"_tarballs/{i}.tgz", "spec": spec})
    (root / "plan.json").write_text(json.dumps(plan), "utf-8")
    return extract.main(root)


def pkg_json(**fields: Any) -> bytes:
    return json.dumps({"name": "p", "version": "1.0.0", **fields}).encode()


def test_extractor_unpacks_and_finds_every_kind_of_install_script(tmp_path: Path) -> None:
    report = run_extract(
        tmp_path,
        {
            "node_modules/plain": tarball(
                [("package/", None, "dir"), ("package/package.json", pkg_json(), "file"),
                 ("package/lib/index.js", b"module.exports = 1;\n", "file")]
            ),
            "node_modules/post": tarball(
                [("package/package.json", pkg_json(scripts={"postinstall": "node x.js"}), "file")]
            ),
            "node_modules/gyp": tarball(
                [("package/package.json", pkg_json(), "file"),
                 ("package/binding.gyp", b"{}", "file")]
            ),
            "node_modules/prebuilt": tarball(
                [("package/package.json", pkg_json(gypfile=False), "file"),
                 ("package/binding.gyp", b"{}", "file")]
            ),
            "node_modules/plain/node_modules/nested": tarball(
                [("other-top/package.json", pkg_json(scripts={"test": "x"}), "file")]
            ),
        },
    )  # fmt: skip
    assert (tmp_path / "node_modules/plain/lib/index.js").read_text() == "module.exports = 1;\n"
    assert (tmp_path / "node_modules/plain/node_modules/nested/package.json").is_file()
    assert [s["spec"] for s in report["scripts"]] == ["post@1.0.0", "gyp@1.0.0"]
    assert report["scripts"][0]["script"] == "postinstall: node x.js"
    assert "binding.gyp" in report["scripts"][1]["script"]


@pytest.mark.parametrize(
    ("members", "words"),
    [
        ([("package/link", b"/etc/passwd", "symlink")], "not a regular file"),
        ([("package/../../escape.js", b"x", "file")], "outside the package"),
        ([("/abs/x.js", b"x", "file")], "outside the package"),
    ],
)
def test_extractor_refuses_hostile_archives(
    tmp_path: Path, members: list[tuple[str, bytes | None, str]], words: str
) -> None:
    with pytest.raises(extract.ExtractError, match=words):
        run_extract(tmp_path, {"node_modules/evil": tarball(members)})
    assert not (tmp_path / "escape.js").exists()


def test_extractor_writes_only_under_node_modules(tmp_path: Path) -> None:
    data = tarball([("package/package.json", pkg_json(), "file")])
    with pytest.raises(extract.ExtractError, match="not a node_modules path"):
        run_extract(tmp_path, {"lib/evil": data})


# ---------- fetch and the cache ----------


def test_fetch_keeps_only_files_that_match_the_lock(tmp_path: Path) -> None:
    good, evil = b"good tarball", b"evil tarball"
    lock = npm.Lock(
        "package-lock.json",
        "0" * 64,
        (npm.NpmPackage("node_modules/a", "a", "1.0.0", hashlib.sha512(good).hexdigest(), False),),
        (),
    )
    cache = npm.npm_cache(tmp_path / "cache")
    plan = TestPlan("node", language=JS)

    def fetcher(content: bytes) -> Any:
        def run(spec: SandboxSpec) -> SandboxResult:
            urls = (spec.workspace / "urls.txt").read_text().split()
            assert urls[1] == "https://registry.npmjs.org/a/-/a-1.0.0.tgz"
            assert spec.command == ("node", "/opt/autosp/node/fetch.mjs")
            (spec.workspace / "out" / f"{urls[0]}.tgz").write_bytes(content)
            return SandboxResult(0, "fetched 1", "", False, 1.0, "c")

        return run

    with pytest.raises(DepsError, match="does not match the lock"):
        npm.fetch(lock, plan, cache, fetcher(evil))
    npm.fetch(lock, plan, cache, fetcher(good))
    npm.fetch(lock, plan, cache, scripted())  # all cached: no download at all


def test_an_unpack_timeout_names_the_package_count(tmp_path: Path) -> None:
    """Task 105: repo A's 1179 packages ran out of time; the message said only "(timed out): "."""
    data = b"a tarball"
    sha = hashlib.sha512(data).hexdigest()
    lock = npm.Lock(
        "package-lock.json",
        "0" * 64,
        (npm.NpmPackage("node_modules/a", "a", "1.0.0", sha, False),),
        (),
    )
    cache = npm.npm_cache(tmp_path / "cache")
    (tmp_path / f"{sha}.tgz").write_bytes(data)
    cache.put(tmp_path / f"{sha}.tgz", sha)
    slow = scripted(SandboxResult(-1, "", "", True, 600.0, "c"))
    (dest := tmp_path / "dest").mkdir()
    with pytest.raises(DepsError) as exc:
        npm.unpack(lock, cache, dest, slow)
    assert str(exc.value) == "unpacking the npm packages failed (over 600 s for 1 packages)"


# ---------- runners and the plan ----------


def fake_runner(tmp_path: Path, runner: str, version: str, bin_: Any) -> Path:
    pkg = tmp_path / "node_modules" / runner
    pkg.mkdir(parents=True)
    (pkg / "package.json").write_text(json.dumps({"version": version, "bin": bin_}), "utf-8")
    return tmp_path / "node_modules"


def test_runner_bin_comes_from_the_installed_package(tmp_path: Path) -> None:
    nm = fake_runner(tmp_path, "jest", "30.5.2", {"jest": "./bin/jest.js"})
    assert runners.runner_bin(nm, "jest") == f"{NODE_MODULES_TARGET}/jest/bin/jest.js"


@pytest.mark.parametrize(
    ("runner", "version", "bin_", "words"),
    [
        ("jest", "28.1.0", {"jest": "bin/jest.js"}, "autosp reads jest 29 to 30"),
        ("mocha", "13.0.0", {"mocha": "bin/mocha.js"}, "mocha 10 to 12"),
        ("vitest", "5.1.2", "../../../evil.js", "leaves the package"),
        ("vitest", "5.1.2", {"other": "x.js"}, "not found"),
    ],
)
def test_runner_bins_autosp_does_not_read_are_refused(
    tmp_path: Path, runner: str, version: str, bin_: Any, words: str
) -> None:
    nm = fake_runner(tmp_path, runner, version, bin_)
    with pytest.raises(TestSetupError, match=words):
        runners.runner_bin(nm, runner)


def test_plan_mounts_node_modules_and_starts_the_runners_bin(tmp_path: Path) -> None:
    nm = fake_runner(tmp_path, "mocha", "12.0.3", {"mocha": "./bin/mocha.js", "_mocha": "x"})
    plan = TestPlan("mocha", language=JS, dependencies=("auto",))
    with pytest.raises(TestSetupError, match="needs the repo's dependencies"):
        plan.command()
    ready = replace(plan, deps_dir=str(nm))
    assert ready.mounts == (Mount(nm, NODE_MODULES_TARGET),)
    assert ready.command()[:2] == ("node", f"{NODE_MODULES_TARGET}/mocha/bin/mocha.js")
    assert ready.command("autosp_red")[:2] == ("node", "--test")  # RED: node --test always


def test_node_modules_mounts_read_only_and_only_there() -> None:
    with job_workspace() as ws, job_workspace(prefix=DEPS_PREFIX) as deps:
        ok = SandboxSpec(image="i", command=("x",), workspace=ws,
                         extra_mounts=(Mount(deps, NODE_MODULES_TARGET),))  # fmt: skip
        validate(ok)
        for bad in (Mount(deps, "/workspace/lib"), Mount(deps, NODE_MODULES_TARGET, False)):
            with pytest.raises(SandboxPolicyError, match="read-only"):
                validate(replace(ok, extra_mounts=(bad,)))


def test_the_allow_list_comes_from_tenant_policy_only(tmp_path: Path) -> None:
    tid = uuid.UUID("00000000-0000-0000-0000-0000000000ab")
    path = tmp_path / "policies.toml"
    path.write_text(
        f'[tenant."{tid}".repo."o/js"]\nlanguage = "javascript"\ndependencies = "auto"\n'
        f'test_runner = "jest"\nnpm_skip_install_scripts = ["{WATCHER}"]\n'
        f'[tenant."{tid}".repo."o/bad"]\nlanguage = "javascript"\n'
        'npm_skip_install_scripts = "esbuild@0.25.0"\n',
        "utf-8",
    )
    repo = tmp_path / "repo"
    shutil.copytree(RUNNERS_APP, repo)
    plan = plan_for(repo, tid, "o/js", path=path)
    assert plan.npm_skip_scripts == (WATCHER,) and plan.runner == "jest"
    with pytest.raises(TestSetupError, match='list of "name@version"'):
        plan_for(repo, tid, "o/bad", path=path)


# ---------- check-repo and the evidence pack ----------


def unit(output: str, ran: int = 1, failures: int = 0, errors: int = 0) -> UnitTestRun:
    return UnitTestRun(ran, failures, errors, 0, 1, False, output)


def node_line(name: str, status: str, message: str = "") -> str:
    d = {"name": name, "file": "/workspace/t.test.js", "status": status, "message": message}
    return f"AUTOSP-TEST {json.dumps(d)}\n"


def test_check_repo_reads_node_outcomes() -> None:
    out = node_line("a", "passed") + node_line("b", "failed") + node_line("c", "errors")
    assert check_repo.outcomes(out) == {
        "/workspace/t.test.js > a": "ok",
        "/workspace/t.test.js > b": "FAIL",
        "/workspace/t.test.js > c": "ERROR",
    }


NODE_PLAN = TestPlan("node", language=JS, dependencies=("auto",))


@pytest.mark.parametrize(
    ("output", "skipped", "words"),
    [
        (
            node_line("t", "errors", "Error: Could not locate the bindings file. Tried: "
                      "/workspace/node_modules/better-sqlite3/build/x.node"),
            ["better-sqlite3@12.0.0"],
            "failed to load because it needed that script: better-sqlite3",
        ),
        (node_line("t", "errors", "Error: Cannot find module 'left-pad'"), [], "package left-pad"),
        (node_line("t", "errors", "connect ECONNREFUSED 127.0.0.1:5432"), [], "needs a service"),
        (node_line("t", "errors", "SyntaxError: Unexpected token"), [], "parse on Node 24"),
        (node_line("t", "failed", "AssertionError"), [], "1 failures, 0 errors"),
    ],
)  # fmt: skip
def test_check_repo_diagnoses_node_suites(output: str, skipped: list[str], words: str) -> None:
    failed = "failed" in output
    run = unit(output, failures=int(failed), errors=int(not failed))
    cause, _, _ = check_repo.diagnose(run, NODE_PLAN, ROOT, skipped)
    assert words in cause


SUMMARY_0 = 'AUTOSP-SUMMARY {"passed":0,"failed":0,"errors":0,"skipped":0}\n'


@pytest.mark.parametrize(
    ("runner", "output"),
    [
        ("jest", "No tests found, exiting with code 1\nRun with `--passWithNoTests` to exit\n"),
        ("mocha", 'Error: No test files found: "nowhere/x.js"\n'),
        ("node", "Could not find 'nowhere/x.js'\n"),
        ("vitest", SUMMARY_0 + "warning: fsModuleCache: ENOENT: no such file\n"),
        ("jest", ""),
    ],
)
def test_check_repo_no_node_tests_found_is_still_said(runner: str, output: str) -> None:
    run = unit(output, ran=0, errors=1)
    cause, fix, certain = check_repo.diagnose(run, replace(NODE_PLAN, runner=runner), ROOT)
    assert (cause, certain) == (f"no tests found by {runner}", True) and "test_args" in fix


@pytest.mark.parametrize(
    ("runner", "output", "named"),
    [  # real first lines (repos A and E, and small suites made to fail before any test)
        ("jest", "Error: Jest: Got error running globalSetup - /workspace/gs.js, reason: spawn "
                 "docker ENOENT\n    at ChildProcess (node:internal/child_process:286:19)\n",
         "Error: Jest: Got error running globalSetup - /workspace/gs.js, reason: spawn docker"),
        ("mocha", "\n\u2716 ERROR: TypeError: setup broke\n    at Object.<anonymous>\n",
         "TypeError: setup broke"),
        ("mocha", "\n\u2716 ERROR: ReferenceError: require is not defined in ES module scope\n",
         "ReferenceError: require is not defined in ES module scope"),
        ("mocha", "Error [ERR_MODULE_NOT_FOUND]: Cannot find module '/workspace/config/config' "
                  "imported from /workspace/app/index.js\n", "/workspace/config/config"),
        ("vitest", "failed to load config from /workspace/vitest.config.mjs\n\n"
                   "\x1b[31m\x1b[1mStartup Error\x1b[22m\x1b[39m\nError: bad config\n" + SUMMARY_0,
         "Error: bad config"),
        ("jest", "Killed\n", "see the output below"),
    ],
)  # fmt: skip
def test_check_repo_names_an_error_before_any_node_test(
    runner: str, output: str, named: str
) -> None:
    run = unit(output, ran=0, errors=1)
    cause, fix, certain = check_repo.diagnose(run, replace(NODE_PLAN, runner=runner), ROOT)
    assert "no tests found" not in cause and "before any test ran" in cause and named in cause
    assert "test_env" in fix and certain is False and "\x1b" not in cause and "\n" not in cause


def test_check_repo_lines_for_npm(tmp_path: Path) -> None:
    record = {"packages": [{}] * 3, "install_scripts_skipped": [WATCHER]}
    assert (
        check_repo.installed(record)
        == f"3 npm packages installed, install scripts not run for {WATCHER}"
    )
    assert check_repo.installed({"wheels": [{}]}) == "1 wheels installed"
    (tmp_path / ".nvmrc").write_text("22\n")
    assert (
        check_repo.sources(tmp_path, {"language": JS}, {})
        == "runner from default; Node from .nvmrc"
    )
    assert check_repo.sources(tmp_path, {}, {"language": JS, "node": "26"}).endswith(
        "Node from flag"
    )


def test_evidence_pack_names_packages_installed_with_scripts_skipped() -> None:
    npm_record = {
        "sources": [{"path": "package-lock.json", "sha256": "a" * 64}], "node": "24",
        "platform": "linux-x64-glibc", "packages": [{}] * 378,
        "install_scripts_skipped": [WATCHER],
    }  # fmt: skip
    wheels = {"sources": [{"path": "r.txt", "sha256": "b" * 64}], "python": "3.11",
              "platform": "manylinux", "wheels": [{}]}  # fmt: skip
    lines = dependency_lines(
        [{"assessment_id": "js", "dependencies": npm_record},
         {"assessment_id": "py", "dependencies": wheels}]
    )  # fmt: skip
    assert "hash-checked wheels or npm packages" in lines[1]
    assert "378 npm packages" in lines[2] and f"npm_skip_install_scripts): {WATCHER}" in lines[2]
    assert lines[3].startswith("- py: 1 wheels from r.txt")
    only_python = dependency_lines([{"assessment_id": "py", "dependencies": wheels}])
    assert (
        only_python[1]
        == "### Dependencies (hash-checked wheels; audit event dependencies.prepared)"
    )


# ---------- Docker and the npm registry: the real fetch, unpack and runners ----------


@pytest.fixture(scope="session")
def runners_app(docker: None, tmp_path_factory: pytest.TempPathFactory) -> Any:
    from autosp.node.images import build_node_image
    from autosp.testplan import DEFAULT_NODE

    build_node_image(DEFAULT_NODE)
    cache = npm.npm_cache(tmp_path_factory.mktemp("npm-cache"))
    plan = TestPlan("jest", language=JS, dependencies=("auto",), npm_skip_scripts=(WATCHER,))
    with prepared(RUNNERS_APP, plan, cache=cache) as (ready, record):
        yield ready, record, cache


@pytest.mark.parametrize(
    ("runner", "args"),
    [("jest", ("jest/",)), ("vitest", ("vitest/",)), ("mocha", ("mocha/",)), ("node", ("jest/",))],
)
def test_runners_from_the_lock_pass_on_the_node_image(
    runners_app: Any, runner: str, args: tuple[str, ...]
) -> None:
    ready, _, _ = runners_app
    plan = replace(ready, runner=runner, args=args)
    if runner == "node":  # jest's globals don't exist under node --test: a clear error, no pass
        plan = replace(plan, args=("mocha/",))
    run = measure_baseline(RUNNERS_APP, job_id="j", finding_id="f", usage=UsageLog(), plan=plan).run
    if runner == "node":
        assert run.errors >= 1 and not run.all_passed, run.output
        return
    assert (run.ran, run.failures, run.errors) == (2, 0, 0) and run.all_passed, run.output


def test_vitest_with_a_config_file_runs_from_read_only_node_modules(
    runners_app: Any, tmp_path: Path
) -> None:
    """Task 105 (repo C): vite compiles vitest.config.* into node_modules/.vite-temp, which is
    read-only here (EROFS); autosp's vitest command compiles it in memory instead."""
    ready, _, _ = runners_app
    repo = tmp_path / "repo"
    shutil.copytree(RUNNERS_APP, repo, ignore=shutil.ignore_patterns("node_modules"))
    (repo / "vitest.config.mjs").write_text(
        "export default { test: { include: ['vitest/**/*.test.js'] } }\n"
    )
    plan = replace(ready, runner="vitest", args=())
    run = measure_baseline(repo, job_id="j", finding_id="f", usage=UsageLog(), plan=plan).run
    assert (run.ran, run.failures, run.errors) == (2, 0, 0) and run.all_passed, run.output
    assert "--configLoader" in plan.command()  # without it: EROFS, ran=0 (checked)


def test_an_error_before_any_test_is_named_not_no_tests_found(
    runners_app: Any, tmp_path: Path
) -> None:
    """Repo A's shape: jest's global setup needs something the sandbox doesn't have."""
    ready, _, _ = runners_app
    repo = tmp_path / "repo"
    shutil.copytree(RUNNERS_APP, repo, ignore=shutil.ignore_patterns("node_modules"))
    (repo / "jest.config.js").write_text('module.exports = { globalSetup: "./setup.js" };\n')
    (repo / "setup.js").write_text(
        'module.exports = () => { throw new Error("spawn docker ENOENT"); };\n'
    )
    for args, words in (
        (("jest/",), "globalSetup - /workspace/setup.js, reason: spawn docker ENOENT"),
        (("nowhere/",), "no tests found by jest"),
    ):
        plan = replace(ready, runner="jest", args=args)
        if "no tests" in words:
            (repo / "jest.config.js").unlink()
        run = measure_baseline(repo, job_id="j", finding_id="f", usage=UsageLog(), plan=plan).run
        assert run.ran == 0 and run.errors >= 1
        assert words in check_repo.diagnose(run, plan, repo)[0], run.output


def test_no_runner_picks_up_a_retained_test(runners_app: Any, tmp_path: Path) -> None:
    """Task 103 (D-109): jest, vitest, mocha and a bare `node --test`, run as a customer runs them
    (no paths), never load autosp-tests/<finding>.cjs. jest 30 and vitest 5 do load a
    `.test.cjs` there, and fail the suite on it."""
    from autosp.node import retain
    from autosp.sandbox import run as sandbox_run

    ready, _, _ = runners_app
    repo = tmp_path / "repo"
    shutil.copytree(RUNNERS_APP, repo, ignore=shutil.ignore_patterns("node_modules"))
    retained = repo / retain.regression_path("f-1")
    retained.parent.mkdir()
    retained.write_text('require("node:test")("autosp", () => { throw new Error("x"); });\n')
    for runner in ("jest", "vitest", "mocha", "node"):
        plan = replace(ready, runner=runner, args=())
        result = sandbox_run(plan.sandbox_spec(repo, plan.command(), 300.0))
        out = result.stdout + result.stderr
        assert "AUTOSP-SUMMARY" in out or runner == "mocha", (runner, out[-2000:])
        assert retain.TEST_DIR not in out, (runner, out[-2000:])


def test_the_record_and_the_cache(runners_app: Any) -> None:
    ready, record, cache = runners_app
    assert record["install_scripts_skipped"] == [WATCHER]
    assert record["platform"] in ("linux-x64-glibc", "linux-arm64-glibc")
    assert record["glibc"] == "2.41"  # Task 108: the evidence pack states it
    assert len(record["packages"]) > 300 and record["sources"][0]["path"] == "package-lock.json"
    plan = TestPlan("jest", language=JS, dependencies=("auto",), npm_skip_scripts=(WATCHER,))
    with prepared(RUNNERS_APP, plan, cache=cache, fetcher=scripted()) as (again, _):
        assert again.deps_dir != ready.deps_dir  # a fresh tree, every tarball from the cache
