"""Task 106 (D-112, extends D-104): native modules from autosp's own list of prebuilt binaries.

Unit tests first (the list, the choice, the fetch, the unpack, the operator command, the records);
then, with Docker and the network for the fetch only, sqlite3 and bcrypt loading and working on
Node 22, 24 and 26 with no network (testapps/node_native_app)."""

from __future__ import annotations

import hashlib
import io
import json
import shutil
import tarfile
from pathlib import Path
from typing import Any

import pytest

from autosp.deps import DepsError
from autosp.node import binaries, extract, npm
from autosp.node.binaries import Binary
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.testplan import TestPlan

ROOT = Path(__file__).resolve().parents[1]
NATIVE_APP = ROOT / "testapps" / "node_native_app"
NATIVE_LOCKS = ROOT / "tests" / "fixtures" / "node_native"  # its other listed versions
JS = "javascript"
NODE22 = npm.Platform(napi=10, abi=127, glibc_version="2.41")  # trixie


def targz(members: dict[str, bytes], link: str | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o755
            tar.addfile(info, io.BytesIO(data))
        if link:
            info = tarfile.TarInfo(link)
            info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
            tar.addfile(info)
    return buf.getvalue()


BIN = targz({"build/Release/node_x.node": b"\x7fELF fake addon GLIBC_2.2.5\0GLIBC_2.17\0"})


def binary(spec: str = "x@1.0.0", data: bytes = BIN, **kw: Any) -> Binary:
    fields: dict[str, Any] = {
        "platform": "linux-x64-glibc", "url": "https://github.com/o/x/releases/x.tar.gz",
        "sha256": hashlib.sha256(data).hexdigest(), "into": ".",
        "files": ("build/Release/node_x.node",), "napi": 6, "glibc": "2.17",
    } | kw  # fmt: skip
    return Binary(spec, **fields)


# ---------- the list ----------


def test_autosp_lists_the_binaries_repos_d_and_e_need() -> None:
    listed = binaries.load()
    for spec in ("sqlite3@6.0.1", "bcrypt@5.1.0"):
        assert {b.platform for b in listed[spec]} == set(binaries.PLATFORMS), spec
        assert all(b.url.startswith("https://github.com/") and b.napi for b in listed[spec])
    assert {"sqlite3@5.1.7", "sqlite3@5.1.6", "bcrypt@5.1.1", "bcrypt@5.0.1"} <= set(listed)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"package": "sqlite3"}, "package must be name@version"),
        ({"platform": "darwin-arm64"}, "platform must be one of"),
        ({"url": "http://example.com/x.tgz"}, "url must be https"),
        ({"sha256": "abc"}, "sha256 must be 64 hex"),
        ({"abi": 127}, "exactly one of napi and abi"),
        ({"into": "../.."}, "into must be a relative path"),
        ({"files": ["lib/x.js"]}, "one of them a .node file"),
        ({"glibc": "new"}, "glibc must be the oldest glibc"),
    ],
)
def test_a_bad_list_entry_stops_autosp_naming_it(
    tmp_path: Path, change: dict[str, Any], message: str
) -> None:
    good = {"package": "x@1.0.0", "platform": "linux-x64-glibc", "napi": 6,
            "url": "https://github.com/o/x/x.tar.gz", "sha256": "a" * 64, "into": ".",
            "glibc": "2.17", "files": ["build/Release/x.node"]}  # fmt: skip
    path = tmp_path / "node_binaries.toml"
    path.write_text("[[binary]]\n" + "\n".join(f"{k} = {json.dumps(v)}" for k, v in good.items()))
    assert binaries.load(path)["x@1.0.0"][0].napi == 6
    path.write_text(
        "[[binary]]\n" + "\n".join(f"{k} = {json.dumps(v)}" for k, v in (good | change).items())
    )
    with pytest.raises(DepsError, match=message):
        binaries.load(path)


# ---------- the choice ----------


def test_an_unlisted_version_is_refused_with_the_command_to_run() -> None:
    listed = {"x@1.0.0": (binary(),)}
    with pytest.raises(DepsError, match="x@2.0.0: a native module whose version") as exc:
        binaries.select([("x", "x@2.0.0")], "linux-x64-glibc", 10, 127, "2.36", "22", listed)
    assert "`uv run python -m autosp node-binary x@2.0.0`" in exc.value.fix
    assert (
        binaries.select([("y", "y@1.0.0")], "linux-x64-glibc", 10, 127, "2.36", "22", listed) == {}
    )


@pytest.mark.parametrize(
    ("entry", "platform", "napi", "abi", "message"),
    [
        (binary(napi=6), "linux-arm64-glibc", 10, 127, "no linux-arm64-glibc binary"),
        (binary(napi=11), "linux-x64-glibc", 10, 127, "needs N-API 11; Node 22 has N-API 10"),
        (binary(napi=0, abi=137), "linux-x64-glibc", 10, 127, "Node ABI 137; Node 22 has ABI 127"),
        (
            binary(glibc="2.38"),
            "linux-x64-glibc",
            10,
            127,
            "needs glibc 2.38; autosp's Node 22 image has glibc 2.36",
        ),
    ],
)
def test_a_binary_this_node_line_cant_load_is_refused_clearly(
    entry: Binary, platform: str, napi: int, abi: int, message: str
) -> None:
    with pytest.raises(DepsError, match=message):
        binaries.select(
            [("x", "x@1.0.0")], platform, napi, abi, "2.36", "22", {"x@1.0.0": (entry,)}
        )


# ---------- fetch, unpack and the whole step (no Docker) ----------


def test_a_binary_with_the_wrong_hash_is_refused(tmp_path: Path) -> None:
    lock = npm.Lock("package-lock.json", "0" * 64, (), ())
    plan = TestPlan("node", language=JS)
    b = binary()

    def fetcher(content: bytes) -> Any:
        def run(spec: SandboxSpec) -> SandboxResult:
            assert (spec.workspace / "urls.txt").read_text() == ""
            sha, url = (spec.workspace / "binaries.txt").read_text().split()
            assert (sha, url) == (b.sha256, b.url)
            (spec.workspace / "out" / f"{sha}.tar.gz").write_bytes(content)
            return SandboxResult(0, "fetched 1", "", False, 1.0, "c")

        return run

    cache = binaries.binary_cache(tmp_path / "bins")
    with pytest.raises(DepsError, match="does not match the sha256 in autosp's binary list"):
        npm.fetch(lock, plan, npm.npm_cache(tmp_path / "npm"), fetcher(BIN + b"x"), (b,), cache)
    npm.fetch(lock, plan, npm.npm_cache(tmp_path / "npm"), fetcher(BIN), (b,), cache)
    assert cache.copy_out(b.sha256, tmp_path) is not None


def run_binary(root: Path, archive: bytes, files: list[str], into: str = ".") -> dict[str, Any]:
    pkg = root / "node_modules" / "x"
    pkg.mkdir(parents=True)
    (root / "_tarballs").mkdir()
    (root / "_tarballs" / "b.tar.gz").write_bytes(archive)
    item = {"path": "node_modules/x", "binary": "_tarballs/b.tar.gz", "into": into,
            "files": files, "spec": "x@1.0.0"}  # fmt: skip
    (root / "plan.json").write_text(json.dumps([item]))
    return extract.main(root)


def test_the_unpack_writes_exactly_the_listed_files(tmp_path: Path) -> None:
    run_binary(tmp_path / "ok", BIN, ["build/Release/node_x.node"])
    addon = tmp_path / "ok/node_modules/x/build/Release/node_x.node"
    assert addon.read_bytes().startswith(b"\x7f")
    extra = targz({"build/Release/node_x.node": b"a", "package.json": b"{}"})
    with pytest.raises(extract.ExtractError, match="'package.json': not a file autosp's binary"):
        run_binary(tmp_path / "extra", extra, ["build/Release/node_x.node"])
    with pytest.raises(extract.ExtractError, match="missing from the binary archive"):
        run_binary(tmp_path / "short", BIN, ["build/Release/node_x.node", "lib/y.node"])
    link = targz({"build/Release/node_x.node": b"a"}, link="build/Release/evil")
    with pytest.raises(extract.ExtractError, match="not a file autosp's binary list names"):
        run_binary(tmp_path / "link", link, ["build/Release/node_x.node"])
    with pytest.raises(extract.ExtractError, match="bad binary target"):
        run_binary(tmp_path / "up", BIN, ["build/Release/node_x.node"], into="../..")


def tgz_package(name: str, version: str, install: str) -> bytes:
    pkg = {"name": name, "version": version, "scripts": {"install": install}}
    return targz({"package/package.json": json.dumps(pkg).encode(), "package/binding.gyp": b"{}"})


def test_a_listed_native_module_is_supplied_and_no_install_script_ever_runs(
    tmp_path: Path,
) -> None:
    """The lock says hasInstallScript and the package has binding.gyp; with a listed binary it is
    neither refused nor run: the only sandbox runs are the fetch (node fetch.mjs) and autosp's
    extractor, and the record names the binary with its URL and hash."""
    tarball = tgz_package("x", "1.0.0", "prebuild-install -r napi || node-gyp rebuild")
    sha512 = hashlib.sha512(tarball).hexdigest()
    lock = {"name": "app", "lockfileVersion": 3, "packages": {
        "": {"name": "app", "version": "1.0.0"},
        "node_modules/x": {"version": "1.0.0", "resolved": npm.tarball_url("x", "1.0.0"),
                           "integrity": "sha512-" + __import__("base64").b64encode(
                               hashlib.sha512(tarball).digest()).decode(),
                           "hasInstallScript": True},
    }}  # fmt: skip
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package-lock.json").write_text(json.dumps(lock))
    b = binary()
    commands: list[tuple[str, ...]] = []

    def fetcher(spec: SandboxSpec) -> SandboxResult:
        commands.append(spec.command)
        (spec.workspace / "out" / f"{sha512}.tgz").write_bytes(tarball)
        (spec.workspace / "out" / f"{b.sha256}.tar.gz").write_bytes(BIN)
        return SandboxResult(0, "fetched 2", "", False, 1.0, "c")

    def runner(spec: SandboxSpec) -> SandboxResult:
        commands.append(spec.command)
        assert spec.command[:3] == ("python", "-I", "-c")  # autosp's extractor, nothing else
        return SandboxResult(0, json.dumps(extract.main(spec.workspace)), "", False, 1.0, "c")

    plan = TestPlan("node", language=JS, dependencies=("auto",))
    with npm.prepared(
        repo, plan, runner=runner, fetcher=fetcher, platform=NODE22,
        cache=npm.npm_cache(tmp_path / "npm"), native_list={"x@1.0.0": (b,)},
        native_cache=binaries.binary_cache(tmp_path / "bins"),
    ) as (ready, record):  # fmt: skip
        pkg = Path(str(ready.deps_dir)) / "x"
        files = sorted(str(p.relative_to(pkg)).replace("\\", "/") for p in pkg.rglob("*"))
        assert files == ["binding.gyp", "build", "build/Release", "build/Release/node_x.node",
                         "package.json"]  # fmt: skip
    assert record is not None and record["install_scripts_skipped"] == []
    assert record["native_binaries"] == [b.as_record()]
    assert commands == [("node", "/opt/autosp/node/fetch.mjs"), commands[1]]
    assert not any(w in " ".join(c[:2]) for c in commands for w in ("npm", "gyp", "prebuild"))
    # without the list entry, the same lock is refused as before
    with pytest.raises(DepsError, match="install scripts, which autosp never runs") as exc:
        with npm.prepared(repo, plan, runner=runner, fetcher=fetcher, platform=NODE22,
                          native_list={}):  # fmt: skip
            pass
    assert "node-binary NAME@VERSION" in exc.value.fix


# ---------- the operator command ----------

PRE_GYP = {"name": "bcrypt", "version": "5.1.0", "scripts": {"install": "node-pre-gyp install"},
           "binary": {"module_name": "bcrypt_lib", "napi_versions": [3],
                      "module_path": "./lib/binding/napi-v{napi_build_version}",
                      "host": "https://github.com",
                      "remote_path": "kelektiv/node.bcrypt.js/releases/download/v{version}",
                      "package_name": "{module_name}-v{version}-napi-v{napi_build_version}-"
                                      "{platform}-{arch}-{libc}.tar.gz"}}  # fmt: skip
PREBUILD = {"name": "sqlite3", "version": "6.0.1", "binary": {"napi_versions": [3, 6]},
            "scripts": {"install": "prebuild-install -r napi || node-gyp rebuild"},
            "repository": {"url": "git+https://github.com/TryGhost/node-sqlite3.git"}}  # fmt: skip


def fake_get(manifest: dict[str, Any], files: dict[str, bytes]) -> Any:
    def get(url: str) -> bytes:
        if url.startswith(binaries.REGISTRY):
            return json.dumps(manifest).encode()
        if url not in files:
            raise OSError("HTTP Error 404: Not Found")
        return files[url]

    return get


def test_the_command_finds_node_pre_gyp_and_prebuild_install_binaries() -> None:
    url = ("https://github.com/kelektiv/node.bcrypt.js/releases/download/v5.1.0/"
           "bcrypt_lib-v5.1.0-napi-v3-linux-x64-glibc.tar.gz")  # fmt: skip
    bcrypt = targz({"napi-v3/bcrypt_lib.node": b"addon GLIBC_2.14\0GLIBC_2.2.5\0"})
    out = binaries.find("bcrypt@5.1.0", ["linux-x64-glibc", "linux-arm64-glibc"],
                        fake_get(PRE_GYP, {url: bcrypt}))  # fmt: skip
    assert f'url = "{url}"' in out and 'into = "lib/binding"' in out and "napi = 3" in out
    assert f'sha256 = "{hashlib.sha256(bcrypt).hexdigest()}"' in out
    assert 'files = ["napi-v3/bcrypt_lib.node"]' in out and 'glibc = "2.14"' in out
    assert "# no linux-arm64-glibc binary" in out  # noted, not fatal
    url = ("https://github.com/TryGhost/node-sqlite3/releases/download/v6.0.1/"
           "sqlite3-v6.0.1-napi-v6-linux-x64.tar.gz")  # fmt: skip
    out = binaries.find("sqlite3@6.0.1", ["linux-x64-glibc"], fake_get(PREBUILD, {url: BIN}))
    assert f'url = "{url}"' in out and 'into = "."' in out and "napi = 6" in out


@pytest.mark.parametrize(
    ("manifest", "message"),
    [
        ({"name": "pg", "version": "8.0.0"}, "not a native module"),
        (
            {"name": "b", "version": "1.0.0", "scripts": {"install": "node-gyp-build"}},
            "ships its binaries in the npm package",
        ),
        (
            {"name": "c", "version": "1.0.0", "scripts": {"install": "node-gyp rebuild"}},
            "no N-API binary declared",
        ),
        (
            {
                "name": "d",
                "version": "1.0.0",
                "binary": {"napi_versions": [3]},
                "scripts": {"install": "make"},
            },
            "no official prebuilt binary",
        ),
    ],
)
def test_the_command_says_when_there_is_no_binary_to_download(
    manifest: dict[str, Any], message: str
) -> None:
    with pytest.raises(DepsError, match=message):
        binaries.find(f"{manifest['name']}@{manifest['version']}", get=fake_get(manifest, {}))


def test_the_command_refuses_an_archive_with_a_link_and_never_extracts_it() -> None:
    with pytest.raises(DepsError, match="not a plain relative file"):
        binaries.archive_files(targz({"a.node": b"x"}, link="evil"))
    with pytest.raises(DepsError, match="no .node file"):
        binaries.archive_files(targz({"README": b"x"}))
    with pytest.raises(DepsError, match="name no GLIBC version"):
        binaries.glibc_needed(targz({"a.node": b"static"}))


# ---------- Docker: both modules load and work on Node 22, 24 and 26, network none ----------


@pytest.fixture(scope="module")
def native_caches(tmp_path_factory: pytest.TempPathFactory) -> tuple[Any, Any]:
    return (npm.npm_cache(tmp_path_factory.mktemp("npm")),
            binaries.binary_cache(tmp_path_factory.mktemp("bins")))  # fmt: skip


# Every listed version, loaded and used (Task 108). None: the app's own lock.
LISTED_PAIRS = [
    (None, "bcrypt@5.1.0", "sqlite3@5.1.7"),
    ("newest", "bcrypt@5.1.1", "sqlite3@6.0.1"),
    ("oldest", "bcrypt@5.0.1", "sqlite3@5.1.6"),
]


def test_the_load_tests_cover_every_listed_version() -> None:
    assert {spec for _, *pair in LISTED_PAIRS for spec in pair} == set(binaries.load())


@pytest.mark.parametrize("node", ["22", "24", "26"])
@pytest.mark.parametrize(("lock", "bcrypt", "sqlite3"), LISTED_PAIRS)
def test_sqlite3_and_bcrypt_load_and_work_with_no_network(
    docker: None,
    native_caches: tuple[Any, Any],
    tmp_path: Path,
    node: str,
    lock: str | None,
    bcrypt: str,
    sqlite3: str,
) -> None:
    """The real binaries from autosp's list, on each Node line autosp runs. The tests run with
    network none (the sandbox's default); the packages hold only their own files and the listed
    .node files, so neither install script ran (node-gyp would leave build/Makefile and
    config.gypi; node-pre-gyp and prebuild-install would need the network)."""
    from autosp.node.images import build_node_image
    from autosp.sandbox import run as sandbox_run
    from autosp.testing import measure_baseline
    from autosp.usage import UsageLog

    build_node_image(node)
    app = NATIVE_APP
    if lock:
        app = tmp_path / "app"
        shutil.copytree(NATIVE_APP, app, ignore=shutil.ignore_patterns("node_modules"))
        shutil.copytree(NATIVE_LOCKS / lock, app, dirs_exist_ok=True)
    cache, bins = native_caches
    plan = TestPlan("node", language=JS, dependencies=("auto",), node=node)
    if lock == "oldest" and npm.probe_platform(plan, sandbox_run).cpu == "arm64":
        with pytest.raises(DepsError, match="no linux-arm64-glibc binary"):  # none was published
            with npm.prepared(app, plan, cache=cache, native_cache=bins):
                pass
        return
    with npm.prepared(app, plan, cache=cache, native_cache=bins) as (ready, record):
        assert record is not None and record["install_scripts_skipped"] == []
        assert [b["spec"] for b in record["native_binaries"]] == [bcrypt, sqlite3]
        modules = Path(str(ready.deps_dir))
        listed = {spec: binaries.load()[spec][0] for spec in (bcrypt, sqlite3)}
        for name, spec in (("bcrypt", bcrypt), ("sqlite3", sqlite3)):
            found = [f.name for f in (modules / name).rglob("*.node")]
            assert found == [Path(f).name for f in listed[spec].files]
            assert not list((modules / name).rglob("config.gypi"))
            assert not (modules / name / "build" / "Makefile").exists()
        run = measure_baseline(app, job_id="j", finding_id="f", usage=UsageLog(), plan=ready).run
    assert (run.ran, run.failures, run.errors) == (1, 0, 0) and run.all_passed, run.output


@pytest.mark.parametrize("node", ["22", "24", "26"])
def test_better_sqlite3_loads_on_every_node_line(
    docker: None, native_caches: tuple[Any, Any], tmp_path: Path, node: str
) -> None:
    """It ships its binaries in the npm package, so autosp's list isn't used (D-104)."""
    from autosp.node.images import build_node_image
    from autosp.testing import measure_baseline
    from autosp.usage import UsageLog

    build_node_image(node)
    for name in ("package.json", "package-lock.json"):
        shutil.copy(ROOT / "testapps" / "node_sqli_app" / name, tmp_path / name)
    (tmp_path / "db.test.cjs").write_text(
        'const db = new (require("better-sqlite3"))(":memory:");\n'
        'require("node:test")("a query", () => {\n'
        '  require("node:assert").equal(db.prepare("SELECT 40 + ? AS n").get(2).n, 42);\n'
        "});\n"
    )
    plan = TestPlan("node", language=JS, dependencies=("auto",), node=node)
    cache, bins = native_caches
    with npm.prepared(tmp_path, plan, cache=cache, native_cache=bins) as (ready, _):
        run = measure_baseline(
            tmp_path, job_id="j", finding_id="f", usage=UsageLog(), plan=ready
        ).run
    assert (run.ran, run.failures, run.errors) == (1, 0, 0) and run.all_passed, run.output


@pytest.mark.parametrize("node", ["22", "24", "26"])
def test_a_binary_too_new_for_the_image_is_still_refused(docker: None, node: str) -> None:
    from autosp.node.images import build_node_image
    from autosp.sandbox import run as sandbox_run

    build_node_image(node)
    image = npm.probe_platform(
        TestPlan("node", language=JS, dependencies=("auto",), node=node), sandbox_run
    )
    assert (image.napi, image.glibc_version) == (10, "2.41")
    too_new = binary(platform=image.key, glibc="2.42")  # made up: no listed one needs it
    with pytest.raises(DepsError, match=f"needs glibc 2.42; autosp's Node {node} image has") as e:
        binaries.select([("x", "x@1.0.0")], image.key, image.napi, image.abi,
                        image.glibc_version, node, {"x@1.0.0": (too_new,)})  # fmt: skip
    assert e.value.fix.startswith("every autosp Node image has glibc 2.41: use a version")


# ---------- what the customer reads: check-repo, the evidence pack, narrowed runs ----------


def test_check_repo_and_the_evidence_pack_name_each_supplied_binary() -> None:
    from autosp.check_repo import installed
    from autosp.evidence_pack import dependency_lines

    b = binary("bcrypt@5.1.0").as_record()
    record = {"sources": [{"path": "package-lock.json", "sha256": "a" * 64}], "node": "24",
              "platform": "linux-x64-glibc", "packages": [{}] * 3, "install_scripts_skipped": [],
              "native_binaries": [b]}  # fmt: skip
    assert installed(record) == (
        "3 npm packages installed, autosp's listed binaries for bcrypt@5.1.0"
    )
    lines = dependency_lines([{"assessment_id": "js", "dependencies": record}])
    assert lines[3] == (
        "  - native binary for bcrypt@5.1.0 (linux-x64-glibc, N-API 6, glibc 2.17), from autosp's "
        f"reviewed list, its install script not run: {b['url']} sha256 {b['sha256']}"
    )
    assert "Node 24 on linux-x64-glibc; install" in "".join(lines)  # a record from before Task 108
    newer = dependency_lines([{"assessment_id": "js", "dependencies": record | {"glibc": "2.41"}}])
    assert "Node 24 on linux-x64-glibc 2.41; install scripts never run" in "".join(newer)
    del record["native_binaries"]
    assert len(dependency_lines([{"assessment_id": "js", "dependencies": record}])) == 3


def test_a_narrowed_run_is_in_the_record_the_pr_and_the_evidence_pack_only_when_narrowed() -> None:
    """Task 105's gap: a verified fix whose suite the operator narrowed says so, with what was left
    out. A full run's record, PR text and evidence pack are as before."""
    from autosp.evidence_pack import _fix_table
    from autosp.github.pr_flow import group_pr_body, pr_body
    from autosp.models import VerificationOutcome
    from autosp.verifier.trigate import VerificationResult, record_json
    from tests.test_red import sqli_finding
    from tests.test_testing import patch_with

    def result(left_out: tuple[str, ...]) -> VerificationResult:
        return VerificationResult(VerificationOutcome.VERIFIED_FIXED, [], "c", None, "p", "now",
                                  tests_left_out=left_out)  # fmt: skip

    full, narrowed = record_json(result(())), record_json(result(("Playwright e2e tests",)))
    assert "tests_left_out" not in json.loads(full)
    assert json.loads(narrowed)["tests_left_out"] == ["Playwright e2e tests"]
    finding, patch = sqli_finding(), patch_with({"app/db.py": "x = 1\n"})
    assert "Narrowed test run" not in pr_body(finding, patch, full, None)
    body = pr_body(finding, patch, narrowed, None)
    assert "**Narrowed test run:**" in body and "Left out: Playwright e2e tests." in body
    finding.verification_record = narrowed
    assert "Left out: Playwright e2e tests." in group_pr_body("g", [finding], patch, None)
    row: dict[str, Any] = {
        "finding_id": "f1", "class": "SQLi", "location": "a.js:1", "pr_url": None,
        "approver": None, "evidence_tier": None, "gates": {}, "gate2_rule": None,
        "rescan": None, "retention": "-", "false_closure_verdict": None,
    }  # fmt: skip
    assert not any("narrowed" in line for line in _fix_table([row]))
    lines = _fix_table([row | {"tests_left_out": ["Playwright e2e tests"]}])
    assert lines[-1] == (
        "- f1: **narrowed test run**, the operator's test settings left out of the regression "
        "check (gate3): Playwright e2e tests"
    )
