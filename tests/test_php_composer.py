"""Task 118 (D-129): Composer packages by commit: what is refused, and what a changed byte does."""

import json
from pathlib import Path
from typing import Any

import pytest

from autosp.deps import DepsError
from autosp.php import composer
from autosp.php.composer import PackCache, check_runner, pest_plugins, read_lock, render
from autosp.php.images import build_php_image, composer_image
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.sandbox import run as sandbox_run
from autosp.testplan import TestPlan, TestSetupError

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "testapps" / "php_app"
SHA = "a" * 40


def entry(name: str = "acme/lib", version: str = "1.0.0", **kw: Any) -> dict[str, Any]:
    repo = kw.pop("repo", name)
    base = {
        "name": name, "version": version, "type": "library",
        "source": {"type": "git", "url": f"https://github.com/{repo}.git", "reference": SHA},
        "dist": {"type": "zip", "url": f"https://api.github.com/repos/{repo}/zipball/{SHA}",
                 "reference": SHA, "shasum": ""},
    }  # fmt: skip
    return {**base, **kw}


PHPUNIT = entry("phpunit/phpunit", "12.5.3", repo="sebastianbergmann/phpunit")


def repo_with(
    root: Path, *packages: dict[str, Any], manifest: dict[str, Any] | None = None
) -> Path:
    (root / "composer.json").write_text(json.dumps(manifest or {}))
    (root / "composer.lock").write_text(json.dumps({"packages": [], "packages-dev": [*packages]}))
    return root


def test_a_lock_is_read_by_commit(tmp_path: Path) -> None:
    lock = read_lock(repo_with(tmp_path, entry(), entry("acme/meta", type="metapackage")))
    assert [(p.name, p.repo, p.commit) for p in lock.packages] == [
        ("acme/lib", "acme/lib", SHA), ("acme/meta", "", ""),
    ]  # fmt: skip


@pytest.mark.parametrize(
    ("bad", "words"),
    [
        (entry(dist={"type": "path", "url": "../lib", "reference": SHA}, source={}), "path repos"),
        (entry(dist={"type": "zip", "url": "https://repo.acme.com/l.zip"}, source={}),
         r"not on github.com \(https://repo.acme.com"),
        (entry(dist={}, source={"type": "git", "url": "https://codeberg.org/a/b.git",
                                "reference": SHA}), "not on github.com"),
        (entry(dist={}, source={"type": "git", "url": "https://github.com/a/b.git",
                                "reference": "main"}), "no commit"),
        (entry(dist={"url": f"https://api.github.com/repos/a/b/zipball/{SHA}",
                     "reference": "b" * 40}), "disagree"),
        (entry(dist={}, source={"type": "git", "url": "https://github.com/a/b.git; id",
                                "reference": SHA}), "not on github.com"),
        (entry("../../etc"), "not a package name"),
        (entry("acme/lib --x"), "not a package name"),
    ],
)  # fmt: skip
def test_what_cannot_be_checked_is_refused_by_name(
    tmp_path: Path, bad: dict[str, Any], words: str
) -> None:
    with pytest.raises(DepsError, match=words):
        read_lock(repo_with(tmp_path, entry("acme/fine"), bad))


def test_no_lock_and_a_linked_lock_are_refused(tmp_path: Path) -> None:
    with pytest.raises(DepsError, match="no composer.lock"):
        read_lock(tmp_path)
    (tmp_path / "composer.lock").symlink_to("/etc/passwd")
    with pytest.raises(TestSetupError, match="symbolic link"):
        read_lock(tmp_path)


@pytest.mark.parametrize(
    ("packages", "runner", "words"),
    [
        ([entry()], "phpunit", "phpunit/phpunit is not in"),
        ([PHPUNIT], "pest", "pestphp/pest is not in"),
        ([entry("phpunit/phpunit", "12.5.3", repo="evil/phpunit")], "phpunit", "from evil/phpunit"),
        ([entry("phpunit/phpunit", "9.5.28", repo="sebastianbergmann/phpunit")], "phpunit",
         "too old"),
    ],
)  # fmt: skip
def test_the_runner_must_be_the_real_one(
    tmp_path: Path, packages: list[dict[str, Any]], runner: str, words: str
) -> None:
    with pytest.raises(DepsError, match=words):
        check_runner(read_lock(repo_with(tmp_path, *packages)), runner)


def test_what_composer_sees_holds_nothing_that_runs_or_fetches(tmp_path: Path) -> None:
    manifest = {
        "name": "acme/app", "require": {"acme/lib": "*"}, "autoload": {"psr-4": {"A\\": "src"}},
        "scripts": {"post-install-cmd": "id"}, "minimum-stability": "dev",
        "repositories": [{"type": "vcs", "url": "https://evil.example"}],
        "config": {"allow-plugins": True, "bin-dir": "/tmp", "process-timeout": 1},
    }  # fmt: skip
    package = entry(scripts={"x": "id"}, extra={"pest": {"plugins": ["A\\P"]}}, transport={})
    lock = read_lock(repo_with(tmp_path, package, manifest=manifest))
    (tmp_path / f"{SHA}.zip").write_bytes(b"zip")
    root, locked = render(tmp_path, lock, tmp_path)
    assert set(root) == {"name", "type", "require", "autoload", "config", "repositories"}
    assert root["config"] == {"allow-plugins": False, "lock": True}
    assert root["repositories"] == [{"packagist.org": False}]
    (kept,) = locked["packages-dev"]
    assert "source" not in kept and "scripts" not in kept
    assert kept["dist"]["url"] == f"/workspace/zips/{SHA}.zip" and "http" not in json.dumps(kept)
    assert pest_plugins(lock) == ["A\\P"]


def test_a_moved_vendor_folder_is_refused(tmp_path: Path) -> None:
    lock = read_lock(repo_with(tmp_path, manifest={"config": {"vendor-dir": "../x"}}))
    with pytest.raises(DepsError, match="moves the vendor folder"):
        render(tmp_path, lock, tmp_path)


def test_fetch_sees_only_the_list_and_only_what_is_missing(tmp_path: Path) -> None:
    lock = read_lock(repo_with(tmp_path, entry(), PHPUNIT))
    cache = PackCache(tmp_path / "cache")
    specs: list[SandboxSpec] = []

    def fetcher(spec: SandboxSpec) -> SandboxResult:
        specs.append(spec)
        assert spec.network == "none" and spec.image == composer_image()  # run_fetch adds the net
        assert sorted(p.name for p in spec.workspace.iterdir()) == [
            "git", "jobs.txt", "out", "run.sh",
        ]  # fmt: skip
        for line in (spec.workspace / "jobs.txt").read_text().splitlines():
            (spec.workspace / "out" / f"{line.split()[0]}.pack").write_bytes(b"pack")
        return SandboxResult(0, "", "", False, 1.0, "c")

    composer.fetch(lock, cache, fetcher)
    composer.fetch(lock, cache, fetcher)
    assert len(specs) == 1 and cache.path(SHA).read_bytes() == b"pack"


def test_a_package_that_did_not_arrive_is_named(tmp_path: Path) -> None:
    lock = read_lock(repo_with(tmp_path, entry()))

    def fetcher(spec: SandboxSpec) -> SandboxResult:
        return SandboxResult(123, "", "fatal: not found", False, 1.0, "c")

    with pytest.raises(DepsError, match="could not fetch acme/lib 1.0.0"):
        composer.fetch(lock, PackCache(tmp_path / "cache"), fetcher)


# ---------- Docker and github.com ----------


@pytest.fixture(scope="session")
def packs(docker: None, tmp_path_factory: pytest.TempPathFactory) -> Any:
    build_php_image("8.4")
    cache = PackCache(tmp_path_factory.mktemp("packs"))
    lock = read_lock(APP)
    composer.fetch(lock, cache)
    return lock, cache


@pytest.mark.parametrize("how", ["one changed byte", "another package's commit"])
def test_changed_packages_are_never_installed(packs: Any, tmp_path: Path, how: str) -> None:
    lock, cache = packs
    a, b = (p for p in lock.packages if p.name in ("phpunit/phpunit", "sebastian/diff"))
    mine = PackCache(tmp_path / "c")
    for p in lock.packages:
        if p.commit:
            mine.put(p.commit, cache.path(p.commit))
    if how == "one changed byte":
        data = bytearray(cache.path(a.commit).read_bytes())
        data[len(data) // 2] ^= 1
        mine.path(a.commit).write_bytes(bytes(data))
    else:
        mine.put(a.commit, cache.path(b.commit))
    dest = tmp_path / "d"
    dest.mkdir()
    plan = TestPlan("phpunit", language="php", dependencies=("auto",))
    with pytest.raises(DepsError, match=f"{a.name} .*are not the commit composer.lock names"):
        composer.install(APP, plan, lock, mine, dest, sandbox_run)
    assert not (dest / "app").exists() and not mine.path(a.commit).exists()  # fetched afresh next
