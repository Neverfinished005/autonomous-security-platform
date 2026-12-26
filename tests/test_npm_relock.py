"""npm lock upgrades (Task 102, D-108): ingest, semver, the re-lock and its checks, Gate 1 per copy.

The unit tests script npm (the range check and the networked run). The Docker tests run the Node
image's real npm against registry.npmjs.org on testapps/npm_upgrade_app, and the whole pipeline.
"""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import uuid
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from autosp.ingest.sca import ScaFinding, parse_osv
from autosp.models import VerificationOutcome
from autosp.node import relock
from autosp.remediate_deps import (
    NeedsHumanChoice,
    UpgradeRefused,
    choose_version,
    plan_upgrade,
    semver_key,
)
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.state_machine import Job, State
from autosp.testing import RegressionOutcome
from autosp.testplan import TestPlan
from autosp.verifier.dependency import exercising_tests, verify_dependency_upgrade
from tests.osv_support import TEST_OSV, no_advisories
from tests.test_sca_loop import regression
from tests.test_testing import patch_with

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "testapps" / "npm_upgrade_app"
OSV = ROOT / "tests" / "fixtures" / "osv" / "osv_npm_real.json"
JS = TestPlan("node", language="javascript", dependencies=("auto",))
VO = VerificationOutcome
SHA = "sha512-" + "A" * 86 + "=="


def findings() -> dict[str, ScaFinding]:
    return {s.package: s for _, s in parse_osv(OSV.read_bytes(), "a", APP, "npm")}


def entry(name: str, version: str, **extra: Any) -> dict[str, Any]:
    url = f"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz"
    return {"version": version, "resolved": url, "integrity": SHA, **extra}


def app_copy(tmp_path: Path, edit: Callable[[dict[str, Any]], None] | None = None) -> Path:
    repo = tmp_path / "app"
    shutil.copytree(APP, repo)
    if edit:
        lock = json.loads((repo / "package-lock.json").read_text("utf-8"))
        edit(lock)
        (repo / "package-lock.json").write_text(json.dumps(lock, indent=2) + "\n", "utf-8")
    return repo


def in_range(answers: list[bool | None] | None = None) -> Callable[[SandboxSpec], SandboxResult]:
    """npm's semver, scripted: every range allows the fix unless `answers` says otherwise."""

    def run(spec: SandboxSpec) -> SandboxResult:
        assert spec.command[:2] == ("node", "-e") and spec.network == "none"
        got = answers if answers is not None else [True] * (len(spec.command) - 4)
        return SandboxResult(0, json.dumps({"npm": "11.21.3", "in": got}), "", False, 0.1, "x")

    return run


def npm_run(
    edit: Callable[[dict[str, Any]], None], seen: list[SandboxSpec] | None = None, *, code: int = 0
) -> Callable[[SandboxSpec], SandboxResult]:
    """The networked npm run, scripted: checks what it was given, then rewrites the lock."""

    def run(spec: SandboxSpec) -> SandboxResult:
        assert sorted(p.name for p in spec.workspace.iterdir()) == [
            "package-lock.json",
            "package.json",
        ]
        if seen is not None:
            seen.append(spec)
        lock_path = spec.workspace / "package-lock.json"
        lock = json.loads(lock_path.read_text("utf-8"))
        edit(lock)
        lock_path.write_text(json.dumps(lock, indent=2) + "\n", "utf-8")
        return SandboxResult(code, "", "npm ERR! boom" if code else "", False, 0.1, "x")

    return run


def never(spec: SandboxSpec) -> SandboxResult:
    raise AssertionError("npm was run with network, but the upgrade should stop before that")


def plan(sca: ScaFinding, repo: Path, relocker: Any, runner: Any = None, **kw: Any) -> Any:
    tests = kw.pop("tests", JS)
    return relock.plan_npm(
        sca,
        repo,
        major_jumps=kw.pop("major_jumps", "allow"),
        tests=tests,
        runner=runner or in_range(),
        relocker=relocker,
    )


@pytest.fixture(autouse=True)
def images_present(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> None:
    if not {"docker", "node_image", "postgres_dsn"} & set(request.fixturenames):
        monkeypatch.setattr(relock, "image_present", lambda image: True)


def bump(name: str, version: str, path: str | None = None) -> Callable[[dict[str, Any]], None]:
    def edit(lock: dict[str, Any]) -> None:
        old = lock["packages"][path or f"node_modules/{name}"]
        lock["packages"][path or f"node_modules/{name}"] = {**old, **entry(name, version)}

    return edit


def both(*edits: Callable[[dict[str, Any]], None]) -> Callable[[dict[str, Any]], None]:
    def edit(lock: dict[str, Any]) -> None:
        for e in edits:
            e(lock)

    return edit


def pin_lodash(version: str) -> Callable[[dict[str, Any]], None]:
    def edit(lock: dict[str, Any]) -> None:
        bump("lodash", version)(lock)
        lock["packages"][""]["dependencies"]["lodash"] = version

    return edit


# ---------- ingest and versions ----------


def test_npm_findings_for_javascript_only() -> None:
    found = findings()
    assert sorted(found) == ["lodash", "minimist"]
    assert parse_osv(OSV.read_bytes(), "a", APP) == []  # PyPI (Python repos): unchanged
    lodash = found["lodash"]
    assert (lodash.ecosystem, lodash.manifest, lodash.import_names) == (
        "npm",
        "package-lock.json",
        ("lodash",),
    )
    # only lodash's own ranges: the lodash.* packages' last_affected entries are not read
    assert all(r.last_affected is None for a in lodash.advisories for r in a.ranges)
    assert choose_version(lodash) == "4.18.0"  # clears all four advisories
    assert choose_version(found["minimist"]) == "1.2.6"
    title = parse_osv(OSV.read_bytes(), "a", APP, "npm")[0][0].title
    assert title.startswith("lodash@4.17.20 affected by 4 advisories")


def test_semver_order() -> None:
    order = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta.2", "1.0.0-beta.11"]
    order += ["1.0.0-rc.1", "1.0.0", "1.0.1", "1.10.0", "2.0.0"]
    assert sorted(reversed(order), key=semver_key) == order
    assert semver_key("1.0.0+build.5") == semver_key("1.0.0")
    with pytest.raises(UpgradeRefused):
        semver_key("1.0")


def test_planner_dispatches_npm_findings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(relock, "image_present", lambda image: False)
    with pytest.raises(UpgradeRefused, match="Node 24 image .* is not built"):
        plan_upgrade(findings()["lodash"], app_copy(tmp_path), tests=replace(JS, node="24"))


# ---------- the re-lock, scripted npm ----------


def test_direct_exact_pin_rewrites_package_json_and_the_lock(tmp_path: Path) -> None:
    repo = app_copy(tmp_path)
    seen: list[SandboxSpec] = []
    up = plan(findings()["lodash"], repo, npm_run(pin_lodash("4.18.0"), seen))
    (spec,) = seen
    assert spec.command == ("npm", "update", "lodash", *relock.FLAGS)
    assert "--ignore-scripts" in spec.command and "--package-lock-only" in spec.command
    assert ("NPM_CONFIG_USERCONFIG", "/nonexistent/autosp-user-npmrc") in spec.env
    assert spec.network == "none"  # run_relock alone switches it to the fetch network
    assert (up.to_version, up.major_jump) == ("4.18.0", 0)
    files = up.patch.patched_files
    assert sorted(files) == ["package-lock.json", "package.json"]
    assert json.loads(files["package.json"])["dependencies"] == {
        "lodash": "4.18.0",
        "mkdirp": "0.5.5",
    }
    before = (APP / "package.json").read_text("utf-8").splitlines()
    after = files["package.json"].splitlines()
    assert [(a, b) for a, b in zip(before, after, strict=True) if a != b] == [
        ('    "lodash": "4.17.20",', '    "lodash": "4.18.0",')
    ]
    assert up.lock["tool"] == "npm 11.21.3" and up.lock["package_json_changed"] is True
    assert up.lock["changes"] == [
        {"package": "lodash", "path": "node_modules/lodash", "from": "4.17.20", "to": "4.18.0"}
    ]


def test_transitive_copy_within_its_parent_range_leaves_package_json(tmp_path: Path) -> None:
    repo = app_copy(tmp_path)
    checked: list[SandboxSpec] = []

    def ranges(spec: SandboxSpec) -> SandboxResult:
        checked.append(spec)
        return in_range()(spec)

    up = plan(findings()["minimist"], repo, npm_run(bump("minimist", "1.2.8")), ranges)
    assert checked[0].command[3:] == ("1.2.6", "^1.2.5")  # mkdirp's range must allow the fix
    assert list(up.patch.patched_files) == ["package-lock.json"]
    assert up.to_version == "1.2.8" and up.lock["package_json_changed"] is False


def test_parent_range_excluding_the_fix_goes_to_a_human_without_network(tmp_path: Path) -> None:
    repo = app_copy(tmp_path)
    with pytest.raises(NeedsHumanChoice, match=r"mkdirp@0.5.5 \(node_modules/mkdirp\) requires"):
        plan(findings()["minimist"], repo, never, in_range([False]))


def test_direct_range_excluding_the_fix_names_package_json(tmp_path: Path) -> None:
    repo = app_copy(tmp_path)
    pkg = json.loads((repo / "package.json").read_text("utf-8"))
    pkg["dependencies"]["lodash"] = "~4.17.20"
    (repo / "package.json").write_text(json.dumps(pkg), "utf-8")
    with pytest.raises(NeedsHumanChoice, match="package.json requires ~4.17.20"):
        plan(findings()["lodash"], repo, never, in_range([False]))


@pytest.mark.parametrize(
    "spec",
    [
        "git+https://github.com/lodash/lodash.git",
        "github:lodash/lodash",
        "lodash/lodash",
        "file:../lodash",
        "./vendor/lodash",
        "https://example.com/lodash.tgz",
        "link:../lodash",
    ],
)
def test_git_url_and_path_dependencies_are_refused_by_name(tmp_path: Path, spec: str) -> None:
    repo = app_copy(tmp_path)
    pkg = json.loads((repo / "package.json").read_text("utf-8"))
    pkg["devDependencies"] = {"helper": spec}
    (repo / "package.json").write_text(json.dumps(pkg), "utf-8")
    with pytest.raises(UpgradeRefused, match=re.escape(f"helper ({spec[:20]}")):
        plan(findings()["lodash"], repo, never, never)


def test_workspaces_and_a_git_entry_in_the_old_lock_are_refused(tmp_path: Path) -> None:
    repo = app_copy(tmp_path)
    pkg = json.loads((repo / "package.json").read_text("utf-8"))
    (repo / "package.json").write_text(json.dumps({**pkg, "workspaces": ["a"]}), "utf-8")
    with pytest.raises(UpgradeRefused, match="workspaces"):
        plan(findings()["lodash"], repo, never, never)

    def git(lock: dict[str, Any]) -> None:
        lock["packages"]["node_modules/mkdirp"]["resolved"] = "git+ssh://git@github.com/x/y.git"

    with pytest.raises(UpgradeRefused, match="mkdirp@0.5.5: from 'git"):
        plan(findings()["lodash"], app_copy(tmp_path / "2", git), never, never)


def _off_registry(lock: dict[str, Any]) -> None:
    lock["packages"]["node_modules/lodash"]["resolved"] = "https://evil.example/lodash.tgz"


def _no_integrity(lock: dict[str, Any]) -> None:
    lock["packages"]["node_modules/lodash"].pop("integrity")


def _sha1(lock: dict[str, Any]) -> None:
    lock["packages"]["node_modules/lodash"]["integrity"] = "sha1-" + "A" * 27 + "="


def _lock_version(lock: dict[str, Any]) -> None:
    lock["lockfileVersion"] = 2


def _unneeded(lock: dict[str, Any]) -> None:
    bump("mkdirp", "0.5.6")(lock)


def _removal(lock: dict[str, Any]) -> None:
    del lock["packages"]["node_modules/mkdirp"]


def _added(lock: dict[str, Any]) -> None:
    lock["packages"]["node_modules/left-pad"] = entry("left-pad", "1.3.0")


def _script(lock: dict[str, Any]) -> None:
    lock["packages"]["node_modules/lodash"]["hasInstallScript"] = True


def _root(lock: dict[str, Any]) -> None:
    lock["packages"][""]["dependencies"]["left-pad"] = "1.3.0"


def _downgrade(lock: dict[str, Any]) -> None:
    lock["packages"]["node_modules/lodash"] = entry("lodash", "4.17.19")
    lock["packages"][""]["dependencies"]["lodash"] = "4.18.0"


@pytest.mark.parametrize(
    ("edit", "why"),
    [
        (_off_registry, "fetches from the npm registry only"),
        (_no_integrity, "lodash@[^:]+: no integrity"),
        (_sha1, "lodash@[^:]+: sha1 integrity only"),
        (_lock_version, "changes lock settings"),
        (_unneeded, "node_modules/mkdirp 0.5.5 -> 0.5.6"),
        (_removal, "node_modules/mkdirp 0.5.5 -> removed"),
        (_added, "node_modules/left-pad - -> 1.3.0"),
        (_script, "lodash@4.18.0 \\(a new install script"),
        (_root, "changes the project's own entry"),
        (_downgrade, "a downgrade"),
    ],
)
def test_the_new_lock_is_untrusted(
    tmp_path: Path, edit: Callable[[dict[str, Any]], None], why: str
) -> None:
    with pytest.raises(UpgradeRefused, match=why):
        plan(findings()["lodash"], app_copy(tmp_path), npm_run(both(pin_lodash("4.18.0"), edit)))


def test_a_new_install_script_on_the_tenant_list_is_allowed(tmp_path: Path) -> None:
    tests = replace(JS, npm_skip_scripts=("lodash@4.18.0",))
    run = npm_run(both(pin_lodash("4.18.0"), _script))
    assert plan(findings()["lodash"], app_copy(tmp_path), run, tests=tests).to_version == "4.18.0"


def test_what_the_new_version_needs_may_be_added(tmp_path: Path) -> None:
    def needs(lock: dict[str, Any]) -> None:
        pin_lodash("4.18.0")(lock)
        lock["packages"]["node_modules/lodash"]["dependencies"] = {"tiny": "^1.0.0"}
        lock["packages"]["node_modules/tiny"] = entry("tiny", "1.0.1")

    up = plan(findings()["lodash"], app_copy(tmp_path), npm_run(needs))
    assert {"package": "tiny", "path": "node_modules/tiny", "from": None, "to": "1.0.1"} in (
        up.lock["changes"]
    )


def test_npm_failure_and_a_rewritten_package_json_are_errors(tmp_path: Path) -> None:
    with pytest.raises(UpgradeRefused, match="`npm update` failed: npm ERR! boom"):
        plan(findings()["lodash"], app_copy(tmp_path), npm_run(pin_lodash("4.18.0"), code=1))

    def rewrites(spec: SandboxSpec) -> SandboxResult:
        (spec.workspace / "package.json").write_text("{}", "utf-8")
        return npm_run(pin_lodash("4.18.0"))(spec)

    with pytest.raises(UpgradeRefused, match="npm changed package.json"):
        plan(findings()["lodash"], app_copy(tmp_path / "2"), rewrites)


def test_major_jumps_follow_the_tenant_policy(tmp_path: Path) -> None:
    sca = findings()["lodash"]
    big = replace(sca, current_version="3.10.1")

    def at_3(lock: dict[str, Any]) -> None:
        lock["packages"]["node_modules/lodash"] = entry("lodash", "3.10.1")
        lock["packages"][""]["dependencies"]["lodash"] = "3.10.1"

    pkg_3 = (APP / "package.json").read_text("utf-8").replace("4.17.20", "3.10.1")
    repo = app_copy(tmp_path, at_3)
    (repo / "package.json").write_text(pkg_3, "utf-8")
    with pytest.raises(NeedsHumanChoice, match=r"lodash 3.10.1 -> 4.18.0 .*1 majors"):
        plan(big, repo, never, major_jumps="review")
    assert plan(big, repo, npm_run(pin_lodash("4.18.0"))).major_jump == 1


def test_wrong_version_and_other_locks_are_refused(tmp_path: Path) -> None:
    sca = findings()["lodash"]
    with pytest.raises(UpgradeRefused, match="the finding says 4.17.19"):
        plan(replace(sca, current_version="4.17.19"), app_copy(tmp_path), never, never)
    with pytest.raises(UpgradeRefused, match="root package-lock.json only"):
        plan(replace(sca, manifest="web/package-lock.json"), app_copy(tmp_path / "2"), never)
    repo = app_copy(tmp_path / "3")
    (repo / "npm-shrinkwrap.json").write_text("{}", "utf-8")
    with pytest.raises(UpgradeRefused, match="npm-shrinkwrap.json"):
        plan(sca, repo, never, never)


# ---------- several copies (D-108) ----------


def _two_copies(lock: dict[str, Any]) -> None:
    """minimist 1.2.5 at the top, and 0.0.8 nested under a second package that pins it."""
    lock["packages"]["node_modules/optimist"] = entry(
        "optimist", "0.6.1", dependencies={"minimist": "~0.0.1"}
    )
    lock["packages"]["node_modules/optimist/node_modules/minimist"] = entry("minimist", "0.0.8")
    lock["packages"][""]["dependencies"]["optimist"] = "0.6.1"


def _two_copies_repo(tmp_path: Path) -> Path:
    repo = app_copy(tmp_path, _two_copies)
    pkg = json.loads((repo / "package.json").read_text("utf-8"))
    pkg["dependencies"]["optimist"] = "0.6.1"
    (repo / "package.json").write_text(json.dumps(pkg, indent=2), "utf-8")
    return repo


def test_every_affected_copy_is_upgraded_in_one_run(tmp_path: Path) -> None:
    checked: list[SandboxSpec] = []

    def ranges(spec: SandboxSpec) -> SandboxResult:
        checked.append(spec)
        return in_range()(spec)

    nested = "node_modules/optimist/node_modules/minimist"
    run = npm_run(both(bump("minimist", "1.2.8"), bump("minimist", "0.2.4", nested)))
    up = plan(findings()["minimist"], _two_copies_repo(tmp_path), run, ranges)
    assert sorted(c.command[3:] for c in checked) == [("0.2.4", "~0.0.1"), ("1.2.6", "^1.2.5")]
    assert [(c["path"], c["to"]) for c in up.lock["changes"]] == [
        ("node_modules/minimist", "1.2.8"),
        (nested, "0.2.4"),
    ]


def test_a_copy_whose_parent_blocks_it_names_that_parent(tmp_path: Path) -> None:
    def ranges(spec: SandboxSpec) -> SandboxResult:
        return in_range([spec.command[3] != "0.2.4"])(spec)

    with pytest.raises(NeedsHumanChoice, match=r"optimist@0.6.1 \(node_modules/optimist\)"):
        plan(findings()["minimist"], _two_copies_repo(tmp_path), never, ranges)


def _verify(sca: ScaFinding, lock_text: str) -> Any:
    finding = next(f for f, s in parse_osv(OSV.read_bytes(), "a", APP, "npm") if s == sca)
    job = Job("j", state=State.RETEST, remediation_attempts=1)
    patch = patch_with({"package-lock.json": lock_text})
    return verify_dependency_upgrade(
        finding,
        sca,
        job,
        APP,
        patch,
        regression(RegressionOutcome.PASS),
        runner=no_advisories,
        osv=TEST_OSV,
    )


def test_a_copy_left_behind_is_not_fixed_with_its_path() -> None:
    lock = json.loads((APP / "package-lock.json").read_text("utf-8"))
    bump("minimist", "1.2.8")(lock)
    lock["packages"]["node_modules/mkdirp/node_modules/minimist"] = entry("minimist", "1.2.5")
    result = _verify(findings()["minimist"], json.dumps(lock))
    assert result.outcome is VO.NOT_FIXED
    assert (
        "copies still affected (NOT_FIXED, D-108): node_modules/mkdirp/node_modules/minimist "
        "(1.2.5)" in result.gates[0].details
    )
    clean = copy.deepcopy(lock)
    del clean["packages"]["node_modules/mkdirp/node_modules/minimist"]
    result = _verify(findings()["minimist"], json.dumps(clean))
    assert result.gates[0].status == "pass", result.gates[0].details
    assert result.upgrade is not None and result.upgrade["to"] == "1.2.8"


def test_a_bundled_copy_left_behind_is_not_fixed_too(tmp_path: Path) -> None:
    """A copy inside another package's tarball can't be upgraded by npm: when it is the only
    affected one, a human chooses (beside an upgradable one, Gate 1 lists it: the test above)."""

    def bundled(lock: dict[str, Any]) -> None:
        lock["packages"]["node_modules/minimist"]["inBundle"] = True

    with pytest.raises(NeedsHumanChoice, match="ships inside another package"):
        plan(findings()["minimist"], app_copy(tmp_path, bundled), never, never)


def test_javascript_tests_that_use_the_package() -> None:
    assert exercising_tests(APP, ("lodash",), npm=True) == ["test/names.test.js"]
    assert exercising_tests(APP, ("minimist",), npm=True) == []
    assert exercising_tests(APP, ("lodash",)) == []  # Python's AST check: no .py tests here


# ---------- real npm (Node image, registry.npmjs.org) ----------


@pytest.fixture(scope="module")
def node_image(docker: None) -> str:
    from autosp.node.images import build_node_image
    from autosp.testplan import DEFAULT_NODE

    return build_node_image(DEFAULT_NODE)


def only_two_files(spec: SandboxSpec) -> SandboxResult:
    """The real run_relock, then: npm left exactly the two files (nothing installed or built)."""
    from autosp.sandbox.docker_runner import run_relock

    result = run_relock(spec)
    assert sorted(os.listdir(spec.workspace)) == ["package-lock.json", "package.json"]
    return result


def real(sca: ScaFinding, repo: Path, relocker: Any = only_two_files) -> Any:
    from autosp.sandbox import run

    return relock.plan_npm(sca, repo, major_jumps="allow", tests=JS, runner=run, relocker=relocker)


@pytest.mark.usefixtures("node_image")
def test_real_npm_direct_upgrade(tmp_path: Path) -> None:
    up = real(findings()["lodash"], app_copy(tmp_path))
    assert up.to_version == "4.18.0" and up.lock["tool"].startswith("npm 11.")
    assert [(c["package"], c["from"], c["to"]) for c in up.lock["changes"]] == [
        ("lodash", "4.17.20", "4.18.0")
    ]
    assert json.loads(up.patch.patched_files["package.json"])["dependencies"]["lodash"] == "4.18.0"


@pytest.mark.usefixtures("node_image")
def test_real_npm_transitive_upgrade_in_range(tmp_path: Path) -> None:
    up = real(findings()["minimist"], app_copy(tmp_path))
    assert list(up.patch.patched_files) == ["package-lock.json"]
    ((name, before, after),) = [(c["package"], c["from"], c["to"]) for c in up.lock["changes"]]
    assert (name, before) == ("minimist", "1.2.5") and semver_key(after) >= semver_key("1.2.6")


@pytest.mark.usefixtures("node_image")
def test_real_range_outside_goes_to_a_human_with_no_network_run(tmp_path: Path) -> None:
    def old_mkdirp(lock: dict[str, Any]) -> None:
        lock["packages"]["node_modules/mkdirp"] = entry(
            "mkdirp", "0.5.1", dependencies={"minimist": "0.0.8"}, bin={"mkdirp": "bin/cmd.js"}
        )
        lock["packages"]["node_modules/minimist"] = entry("minimist", "1.2.5")
        lock["packages"]["node_modules/mkdirp/node_modules/minimist"] = entry("minimist", "0.0.8")
        lock["packages"][""]["dependencies"]["mkdirp"] = "0.5.1"

    repo = app_copy(tmp_path, old_mkdirp)
    pkg = (repo / "package.json").read_text("utf-8").replace('"0.5.5"', '"0.5.1"')
    (repo / "package.json").write_text(pkg, "utf-8")
    with pytest.raises(NeedsHumanChoice, match=r"mkdirp@0.5.1 \(node_modules/mkdirp\) requires"):
        real(findings()["minimist"], repo, never)


# ---------- the whole pipeline ----------

OSV_418 = ROOT / "tests" / "fixtures" / "osv" / "osv_npm_lodash_4.18.0.json"
# lodash 4.18.0, as registry.npmjs.org lists it
SHA_418 = (
    "sha512-l1mfj2atMqndAHI3ls7XqPxEjV2J9ZkcNyHpoZA3r2T1LLwDB69jg"
    "kMWh71YKwhBbK0G2f4WSn05ahmQXVxupA=="
)


def _at_418(lock: dict[str, Any]) -> None:
    lock["packages"]["node_modules/lodash"] = {**entry("lodash", "4.18.0"), "integrity": SHA_418}
    lock["packages"][""]["dependencies"]["lodash"] = "4.18.0"


def _pipeline(
    postgres_dsn: str,
    tmp_path: Path,
    repo: Path,
    osv_file: Path,
    paths: tuple[str, ...] = ("package-lock.json", "src/*"),
) -> Any:
    from autosp.db import create_tenant, tenant_session
    from autosp.github.client import GitHubClient
    from autosp.node.images import build_node_image
    from autosp.pipeline import PipelineDeps, run_pipeline_osv
    from autosp.testplan import DEFAULT_NODE
    from tests.fake_github import fake_github
    from tests.test_pipeline_sca import config, no_models

    build_node_image(DEFAULT_NODE)
    tenant = uuid.uuid4()
    with tenant_session(postgres_dsn, tenant) as conn:
        create_tenant(conn, tenant, "npm")
    osv = json.loads(osv_file.read_text("utf-8"))
    osv["results"][0]["packages"] = osv["results"][0]["packages"][:1]  # lodash
    with fake_github() as gh:
        cfg = config(
            tenant,
            tmp_path,
            repo=repo,
            authorized_paths=paths,
            test_plan=JS,
        )
        deps = PipelineDeps(postgres_dsn, no_models, github=GitHubClient(gh.base_url, "tok"))
        (run,) = run_pipeline_osv(json.dumps(osv).encode(), cfg, deps).runs
        if not any(p.endswith("/pulls") for p in gh.paths("POST")):
            return run, None
        return run, (gh.body_of("POST", "/pulls")["body"], gh.body_of("POST", "/git/trees")["tree"])


def test_pipeline_upgrades_installs_and_tests_the_new_version(
    postgres_dsn: str, tmp_path: Path
) -> None:
    """lodash 4.18.0 (CVE-2026-2950) on npm_upgrade_app: npm re-locks to 4.18.1, the regression
    run installs it from the patched lock, the offline re-scan clears it, and a PR is opened."""
    repo = app_copy(tmp_path, _at_418)
    pkg = (repo / "package.json").read_text("utf-8").replace('"4.17.20"', '"4.18.0"')
    (repo / "package.json").write_text(pkg, "utf-8")
    run, sent = _pipeline(postgres_dsn, tmp_path, repo, OSV_418)
    assert run.verification is not None, run.notes
    assert run.verification.outcome is VO.VERIFIED_FIXED, run.verification.gates
    upgrade = run.verification.upgrade or {}
    installed = {p["name"]: p["version"] for p in upgrade["installed"]["packages"]}
    assert installed["lodash"] == "4.18.1"  # the regression run had the new version
    assert sent is not None
    body, tree = sent
    assert sorted(t["path"] for t in tree) == ["package-lock.json", "package.json"]
    assert "rewritten by npm 11." in body and "lodash: 4.18.0 -> 4.18.1" in body
    assert "hash-checked npm package(s) from the patched lock (Node 24" in body
    assert "tests importing the package: test/names.test.js" in run.verification.gates[2].details


def test_pipeline_new_advisory_in_the_chosen_version_goes_to_a_human(
    postgres_dsn: str, tmp_path: Path
) -> None:
    """The real lodash 4.17.20 finding: 4.18.0 clears its four advisories, but osv-scanner lists
    CVE-2026-2950 only for 4.17.23 and later, so the re-scan finds it new (D-040): no PR."""
    run, sent = _pipeline(postgres_dsn, tmp_path, APP, OSV)
    assert run.verification is not None, run.notes
    assert run.verification.outcome is VO.NEEDS_HUMAN_REVIEW
    assert "osv re-scan: the upgraded manifest has new advisories: lodash: CVE-2026-2950" in (
        " ".join(run.verification.gates[0].details)
    )
    assert sent is None
