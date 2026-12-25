"""pnpm and yarn 1 lock upgrades (Task 104, D-110, under D-108's conditions).

The unit tests script the manager's networked run. The Docker tests run autosp's pinned pnpm and
yarn (docker/node-test/managers.json) against registry.npmjs.org on testapps/node_pnpm_app and
node_yarn_app, and the whole pipeline with scripted (no) model responses.
"""

from __future__ import annotations

import json
import re
import shutil
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
import yaml

from autosp.ingest.sca import ScaFinding
from autosp.models import VerificationOutcome
from autosp.node import locks, relock, relock_pm
from autosp.remediate_deps import NeedsHumanChoice, UpgradeRefused, semver_key
from autosp.sandbox import SandboxResult, SandboxSpec
from tests.test_npm_relock import JS, OSV_418, SHA_418, findings, in_range, never

ROOT = Path(__file__).resolve().parents[1]
PNPM_APP = ROOT / "testapps" / "node_pnpm_app"
YARN_APP = ROOT / "testapps" / "node_yarn_app"
VO = VerificationOutcome
# minimist 1.2.8 and lodash 4.17.20, as registry.npmjs.org lists them
SHA_128 = (
    "sha512-2yyAR8qBkN3YuheJanUpWC5U3bb5osDywNB8RzDVlDwDHbocAJveq"
    "qj1u8+SVD7jkWT4yvsHCpWqqWqAxb0zCA=="
)
LODASH_SHA = (
    "sha512-PlhdFcillOINfeV7Ni6oF1TAEayyZBoZ8bcshTHqOYJYlrqzRK5ha"
    "gpagky5o4HfCzzd1TRkXPMFq6cKk9rGmA=="
)


@pytest.fixture(autouse=True)
def images_present(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> None:
    if not {"docker", "node_image", "postgres_dsn"} & set(request.fixturenames):
        monkeypatch.setattr(relock_pm, "image_present", lambda image: True)


def sca(package: str, lock: str) -> ScaFinding:
    return replace(findings()[package], manifest=lock)


def copy(tmp_path: Path, app: Path, pm: str | None = None) -> Path:
    repo = tmp_path / "repo"
    shutil.copytree(app, repo)
    if pm:
        pkg = json.loads((repo / "package.json").read_text("utf-8"))
        (repo / "package.json").write_text(json.dumps({**pkg, "packageManager": pm}, indent=2))
    return repo


def pnpm_minimist_128(doc: dict[str, Any]) -> None:
    doc["packages"]["minimist@1.2.8"] = {"resolution": {"integrity": SHA_128}}
    del doc["packages"]["minimist@1.2.5"]
    doc["snapshots"]["minimist@1.2.8"] = {}
    del doc["snapshots"]["minimist@1.2.5"]
    doc["snapshots"]["mkdirp@0.5.5"]["dependencies"]["minimist"] = "1.2.8"


def yarn_minimist_128(text: str) -> str:
    assert "minimist@" not in text  # autosp removed its entries, for yarn to resolve again
    return text + (
        '\nminimist@^1.2.5:\n  version "1.2.8"\n'
        '  resolved "https://registry.npmjs.org/minimist/-/minimist-1.2.8.tgz#c1a4"\n'
        f"  integrity {SHA_128}\n"
    )


def pnpm_run(
    edit: Callable[[dict[str, Any]], None], seen: list[SandboxSpec] | None = None, code: int = 0
) -> Callable[[SandboxSpec], SandboxResult]:
    def run(spec: SandboxSpec) -> SandboxResult:
        assert sorted(p.name for p in spec.workspace.iterdir()) == ["package.json", locks.PNPM]
        if seen is not None:
            seen.append(spec)
        path = spec.workspace / locks.PNPM
        doc = yaml.safe_load(path.read_text("utf-8"))
        edit(doc)
        path.write_text(yaml.safe_dump(doc, sort_keys=False), "utf-8")
        return SandboxResult(code, "", "ERR_PNPM boom" if code else "", False, 0.1, "x")

    return run


def yarn_run(
    edit: Callable[[str], str], seen: list[SandboxSpec] | None = None
) -> Callable[[SandboxSpec], SandboxResult]:
    def run(spec: SandboxSpec) -> SandboxResult:
        assert sorted(p.name for p in spec.workspace.iterdir()) == ["package.json", locks.YARN]
        if seen is not None:
            seen.append(spec)
        path = spec.workspace / locks.YARN
        path.write_text(edit(path.read_text("utf-8")), "utf-8")
        return SandboxResult(0, "", "", False, 0.1, "x")

    return run


def plan(s: ScaFinding, repo: Path, relocker: Any, runner: Any = None, **kw: Any) -> Any:
    return relock.plan_npm(
        s, repo, major_jumps=kw.get("major_jumps", "allow"), tests=JS,
        runner=runner or in_range(), relocker=relocker,
    )  # fmt: skip


# ---------- pnpm ----------


def test_pnpm_indirect_copy_within_its_parent_s_range(tmp_path: Path) -> None:
    seen: list[SandboxSpec] = []
    repo = copy(tmp_path, PNPM_APP)
    up = plan(sca("minimist", locks.PNPM), repo, pnpm_run(pnpm_minimist_128, seen), never)
    (spec,) = seen
    assert spec.command == (
        "node", "/opt/autosp/pm/pnpm-9/bin/pnpm.cjs", "update", "minimist", "--lockfile-only",
        "--ignore-scripts", "--no-save", "--registry=https://registry.npmjs.org/",
    )  # fmt: skip
    assert ("NPM_CONFIG_USERCONFIG", "/nonexistent/autosp-user-npmrc") in spec.env
    assert up.to_version == "1.2.8" and list(up.patch.patched_files) == [locks.PNPM]
    assert up.lock["tool"] == "pnpm 9.15.9" and up.lock["changes"] == [
        {"package": "minimist", "path": locks.PNPM, "from": "1.2.5", "to": "1.2.8"}
    ]


def test_pnpm_direct_pin_and_the_packagemanager_major(tmp_path: Path) -> None:
    """packageManager pnpm@10: autosp's pinned pnpm 10 runs, and never sees the field (pnpm 10
    and 11 fetch and run the exact version it names). package.json keeps it in the patch."""
    seen: list[SandboxSpec] = []
    repo = copy(tmp_path, PNPM_APP, "pnpm@10.12.1")

    def lodash_418(doc: dict[str, Any]) -> None:
        doc["importers"]["."]["dependencies"]["lodash"] = {
            "specifier": "4.18.0",
            "version": "4.18.0",
        }
        doc["packages"]["lodash@4.18.0"] = {"resolution": {"integrity": SHA_418}}
        doc["snapshots"]["lodash@4.18.0"] = {}
        del doc["packages"]["lodash@4.17.20"], doc["snapshots"]["lodash@4.17.20"]

    def check(spec: SandboxSpec) -> SandboxResult:
        given = json.loads((spec.workspace / "package.json").read_text("utf-8"))
        assert "packageManager" not in given and given["dependencies"]["lodash"] == "4.18.0"
        return pnpm_run(lodash_418, seen)(spec)

    up = plan(sca("lodash", locks.PNPM), repo, check)
    assert seen[0].command[1] == "/opt/autosp/pm/pnpm-10/bin/pnpm.cjs"
    assert up.lock["tool"] == "pnpm 10.34.10"
    new_pkg = json.loads(up.patch.patched_files["package.json"])
    assert new_pkg["dependencies"]["lodash"] == "4.18.0"
    assert new_pkg["packageManager"] == "pnpm@10.12.1"


def test_pnpm_copy_kept_by_its_parent_goes_to_a_human_naming_it(tmp_path: Path) -> None:
    repo = copy(tmp_path, PNPM_APP)
    with pytest.raises(NeedsHumanChoice, match=r"pnpm kept minimist@1.2.5 for mkdirp@0.5.5"):
        plan(sca("minimist", locks.PNPM), repo, pnpm_run(lambda doc: None))


def bump_mkdirp(doc: dict[str, Any]) -> None:
    pnpm_minimist_128(doc)
    doc["packages"]["mkdirp@0.5.6"] = doc["packages"].pop("mkdirp@0.5.5")
    doc["snapshots"]["mkdirp@0.5.6"] = doc["snapshots"].pop("mkdirp@0.5.5")
    doc["importers"]["."]["dependencies"]["mkdirp"]["version"] = "0.5.6"


def add_unneeded(doc: dict[str, Any]) -> None:
    pnpm_minimist_128(doc)
    doc["packages"]["left-pad@1.3.0"] = {"resolution": {"integrity": SHA_128}}
    doc["snapshots"]["left-pad@1.3.0"] = {}


def off_registry(doc: dict[str, Any]) -> None:
    pnpm_minimist_128(doc)
    doc["packages"]["minimist@1.2.8"]["resolution"] = {"tarball": "https://evil.example/m.tgz"}


def new_setting(doc: dict[str, Any]) -> None:
    pnpm_minimist_128(doc)
    doc["overrides"] = {"minimist": "1.2.8"}


def lodash_integrity(doc: dict[str, Any]) -> None:
    pnpm_minimist_128(doc)
    doc["packages"]["lodash@4.17.20"]["resolution"]["integrity"] = SHA_128


def new_root_dep(doc: dict[str, Any]) -> None:
    pnpm_minimist_128(doc)
    doc["importers"]["."]["dependencies"]["minimist"] = {"specifier": "^1.2.8", "version": "1.2.8"}


@pytest.mark.parametrize(
    ("edit", "want"),
    [
        (bump_mkdirp, r"changes the project's own entry"),
        (add_unneeded, r"left-pad@1.3.0 added"),
        (off_registry, r"evil.example"),
        (new_setting, r"changes lock settings"),
        (lodash_integrity, r"lodash@4.17.20 \(its integrity changed\)"),
        (new_root_dep, r"changes the project's own entry"),
    ],
)
def test_the_new_pnpm_lock_is_untrusted(tmp_path: Path, edit: Any, want: str) -> None:
    repo = copy(tmp_path, PNPM_APP)
    with pytest.raises(UpgradeRefused, match=want):
        plan(sca("minimist", locks.PNPM), repo, pnpm_run(edit))


def test_nothing_the_new_copies_don_t_need_changes_or_goes() -> None:
    def g(**nodes: dict[str, str]) -> locks.Graph:
        made = {
            i: locks.Node(i.split("@")[0], i.split("@")[1], "ab", deps) for i, deps in nodes.items()
        }
        return locks.Graph({k.split("@")[0]: k for k in nodes}, made, ())

    old = g(**{"a@1.0.0": {"t": "t@1.0.0"}, "t@1.0.0": {"b": "b@1.0.0"}, "b@1.0.0": {}})
    new = g(**{"a@1.0.0": {"t": "t@2.0.0"}, "t@2.0.0": {"c": "c@1.0.0"}, "c@1.0.0": {}})
    with pytest.raises(UpgradeRefused, match=r"b@1.0.0 removed"):
        relock_pm._compare(old, new, "t", locks.PNPM, ())
    new = g(**{"a@1.0.0": {"t": "t@2.0.0"}, "t@2.0.0": {"b": "b@1.0.0", "c": "c@1.0.0"},
               "b@1.0.0": {}, "c@1.0.0": {}})  # fmt: skip
    assert relock_pm._compare(old, new, "t", locks.PNPM, ()) == [
        {"package": "t", "path": locks.PNPM, "from": "1.0.0", "to": "2.0.0"},
        {"package": "c", "path": locks.PNPM, "from": None, "to": "1.0.0"},  # what 2.0.0 needs
    ]


def test_pnpm_failure_and_a_rewritten_package_json_are_errors(tmp_path: Path) -> None:
    repo = copy(tmp_path, PNPM_APP)
    with pytest.raises(UpgradeRefused, match="`pnpm 9.15.9 update` failed: ERR_PNPM boom"):
        plan(sca("minimist", locks.PNPM), repo, pnpm_run(pnpm_minimist_128, code=1))

    def rewrite(spec: SandboxSpec) -> SandboxResult:
        result = pnpm_run(pnpm_minimist_128)(spec)
        (spec.workspace / "package.json").write_text("{}", "utf-8")
        return result

    with pytest.raises(UpgradeRefused, match="pnpm changed package.json"):
        plan(sca("minimist", locks.PNPM), repo, rewrite)


@pytest.mark.parametrize("name", ["pnpm-workspace.yaml", ".pnpmfile.cjs"])
def test_pnpm_settings_files_are_refused_before_any_run(tmp_path: Path, name: str) -> None:
    repo = copy(tmp_path, PNPM_APP)
    (repo / name).write_text("x", "utf-8")
    with pytest.raises(UpgradeRefused, match=f"{re.escape(name)}: its settings would not reach"):
        plan(sca("minimist", locks.PNPM), repo, never)


def test_the_finding_must_name_the_repo_s_lock(tmp_path: Path) -> None:
    repo = copy(tmp_path, PNPM_APP)
    with pytest.raises(UpgradeRefused, match="root pnpm-lock.yaml only"):
        plan(sca("minimist", "package-lock.json"), repo, never)
    (repo / "package-lock.json").write_text("{}", "utf-8")
    with pytest.raises(UpgradeRefused, match="more than one lock file"):
        plan(sca("minimist", locks.PNPM), repo, never)


# ---------- yarn 1 ----------


def test_yarn_indirect_copy_resolved_again_within_its_range(tmp_path: Path) -> None:
    seen: list[SandboxSpec] = []
    ranges: list[SandboxSpec] = []

    def scripted_range(spec: SandboxSpec) -> SandboxResult:
        ranges.append(spec)
        return in_range()(spec)

    repo = copy(tmp_path, YARN_APP)
    up = plan(sca("minimist", locks.YARN), repo, yarn_run(yarn_minimist_128, seen), scripted_range)
    assert ranges[0].command[-2:] == ("1.2.6", "^1.2.5")  # mkdirp's range, from yarn.lock
    assert seen[0].command == (
        "node", "/opt/autosp/pm/yarn-1/bin/yarn.js", "install", "--ignore-scripts",
        "--non-interactive", "--no-progress", "--no-default-rc", "--registry",
        "https://registry.npmjs.org/",
    )  # fmt: skip
    assert up.to_version == "1.2.8" and up.lock["tool"] == "yarn 1.22.22"
    assert up.lock["changes"] == [
        {"package": "minimist", "path": locks.YARN, "from": "1.2.5", "to": "1.2.8"}
    ]


def test_yarn_parent_range_excluding_the_fix_goes_to_a_human_with_no_network_run(
    tmp_path: Path,
) -> None:
    repo = copy(tmp_path, YARN_APP)
    with pytest.raises(NeedsHumanChoice, match=r"mkdirp@0.5.5 requires \^1.2.5"):
        plan(sca("minimist", locks.YARN), repo, never, in_range([False]))


def test_the_new_yarn_lock_is_untrusted(tmp_path: Path) -> None:
    repo = copy(tmp_path, YARN_APP)

    def also_lodash(text: str) -> str:
        return (
            yarn_minimist_128(text)
            .replace('version "4.17.20"', 'version "4.17.21"')
            .replace("lodash-4.17.20.tgz", "lodash-4.17.21.tgz")
        )

    with pytest.raises(UpgradeRefused, match=r"lodash@4.17.20 removed; lodash@4.17.21 added"):
        plan(sca("minimist", locks.YARN), repo, yarn_run(also_lodash))


# ---------- the verifier reads pnpm and yarn locks ----------


def test_gate1_reads_every_copy_in_pnpm_and_yarn_locks() -> None:
    p = (PNPM_APP / locks.PNPM).read_text("utf-8")
    y = (YARN_APP / locks.YARN).read_text("utf-8")
    assert relock.npm_copies(p, "minimist", locks.PNPM) == {"minimist@1.2.5": "1.2.5"}
    assert relock.npm_copies(y, "lodash", locks.YARN) == {"lodash@4.17.20": "4.17.20"}


# ---------- Docker: the pinned managers against registry.npmjs.org ----------


@pytest.fixture(scope="module")
def node_image(docker: None) -> str:
    from autosp.node.images import build_node_image
    from autosp.testplan import DEFAULT_NODE

    return build_node_image(DEFAULT_NODE)


def two_files(spec: SandboxSpec) -> SandboxResult:
    """The real run_relock; pnpm leaves exactly the two files (nothing installed)."""
    from autosp.sandbox.docker_runner import run_relock

    result = run_relock(spec)
    if "pnpm" in spec.command[1]:
        assert sorted(p.name for p in spec.workspace.iterdir()) == ["package.json", locks.PNPM]
    return result


def real(s: ScaFinding, repo: Path) -> Any:
    from autosp.sandbox import run

    return relock.plan_npm(s, repo, major_jumps="allow", tests=JS, runner=run, relocker=two_files)


@pytest.mark.usefixtures("node_image")
@pytest.mark.parametrize(
    ("app", "pm", "tool"),
    [
        (PNPM_APP, None, "pnpm 9.15.9"),
        (PNPM_APP, "pnpm@10.0.0", "pnpm 10.34.10"),
        (PNPM_APP, "pnpm@11.0.0", "pnpm 11.29.1"),
        (YARN_APP, None, "yarn 1.22.22"),
    ],
)
def test_real_managers_upgrade_direct_and_indirect(
    tmp_path: Path, app: Path, pm: str | None, tool: str
) -> None:
    lock = locks.PNPM if app == PNPM_APP else locks.YARN
    up = real(sca("lodash", lock), copy(tmp_path / "direct", app, pm))
    assert up.to_version == "4.18.0" and up.lock["tool"] == tool
    assert json.loads(up.patch.patched_files["package.json"])["dependencies"]["lodash"] == "4.18.0"
    up = real(sca("minimist", lock), copy(tmp_path / "indirect", app, pm))
    assert list(up.patch.patched_files) == [lock] and semver_key(up.to_version) >= semver_key(
        "1.2.6"
    )
    assert [c["package"] for c in up.lock["changes"]] == ["minimist"]


# ---------- the whole pipeline ----------


def at_418(repo: Path, lock: str) -> None:
    """lodash 4.18.0 (CVE-2026-2950, fixed in 4.18.1) in the repo's lock and package.json."""
    text = (repo / lock).read_text("utf-8").replace(LODASH_SHA, SHA_418)
    text = re.sub(r"4\.17\.20(\.tgz)?#[0-9a-f]+", r"4.18.0\1", text).replace("4.17.20", "4.18.0")
    (repo / lock).write_text(text, "utf-8")
    pkg = (
        (repo / "package.json")
        .read_text("utf-8")
        .replace('"lodash": "4.17.20"', '"lodash": "4.18.0"')
    )
    (repo / "package.json").write_text(pkg, "utf-8")


@pytest.mark.parametrize("app", [PNPM_APP, YARN_APP])
def test_pipeline_upgrades_installs_and_tests_from_pnpm_and_yarn(
    postgres_dsn: str, tmp_path: Path, app: Path
) -> None:
    """The lodash finding in each lock: the manager re-locks to 4.18.1, the regression run installs
    it from the patched lock, the offline osv re-scan of that lock clears it, a PR is opened."""
    from tests.test_npm_relock import _pipeline

    lock = locks.PNPM if app == PNPM_APP else locks.YARN
    repo = copy(tmp_path, app)
    at_418(repo, lock)
    osv = json.loads(OSV_418.read_text("utf-8"))
    osv["results"][0]["source"]["path"] = f"/src/{lock}"
    osv_file = tmp_path / "osv.json"
    osv_file.write_text(json.dumps(osv), "utf-8")
    run, sent = _pipeline(postgres_dsn, tmp_path, repo, osv_file, (lock, "src/*"))
    assert run.verification is not None, run.notes
    assert run.verification.outcome is VO.VERIFIED_FIXED, run.verification.gates
    upgrade = run.verification.upgrade or {}
    installed = {p["name"]: p["version"] for p in upgrade["installed"]["packages"]}
    assert installed["lodash"] == "4.18.1"  # the regression run had the new version
    assert sent is not None
    body, tree = sent
    assert sorted(t["path"] for t in tree) == sorted([lock, "package.json"])
    assert "lodash: 4.18.0 -> 4.18.1" in body
    assert (
        "rewritten by pnpm 9.15.9" if lock == locks.PNPM else "rewritten by yarn 1.22.22"
    ) in body
