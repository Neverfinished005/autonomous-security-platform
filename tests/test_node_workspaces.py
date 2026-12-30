"""Task 116 part 3 (D-125): npm, pnpm and yarn 1 monorepos. The operator picks the package; the
root lock is checked as before; links stay inside the repo; a fix to a shared package also runs the
suites of the packages that use it."""

import json
import shutil
import uuid
from dataclasses import replace
from pathlib import Path, PurePosixPath

import pytest

from autosp.agents.blue import BluePatch
from autosp.agents.model_client import FakeModelClient, ModelClient, ToolCall
from autosp.check_repo import NOT_READY, READY, check
from autosp.deps import DepsError
from autosp.github.client import GitHubClient
from autosp.models import VerificationOutcome
from autosp.node import locks, npm, workspaces
from autosp.node.images import build_node_image
from autosp.pipeline import PipelineDeps, run_pipeline
from autosp.testing import _dependents
from autosp.testplan import TestPlan, TestSetupError, plan_for
from autosp.unittest_output import UnitTestRun
from tests.fake_github import fake_github
from tests.test_pipeline import config, tenant  # noqa: F401  (tenant is a fixture)

VO = VerificationOutcome
APP = Path(__file__).resolve().parents[1] / "testapps" / "node_workspace_app"
LINUX = npm.Platform()
DB, API, WEB, DOCS = (f"packages/{p}" for p in ("db", "api", "web", "docs"))
PLAN = TestPlan(
    "node", language="javascript", dependencies=("auto",), workspace=DB,
    workspace_tests=((API, "node", ()), (WEB, "node", ()), (DOCS, "none", ())),
)  # fmt: skip


@pytest.fixture(params=["npm", "pnpm", "yarn"])
def repo(request: pytest.FixtureRequest, tmp_path: Path) -> Path:
    """The same monorepo with each manager's lock."""
    return with_lock(tmp_path / "repo", request.param)


def with_lock(dest: Path, manager: str) -> Path:
    shutil.copytree(APP, dest, ignore=shutil.ignore_patterns("node_modules", "locks"))
    extra = {"npm": (), "pnpm": ("pnpm-lock.yaml", "pnpm-workspace.yaml"), "yarn": ("yarn.lock",)}
    if manager != "npm":
        (dest / "package-lock.json").unlink()
    for name in extra[manager]:
        shutil.copy(APP / "locks" / name, dest / name)
    return dest


# ---------- the lock and the layout, no Docker ----------


def test_only_what_the_tested_packages_need_is_installed(repo: Path) -> None:
    lock = npm.read_lock(repo, LINUX, (DB, API, WEB))
    placed = {p.path: p.spec for p in lock.packages}
    assert placed["node_modules/ms"] == "ms@2.1.3"
    assert placed[f"node_modules/.autosp/ws/{API}/node_modules/ms"] == "ms@2.0.0"
    assert "node_modules/better-sqlite3" in placed
    assert dict(lock.links) == {"node_modules/@shop/db": DB, "node_modules/@shop/api": API}
    just_docs = npm.read_lock(repo, LINUX, (DOCS,))
    assert dict(just_docs.links) == {"node_modules/@shop/db": DB}
    assert not [p for p in just_docs.packages if p.spec == "ms@2.0.0"]


def test_a_monorepo_with_no_setting_is_refused_with_the_setting(repo: Path) -> None:
    with pytest.raises(DepsError) as exc:
        npm.read_lock(repo, LINUX)
    assert "workspace" in str(exc.value)


def test_a_package_the_repo_does_not_list_is_refused(repo: Path) -> None:
    (repo / "elsewhere").mkdir()
    with pytest.raises(DepsError, match="not a workspace package"):
        npm.read_lock(repo, LINUX, ("elsewhere",))


def test_every_installed_package_keeps_its_hash_check(repo: Path) -> None:
    for name in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock"):
        if (repo / name).exists():
            text = (repo / name).read_text()
            i = text.index("sha512-", text.index("better-sqlite3"))
            (repo / name).write_text(text[:i] + "sha1-" + text[i + 7 :])
    with pytest.raises(DepsError, match="sha512|sha1"):
        npm.read_lock(repo, LINUX, (DB,))


def test_a_package_folder_that_is_a_link_is_refused(repo: Path, tmp_path: Path) -> None:
    """Never link outside the repo, whatever the lock or the tree says."""
    outside = tmp_path / "outside"
    shutil.move(repo / DB, outside)
    (repo / DB).symlink_to(outside)
    with pytest.raises(DepsError):
        npm.read_lock(repo, LINUX, (API,))


@pytest.mark.parametrize("target", ["../outside", "/etc", "packages/../../x", "node_modules/x", ""])
def test_a_lock_that_links_outside_the_repo_is_refused(tmp_path: Path, target: str) -> None:
    repo = with_lock(tmp_path / "repo", "npm")
    data = json.loads((repo / "package-lock.json").read_text())
    data["packages"]["node_modules/@shop/db"]["resolved"] = target
    (repo / "package-lock.json").write_text(json.dumps(data))
    with pytest.raises(DepsError):
        npm.read_lock(repo, LINUX, (API,))


@pytest.mark.parametrize("ref", ["link:../../../outside", "link:/etc", "file:../db"])
def test_a_pnpm_lock_that_links_outside_the_repo_is_refused(tmp_path: Path, ref: str) -> None:
    repo = with_lock(tmp_path / "repo", "pnpm")
    lock = repo / "pnpm-lock.yaml"
    assert "link:../db" in lock.read_text()
    lock.write_text(lock.read_text().replace("link:../db", ref))
    with pytest.raises(DepsError):
        npm.read_lock(repo, LINUX, (API,))


@pytest.mark.parametrize("pattern", ["../*", "packages/**", "/abs", "packages/..", "{a,b}/*"])
def test_yarn_workspace_patterns_that_are_not_plain_are_refused(
    tmp_path: Path, pattern: str
) -> None:
    repo = with_lock(tmp_path / "repo", "yarn")
    data = json.loads((repo / "package.json").read_text())
    data["workspaces"] = [pattern]
    (repo / "package.json").write_text(json.dumps(data))
    with pytest.raises(DepsError, match="not understood"):
        workspaces.paths(repo)


def test_a_registry_package_can_not_take_the_place_of_a_link(tmp_path: Path) -> None:
    repo = with_lock(tmp_path / "repo", "npm")
    lock = npm.read_lock(repo, LINUX, (API,))
    (tmp_path / "tree" / "node_modules" / "@shop" / "db").mkdir(parents=True)
    with pytest.raises(DepsError, match="both a package and a workspace link"):
        workspaces.place(repo, tmp_path / "tree", lock)


def test_links_are_relative_and_end_inside_the_repo_copy(repo: Path, tmp_path: Path) -> None:
    lock = npm.read_lock(repo, LINUX, (API, WEB))
    copy = tmp_path / "copy"
    shutil.copytree(repo, copy)
    workspaces.place(repo, copy, lock)
    links = [p for p in (copy / "node_modules").rglob("*") if p.is_symlink()]
    assert links and all(p.resolve().is_relative_to(copy.resolve()) for p in links)
    assert (copy / "node_modules/@shop/db").resolve() == (copy / DB).resolve()
    assert (copy / "node_modules/.autosp/own").read_text() == f"{API}\n"


def test_who_uses_a_package(repo: Path) -> None:
    assert workspaces.dependents(repo, [f"{DB}/src/index.js"], DB) == ([API, DOCS, WEB], [])
    assert workspaces.dependents(repo, [f"{WEB}/src/index.js"], WEB) == ([], [])
    # the picked package's own suite runs anyway; a changed one that isn't picked runs too
    assert workspaces.dependents(repo, [f"{DB}/src/index.js"], API) == ([DB, DOCS, WEB], [])
    assert workspaces.dependents(repo, ["shared.js"], DB) == ([], ["shared.js"])


def test_a_pnpm_import_is_checked_against_its_own_package(tmp_path: Path) -> None:
    repo = with_lock(tmp_path / "repo", "pnpm")
    after = {f"{WEB}/src/index.js": ("", 'require("ms"); require("@shop/api");')}
    (line,) = locks.undeclared(repo, after)
    assert "imports ms" in line
    assert locks.undeclared(repo, {f"{API}/src/index.js": ("", 'require("ms");')}) == []


# ---------- settings ----------


def settings(tmp_path: Path, text: str, language: str = "javascript") -> TestPlan:
    runner = "node" if language == "javascript" else "unittest"
    policy = tmp_path / "p.toml"
    policy.write_text(f'[default]\nlanguage = "{language}"\ntest_runner = "{runner}"\n' + text)
    return plan_for(tmp_path, None, None, path=policy)


def test_the_operator_picks_the_package(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"workspaces": ["packages/*"]}')
    assert settings(tmp_path, "").workspace == ""
    plan = settings(
        tmp_path,
        'dependencies = "auto"\nworkspace_package = "packages/db"\n'
        'workspace_tests = { "packages/api" = ["jest", "-i"], "packages/docs" = ["none"] }',
    )
    assert plan.workspace == DB and plan.command()[:5] == (
        "sh", "-c", 'cd "$1" && shift && exec "$@"', "autosp-cd", DB)  # fmt: skip
    other = plan.for_package(API)
    assert other is not None and (other.runner, other.args, other.workspace) == (
        "jest", ("-i",), API)  # fmt: skip
    assert plan.for_package(WEB) is None
    assert plan.command("autosp_red")[0] == "node"  # autosp's own tests stay at the root


@pytest.mark.parametrize(
    "text",
    [
        'workspace_package = "packages/db"',  # no dependencies
        'dependencies = "auto"\nworkspace_tests = { "packages/api" = ["node"] }',
        'dependencies = "auto"\nworkspace_package = "../db"',
        'dependencies = "auto"\nworkspace_package = "/db"',
        'dependencies = "auto"\nworkspace_package = "packages/db; true"',
        'dependencies = "auto"\nworkspace_package = "node_modules/x"',
        'dependencies = "auto"\nworkspace_package = "autosp_red"',
        'dependencies = "auto"\nworkspace_package = 3',
        'dependencies = "auto"\nworkspace_package = "a"\nworkspace_tests = { "b" = "node" }',
        'dependencies = "auto"\nworkspace_package = "a"\nworkspace_tests = { "b" = [] }',
        'dependencies = "auto"\nworkspace_package = "a"\nworkspace_tests = { "b" = ["ava"] }',
        'dependencies = "auto"\nworkspace_package = "a"\nworkspace_tests = { "b" = ["none", "x"] }',
        'dependencies = "auto"\nworkspace_package = "."\nworkspace_tests = { "b" = ["node"] }',
    ],
)
def test_unclear_workspace_settings_are_refused(tmp_path: Path, text: str) -> None:
    with pytest.raises(TestSetupError):
        settings(tmp_path, text)


def test_workspaces_are_for_javascript(tmp_path: Path) -> None:
    with pytest.raises(TestSetupError):
        settings(tmp_path, 'dependencies = "auto"\nworkspace_package = "a"', "python")


# ---------- the packages that use a changed one ----------


def ran(n: int = 1, failures: int = 0, timed_out: bool = False) -> UnitTestRun:
    return UnitTestRun(n, failures, 0, 0, 1 if failures else 0, timed_out, "")


def patch_of(*files: str) -> BluePatch:
    patch = object.__new__(BluePatch)
    object.__setattr__(patch, "patched_files", dict.fromkeys(files, "x"))
    return patch


def test_every_user_of_a_changed_package_is_run_or_named() -> None:
    changed = patch_of(f"{DB}/src/index.js")
    good = _dependents(APP, changed, PLAN, lambda patched, plan: ran())
    assert good[0] == [] and good[1] == [] and len(good[2]) == 3
    broken = _dependents(APP, changed, PLAN, lambda patched, plan: ran(failures=int(patched)))
    assert len(broken[0]) == 2 and broken[1] == []
    fewer = _dependents(APP, changed, PLAN, lambda patched, plan: ran(1 if patched else 2))
    assert len(fewer[0]) == 2
    gone = _dependents(APP, changed, PLAN, lambda patched, plan: ran(timed_out=patched))
    assert len(gone[0]) == 2 and "did not run" in gone[0][0]
    red = _dependents(APP, changed, PLAN, lambda patched, plan: ran(failures=1))
    assert red[0] == [] and len(red[1]) == 2  # nothing to compare with: a person
    unset = _dependents(APP, changed, replace(PLAN, workspace_tests=()), lambda p, q: ran())
    assert unset[0] == [] and len(unset[1]) == 3
    outside = _dependents(APP, patch_of("shared.js"), PLAN, lambda p, q: ran())
    assert "no workspace package" in outside[1][0]


def test_folders_both_users_write_into_are_made_first(repo: Path) -> None:
    """CI runs autosp as a normal user: a folder the sandbox user made can't take autosp's links."""
    lock = npm.read_lock(repo, LINUX, (DB, API, WEB))
    made = workspaces.shared_folders(lock)
    for path, _ in lock.links:
        folder = str(PurePosixPath(path).parent)
        assert folder == "node_modules" or folder in made
    assert made == sorted(made, key=lambda p: (p.count("/"), p))
    assert "node_modules" not in made and all(p.startswith("node_modules/") for p in made)


# ---------- real Docker ----------


@pytest.mark.usefixtures("docker")
def test_check_repo_on_every_kind_of_lock(repo: Path) -> None:
    build_node_image("24")
    report = check(repo, PLAN, "s")
    assert report.exit_code == READY, report.render()
    steps = {s.name: s.detail for s in report.steps}
    assert "workspace package packages/db" in steps["test plan"]
    assert steps[f"workspace {API}"].startswith("ran=2") and f"workspace {WEB}" in steps
    assert "workspace users" not in steps


@pytest.mark.usefixtures("docker")
def test_check_repo_names_users_with_no_suite_and_suites_that_fail(tmp_path: Path) -> None:
    build_node_image("24")
    repo = with_lock(tmp_path / "repo", "npm")
    (repo / WEB / "test" / "web.test.js").write_text("throw new Error('broken before');")
    report = check(repo, replace(PLAN, workspace_tests=((WEB, "node", ()),)), "s")
    assert report.exit_code == NOT_READY and WEB in report.cause
    steps = {s.name: s.detail for s in report.steps}
    assert API in steps["workspace users"] and DOCS in steps["workspace users"]


MODULE = f"{DB}/src/index.js"
BUILT = "db.prepare(`SELECT id, name FROM users WHERE name = '${name}'`).all()"
GOOD = 'db.prepare("SELECT id, name FROM users WHERE name = ?").all(name)'
REPRO = """\
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { open, findUsers } = require("../packages/db/src/index.js");
const PAYLOAD = "x' OR '1'='1";

test("the name is data", () => assert.deepEqual(findUsers(open(), PAYLOAD), []));
"""
FIXES = {
    "parameters": (PLAN, [(BUILT, GOOD)], VO.VERIFIED_FIXED),
    # right in its own package, whose suite passes; the packages that use it break
    "breaks-a-user": (
        PLAN, [(BUILT, GOOD + ".map((user) => user.name)")], None),
    # correct, but nobody said how to test the packages that use it
    "users-not-listed": (
        replace(PLAN, workspace_tests=()), [(BUILT, GOOD)], VO.NEEDS_HUMAN_REVIEW),
}  # fmt: skip


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("fix", sorted(FIXES))
def test_the_whole_pipeline_on_a_shared_package(
    postgres_dsn: str,
    tenant: uuid.UUID,  # noqa: F811
    tmp_path: Path,
    fix: str,
) -> None:
    plan, edits, outcome = FIXES[fix]
    fixed = (APP / MODULE).read_text("utf-8")
    line = next(n for n, x in enumerate(fixed.splitlines(), 1) if BUILT in x)
    for old, new in edits:
        assert fixed.count(old) == 1
        fixed = fixed.replace(old, new)
    where = {"artifactLocation": {"uri": MODULE}, "region": {"startLine": line}}
    rules = [{"id": "sqli", "properties": {"tags": ["CWE-89"]}}]
    sarif = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "test", "rules": rules}},
            "results": [{"ruleId": "sqli", "level": "error", "message": {"text": "SQL"},
                         "locations": [{"physicalLocation": where}]}],
        }],
    }  # fmt: skip

    def make(stage: str) -> ModelClient:
        if stage == "red":
            return FakeModelClient([
                ToolCall("write_test", {"filename": "repro.test.cjs", "content": REPRO}),
                ToolCall("run_tests", {}),
                ToolCall("finish", {"hypothesis": "SQL from the name", "confidence": 0.9}),
            ])  # fmt: skip
        return FakeModelClient([
            ToolCall("read_file", {"path": MODULE}),
            ToolCall("write_file", {"path": MODULE, "content": fixed}),
            ToolCall("run_tests", {}),
            ToolCall("finish", {"root_cause": "SQL from strings", "residual_concerns": "-"}),
        ])  # fmt: skip

    build_node_image("24")
    with fake_github() as gh:
        cfg = config(tenant, tmp_path, repo=APP, project_id="node-workspace-app",
                     authorized_paths=("packages/*",), test_plan=plan)  # fmt: skip
        deps = PipelineDeps(dsn=postgres_dsn, model_factory=make,
                            github=GitHubClient(gh.base_url, gh.installation_token))  # fmt: skip
        result = run_pipeline(json.dumps(sarif).encode(), cfg, deps)
        prs = [r for r in gh.requests if r.method == "POST" and r.path.endswith("/pulls")]
    (one,) = result.runs
    if outcome is None:  # the regression run stopped it before the gates
        assert one.verification is None and prs == [], one.notes
        assert any("packages/api: ran=2" in n for n in one.notes), one.notes
        return
    assert one.verification is not None, one.notes
    gates = [(g.gate, g.status, g.details) for g in one.verification.gates]
    assert one.verification.outcome is outcome, json.dumps(gates, indent=1)
    assert len(prs) == (1 if outcome is VO.VERIFIED_FIXED else 0)
