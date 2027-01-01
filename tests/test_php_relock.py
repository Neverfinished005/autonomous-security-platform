"""Task 120 (D-136): Composer upgrades. What is refused, what goes to a person, and one real one."""

from __future__ import annotations

import json
import shutil
import uuid
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from autosp.db import create_tenant, tenant_session
from autosp.evidence_pack import dependency_lines
from autosp.github.client import GitHubClient
from autosp.ingest.sca import ScaFinding, parse_osv
from autosp.models import VerificationOutcome as VO
from autosp.php import relock
from autosp.php.images import build_php_image
from autosp.pipeline import PipelineDeps, run_pipeline_osv
from autosp.remediate_deps import NeedsHumanChoice, UpgradeRefused, composer_key, plan_upgrade
from autosp.report import lock_lines
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.testplan import TestPlan
from tests.fake_github import fake_github
from tests.test_pipeline_sca import config, no_models

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "testapps" / "php_upgrade_app"
OSV = ROOT / "tests" / "fixtures" / "osv" / "osv_composer_real.json"
PHP = TestPlan("phpunit", language="php", dependencies=("auto",))
PSR7, NEW, SHA = "guzzlehttp/psr7", "2.12.3", "b" * 40
Lock = dict[str, Any]


def finding(repo: Path = APP) -> ScaFinding:
    ((_, sca),) = parse_osv(OSV.read_bytes(), "a", repo, "Packagist")
    return sca


def entry(name: str, version: str, repo: str = "", sha: str = SHA, **extra: Any) -> dict[str, Any]:
    home = repo or name
    url = f"https://api.github.com/repos/{home}/zipball/{sha}"
    return {"name": name, "version": version, "type": "library",
            "dist": {"type": "zip", "url": url, "reference": sha}, **extra}  # fmt: skip


def at(lock: Lock, name: str) -> dict[str, Any]:
    return next(e for s in ("packages", "packages-dev") for e in lock[s] if e["name"] == name)


def upgrade(lock: Lock, version: str = NEW) -> None:
    old = at(lock, PSR7)
    old.update(entry(PSR7, version, "guzzle/psr7"), source={})


def composer(*edits: Callable[[Lock], None], seen: list[SandboxSpec] | None = None) -> Any:
    """A Composer that writes the upgrade and then whatever else `edits` do."""

    def runner(spec: SandboxSpec) -> SandboxResult:
        if seen is not None:
            seen.append(spec)
            assert sorted(p.name for p in spec.workspace.iterdir()) == [
                "composer.json", "composer.lock"]  # fmt: skip
            sent = json.loads((spec.workspace / "composer.json").read_text("utf-8"))
            assert "scripts" not in sent and sent["config"] == {"platform": {"php": "8.3.38"}}
        path = spec.workspace / "composer.lock"
        lock = json.loads(path.read_text("utf-8"))
        upgrade(lock)
        for edit in edits:
            edit(lock)
        path.write_text(json.dumps(lock), "utf-8")
        return SandboxResult(0, "", "", False, 1.0, "c")

    return runner


def says(code: int, text: str) -> Any:
    return lambda spec: SandboxResult(code, "", text, False, 1.0, "c")


@pytest.fixture(autouse=True)
def image_built(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(relock, "image_present", lambda image: True)


def plan(relocker: Any, repo: Path = APP, major_jumps: str = "allow") -> Any:
    return relock.plan_composer(
        finding(repo), repo, major_jumps=major_jumps, tests=PHP, relocker=relocker
    )


def app(tmp_path: Path) -> Path:
    return Path(shutil.copytree(APP, tmp_path / "app"))


def rewrite(repo: Path, name: str, edit: Callable[[Lock], None]) -> Path:
    data = json.loads((repo / name).read_text("utf-8"))
    edit(data)
    (repo / name).write_text(json.dumps(data), "utf-8")
    return repo


# ---------- versions ----------


def test_composer_order_of_versions() -> None:
    order = ["1.0.0-alpha1", "v1.0.0-beta.2", "1.0.0-RC1", "1.0", "1.0.0-p1", "1.0.1", "v1.10.0"]
    assert sorted(reversed(order), key=composer_key) == order
    assert composer_key("v2.4.4") == composer_key("2.4.4.0")
    for branch in ("dev-main", "2.x-dev", "abc"):
        with pytest.raises(UpgradeRefused):
            composer_key(branch)


def test_the_smallest_version_that_clears_every_advisory() -> None:
    """2.4.5 clears one of the five, 2.10.2 three, 2.12.1 four."""
    seen: list[SandboxSpec] = []
    got = plan(composer(seen=seen))
    assert (got.from_version, got.to_version, got.major_jump) == ("2.4.4", NEW, 0)
    command = seen[0].command
    assert f"{PSR7}:{NEW}" in command
    assert {"--no-install", "--no-scripts", "--no-plugins"} <= set(command)
    assert list(got.patch.patched_files) == ["composer.lock"]
    assert got.lock["changes"] == [{"package": PSR7, "from": "2.4.4", "to": NEW, "commit": SHA}]


# ---------- refused before Composer runs ----------


def never(spec: SandboxSpec) -> SandboxResult:
    raise AssertionError("Composer must not run")


@pytest.mark.parametrize(
    ("name", "edit", "why"),
    [
        ("composer.json", lambda d: d.update(repositories=[
            {"type": "vcs", "url": "https://git.example.test/x"}]), "https://git.example.test/x"),
        ("composer.json", lambda d: d.update(
            repositories={"own": {"type": "path", "url": "../lib"}}), "../lib"),
        ("composer.lock", lambda d: at(d, "psr/http-message").update(
            dist={"type": "zip", "url": "https://files.example.test/a.zip"}, source={}),
         "psr/http-message: not on github.com"),
        ("composer.lock", lambda d: at(d, PSR7).update(version="2.4.3"), "at 2.4.3, the finding"),
    ],
)  # fmt: skip
def test_what_cannot_be_done_safely_is_refused_by_name(
    tmp_path: Path, name: str, edit: Any, why: str
) -> None:
    repo = rewrite(app(tmp_path), name, edit)
    with pytest.raises(UpgradeRefused) as refused:
        plan(never, repo)
    assert why in str(refused.value) and not isinstance(refused.value, NeedsHumanChoice)


def test_only_the_root_lock_and_a_built_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(UpgradeRefused, match="root composer.lock only"):
        relock.plan_composer(replace(finding(), manifest="tools/composer.lock"), APP,
                             major_jumps="allow", tests=PHP, relocker=never)  # fmt: skip
    monkeypatch.setattr(relock, "image_present", lambda image: False)
    with pytest.raises(UpgradeRefused, match="setup-test-images"):
        plan(never)


# ---------- Composer's own answer ----------


def test_a_range_that_excludes_the_fix_goes_to_a_person_and_a_failure_is_an_error() -> None:
    blocked = "Your requirements could not be resolved to an installable set.\n - a/b requires x ^1"
    with pytest.raises(NeedsHumanChoice, match=r"never widens a range.*a/b requires x \^1"):
        plan(says(2, blocked))
    with pytest.raises(UpgradeRefused, match="composer update` failed: curl error 6") as refused:
        plan(says(100, "curl error 6"))
    assert not isinstance(refused.value, NeedsHumanChoice)


LISTED = (
    "Your requirements could not be resolved to an installable set. Root composer.json requires "
    "guzzlehttp/psr7 ^2.4, but these were not loaded, because they are affected by security "
    "advisories"
)


def test_a_version_packagist_lists_itself_is_passed_over_for_the_next_lowest() -> None:
    asked: list[str] = []

    def runner(spec: SandboxSpec) -> SandboxResult:
        command = spec.command
        asked.append(command[command.index("--with") + 1])
        assert ("--prefer-lowest" in command) == (len(asked) == 2)
        if len(asked) == 1:
            return SandboxResult(2, "", LISTED, False, 1.0, "c")
        later = composer(lambda d: at(d, PSR7).update(version="2.13.4"))
        return later(spec)  # type: ignore[no-any-return]

    got = plan(runner)
    assert asked == [f"{PSR7}:{NEW}", f"{PSR7}:>={NEW},<3", f"{PSR7}:2.13.4"]
    assert got.to_version == "2.13.4"
    assert got.lock["skipped"] == f"{NEW}: packagist.org lists it as affected"
    assert any("passed over 2.12.3" in line for line in lock_lines({"lock": got.lock}))


def test_with_no_version_packagist_calls_safe_a_person_chooses() -> None:
    with pytest.raises(NeedsHumanChoice, match="affected by security advisories"):
        plan(says(2, LISTED))


# ---------- the new lock is untrusted ----------


@pytest.mark.parametrize(
    ("edit", "why"),
    [
        (lambda d: at(d, "sebastian/diff").update(entry("sebastian/diff", "7.9.0")),
         "changes what guzzlehttp/psr7 does not need: sebastian/diff"),
        (lambda d: d["packages"].append(entry("evil/new", "1.0.0")), "evil/new - -> 1.0.0"),
        (lambda d: d["packages-dev"].remove(at(d, "sebastian/diff")), "-> removed"),
        (lambda d: at(d, PSR7).update(entry(PSR7, NEW, "someone/psr7")), "now from someone/psr7"),
        (lambda d: at(d, PSR7).update(dist={"type": "zip", "url": "https://x.test/a.zip"}),
         "not on github.com"),
        (lambda d: at(d, "psr/http-message").update(
            entry("psr/http-message", "0.9.0", "php-fig/http-message")), "a downgrade"),
        (lambda d: at(d, "psr/http-message").update(autoload={"files": ["x.php"]}),
         "same version, other content"),
        (lambda d: d.update({"minimum-stability": "dev"}), "changes minimum-stability"),
        (lambda d: d.update({"content-hash": "0" * 32}), "out of date with composer.json"),
        (lambda d: (at(d, PSR7)["require"].update({"evil/plug": "*"}),
                    d["packages"].append({**entry("evil/plug", "1.0.0"),
                                          "type": "composer-plugin"})), "a new Composer plugin"),
        (lambda d: (d["packages-dev"].append(at(d, PSR7)), d["packages"].remove(at(d, PSR7))),
         "moved to packages-dev"),
    ],
)  # fmt: skip
def test_a_lock_that_changes_more_than_it_should_is_refused(edit: Any, why: str) -> None:
    with pytest.raises(UpgradeRefused) as refused:
        plan(composer(edit))
    assert why in str(refused.value) and not isinstance(refused.value, NeedsHumanChoice)


def test_an_empty_setting_written_the_other_way_is_the_same() -> None:
    assert plan(composer(lambda d: d.update({"stability-flags": []}))).to_version == NEW


def test_only_the_changed_packages_differ_in_the_new_lock() -> None:
    """Composer refreshes dates and links of packages it leaves alone: those stay as they were."""
    refreshed = plan(composer(lambda d: at(d, "psr/http-message").update(time="2030-01-01")))
    old = json.loads((APP / "composer.lock").read_text("utf-8"))
    new = json.loads(refreshed.patch.patched_files["composer.lock"])
    assert [c["package"] for c in refreshed.lock["changes"]] == [PSR7]
    assert at(new, PSR7)["version"] == NEW
    at(old, PSR7).clear()
    at_new = at(new, PSR7)
    at_new.clear()
    assert new == old


def test_what_the_new_version_needs_may_come_with_it() -> None:
    def needs(lock: Lock) -> None:
        at(lock, PSR7)["require"]["acme/new"] = "^1"
        lock["packages"].append(entry("acme/new", "1.2.0"))

    changed = plan(composer(needs)).lock["changes"]
    assert [(c["package"], c["from"], c["to"]) for c in changed] == [
        ("acme/new", None, "1.2.0"), (PSR7, "2.4.4", NEW)]  # fmt: skip


def test_choices_for_a_person() -> None:
    def dependency_major(lock: Lock) -> None:
        at(lock, "psr/http-message").update(
            entry("psr/http-message", "9.0.0", "php-fig/http-message")
        )

    with pytest.raises(NeedsHumanChoice, match="new major version of: psr/http-message"):
        plan(composer(dependency_major))
    with pytest.raises(NeedsHumanChoice, match="Composer chose 2.4.5, still affected"):
        plan(composer(lambda d: at(d, PSR7).update(version="2.4.5")))


def test_a_major_jump_follows_the_tenants_setting() -> None:
    old = replace(finding(), current_version="1.0.0")
    with pytest.raises(NeedsHumanChoice, match="needs review"):
        relock._major(old, "2.4.5", "review", "")
    relock._major(old, "2.4.5", "allow", "")


def test_the_evidence_pack_lists_composer_packages() -> None:
    record = {"sources": [{"path": "composer.lock", "sha256": "ab" * 32}], "php": "8.4",
              "composer": [{"name": PSR7, "version": NEW, "commit": SHA}]}  # fmt: skip
    text = "\n".join(dependency_lines([{"assessment_id": "a-1", "dependencies": record}]))
    assert "a-1: 1 Composer packages from composer.lock (abababababababab), checked by commit" in (
        text
    )


# ---------- a test must use the package (D-012a) ----------


@pytest.mark.parametrize(
    ("code", "uses"),
    [
        ("use GuzzleHttp\\Psr7\\Uri;\n", True),
        ("use GuzzleHttp\\Psr7\\{Uri, Utils};\n", True),
        ("$x = new \\GuzzleHttp\\Psr7\\Uri('/');\n", True),
        ("// use GuzzleHttp\\Psr7\\Uri;\n", False),
        ("/*\nuse GuzzleHttp\\Psr7\\Uri;\n*/\n", False),
        ("use GuzzleHttp\\Psr7Extra\\Uri;\n", False),
        ("use Links\\LinkBuilder;\n", False),
    ],
)
def test_which_tests_use_the_package(tmp_path: Path, code: str, uses: bool) -> None:
    repo = app(tmp_path)
    (repo / "tests" / "LinkBuilderTest.php").write_text("<?php\n" + code, "utf-8")
    (repo / "src" / "Other.php").write_text("<?php\nuse GuzzleHttp\\Psr7\\Uri;\n", "utf-8")
    assert relock.tests_using(repo, PSR7) == (["tests/LinkBuilderTest.php"] if uses else [])


# ---------- the real thing ----------


@pytest.fixture
def pinned_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    """Composer also asks packagist.org for newer advisories and refuses those versions. That
    answer changes from day to day, so only this test turns it off; the product never does."""
    assert not any("SECURITY" in k or "POLICY" in k for k, _ in relock.ENV)
    monkeypatch.setattr(relock, "ENV", (*relock.ENV, ("COMPOSER_NO_SECURITY_BLOCKING", "1")))


def pipeline(dsn: str, tmp_path: Path, repo: Path) -> tuple[Any, Any]:
    build_php_image("8.4")
    tenant = uuid.uuid4()
    with tenant_session(dsn, tenant) as conn:
        create_tenant(conn, tenant, "composer")
    with fake_github() as gh:
        cfg = config(tenant, tmp_path, repo=repo, authorized_paths=("composer.lock", "src/*"),
                     test_plan=PHP)  # fmt: skip
        deps = PipelineDeps(dsn, no_models, github=GitHubClient(gh.base_url, "tok"))
        (run,) = run_pipeline_osv(OSV.read_bytes(), cfg, deps).runs
        if not any(p.endswith("/pulls") for p in gh.paths("POST")):
            return run, None
        tree = gh.body_of("POST", "/git/trees")["tree"]
        return run, (gh.body_of("POST", "/pulls")["body"], tree)


@pytest.mark.usefixtures("docker", "pinned_answers")
def test_a_real_upgrade_from_finding_to_pull_request(postgres_dsn: str, tmp_path: Path) -> None:
    run, sent = pipeline(postgres_dsn, tmp_path, APP)
    assert run.verification is not None, run.notes
    assert run.verification.outcome is VO.VERIFIED_FIXED, run.verification.gates
    installed = {p["name"]: p for p in run.verification.upgrade["installed"]["composer"]}
    assert installed[PSR7]["version"].lstrip("v") == NEW and len(installed[PSR7]["commit"]) == 40
    body, tree = sent
    assert [t["path"] for t in tree] == ["composer.lock"]
    assert f"{PSR7}: 2.4.4 -> {NEW}" in body and "each checked by its commit (PHP 8.4" in body
    assert run.verification.rescan["finding_rechecked"] is True
    assert run.verification.rescan["finding_still_reported"] == []


@pytest.mark.usefixtures("docker", "pinned_answers")
def test_a_real_upgrade_no_test_uses_goes_to_a_person(postgres_dsn: str, tmp_path: Path) -> None:
    repo = app(tmp_path)
    test = repo / "tests" / "LinkBuilderTest.php"
    code = test.read_text("utf-8").replace("use GuzzleHttp\\Psr7\\Uri;\n", "")
    test.write_text(code.replace("(new Uri($link))->getQuery()", "parse_url($link)['query']"))
    run, sent = pipeline(postgres_dsn, tmp_path, repo)
    assert run.verification.outcome is VO.NEEDS_HUMAN_REVIEW and sent is None
    assert any("no test exercises the package" in d for d in run.verification.gates[2].details)


def test_the_planner_sends_composer_findings_here(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[Any] = []

    def planned(sca: ScaFinding, repo: Path, **kw: Any) -> None:
        asked.append((sca.package, kw["tests"].image))

    monkeypatch.setattr(relock, "plan_composer", planned)
    plan_upgrade(finding(), APP, tests=PHP)
    assert asked == [(PSR7, PHP.image)]
