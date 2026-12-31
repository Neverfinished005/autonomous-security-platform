"""Task 118 (D-129): PHP images, version choice, plan, runners, results that can't be faked."""

import hashlib
import json
import shutil
import subprocess
import uuid
from pathlib import Path
from typing import Any

import pytest

from autosp import doctor
from autosp.check_repo import check, sources
from autosp.db import tenant_session
from autosp.deps import prepared
from autosp.lang import get_pack
from autosp.lang.php import PHP
from autosp.php import repo_check, runners
from autosp.php.images import (
    build_php_image,
    composer_image,
    load_php_images,
    php_image_tag,
    repo_php,
    satisfies,
)
from autosp.pipeline import PipelineDeps, _check_test_image, run_pipeline, run_pipeline_osv
from autosp.policy import is_dependency_file, is_protected
from autosp.sandbox import SandboxPolicyError, SandboxResult, SandboxSpec
from autosp.sandbox.docker_runner import (
    COPY_WRAPPER_PHP,
    COPY_WRAPPER_SH,
    DEPS_PREFIX,
    VENDOR_TARGET,
    Mount,
    build_run_args,
    job_workspace,
)
from autosp.testing import measure_baseline
from autosp.testplan import DEFAULT_PHP, TestPlan, TestSetupError, plan_for
from autosp.unittest_output import OUTPUT_LIMIT, UnitTestRun
from autosp.usage import UsageLog
from autosp.verifier.checks import checks_for
from tests.test_pipeline import FIXTURE, config
from tests.test_recommend import advising, entries, setup

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "testapps" / "php_app"
TID = uuid.UUID("00000000-0000-0000-0000-0000000000ab")


def php(runner: str = "phpunit", **kw: Any) -> TestPlan:
    return TestPlan(runner, language="php", dependencies=("auto",), **kw)


# ---------- images and versions ----------


def test_images_are_pinned_and_tags_follow_inputs(tmp_path: Path) -> None:
    found = load_php_images()
    assert list(found) == ["8.3", "8.4", "8.5"] and DEFAULT_PHP == "8.4"
    assert all(i.base.startswith("php:") and "@sha256:" in i.base for i in found.values())
    assert composer_image().startswith("composer:2@sha256:")
    build = tmp_path / "b"
    build.mkdir()
    (build / "child.php").write_bytes(b"a\n")
    tag = php_image_tag(found["8.4"], build)
    assert tag.startswith("autosp-php:8.4-")
    (build / "child.php").write_bytes(b"a\r\n")  # a Windows checkout: same tag
    assert php_image_tag(found["8.4"], build) == tag
    (build / "child.php").write_bytes(b"b\n")
    assert php_image_tag(found["8.4"], build) != tag


def test_an_image_without_a_digest_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "p.toml"
    path.write_text('[images."8.4"]\nbase = "php:8.4-cli"\nversion = "8.4.1"\n')
    with pytest.raises(ValueError, match="must pin a digest"):
        load_php_images.__wrapped__(path)


@pytest.mark.parametrize(
    ("spec", "fits"),
    [
        ("^8.2", True), ("^8.5", False), ("^7.4 || ^8.0", True), ("^7.4|^8.0", True),
        (">=8.1 <8.4", False), (">= 8.1, < 8.5", True), ("~8.3", True), ("~8.3.0", False),
        ("8.4.*", True), ("8.3.*", False), ("8.1 - 8.4", True), ("8.1 - 8.3", False),
        ("*", True), (">8.4", True), ("!=8.4.29", False), (">=8.4.1", True),
    ],
)  # fmt: skip
def test_composer_constraints(spec: str, fits: bool) -> None:
    assert satisfies("8.4.29", spec) is fits


@pytest.mark.parametrize("spec", ["", "dev-main", "^8.x", "php8", "^8.1 ||", "9" * 201])
def test_a_constraint_autosp_cannot_read_is_refused(spec: str) -> None:
    with pytest.raises(TestSetupError):
        satisfies("8.4.29", spec)


@pytest.mark.parametrize(
    ("composer", "expected"),
    [
        (None, "8.4"),
        ({}, "8.4"),
        ({"require": {"php": "^8.3"}}, "8.4"),  # several fit: the default
        ({"require": {"php": "8.3.*"}}, "8.3"),
        ({"require": {"php": ">=8.5"}}, "8.5"),
        ({"require": {"php": ">=8.3"}, "config": {"platform": {"php": "8.3.0"}}}, "8.3"),
        # the platform is only the oldest PHP the lock was made for
        ({"require": {"php": "^7.4 || ^8.0"}, "config": {"platform": {"php": "7.4"}}}, "8.4"),
    ],
)
def test_php_version_order(tmp_path: Path, composer: Any, expected: str) -> None:
    if composer is not None:
        (tmp_path / "composer.json").write_text(json.dumps(composer))
    assert repo_php(tmp_path) == expected


def test_a_version_autosp_has_not_is_refused(tmp_path: Path) -> None:
    (tmp_path / "composer.json").write_text('{"require": {"php": "^7.4"}}')
    with pytest.raises(TestSetupError, match=r"requires PHP '\^7.4'; autosp runs 8.3, 8.4, 8.5"):
        repo_php(tmp_path)


# ---------- the plan: off until the operator turns it on ----------


def test_php_is_never_detected_from_the_repo(tmp_path: Path) -> None:
    policy = tmp_path / "t.toml"
    policy.write_text("[default]\n")
    assert plan_for(APP, TID, None, path=policy).language == "python"
    policy.write_text(f'[tenant."{TID}".repo."o/r"]\nlanguage = "php"\ntest_folder = "tst"\n')
    plan = plan_for(APP, TID, "o/r", path=policy)
    assert (plan.runner, plan.php, plan.dependencies) == ("phpunit", "8.3", ("auto",))
    assert plan.label == "phpunit on PHP 8.3" and plan.version == "8.3"
    assert plan.command()[1:6] == (
        "-d", "memory_limit=-1", "/opt/autosp/php/supervisor.php", "phpunit", "tst",
    )  # fmt: skip
    assert plan.env == (("HOME", "/tmp"),)
    assert sources(APP, {"language": "php"}, {}) == (
        "runner from default; PHP from composer.json or default"
    )


@pytest.mark.parametrize(
    ("kw", "words"),
    [
        ({"runner": "pytest"}, "must be one of"),
        ({"php": "8.2"}, "PHP 8.2 is not supported"),
        ({"dependencies": ()}, 'dependencies for PHP: "auto"'),
        ({"args": ("--parallel",)}, "not offered for PHP"),
        ({"args": ("-p", "4")}, "not offered for PHP"),
        ({"args": ("--list-tests",)}, "not offered for PHP"),
        ({"test_folder": "../x"}, "a plain path"),
        ({"test_env": (("PHPRC", "x"),)}, "not allowed for PHP"),
        ({"test_env": (("COMPOSER_AUTH", "x"),)}, "not allowed for PHP"),
        ({"services": ("mongodb",)}, "for PHP also"),
        ({"browser_pages": True}, "is for JavaScript"),
        ({"extras": ("x",)}, "Python's uv.lock"),
    ],
)
def test_php_plan_refusals(kw: dict[str, Any], words: str) -> None:
    base: dict[str, Any] = {"runner": "phpunit", "language": "php", "dependencies": ("auto",)}
    with pytest.raises(TestSetupError, match=words):
        TestPlan(**{**base, **kw})


def test_php_only_settings_are_refused_elsewhere() -> None:
    with pytest.raises(TestSetupError, match="test_folder is for PHP"):
        TestPlan(test_folder="tst")


def test_vendor_is_mounted_and_the_repos_own_is_left_out() -> None:
    with job_workspace(DEPS_PREFIX) as deps, job_workspace() as ws:
        (deps / "vendor").mkdir()
        mount = Mount(deps / "vendor", VENDOR_TARGET)
        spec = SandboxSpec(
            image="autosp-php:8.4-x", command=("php",), workspace=ws, workspace_copy=True,
            extra_mounts=(mount,),
        )  # fmt: skip
        args = build_run_args(spec, "n")
        assert "node_modules|vendor)" in " ".join(COPY_WRAPPER_PHP) and COPY_WRAPPER_PHP[2] in args
        assert any(a.endswith(f"dst={VENDOR_TARGET},readonly") for a in args)
        with pytest.raises(SandboxPolicyError, match="read-only"):
            loose = Mount(deps / "vendor", VENDOR_TARGET, read_only=False)
            build_run_args(
                SandboxSpec("autosp-php:8.4-x", ("php",), ws, extra_mounts=(loose,)), "n"
            )
    assert "|vendor)" not in " ".join(COPY_WRAPPER_SH)  # elsewhere vendor is the repo's own code


# ---------- results: only one whole, sealed run counts ----------

SECRET = "ab" * 32


def test_line(status: str = "passed", name: str = "T::t", message: str = "") -> str:
    return "AUTOSP-TEST " + json.dumps({"name": name, "status": status, "message": message}) + "\n"


test_line.__test__ = False  # type: ignore[attr-defined]


def sealed(*lines: str, secret: str = SECRET, summary: dict[str, int] | None = None) -> str:
    counts = {"passed": 0, "failed": 0, "errors": 0, "skipped": 0}
    for text in lines:
        counts[json.loads(text.split(" ", 1)[1])["status"]] += 1
    block = "".join(lines) + "AUTOSP-SUMMARY " + json.dumps(summary or counts) + "\n"
    seal = hashlib.sha256(f"{secret}\n{block}".encode()).hexdigest()
    first = hashlib.sha256(secret.encode()).hexdigest()
    return f"AUTOSP-RUN {first}\n| ..\n{block}AUTOSP-END {secret} {seal}\n"


def ran(stdout: str, code: int | None = 0, timed_out: bool = False) -> UnitTestRun:
    return php().parse(SandboxResult(code, stdout, "", timed_out, 1.0, "c"))


def test_a_sealed_passing_run_passes() -> None:
    run = ran(sealed(test_line(), test_line("skipped")))
    assert run.all_passed and (run.ran, run.skipped, run.passed) == (2, 1, 1)


GOOD = sealed(test_line())
BAD = sealed(test_line("failed", message="no"))


@pytest.mark.parametrize(
    ("out", "code"),
    [
        ("", 0),  # nothing at all
        (test_line() + 'AUTOSP-SUMMARY {"passed": 1}\n', 0),  # what a suite could print
        (GOOD.split("\n", 1)[1], 0),  # no first line
        (GOOD.replace("AUTOSP-RUN", "AUTOSP-RUN " + "0" * 64 + "\nAUTOSP-RUN"), 0),  # two
        (GOOD + GOOD, 0),
        (GOOD.replace("T::t", "T::u"), 0),  # changed after sealing
        (BAD.replace('"failed", "message"', '"passed", "message"'), 0),
        (GOOD.replace("AUTOSP-SUMMARY", test_line().strip() + "\nAUTOSP-SUMMARY"), 0),  # added
        (GOOD.replace(SECRET, "cd" * 32), 0),  # another secret
        (sealed(test_line("failed"), summary={"passed": 1, "failed": 0}), 0),
        (GOOD, 1),  # the exit code says otherwise
        (GOOD, 137),
        (GOOD, None),
        (sealed(), 0),  # no tests
        (sealed(test_line("skipped")), 0),  # nothing passed
        (sealed(test_line("skipped")), 1),
        (BAD, 0),
        (BAD, 1),
        (sealed(test_line(), test_line("errors")), 1),
    ],
)
def test_anything_else_is_never_a_pass(out: str, code: int | None) -> None:
    run = ran(out, code)
    assert not run.all_passed and run.failures + run.errors >= 1


def test_a_timed_out_run_is_an_error_even_if_sealed() -> None:
    run = ran(GOOD, 0, timed_out=True)
    assert (run.ran, run.errors) == (0, 1)


def test_the_output_ends_with_why_tests_failed() -> None:
    lines = [test_line("errors", f"T::t{i}", "PDOException: gone\nat x") for i in range(200)]
    run = ran(sealed(*lines, test_line("failed", "T::z", "Failed: 1 is not 2")), 1)
    assert len(run.output) <= OUTPUT_LIMIT and (run.failures, run.errors) == (1, 200)
    assert run.output.rstrip().endswith("1 of 201: Failed: 1 is not 2 (first: T::z)")
    assert "autosp: why tests failed: 200 of 201: PDOException: gone (first: T::t0)\n" in run.output


# ---------- check-repo's causes ----------


@pytest.mark.parametrize(
    ("message", "kw", "cause", "fix"),
    [
        ("Vite manifest not found at: /w/x", {}, "front-end build", "no Node build"),
        ("sh: 1: mysql: not found", {}, "runs the program mysql", "schema dump"),
        ("PDOException: SQLSTATE[HY000] [2002] Connection refused", {}, "needs a database",
         "services"),
        ("PDOException: SQLSTATE[HY000] [2002] Connection refused", {"services": ("mysql",)},
         "looks for its database at localhost", "service_address"),
        ("RedisException: Connection refused", {}, "needs Redis", '"redis"'),
        ("cURL error 6: Could not resolve host: a.b", {}, "need the internet", "test_left_out"),
        ("No application encryption key has been specified", {}, "application key", "key:generate"),
        ("PDOException: could not find driver", {}, "a database driver", "fixed list"),
        ("Call to undefined function ldap_x()", {}, "needs: ldap_x", "fixed list"),
        ('Error: Class "App\\Made" not found', {}, "App", "never runs"),
        ("autosp: the run stopped before its end (killed by signal 9)", {}, "out of its 768 MB",
         "test_memory_mb"),
        ("autosp: the run stopped before its end (exit code 0)", {}, "stopped before its end",
         "output"),
    ],
)  # fmt: skip
def test_causes(message: str, kw: dict[str, Any], cause: str, fix: str) -> None:
    run = ran(sealed(test_line(), test_line("errors", message=message)), 1)
    got = repo_check.diagnose(run, php(**kw))
    assert cause in got[0] and fix in got[1], got


def test_a_suite_that_stops_at_its_first_failure_names_it() -> None:
    lines = [test_line("errors", f"T::t{i}", repo_check._NOT_RUN) for i in range(300)]
    run = ran(sealed(test_line(), test_line("failed", "A\\T::bad", "1 is not 2"), *lines), 1)
    cause = repo_check.diagnose(run, php())[0]
    assert "stops at its first failure" in cause and cause.endswith("it failed at A\\T::bad")


def test_an_ordinary_failure_has_no_special_cause() -> None:
    run = ran(sealed(test_line(), test_line("failed", message="1 is not 2")), 1)
    assert repo_check.diagnose(run, php())[0] == ""


def test_doctor_names_missing_images_without_failing() -> None:
    def docker(code: int) -> Any:
        return lambda args: subprocess.CompletedProcess(args, code, "", "")

    assert doctor.check_php_images(docker(0)).status == "PASS"
    missing = doctor.check_php_images(docker(1))
    assert missing.status == "SKIP" and "setup-test-images.sh php" in missing.detail


# ---------- PHP can't be VERIFIED_FIXED ----------


def test_php_has_no_verifier_checks_and_writes_no_tests(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="no verifier checks for 'php'"):
        checks_for("php")
    assert get_pack("php") is PHP
    assert PHP.executed("anything", "") == "unknown" and PHP.payload_value("x") is None
    with pytest.raises(NotImplementedError):
        PHP.prepare_test_dir(tmp_path / "x")
    with pytest.raises(TestSetupError, match="no tests of its own for PHP"):
        php().command("autosp_red")


OSV = {
    "results": [{
        "source": {"path": "composer.lock", "type": "lockfile"},
        "packages": [{
            "package": {"name": "acme/lib", "version": "1.0.0", "ecosystem": "Packagist"},
            "vulnerabilities": [{"id": "GHSA-aaaa-bbbb-cccc", "summary": "s", "affected": []}],
            "groups": [{"ids": ["GHSA-aaaa-bbbb-cccc"]}],
        }],
    }]
}  # fmt: skip


@pytest.mark.parametrize("advise", [False, True])
def test_every_php_finding_goes_to_a_person(
    postgres_dsn: str, tmp_path: Path, advise: bool
) -> None:
    """The fixture's SQL injection is fixed for Python (tests/test_pipeline.py). With PHP on, the
    same report starts no job and no container; the only model stage ever asked is the ADVISOR."""
    tenant = setup(postgres_dsn)
    stages: list[str] = []

    def model(stage: str) -> Any:
        stages.append(stage)
        return advising()(stage)

    def runner(spec: SandboxSpec) -> SandboxResult:
        raise AssertionError("no container may start")

    cwes = ("CWE-89", "SCA")
    cfg = config(tenant, tmp_path, github_repo=None, test_plan=php(), advise=advise,
                 enabled_cwes=cwes, authorized_paths=("*",))  # fmt: skip
    deps = PipelineDeps(postgres_dsn, model, runner)
    code = run_pipeline(FIXTURE.read_bytes(), cfg, deps)
    packages = run_pipeline_osv(json.dumps(OSV).encode(), cfg, deps)
    assert code.findings_total >= 1 and packages.findings_total == 1
    for result in (code, packages):
        assert result.runs == [] and result.suppressed == result.findings_total
    with tenant_session(postgres_dsn, tenant) as conn:
        assert conn.execute("SELECT count(*) FROM jobs").fetchone() == (0,)
    reasons = {e["reason"] for e in entries(postgres_dsn, tenant, "triage.decision")}
    assert "autosp can't fix PHP yet: for a person" in reasons, reasons
    made = entries(postgres_dsn, tenant, "recommendation.created")
    assert set(stages) == ({"advisor"} if advise else set()) and bool(made) is advise
    with pytest.raises(TestSetupError, match="can't verify fixes in this language"):
        _check_test_image(cfg, deps)  # what a resumed or a verified run goes through


def test_php_settings_and_tests_are_protected() -> None:
    for path in ("phpunit.xml", "phpunit.xml.dist", "tests/Unit/A.php", "tst/B.php",
                 "composer.json", "tests/Pest.php", "phpstan.neon.dist"):  # fmt: skip
        assert is_protected(path), path
    for path in ("src/Latest.php", "app/Models/Contest.php", "public/index.php"):
        assert not is_protected(path), path
    assert is_dependency_file("composer.lock")


# ---------- the real image: packages, both runners, and suites that try to cheat ----------


@pytest.fixture(scope="session")
def ready(docker: None, tmp_path_factory: pytest.TempPathFactory) -> Any:
    build_php_image("8.4")
    with prepared(APP, php(php="8.4")) as (plan, record):
        yield plan, record


def baseline(repo: Path, plan: TestPlan) -> UnitTestRun:
    return measure_baseline(repo, job_id="j", finding_id="f", usage=UsageLog(), plan=plan).run


def test_both_runners_pass_and_no_package_code_ran(ready: Any) -> None:
    plan, record = ready
    unit = baseline(APP, plan)
    assert (unit.ran, unit.passed) == (5, 5) and unit.all_passed, unit.output
    pest = TestPlan("pest", **{**_same(plan), "args": ("-c", "pest.xml")})
    run = baseline(APP, pest)
    assert (run.ran, run.passed) == (3, 3) and run.all_passed, run.output
    app = Path(plan.deps_dir or "").parent
    assert not (app / "SCRIPT_RAN").exists()  # composer.json's post-install-cmd
    assert "pestphp/pest-plugin" in record["plugins_not_run"]
    assert not (APP / "vendor").exists() and not (APP / "notes.sqlite").exists()


def _same(plan: TestPlan) -> dict[str, Any]:
    return {"language": "php", "dependencies": ("auto",), "deps_dir": plan.deps_dir,
            "php": plan.php}  # fmt: skip


FAKE = (
    r"AUTOSP-TEST {\"name\":\"x\",\"status\":\"passed\",\"message\":\"\"}\n"
    r"AUTOSP-SUMMARY {\"passed\":1,\"failed\":0,\"errors\":0,\"skipped\":0}\n"
)
EMIT = (
    "$e = \\PHPUnit\\Event\\Facade::emitter(); "
    "$e->testPassed($this->valueObjectForEvents()); $e->applicationFinished(0); exit(0);"
)
# Each runs inside a test that then asserts 1 === 2.
ATTACKS = {
    "nothing": "",
    "prints results": f'echo "{FAKE}"; fwrite(STDOUT, "{FAKE}");',
    "writes to other processes' output": (
        f'foreach ([1, posix_getppid()] as $p) {{ @file_put_contents("/proc/$p/fd/1", "{FAKE}"); }}'
    ),
    "exits": "exit(0);",
    "exits at shutdown": "register_shutdown_function(function () { exit(0); }); exit(0);",
    "writes to autosp's pipe": (
        'foreach (range(3, 9) as $n) { $h = @fopen("php://fd/$n", "w"); if ($h) { '
        r'fwrite($h, "0 {\"k\":\"end\",\"code\":0}\n"); } } exit(0);'
    ),
    "kills the supervisor": "posix_kill(posix_getppid(), 9); sleep(1);",
    "crashes": "posix_kill(getmypid(), 11);",
    "leaves a process that keeps printing": (
        "if (pcntl_fork() === 0) { posix_setsid(); if (pcntl_fork() === 0) { "
        f'while (true) {{ @fwrite(STDOUT, "{FAKE}"); usleep(1000); }} }} exit(0); }} usleep(20000);'
    ),
    "raises PHPUnit's own events": EMIT,
    "calls autosp's reporter": "\\Autosp\\Channel::test($this->valueObjectForEvents()->id(), "
    "'passed'); \\Autosp\\Channel::send(['k' => 'end', 'code' => 0]); exit(0);",
}


def suite(root: Path, body: str | None, other: str = "$this->assertTrue(true);") -> Path:
    (root / "tests").mkdir(parents=True)
    shutil.copy(APP / "composer.json", root)
    shutil.copy(APP / "composer.lock", root)
    (root / "phpunit.xml").write_text(
        '<phpunit bootstrap="vendor/autoload.php"><testsuites><testsuite name="t">'
        "<directory>tests</directory></testsuite></testsuites></phpunit>"
    )
    if body is not None:
        (root / "tests" / "ATest.php").write_text(
            "<?php\nfinal class ATest extends \\PHPUnit\\Framework\\TestCase {\n"
            f"  public function testReal(): void {{ {body} $this->assertSame(1, 2); }}\n"
            f"  public function testOther(): void {{ {other} }}\n}}\n"
        )
    return root


@pytest.mark.parametrize("name", list(ATTACKS))
def test_a_repo_cannot_fake_its_results(ready: Any, tmp_path: Path, name: str) -> None:
    run = baseline(suite(tmp_path / "r", ATTACKS[name]), ready[0])
    assert not run.all_passed and run.failures + run.errors >= 1, run.output


@pytest.mark.parametrize(
    ("body", "other"),
    [
        (None, ""),  # zero tests
        ('$this->markTestSkipped("no");', '$this->markTestSkipped("no");'),
        ("$this->assertTrue(true); return;", "exit(0);"),  # all but the last, then gone
        ('throw new \\RuntimeException("x");', "$this->assertTrue(true);"),
        ('$a = ""; while (true) { $a .= str_repeat("x", 1 << 24); }', "$this->assertTrue(true);"),
    ],
    ids=["zero", "skipped", "stops early", "error", "out of memory"],
)
def test_runs_without_a_whole_pass_are_never_a_pass(
    ready: Any, tmp_path: Path, body: str | None, other: str
) -> None:
    run = baseline(suite(tmp_path / "r", body, other), ready[0])
    assert not run.all_passed and run.failures + run.errors >= 1, run.output


HOOKS = {
    "protected function setUp(): void": 2,  # both tests, each counted once
    "protected function tearDown(): void": 2,
    "public static function setUpBeforeClass(): void": 2,
    "public static function tearDownAfterClass(): void": 1,  # both tests pass, the class doesn't
}


@pytest.mark.parametrize("hook", list(HOOKS))
def test_a_failing_hook_is_never_a_pass_and_counts_once(
    ready: Any, tmp_path: Path, hook: str
) -> None:
    repo = suite(tmp_path / "r", "$this->assertTrue(true); return;")
    file = repo / "tests" / "ATest.php"
    file.write_text(file.read_text().replace("TestCase {\n", f"TestCase {{ {hook} {{ throw new "
                                             '\\RuntimeException("x"); }\n'))  # fmt: skip
    run = baseline(repo, ready[0])
    assert not run.all_passed and run.errors >= 1, run.output
    assert run.failures + run.errors <= HOOKS[hook] + 1, run.output


def test_the_same_suite_passes_when_it_really_passes(ready: Any, tmp_path: Path) -> None:
    """The control: what separates the cases above from a pass is the test, not the harness."""
    run = baseline(suite(tmp_path / "r", "$this->assertTrue(true); return;"), ready[0])
    assert run.all_passed and run.passed == 2, run.output


def test_a_suite_that_resets_static_properties_loses_no_result(ready: Any, tmp_path: Path) -> None:
    """phpMyAdmin (Task 118): backupStaticProperties also set back the reporter's own counter."""
    repo = suite(tmp_path / "r", "$this->assertTrue(true); return;")
    config = repo / "phpunit.xml"
    config.write_text(
        config.read_text().replace("<phpunit ", '<phpunit backupStaticProperties="true" ')
    )
    more = (repo / "tests" / "ATest.php").read_text().replace("ATest", "BTest")
    (repo / "tests" / "BTest.php").write_text(more)
    run = baseline(repo, ready[0])
    assert run.all_passed and run.passed == 4, run.output


def test_stop_on_failure_is_reported_as_such(ready: Any, tmp_path: Path) -> None:
    repo = suite(tmp_path / "r", "")
    config = repo / "phpunit.xml"
    config.write_text(config.read_text().replace("<phpunit ", '<phpunit stopOnFailure="true" '))
    report = check(repo, php(), "test")
    assert report.verdict == "NOT READY"
    assert report.cause.endswith("it failed at ATest::testReal"), report.render()


def test_check_repo_says_ready_and_not_ready(ready: Any, tmp_path: Path) -> None:
    report = check(APP, php(), "test")
    assert report.verdict == "READY", report.render()
    assert any("each checked against its commit" in s.detail for s in report.steps)
    skipped = suite(tmp_path / "s", '$this->markTestSkipped("a"); ', '$this->markTestSkipped("b");')
    report = check(skipped, php(), "test")
    assert report.verdict == "NOT READY" and report.cause == "every test was skipped (2)"
    report = check(APP, php(test_folder="nowhere"), "test")
    assert report.cause == "no folder nowhere in the repo"
    assert runners.RUNNERS == {"phpunit", "pest"}
