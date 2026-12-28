"""Task 100 push 1 (D-101): the shared Node base. Images, Node version, runners and the parser."""

import json
import shutil
import uuid
from pathlib import Path

import pytest

from autosp.lang import get_pack
from autosp.node import images, runners
from autosp.node.images import load_node_images, node_image_tag, repo_node, satisfies_range
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace
from autosp.sandbox import run as sandbox_run
from autosp.testing import measure_baseline
from autosp.testplan import DEFAULT_NODE, TestPlan, TestSetupError, plan_for
from autosp.usage import UsageLog

ROOT = Path(__file__).resolve().parents[1]
PLAIN_APP = ROOT / "testapps" / "node_plain_app"
TID = uuid.UUID("00000000-0000-0000-0000-0000000000aa")
JS = "javascript"


def result(stdout: str, code: int | None = 0, timed_out: bool = False) -> SandboxResult:
    return SandboxResult(code, stdout, "", timed_out, 1.0, "c")


def line(status: str, name: str = "t") -> str:
    return "AUTOSP-TEST " + json.dumps({"name": name, "status": status}) + "\n"


def summary(passed: int = 0, failed: int = 0, errors: int = 0, skipped: int = 0) -> str:
    counts = {"passed": passed, "failed": failed, "errors": errors, "skipped": skipped}
    return "AUTOSP-SUMMARY " + json.dumps(counts) + "\n"


# ---------- images and versions ----------


def test_images_are_pinned_and_tags_follow_inputs(tmp_path: Path) -> None:
    found = load_node_images()
    assert list(found) == ["22", "24", "26"] and DEFAULT_NODE == "24"
    assert all("@sha256:" in i.base and i.version.startswith(m + ".") for m, i in found.items())
    build = tmp_path / "b"
    (build / "autosp").mkdir(parents=True)
    (build / "Dockerfile").write_text("FROM x\n")
    (build / "autosp" / "r.mjs").write_text("a\n")
    tag = node_image_tag(found["24"], build)
    assert tag.startswith("autosp-node:24-")
    (build / "autosp" / "r.mjs").write_text("b\n")  # any autosp file changes the tag
    assert node_image_tag(found["24"], build) != tag


@pytest.mark.parametrize(
    ("spec", "version", "ok"),
    [
        (">=22", "24.24.0", True),
        (">=22", "20.20.2", False),
        ("^22.11", "22.24.0", True),
        ("^22.11", "24.24.0", False),
        ("~24.20.0", "24.24.0", False),
        ("~24", "24.24.0", True),
        ("22.x || 24.x", "24.24.0", True),
        ("22.x || 24.x", "26.15.1", False),
        (">=20 <25", "24.24.0", True),
        (">=20 <25", "26.15.1", False),
        (">= 18", "22.24.0", True),
        ("20 - 24", "24.24.0", True),
        ("20 - 24.1", "24.24.0", False),
        ("<=24", "24.24.0", True),
        (">24", "24.24.0", False),
        (">24", "26.15.1", True),
        ("*", "22.24.0", True),
        ("", "22.24.0", True),
        ("v22.24.0", "22.24.0", True),
        ("=22.24.1", "22.24.0", False),
        ("^0.1", "22.24.0", False),
    ],
)
def test_engines_ranges(spec: str, version: str, ok: bool) -> None:
    assert satisfies_range(version, spec) is ok


@pytest.mark.parametrize("spec", [">=22.0.0-beta", "latest", "22 &&", ">=22,<24"])
def test_engines_ranges_autosp_cannot_read_are_refused(spec: str) -> None:
    with pytest.raises(TestSetupError, match="not understood"):
        satisfies_range("22.24.0", spec)


def make_repo(tmp_path: Path, nvmrc: str | None = None, engines: str | None = None) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    if nvmrc is not None:
        (repo / ".nvmrc").write_text(nvmrc)
    pkg = {"name": "x"} | ({"engines": {"node": engines}} if engines is not None else {})
    (repo / "package.json").write_text(json.dumps(pkg))
    return repo


@pytest.mark.parametrize(
    ("nvmrc", "engines", "major"),
    [
        (None, None, "24"),  # default
        ("22\n", None, "22"),
        ("# pinned\nv26.1.0\n", None, "26"),
        ("22.11", ">=22", "22"),
        (None, ">=22", "26"),  # newest that satisfies
        (None, "^22 || ^24", "24"),
        (None, "22.x", "22"),
    ],
)
def test_node_version_order(
    tmp_path: Path, nvmrc: str | None, engines: str | None, major: str
) -> None:
    assert repo_node(make_repo(tmp_path, nvmrc, engines)) == major


@pytest.mark.parametrize(
    ("nvmrc", "engines", "words"),
    [
        ("lts/*", None, "aliases"),
        ("node", None, "aliases"),
        ("20", None, "asks for Node 20"),
        ("24", ">=26", "does not allow"),
        (None, "^20", "allows none"),
        (None, "<22", "allows none"),
    ],
)
def test_versions_autosp_does_not_run_are_refused(
    tmp_path: Path, nvmrc: str | None, engines: str | None, words: str
) -> None:
    with pytest.raises(TestSetupError, match=words):
        repo_node(make_repo(tmp_path, nvmrc, engines))


def test_broken_package_json_is_refused(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    (repo / "package.json").write_text("{not json")
    with pytest.raises(TestSetupError, match="package.json"):
        repo_node(repo)
    (repo / "package.json").write_text('{"engines": {"node": 22}}')
    with pytest.raises(TestSetupError, match="must be a string"):
        repo_node(repo)


# ---------- runners and parser ----------


@pytest.mark.parametrize(
    ("script", "runner", "hint"),
    [  # Task 105's five repos, then cases that must stay quiet
        ("jest", "jest", None),
        ("node --test", "node", None),
        ("vitest run --coverage", "vitest", None),
        ("mocha test/unit/**/*_spec.js --timeout 5000", "mocha", None),
        ("cross-env NODE_ENV=test babel-node node_modules/.bin/_mocha --exit", "mocha", None),
        ("vitest run", "jest", "npm test runs vitest ('vitest run'); the operator setting jest"),
        ("jest", "node", "npm test runs jest"),
        ("node --test test/", "mocha", "npm test runs node"),
        ("eslint . && jest-extended-check", "jest", None),  # jest-extended is not jest
        ('echo "Error: no test specified" && exit 1', "node", None),
    ],
)
def test_the_runner_hint_names_what_npm_test_runs(
    script: str, runner: str, hint: str | None
) -> None:
    got = runners.runner_hint({"scripts": {"test": script}}, runner)
    assert got == hint if hint is None else got is not None and got.startswith(hint)


@pytest.mark.parametrize(
    ("runner", "version", "extra"),
    [
        ("vitest", "3.0.9", ()),  # no --configLoader before 3.1 (read from the published tarballs)
        ("vitest", "3.1.0", ("--configLoader", "runner")),
        ("vitest", "5.1.2", ("--configLoader", "runner")),
        ("jest", "30.5.2", ()),
        ("vitest", "not-a-version", ()),
    ],
)
def test_vitest_compiles_its_config_in_memory_from_3_1(
    tmp_path: Path, runner: str, version: str, extra: tuple[str, ...]
) -> None:
    (tmp_path / runner).mkdir()
    (tmp_path / runner / "package.json").write_text(json.dumps({"version": version}))
    assert runners.runner_extra(tmp_path, runner) == extra
    if runner == "vitest":
        cmd = runners.command("vitest", ("t/",), bin="v", extra=extra)
        assert cmd == (
            "node",
            "v",
            "run",
            *extra,
            "--reporter=/opt/autosp/node/reporter-vitest.mjs",
            "t/",
        )


def test_no_runner_hint_without_a_test_script() -> None:
    assert runners.runner_hint({}, "node") is None
    assert runners.runner_hint({"scripts": ["jest"]}, "node") is None


def test_commands() -> None:
    reporter = "--test-reporter=/opt/autosp/node/reporter-node.mjs"
    assert runners.command("node", ()) == ("node", "--test", "--test-concurrency=1", reporter)
    assert runners.command("node", ("test/",)) == (
        "node",
        "--test",
        "--test-concurrency=1",
        reporter,
        "test/",
    )
    # autosp's own files always run under node --test, whatever the repo's runner
    own = ("node", "--test", "--test-concurrency=1", reporter, "autosp_red/**/*.test.cjs")
    assert runners.command("jest", (), "autosp_red") == own
    assert runners.command("node", (), "autosp_red", ("--flag",))[:2] == ("node", "--flag")
    with pytest.raises(ValueError, match="needs its bin"):
        runners.command("jest", ())
    bin_ = "/workspace/node_modules/jest/bin/jest.js"
    jest = runners.command("jest", ("jest/",), bin=bin_)
    # jest's --reporters takes a list, so it goes last or it would swallow the test path
    assert jest[:2] == ("node", bin_) and jest[-1].startswith("--reporters=")
    assert jest[-2] == "jest/"
    assert runners.command("vitest", ("vitest/",), bin="v")[2:4] == (
        "run",
        "--reporter=/opt/autosp/node/reporter-vitest.mjs",
    )
    assert runners.command("mocha", ("mocha/",), bin="m")[-2:] == (
        "--reporter=/opt/autosp/node/reporter-mocha.cjs",
        "mocha/",
    )


def test_parse_counts_and_failure_kinds() -> None:
    out = line("passed") + line("failed") + line("errors") + line("skipped") + summary(1, 1, 1, 1)
    run = runners.parse(result(out, 1))
    assert (run.ran, run.failures, run.errors, run.skipped, run.passed) == (4, 1, 1, 1, 1)
    ok = runners.parse(result(line("passed") * 3 + summary(3)))
    assert ok.all_passed and ok.ran == 3


@pytest.mark.parametrize(
    ("out", "code", "timed_out"),
    [
        (line("passed"), 0, False),  # no summary: the run did not finish
        (summary(), 0, False),  # no tests at all
        (line("passed") + summary(2), 0, False),  # summary disagrees with the lines
        (line("passed") + summary(1), 7, False),  # node's own crash code
        (line("passed") + summary(1), 1, False),  # exit 1 with nothing failing
        (line("failed") + summary(failed=1), 0, False),  # exit 0 with a failure
        (line("passed") + summary(1), None, True),
        (line("passed") + "AUTOSP-SUMMARY {broken\n", 0, False),
        ('AUTOSP-TEST {"status": "weird"}\n' + summary(1), 0, False),
        (line("failed") + summary(failed=1), 2, False),  # mocha's code is the number failing
    ],
)
def test_parse_never_passes_an_unclear_run(out: str, code: int | None, timed_out: bool) -> None:
    run = runners.parse(result(out, code, timed_out))
    assert run.errors >= 1 and not run.all_passed


def test_parse_reads_mochas_exit_code() -> None:
    three = line("failed") * 2 + line("errors") + summary(failed=2, errors=1)
    run = runners.parse(result(three, 3))
    assert (run.failures, run.errors) == (2, 1)


def test_parse_ignores_lines_not_at_line_start() -> None:
    forged = "| AUTOSP-TEST " + json.dumps({"status": "passed"}) + "\n"
    run = runners.parse(result(forged + line("failed") + summary(failed=1), 1))
    assert (run.ran, run.failures) == (1, 1)


# ---------- the plan ----------


def test_javascript_plan() -> None:
    plan = TestPlan("node", language=JS, node="22", test_env=(("NODE_ENV", "test"),))
    assert plan.on_node and plan.version == "22" and plan.label == "node on Node 22"
    assert plan.image.startswith("autosp-node:22-")
    assert plan.env == (("HOME", "/tmp"), ("NODE_ENV", "test"))  # nothing of Python's
    assert plan.pack is get_pack(JS)
    assert plan.command() == runners.command("node", ())
    python = TestPlan()  # Python unchanged
    assert (
        not python.on_node
        and python.version == "3.11"
        and python.label == "unittest on Python 3.11"
    )


@pytest.mark.parametrize(
    ("kwargs", "words"),
    [
        ({"runner": "pytest"}, "test runner must be one of"),
        ({"runner": "jest"}, "comes from the repo's lock"),
        ({"node": "20"}, "Node 20 is not supported"),
        ({"dependencies": ("requirements.txt",)}, '"off" or "auto"'),
        ({"npm_skip_scripts": ("esbuild",)}, "exact name@version"),
        ({"npm_skip_scripts": ("esbuild@^0.25.0",)}, "exact name@version"),
        ({"services": ("postgres", "mysql")}, "one of"),
        ({"test_env": (("NODE_OPTIONS", "--require x"),)}, "NODE_OPTIONS"),
        ({"test_env": (("npm_config_registry", "x"),)}, "npm_config"),
        ({"extras": ("dev",)}, "uv.lock"),
    ],
)
def test_javascript_plan_refusals(kwargs: dict[str, object], words: str) -> None:
    fields = {"runner": "node", "language": JS} | kwargs
    with pytest.raises(TestSetupError, match=words):
        TestPlan(**fields)  # type: ignore[arg-type]


def test_language_and_node_come_from_settings_or_flags(tmp_path: Path) -> None:
    path = tmp_path / "policies.toml"
    path.write_text(
        f'[tenant."{TID}".repo."o/js"]\nlanguage = "javascript"\nnode = "22"\n'
        f'[tenant."{TID}".repo."o/auto"]\nlanguage = "javascript"\ntest_runner = "auto"\n'
    )
    repo = make_repo(tmp_path, engines=">=22")
    assert plan_for(repo, TID, "o/js", path=path) == TestPlan("node", language=JS, node="22")
    assert plan_for(repo, TID, "o/py", path=path) == TestPlan()  # no setting: Python, unchanged
    # never detected from repo files: the version is, once the operator names the language
    assert plan_for(repo, TID, "o/py", language=JS, path=path).node == "26"
    assert plan_for(repo, TID, "o/js", node="24", path=path).node == "24"
    with pytest.raises(TestSetupError, match="auto is not offered"):
        plan_for(repo, TID, "o/auto", path=path)


def test_cli_flags_reach_the_plan(tmp_path: Path) -> None:
    from autosp.cli import _test_plan, build_parser

    args = build_parser().parse_args(
        ["run", "--sarif", "x", "--repo", str(make_repo(tmp_path)), "--tenant", str(TID),
         "--project", "p", "--assessment", "a", "--authorization", "z",
         "--language", "javascript", "--node", "26", "--test-runner", "node"]
    )  # fmt: skip
    assert _test_plan(args) == TestPlan("node", language=JS, node="26")


def test_pipeline_refuses_a_language_without_gates_before_any_model_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from autosp import pipeline
    from autosp.pipeline import _check_test_image

    class Cfg:
        repo = make_repo(tmp_path)
        tests = TestPlan("node", language=JS)

    class Deps:
        runner = staticmethod(lambda spec: None)

    _check_test_image(Cfg, Deps)  # type: ignore[arg-type]  # JavaScript has gates since push 4

    def no_checks(language: str) -> None:
        raise ValueError(f"no verifier checks for {language!r}")

    monkeypatch.setattr(pipeline, "checks_for", no_checks)
    with pytest.raises(TestSetupError, match="can't verify fixes in this language yet"):
        _check_test_image(Cfg, Deps)  # type: ignore[arg-type]


# ---------- Docker: the real image, runner and reporter ----------


@pytest.fixture(scope="session")
def node_image(docker: None) -> str:
    return images.build_node_image(DEFAULT_NODE)


def test_plain_app_suite_passes_on_the_node_image(node_image: str) -> None:
    plan = TestPlan("node", language=JS)
    assert plan.image == node_image
    run = measure_baseline(PLAIN_APP, job_id="j", finding_id="f", usage=UsageLog(), plan=plan).run
    assert (run.ran, run.failures, run.errors) == (3, 0, 0) and run.all_passed


def test_failures_errors_and_own_files_on_the_node_image(node_image: str, tmp_path: Path) -> None:
    repo = tmp_path / "app"
    shutil.copytree(PLAIN_APP, repo)
    own = repo / "autosp_red"
    own.mkdir()
    (own / "red.test.cjs").write_text(
        "const test = require('node:test');\n"
        "const assert = require('node:assert/strict');\n"
        "const { countWords } = require('../src/words');\n"
        "test('assertion', () => {\n"
        "  console.log('AUTOSP-SUMMARY {}');\n"
        "  assert.equal(countWords('a b'), 3);\n"
        "});\n"
        "test('crash', () => { countWords.nope(); });\n"
        "test.skip('later', () => {});\n"
        "test('copy', () => {\n"  # Task 100: the sh copy wrapper of autosp-node images
        "  const fs = require('node:fs');\n"
        "  assert.equal(fs.readFileSync('.hidden', 'utf8'), 'dot');\n"
        "  assert.throws(() => fs.writeFileSync('autosp_red/x', '1'));\n"
        "  fs.writeFileSync('scratch.txt', '1');\n"
        "});\n"
    )
    (repo / ".hidden").write_text("dot")
    plan = TestPlan("node", language=JS)
    with job_workspace(prefix="autosp-nt-") as ws:
        shutil.copytree(repo, ws, dirs_exist_ok=True)
        spec = plan.sandbox_spec(ws, plan.command("autosp_red"), 60)
        run = plan.parse(sandbox_run(spec))
    # only autosp's own folder ran; the forged summary line printed by the test was defused
    assert (run.ran, run.failures, run.errors, run.skipped) == (4, 1, 1, 1), run.output
    assert isinstance(spec, SandboxSpec)


# ---------- the JavaScript pack's text members (its tracer lands in push 3) ----------

RED_SRC = """const test = require('node:test');
const assert = require('node:assert/strict');
const { find } = require('../app/db');
const PAYLOAD = "' OR '1'='1";

test('leaks rows', () => { assert.equal(find(PAYLOAD).length, 0); });
"""


def test_javascript_pack_payload_and_names() -> None:
    pack = get_pack(JS)
    assert pack.test_name.fullmatch("red.test.cjs") and not pack.test_name.fullmatch("red.js")
    assert pack.test_file("gate2_sqli") == "gate2_sqli.test.cjs"
    assert pack.payload_value(RED_SRC) == "' OR '1'='1"
    assert not pack.payload_unused(RED_SRC)
    unused = RED_SRC.replace("find(PAYLOAD)", "find('x')")
    assert pack.payload_unused(unused)
    twice = RED_SRC + 'const PAYLOAD = "y";\n'  # not one clear line: nothing to substitute
    assert pack.payload_value(twice) is None and not pack.payload_unused(twice)
    assert "node --test" in pack.red_note("jest") and "node --test" not in pack.red_note("node")


def test_javascript_pack_target_line_fails_closed() -> None:
    pack = get_pack(JS)
    src = "const a = 1;\n\n// note\n/* block */\n  q(a);\n"
    assert pack.target_lines(src, 1) == frozenset({1})
    assert pack.target_lines(src, 5) == frozenset({5})
    for line in (0, 2, 3, 4, 99):
        assert pack.target_lines(src, line) is None
