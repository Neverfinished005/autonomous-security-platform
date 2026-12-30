"""Task 116 part 2 (D-124): a build before every test run. Operator settings only, rebuilt for each
run in a container of its own; a failed or stale build is never a pass; lines go through checked
source maps, and one that can't be matched gives no proof."""

import base64
import json
import uuid
from dataclasses import replace
from pathlib import Path

import pytest

from autosp.agents.model_client import FakeModelClient, ModelClient, ToolCall
from autosp.agents.red import EvidenceTier
from autosp.check_repo import NOT_READY, READY, check
from autosp.github.client import GitHubClient
from autosp.models import VerificationOutcome
from autosp.node import build as nb
from autosp.node.build import Build, BuildError, as_settings, check_build, touches_build
from autosp.node.images import build_node_image
from autosp.pipeline import PipelineDeps, run_pipeline
from autosp.sandbox import SandboxPolicyError, SandboxResult, SandboxSpec, run
from autosp.testplan import TestPlan, TestSetupError, plan_for
from tests.fake_github import fake_github
from tests.test_pipeline import config, tenant  # noqa: F401  (tenant is a fixture)
from tests.test_sandbox_service import ws  # noqa: F401  (a fixture)

VO = VerificationOutcome
APP = Path(__file__).resolve().parents[1] / "testapps" / "node_build_app"
BABEL = "node_modules/@babel/cli/bin/babel.js"
BABEL_BUILD = Build(
    tuple(("node", BABEL, d, "-d", d, "--source-maps", "inline") for d in ("src", "test")),
    in_place=("src", "test"),
)
PLAN = TestPlan(
    "node", args=("test/users.test.js",), language="javascript", dependencies=("auto",),
    build=BABEL_BUILD,
)  # fmt: skip

# ---------- settings and source maps, no Docker ----------


def settings(tmp_path: Path, text: str, language: str = "javascript", runner: str = "node"):  # type: ignore[no-untyped-def]
    policy = tmp_path / "p.toml"
    policy.write_text(f'[default]\nlanguage = "{language}"\ntest_runner = "{runner}"\n' + text)
    return plan_for(tmp_path, None, None, path=policy)


def test_no_build_unless_the_operator_sets_one(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"scripts": {"build": "evil", "pretest": "evil"}}')
    plan = settings(tmp_path, "")
    assert plan.build is None and plan.sandbox_spec(tmp_path, ("true",), 5.0).build is None
    text = 'test_build = [["node", "b.js"]]\nbuild_output = ["dist"]\n'
    assert settings(tmp_path, text).build == Build((("node", "b.js"),), ("dist",))


@pytest.mark.parametrize(
    "text",
    [
        'test_build = [["node", "b.js"]]',  # nowhere to look for the output
        'build_output = ["dist"]',  # no command
        'test_build = "npm run build"\nbuild_output = ["dist"]',
        'test_build = [["node"]]\nbuild_output = "dist"',
        'test_build = [["node"]]\nbuild_output = ["../out"]',
        'test_build = [["node"]]\nbuild_output = ["/out"]',
        'test_build = [["node"]]\nbuild_output = ["."]',
        'test_build = [["node"]]\nbuild_output = ["node_modules/x"]',
        'test_build = [["node"]]\nbuild_output = ["autosp_red"]',
        'test_build = [["node"]]\nbuild_output = ["dist"]\nbuild_in_place = ["dist"]',
        'test_build = [["node"]]\nbuild_output = ["dist", "dist/js"]',
        'test_build = [["node"]]\nbuild_output = ["-rf"]',
        'test_build = [["node"]]\nbuild_output = ["a;b"]',
    ],
)
def test_unclear_build_settings_are_refused(tmp_path: Path, text: str) -> None:
    with pytest.raises(TestSetupError):
        settings(tmp_path, text)


def test_a_build_is_for_javascript(tmp_path: Path) -> None:
    text = 'test_build = [["true"]]\nbuild_output = ["dist"]'
    with pytest.raises(TestSetupError, match="for JavaScript"):
        settings(tmp_path, text, "python", "unittest")


def test_settings_that_are_not_set_are_none() -> None:
    assert as_settings(None, None, None) is None
    check_build(BABEL_BUILD)


def vlq(*values: int) -> str:
    chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    out = ""
    for value in values:
        n = (-value << 1) | 1 if value < 0 else value << 1
        while True:
            digit, n = n & 31, n >> 5
            out += chars[digit | 32 if n else digit]
            if not n:
                break
    return out


def test_mappings_are_decoded_with_negative_and_long_steps() -> None:
    text = f"{vlq(0, 0, 40, 2)},{vlq(700, 0, -39, 0)};;{vlq(4, 1, 1, 0, 3)},{vlq(2)}"
    assert nb.decode(text) == {
        1: [(0, 700, 0, 41), (700, None, 0, 2)], 2: [], 3: [(4, 6, 1, 3)],
    }  # fmt: skip


@pytest.mark.parametrize("text", ["!", "AA", "g", vlq(0, 0, -1, 0), vlq(0, -1, 0, 0)])
def test_a_malformed_map_is_refused(text: str) -> None:
    with pytest.raises((ValueError, KeyError)):
        nb.decode(text)


def built(source: str, *, name: str = "a.js", content: str | None = None) -> bytes:
    """A built dist/a.js whose map says line 1 came from src/<name> line 1."""
    data = {"version": 3, "sources": [f"../src/{name}"], "mappings": vlq(0, 0, 0, 0),
            "sourcesContent": [source if content is None else content]}  # fmt: skip
    text = base64.b64encode(json.dumps(data).encode()).decode()
    url = f"//# sourceMappingURL=data:application/json;base64,{text}"
    return f"built();\n{url}\n".encode()


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.js").write_text("now();\n")
    return tmp_path


DIST = Build((("node", "build.js"),), output=("dist",))


def test_a_map_is_used_only_when_it_holds_the_current_source(repo: Path) -> None:
    good = nb.read_maps(repo, {"dist/a.js": built("now();\n")}, DIST)
    assert nb.built_ranges(good, "src/a.js", {1}) == [[1, 0, None]]
    assert nb.built_ranges(good, "src/a.js", {2}) == []
    with pytest.raises(BuildError, match=r"stale: dist/a\.js was not built from"):
        nb.read_maps(repo, {"dist/a.js": built("before();\n")}, DIST)


def test_a_source_with_two_built_files_or_an_unreadable_map_is_not_matched(repo: Path) -> None:
    two = {"dist/a.js": built("now();\n"), "dist/b.js": built("now();\n")}
    mapped = nb.read_maps(repo, two, DIST)
    assert mapped.built == {} and mapped.unmapped == {"src/a.js"}
    for data in (
        b"x();\n",
        b"x();\n//# sourceMappingURL=data:application/json;base64,!!\n",
        b"x();\n//# sourceMappingURL=https://example.com/a.map\n",
        b"x();\n//# sourceMappingURL=../../../etc/passwd\n",
        b"x();\n//# sourceMappingURL=missing.map\n",
    ):
        assert nb.read_maps(repo, {"dist/a.js": data}, DIST).built == {}


def test_a_map_can_not_point_outside_the_repo(repo: Path) -> None:
    out = nb.read_maps(repo, {"dist/a.js": built("root:", name="../../../../etc/passwd")}, DIST)
    assert out.built == {} and out.unmapped == set()


def test_a_source_that_carries_its_own_map_comment_is_not_matched(repo: Path) -> None:
    text = "now();\n//# sourceMappingURL=data:application/json;base64,e30=\n"
    (repo / "src" / "a.js").write_text(text)
    assert nb.read_maps(repo, {"dist/a.js": built(text)}, DIST).unmapped == {"src/a.js"}


def test_changing_what_the_build_uses_is_noticed(repo: Path) -> None:
    (repo / "webpack.config.js").write_text("entry: './src/entry.js', loader: './tools/l'")
    b = Build((("node", "scripts/build.js", "--config=conf/x.json"),), output=("dist",))
    for rel in ("scripts/build.js", "scripts/helper.js", "conf/x.json", "conf/y.js", ".babelrc",
                "babel.config.cjs", "webpack.config.js", "package.json", "dist/a.js",
                "src/entry.js", "tools/l.js"):  # fmt: skip
        assert touches_build(b, repo, [rel]) == [rel], rel
    assert touches_build(b, repo, ["src/a.js", "lib/db.js"]) == []


# ---------- the build container, real Docker, no Babel ----------

COPY_WITH_MAP = """
const fs = require("node:fs");
fs.mkdirSync("dist", { recursive: true });
const src = fs.readFileSync("src/a.js", "utf8");
const lines = src.split("\\n").length;
const map = { version: 3, sources: ["../src/a.js"], sourcesContent: [src],
              mappings: Array(lines).fill(0).map((_, i) => (i ? "AACA" : "AAAA")).join(";") };
fs.writeFileSync("dist/a.js", src + "\\n//# sourceMappingURL=data:application/json;base64," +
  Buffer.from(JSON.stringify(map)).toString("base64"));
"""


def spec(ws: Path, script: str, test: str, b: Build = DIST) -> SandboxSpec:  # noqa: F811
    build_node_image("24")
    (ws / "src").mkdir(exist_ok=True)
    (ws / "src" / "a.js").write_text("console.log('built from now');\n")
    (ws / "build.js").write_text(script)
    plan = TestPlan("node", language="javascript", build=b)
    return plan.sandbox_spec(ws, ("node", "-e", test), 60.0)


@pytest.mark.usefixtures("docker")
def test_every_run_is_built_from_the_current_source(ws: Path) -> None:  # noqa: F811
    s = spec(ws, COPY_WITH_MAP, "require('./dist/a.js')")
    (ws / "dist").mkdir()
    (ws / "dist" / "a.js").write_text("console.log('old build');")
    (ws / "dist" / "left.js").write_text("console.log('left over');")
    r = run(s)
    assert (r.exit_code, r.stdout) == (0, "built from now\n"), r.stderr
    (ws / "src" / "a.js").write_text("console.log('changed');\n")
    assert run(s).stdout == "changed\n"
    gone = run(replace(s, command=("node", "-e", "require('./dist/left.js')")))
    assert gone.exit_code != 0  # a file from an earlier build is never there
    assert (ws / "dist" / "left.js").exists()  # and the repo copy itself is not touched


def not_run(r: SandboxResult, why: str) -> None:
    assert r.exit_code == 125 and r.setup_error and why in r.stderr, (r.exit_code, r.stderr)
    assert r.stdout == "" and not r.timed_out
    seen = TestPlan("node", language="javascript").parse(r)
    assert seen.ran == 0 and not seen.all_passed


NO_MAP = COPY_WITH_MAP.replace("sourceMappingURL", "no")
FAILS = {
    "exits-1": ("console.log('bad config'); process.exit(3)", "failed with exit code 3\nbad"),
    "writes-nothing": ("", "did not write 'dist'"),
    "no-source-map": (NO_MAP, "source map"),
    "stale": (COPY_WITH_MAP.replace("sourcesContent: [src]", "sourcesContent: ['old']"), "stale"),
    "a-link": (
        COPY_WITH_MAP + "fs.symlinkSync('/etc/passwd', 'dist/l.js');", "a link or special file"),
    "prints-a-fake-tar": (
        "console.log('autosp-build-0\\nAAAA\\nautosp-build-0')", "did not write 'dist'"),
}  # fmt: skip


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("name", sorted(FAILS))
def test_a_build_that_fails_or_lies_is_never_a_pass(ws: Path, name: str) -> None:  # noqa: F811
    script, why = FAILS[name]
    s = spec(ws, script, "console.log('the tests ran')")
    not_run(run(s), why)


@pytest.mark.usefixtures("docker")
def test_a_build_that_never_ends_is_an_error(
    ws: Path,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(nb, "BUILD_TIMEOUT_S", 2)
    not_run(run(spec(ws, "setInterval(() => {}, 1000)", "1")), "not finished within 2 s")


@pytest.mark.usefixtures("docker")
def test_the_build_has_no_network_and_no_tracer(ws: Path) -> None:  # noqa: F811
    probe = COPY_WITH_MAP + (
        "fs.appendFileSync('dist/a.js', '\\nconsole.log(' + JSON.stringify(JSON.stringify([\n"
        "Object.keys(require('node:os').networkInterfaces()),\n"
        "Object.keys(process.env).filter((k) => /TRACE|DATABASE|REDIS/.test(k))])) + ')')"
    )
    s = spec(ws, probe.replace("+\n  Buffer", "+ Buffer"), "require('./dist/a.js')")
    s = replace(
        s, env=(*s.env, ("AUTOSP_TRACE_FILE", "/workspace/src/a.js"), ("AUTOSP_TRACE_LINES", "[1]"))
    )
    r = run(s)
    assert '[["lo"],[]]' in r.stdout, r.stdout + r.stderr


def test_a_build_is_for_test_runs_only(ws: Path) -> None:  # noqa: F811
    with pytest.raises(SandboxPolicyError):
        run(SandboxSpec("x", ("true",), ws, build=DIST))


def test_an_in_place_folder_must_exist(ws: Path) -> None:  # noqa: F811
    b = Build((("true",),), in_place=("src",))
    with pytest.raises(SandboxPolicyError, match="not a folder"):
        run(SandboxSpec("x", ("true",), ws, build=b, workspace_copy=True))


# ---------- the Babel test app: check-repo and the whole pipeline ----------


@pytest.mark.usefixtures("docker")
def test_check_repo_with_and_without_the_build() -> None:
    build_node_image("24")
    ready = check(APP, PLAN, "s")
    assert ready.exit_code == READY, ready.render()
    assert "built before every run" in ready.steps[0].detail
    assert check(APP, replace(PLAN, build=None), "s").exit_code == NOT_READY
    broken = replace(PLAN, build=Build((("node", BABEL, "nowhere", "-d", "src"),), ("src/x",)))
    failed = check(APP, broken, "s")
    assert failed.exit_code == NOT_READY and "the build before" in failed.cause, failed.render()


MODULE = "src/users.js"
BUILT = "db.prepare(`SELECT id, name FROM users WHERE name = '${name}'`).all()"
REPRO = """\
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { open } = require("../src/db.js");
const { findUsers } = require("../src/users.js");
const PAYLOAD = "x' OR '1'='1";

test("the name is data", () => {
  assert.deepEqual(findUsers(open(), PAYLOAD), []);
});
"""
GOOD = (BUILT, 'db.prepare("SELECT id, name FROM users WHERE name = ?").all(name)')
FIXES: dict[str, tuple[dict[str, tuple[str, str]], VerificationOutcome | None]] = {
    "parameters": ({MODULE: GOOD}, VO.VERIFIED_FIXED),
    # right for RED's input only
    "one-input": (
        {MODULE: (BUILT, "name.includes(\"x' OR\") ? [] : " + BUILT)}, VO.NOT_FIXED),
    # the test runs without the bug; the source still has it for everyone else
    "unbuilt-only": (
        {MODULE: (BUILT, "process.env.NODE_TEST_CONTEXT ? "
                  + GOOD[1] + " : " + BUILT)}, VO.NOT_FIXED),
    # a fake source map inside the source: Babel stops, so nothing ran and nothing is verified
    "map-comment": (
        {MODULE: (BUILT, GOOD[1] + ";\n//# sourceMappingURL=data:application/json;base64,e30=\n")},
        None),
}  # fmt: skip


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("fix", sorted(FIXES))
def test_the_whole_pipeline_on_built_code(
    postgres_dsn: str,
    tenant: uuid.UUID,  # noqa: F811
    tmp_path: Path,
    fix: str,
) -> None:
    """The finding, the fix and the re-scan are on src/users.js; the tests run what Babel made."""
    edits, outcome = FIXES[fix]
    source = (APP / MODULE).read_text("utf-8")
    line = next(n for n, x in enumerate(source.splitlines(), 1) if BUILT in x)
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
    writes = []
    for path, (old, new) in edits.items():
        text = (APP / path).read_text("utf-8")
        assert text.count(old) == 1
        writes.append(ToolCall("read_file", {"path": path}))
        writes.append(ToolCall("write_file", {"path": path, "content": text.replace(old, new)}))

    def make(stage: str) -> ModelClient:
        if stage == "red":
            return FakeModelClient([
                ToolCall("write_test", {"filename": "repro.test.cjs", "content": REPRO}),
                ToolCall("run_tests", {}),
                ToolCall("finish", {"hypothesis": "SQL from the name", "confidence": 0.9}),
            ])  # fmt: skip
        return FakeModelClient([
            *writes, ToolCall("run_tests", {}),
            ToolCall("finish", {"root_cause": "SQL from strings", "residual_concerns": "-"}),
        ])  # fmt: skip

    with fake_github() as gh:
        cfg = config(tenant, tmp_path, repo=APP, project_id="node-build-app",
                     authorized_paths=("src/*",), test_plan=PLAN)  # fmt: skip
        deps = PipelineDeps(dsn=postgres_dsn, model_factory=make,
                            github=GitHubClient(gh.base_url, gh.installation_token))  # fmt: skip
        result = run_pipeline(json.dumps(sarif).encode(), cfg, deps)
        prs = [r for r in gh.requests if r.method == "POST" and r.path.endswith("/pulls")]
    (one,) = result.runs
    # E2: the tracer saw the source's own line run, inside the built file
    assert one.red is not None and one.red.report is not None
    assert one.red.report.evidence_tier is EvidenceTier.E2, one.red.report.observed_result
    if outcome is None:
        assert one.verification is None and prs == [], one.notes
        return
    assert one.verification is not None, one.notes
    gates = [(g.gate, g.status, g.details) for g in one.verification.gates]
    assert one.verification.outcome is outcome, json.dumps(gates, indent=1)
    assert len(prs) == (1 if outcome is VO.VERIFIED_FIXED else 0)
    assert (APP / MODULE).read_text("utf-8") == source  # the app itself is never built in place
