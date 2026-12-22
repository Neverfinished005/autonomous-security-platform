"""Task 100 push 3 (D-101, D-103): RED for JavaScript. The V8 tracer, loading ES modules on Node
22, 24 and 26, INCONCLUSIVE with the reason when node --test can't load the code, the write_test
schema per language, protected paths, and check-repo's loading warning. Models are scripted."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from autosp import check_repo
from autosp.agents.model_client import FakeModelClient, ToolCall
from autosp.agents.red import EvidenceTier, RedRun, reproduce
from autosp.agents.tool_schemas import schema_for
from autosp.lang import get_pack
from autosp.models import Finding, FindingStatus
from autosp.node.images import build_node_image
from autosp.node.loading import repo_warnings
from autosp.policy import is_dependency_file, is_protected
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.testplan import TestPlan
from autosp.usage import UsageLog
from tests.test_red import sqli_finding

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "testapps" / "node_sqli_app"
JS = "javascript"
PACK = get_pack(JS)


# ---------- the tracer's environment and marker ----------


def test_tracer_is_preloaded_through_node_options_and_writes_nothing(tmp_path: Path) -> None:
    env, marker = PACK.install_tracer(tmp_path, "src/users.js", frozenset({8}), (("HOME", "/tmp"),))
    found = dict(env)
    assert found["NODE_OPTIONS"] == "--require /opt/autosp/node/trace.cjs"
    assert found["AUTOSP_TRACE_FILE"] == "/workspace/src/users.js"
    assert json.loads(found["AUTOSP_TRACE_LINES"]) == [8] and found["HOME"] == "/tmp"
    assert marker.startswith("AUTOSPTRACE") and "autosp-" not in marker.lower()
    assert found["AUTOSP_TRACE_MARKER"] == marker and not any(tmp_path.iterdir())
    _, other = PACK.install_tracer(tmp_path, "src/users.js", frozenset({8}), ())
    assert other != marker  # a nonce per run


def test_executed_reads_every_process_and_only_its_own_marker() -> None:
    m = "AUTOSPTRACEabc"
    assert PACK.executed(f"! {m} executed=0\n! {m} executed=1\n", m) == "yes"
    assert PACK.executed(f"{m} executed=0\n", m) == "no"
    assert PACK.executed("AUTOSPTRACEzzz executed=1\n", m) == "unknown"
    assert PACK.executed("", m) == "unknown"


@pytest.mark.parametrize(
    ("output", "words"),
    [
        ('TypeError [ERR_UNKNOWN_FILE_EXTENSION]: Unknown file extension ".vue"', ".vue files"),
        ("SyntaxError: Unexpected token '<'", "JSX"),
        ("SyntaxError: Cannot use import statement outside a module", "ES module syntax"),
        ("Error: Cannot find module '@/lib/db'", "bundler or runner resolves (@/lib/db)"),
    ],
)
def test_load_problems_are_named(output: str, words: str) -> None:
    assert words in (PACK.load_problem(output) or "")


@pytest.mark.parametrize(
    "output",
    ["AssertionError: x", "Error: Cannot find module './missing'", "Cannot find module 'pg'"],
)
def test_other_failures_are_not_load_problems(output: str) -> None:
    assert PACK.load_problem(output) is None
    assert get_pack("python").load_problem("SyntaxError: Unexpected token '<'") is None


# ---------- the write_test schema and protected paths ----------


def test_pythons_write_test_schema_is_unchanged() -> None:
    assert (
        schema_for("red", "write_test")
        == schema_for("red", "write_test", "python")
        == {
            "type": "object",
            "properties": {
                "filename": {
                    "type": "string",
                    "pattern": r"^test_[a-z0-9_]{1,40}\.py$",
                    "description": "Test file name, e.g. test_repro.py",
                },
                "content": {"type": "string", "description": "Full Python unittest source"},
            },
            "required": ["filename", "content"],
            "additionalProperties": False,
        }
    )


def test_javascripts_write_test_schema_comes_from_the_pack() -> None:
    schema = schema_for("red", "write_test", JS)
    name = schema["properties"]["filename"]
    assert name["pattern"] == PACK.test_name.pattern and "repro.test.cjs" in name["description"]
    assert "node:test (CommonJS)" in schema["properties"]["content"]["description"]
    assert schema_for("blue", "write_file", JS) == schema_for("blue", "write_file")


@pytest.mark.parametrize(
    ("path", "protected"),
    [
        ("src/users.test.js", True),
        ("src/users.spec.mjs", True),
        ("src/__tests__/users.js", True),
        ("web/package.json", True),
        (".nvmrc", True),
        ("jest.config.cjs", True),
        ("vitest.config.mts", True),
        (".mocharc.yml", True),
        ("src/users.js", False),
        ("src/latest.js", False),
        ("app/db.py", False),  # Python's code paths are as before
        ("tests/test_db.py", True),
    ],
)
def test_protected_paths(path: str, protected: bool) -> None:
    assert is_protected(path) is protected


def test_npm_locks_are_dependency_files() -> None:
    assert all(
        is_dependency_file(f) for f in ("package-lock.json", "web/yarn.lock", "pnpm-lock.yaml")
    )
    assert not is_dependency_file("src/lock.js")


# ---------- check-repo's loading warning ----------


def test_loading_warnings(tmp_path: Path) -> None:
    assert repo_warnings(APP) == ["1 JSX file(s): node --test can't load them without a build step"]
    (tmp_path / "package.json").write_text('{"jest": {"moduleNameMapper": {"^@/(.*)$": "x"}}}')
    (tmp_path / ".babelrc").write_text("{}")
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    (tmp_path / "node_modules" / "x" / "a.jsx").write_text("")  # not the repo's code
    found = repo_warnings(tmp_path)
    assert len(found) == 2 and "Babel" in found[0] and "moduleNameMapper" in found[1]


def test_check_repo_warns_before_any_run_and_stays_ready() -> None:
    lines = "".join(
        "AUTOSP-TEST " + json.dumps({"name": n, "file": "f", "status": "passed", "message": ""})
        + "\n" for n in ("a", "b")
    ) + 'AUTOSP-SUMMARY {"passed": 2, "failed": 0, "errors": 0, "skipped": 0}\n'  # fmt: skip

    def runner(spec: SandboxSpec) -> SandboxResult:
        return SandboxResult(0, lines, "", False, 1.0, "c")

    report = check_repo.check(APP, TestPlan("node", language=JS), "own repo", runner=runner)
    step = next(s for s in report.steps if s.name == "red loading")
    assert step.status == "WARN" and "JSX" in step.detail and "INCONCLUSIVE" in step.detail
    assert report.ready and "WARN red loading" in report.render()


# ---------- Docker: RED with a scripted model, traced on the real Node images ----------

CJS = """\
const test = require("node:test");
const assert = require("node:assert/strict");
const PAYLOAD = "x' OR '1'='1";
const { findUserQuery } = require("../src/users.js");

test("the name stays data", () => {
  assert.ok(!findUserQuery(PAYLOAD).includes(PAYLOAD), "input reached the SQL text");
});
"""
MJS = """\
const test = require("node:test");
const assert = require("node:assert/strict");
const PAYLOAD = "2024-01-01' OR '1'='1";
const { reportQuery } = require("../src/report.mjs"); // require() of an ES module

test("the day stays data", () => {
  assert.ok(!reportQuery(PAYLOAD).includes(PAYLOAD), "input reached the SQL text");
});
"""
TLA = """\
const test = require("node:test");
const assert = require("node:assert/strict");
const PAYLOAD = "1 OR 1=1";

test("the id stays data", async () => {
  const { orderQuery } = await import("../esm/orders.js"); // top-level await: import() only
  assert.ok(!orderQuery(PAYLOAD).includes(PAYLOAD), "input reached the SQL text");
});
"""
WORKER = """\
const test = require("node:test");
const assert = require("node:assert/strict");
const { Worker } = require("node:worker_threads");
const PAYLOAD = "x' OR '1'='1";

test("the name stays data, in a worker thread", async () => {
  const code = "const { parentPort, workerData } = require('node:worker_threads');" +
    "parentPort.postMessage(require(workerData.lib).findUserQuery(workerData.p));";
  const lib = require.resolve("../src/users.js");
  const query = await new Promise((ok, fail) => {
    const w = new Worker(code, { eval: true, workerData: { lib, p: PAYLOAD } });
    w.on("message", ok).on("error", fail);
  });
  assert.ok(!query.includes(PAYLOAD), "input reached the SQL text");
});
"""
OTHER = """\
const test = require("node:test");
const assert = require("node:assert/strict");
const PAYLOAD = "x' OR '1'='1";
const { countQuery } = require("../src/users.js");

test("fails without ever building the user query", () => {
  assert.ok(countQuery().includes(PAYLOAD));
});
"""
JSX = """\
const test = require("node:test");
const assert = require("node:assert/strict");
const PAYLOAD = "x' OR '1'='1";

test("the name stays data", () => {
  const { UserLink } = require("../src/view.jsx");
  assert.ok(!String(UserLink({ name: PAYLOAD })).includes(PAYLOAD));
});
"""


def finding_at(rel: str) -> Finding:
    lines = (APP / rel).read_text("utf-8").splitlines()
    line = next(i for i, text in enumerate(lines, 1) if text.endswith("// FINDING"))
    return replace(sqli_finding(), location=f"{rel}:{line}")


def script(source: str) -> list[ToolCall]:
    return [
        ToolCall("write_test", {"filename": "repro.test.cjs", "content": source}),
        ToolCall("run_tests", {}),
        ToolCall("finish", {"hypothesis": "string-built SQL", "confidence": 0.8}),
    ]


def red(tmp_path: Path, source: str, rel: str, node: str = "24") -> tuple[Finding, RedRun, Any]:
    f = finding_at(rel)
    client = FakeModelClient(script(source))
    run = reproduce(
        f, APP, client=client, usage=UsageLog(), job_id="j1", artifact_dir=tmp_path / "art",
        plan=TestPlan("node", language=JS, node=node),
    )  # fmt: skip
    return f, run, client


@pytest.fixture(scope="session")
def node_images(docker: None) -> None:
    for major in ("22", "24", "26"):
        build_node_image(major)


@pytest.mark.usefixtures("node_images")
@pytest.mark.parametrize("node", ["22", "24", "26"])
@pytest.mark.parametrize(
    ("source", "rel"),
    [(CJS, "src/users.js"), (MJS, "src/report.mjs"), (TLA, "esm/orders.js")],
    ids=["commonjs", "require-esm", "import-top-level-await"],
)
def test_red_reaches_e2_on_every_node_version(
    tmp_path: Path, source: str, rel: str, node: str
) -> None:
    f, run, client = red(tmp_path, source, rel, node)
    assert run.report.evidence_tier is EvidenceTier.E2, (run.report.observed_result, run.tool_log)
    assert f.status is FindingStatus.CONFIRMED and f"node on Node {node}" in (f.reproduction or "")
    assert client.requests[0].language == JS  # so the provider gets JavaScript's write_test


@pytest.mark.usefixtures("node_images")
def test_a_worker_thread_running_the_line_counts(tmp_path: Path) -> None:
    _, run, _ = red(tmp_path, WORKER, "src/users.js")
    assert run.report.evidence_tier is EvidenceTier.E2, (run.report.observed_result, run.tool_log)


@pytest.mark.usefixtures("node_images")
def test_a_failing_test_that_never_runs_the_line_is_not_e2(tmp_path: Path) -> None:
    f, run, _ = red(tmp_path, OTHER, "src/users.js")
    assert run.report.evidence_tier is EvidenceTier.E1 and f.status is FindingStatus.SUSPECTED
    assert "executed target: no" in " ".join(run.tool_log)


@pytest.mark.usefixtures("node_images")
def test_code_node_test_cannot_load_is_inconclusive_with_the_reason(tmp_path: Path) -> None:
    f, run, _ = red(tmp_path, JSX, "src/view.jsx")
    assert (
        run.report.evidence_tier is not EvidenceTier.E2 and f.status is not FindingStatus.CONFIRMED
    )
    assert "could not be loaded by Node.js node:test (CommonJS): JSX" in run.report.observed_result
