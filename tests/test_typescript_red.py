"""Task 201 (D-200): TypeScript that only a compiler can run. ts-hooks.cjs compiles the repo's own
files with the repo's own `typescript`, and trace.cjs reads the finding's lines through the source
map, so RED reaches E2 on a NestJS-style service; without a usable compiler the reason is named."""

import json
import shutil
from collections.abc import Iterator
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path

import pytest

from autosp.agents.model_client import FakeModelClient, ToolCall
from autosp.agents.red import EvidenceTier, RedRun, reproduce
from autosp.deps import prepared
from autosp.lang import get_pack
from autosp.lang.typescript import repo_warnings
from autosp.models import Finding, FindingStatus
from autosp.node.images import build_node_image
from autosp.sandbox import job_workspace
from autosp.sandbox import run as sandbox_run
from autosp.testing import measure_baseline
from autosp.testplan import TestPlan
from autosp.usage import UsageLog
from tests.test_red import sqli_finding

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "testapps" / "ts_sqli_app"
LOCKS = ROOT / "tests" / "fixtures" / "ts_compilers"
TS = "typescript"
SERVICE = "src/users/users.service.ts"
COMPILERS = ["5.9.3", "6.0.3", "7.1.2"]  # the app's own lock, then LOCKS

HIT = """\
const test = require("node:test");
const assert = require("node:assert/strict");
const { UsersService } = require("../src/users/users.service");
const PAYLOAD = "x' OR '1'='1";

test("the name stays data", () => {
  const service = new UsersService({ all: () => [] });
  service.findByName(PAYLOAD);
  assert.ok(!service.calls[0].includes(PAYLOAD), "input reached the SQL text");
});
"""
MISS = HIT.replace("service.findByName(PAYLOAD);", "service.count();").replace(
    "!service.calls[0].includes(PAYLOAD)", "service.calls[0].includes(PAYLOAD)"
)


def line_of(mark: str) -> int:
    lines = (APP / SERVICE).read_text("utf-8").splitlines()
    return next(i for i, text in enumerate(lines, 1) if text.endswith(mark))


def red(tmp_path: Path, source: str, plan: TestPlan) -> tuple[Finding, RedRun]:
    f = replace(sqli_finding(), location=f"{SERVICE}:{line_of('// FINDING')}")
    client = FakeModelClient(
        [
            ToolCall("write_test", {"filename": "repro.test.cjs", "content": source}),
            ToolCall("run_tests", {}),
            ToolCall("finish", {"hypothesis": "string-built SQL", "confidence": 0.8}),
        ]
    )
    run = reproduce(
        f, APP, client=client, usage=UsageLog(), job_id="j1", artifact_dir=tmp_path / "art",
        plan=plan,
    )  # fmt: skip
    return f, run


# ---------- no Docker ----------


def test_a_missing_compiler_is_named_as_the_reason() -> None:
    problem = get_pack(TS).load_problem(
        "SyntaxError: The requested module './types.ts' does not provide an export named 'User'"
    )
    assert problem is not None and "./types.ts" in problem and "7.1" in problem
    enum = get_pack(TS).load_problem(
        "[ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX]: TypeScript enum is not supported in strip-only mode"
    )
    assert enum is not None and "no `typescript` autosp can compile with" in enum


def test_check_repo_is_quiet_about_syntax_the_repos_compiler_handles(tmp_path: Path) -> None:
    assert repo_warnings(APP) == []
    repo = tmp_path / "app"
    shutil.copytree(APP, repo)
    (repo / "package.json").write_text('{"private": true}')
    found = " ".join(repo_warnings(repo))
    assert "enums" in found and "parameter properties" in found and "decorators" in found
    assert "no typescript dependency" in found


# ---------- Docker: the repo's own compiler, installed from its lock ----------


@pytest.fixture(scope="module")
def plans(docker: None) -> Iterator[dict[str, TestPlan]]:
    for major in ("22", "24", "26"):
        build_node_image(major)
    base = TestPlan("node", language=TS, dependencies=("auto",))
    with ExitStack() as stack:
        ready = {}
        for version in [*COMPILERS, "7.0.2"]:
            repo = APP if version == "5.9.3" else LOCKS / version
            ready[version], _ = stack.enter_context(prepared(repo, base))
        yield ready


@pytest.mark.parametrize("version", COMPILERS)
def test_red_reaches_e2_through_the_repos_compiler(
    plans: dict[str, TestPlan], tmp_path: Path, version: str
) -> None:
    f, run = red(tmp_path, HIT, plans[version])
    assert run.report.evidence_tier is EvidenceTier.E2, (run.report.observed_result, run.tool_log)
    assert f.status is FindingStatus.CONFIRMED


@pytest.mark.parametrize("node", ["22", "26"])
def test_red_reaches_e2_on_the_other_node_versions(
    plans: dict[str, TestPlan], tmp_path: Path, node: str
) -> None:
    _, run = red(tmp_path, HIT, replace(plans["5.9.3"], node=node))
    assert run.report.evidence_tier is EvidenceTier.E2, (run.report.observed_result, run.tool_log)


@pytest.mark.parametrize("version", COMPILERS)
def test_a_test_that_never_runs_the_line_is_not_e2(
    plans: dict[str, TestPlan], tmp_path: Path, version: str
) -> None:
    f, run = red(tmp_path, MISS, plans[version])
    assert run.report.evidence_tier is EvidenceTier.E1, (run.report.observed_result, run.tool_log)
    assert "executed target: no" in " ".join(run.tool_log)
    assert f.status is FindingStatus.SUSPECTED


@pytest.mark.parametrize("version", ["7.0.2", None])
def test_without_a_usable_compiler_the_finding_is_inconclusive_with_the_reason(
    plans: dict[str, TestPlan], tmp_path: Path, version: str | None
) -> None:
    plan = plans[version] if version else TestPlan("node", language=TS)
    f, run = red(tmp_path, HIT, plan)
    assert run.report.evidence_tier is not EvidenceTier.E2
    assert f.status is not FindingStatus.CONFIRMED
    assert "no `typescript` autosp can compile with" in run.report.observed_result


def test_the_repos_own_suite_runs(plans: dict[str, TestPlan]) -> None:
    run = measure_baseline(
        APP, job_id="j", finding_id="f", usage=UsageLog(), plan=plans["5.9.3"]
    ).run
    assert (run.ran, run.failures, run.errors) == (1, 0, 0), run.output


PROBE = r"""
const out = {};
const tryit = async (k, f) => {
  try { out[k] = String(await f()); } catch (e) { out[k] = "ERR " + (e.code || e.message); }
};
(async () => {
  await tryit("esm_package", () => require("./esm/main").go());
  await tryit("esm_type_import", () => require("./esm/typed").id({ id: 7 }));
  await tryit("esm_imports_compiled_cjs", async () => (await import("./esm/uses_cts.ts")).v);
  await tryit("import_meta", () => require("./src/meta").here);
  await tryit("default_import", () => require("./src/uses_default").v);
  await tryit("import_equals", () => require("./src/equals").sep);
  await tryit("field_order", () => new (require("./src/fields").F)("seen").copy);
  await tryit("syntax_error", () => require("./src/broken"));
  console.log("PROBE " + JSON.stringify(out));
})();
"""
FILES = {
    "probe.cjs": PROBE,
    "tsconfig.json": '{ "compilerOptions": { "target": "es2021", "module": "commonjs" } }',
    "esm/package.json": '{ "type": "module" }',
    "esm/types.ts": "export interface User { id: number }\n",
    "esm/typed.ts": (
        "import { User } from './types.js';\nexport const id = (u: User): number => u.id;\n"
    ),
    "esm/kinds.ts": "export enum Kind { A = 'a' }\n",
    "esm/main.ts": "import { Kind } from './kinds.js';\nexport const go = (): string => Kind.A;\n",
    "esm/old.cts": "export const v: string = 'cts';\n",
    "esm/uses_cts.ts": "import { v as w } from './old.cjs';\nexport const v: string = w;\n",
    "src/meta.ts": "export const here: string = typeof import.meta.url;\n",
    "src/dflt.ts": "export default 'dflt' as string;\n",
    "src/uses_default.ts": "import d from './dflt';\nexport const v: string = d;\n",
    "src/equals.ts": "import path = require('node:path');\nexport const sep: string = path.sep;\n",
    # es2021: a field is set after the parameter property, so it sees the value; under ES2022's
    # own class fields it would be undefined
    "src/fields.ts": (
        "export class F {\n  copy = this.given;\n  constructor(private given: string) {}\n}\n"
    ),
    "src/broken.ts": "export const x: = 1;\n",
}


@pytest.mark.parametrize("version", COMPILERS)
def test_files_are_compiled_as_the_repo_would(plans: dict[str, TestPlan], version: str) -> None:
    plan = plans[version]
    with job_workspace(prefix="autosp-ts-") as ws:
        for name, text in FILES.items():
            (ws / name).parent.mkdir(parents=True, exist_ok=True)
            (ws / name).write_text(text)
        result = sandbox_run(plan.sandbox_spec(ws, ("node", "probe.cjs"), 60))
    line = next((x for x in result.stdout.splitlines() if x.startswith("PROBE ")), None)
    assert line, result.stdout + result.stderr
    got = json.loads(line[len("PROBE ") :])
    assert got.pop("syntax_error") == "ERR ERR_AUTOSP_TYPESCRIPT_SYNTAX"  # never the repaired file
    assert got == {
        "esm_package": "a",
        "esm_type_import": "7",
        "esm_imports_compiled_cjs": "cts",
        "import_meta": "string",
        "default_import": "dflt",
        "import_equals": "/",
        "field_order": "seen",
    }, result.stdout + result.stderr
