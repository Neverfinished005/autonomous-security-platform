"""Task 200 (D-200): the TypeScript pack on the founder's Node base (D-100). The pack, its preload
in every Node process, check-repo's warnings, and, on the real Node images, ts-hooks.cjs resolving
the imports TypeScript code writes that Node can't."""

import json
import shutil
from pathlib import Path

import pytest

from autosp import check_repo
from autosp.agents.tool_schemas import schema_for
from autosp.lang import get_pack
from autosp.lang.javascript import JavaScriptPack
from autosp.lang.typescript import HOOKS, NODE_OPTIONS, TypeScriptPack, repo_warnings
from autosp.node import images
from autosp.sandbox import SandboxResult, SandboxSpec, job_workspace
from autosp.sandbox import run as sandbox_run
from autosp.testing import measure_baseline
from autosp.testplan import TestPlan, TestSetupError
from autosp.usage import UsageLog

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "testapps" / "ts_plain_app"
TS = "typescript"


# ---------- the pack and its plan ----------


def test_pack_is_registered_and_builds_on_javascript() -> None:
    pack = get_pack(TS)
    assert isinstance(pack, TypeScriptPack) and isinstance(pack, JavaScriptPack)
    assert pack.id == TS and pack.test_file("red") == "red.test.cjs"
    assert pack.test_name.fullmatch("red_1.test.cjs") and not pack.test_name.fullmatch("r.test.ts")
    assert "TypeScript" in pack.red_note("node") and "no type annotations" in pack.red_note("jest")
    assert "TypeScript" not in get_pack("javascript").red_note("node")  # JavaScript unchanged
    props = schema_for("red", "write_test", TS)["properties"]
    assert "test.cjs" in json.dumps(props["filename"])


def test_every_node_process_of_a_typescript_run_gets_the_hook() -> None:
    plan = TestPlan("node", language=TS)
    assert plan.on_node and plan.image == TestPlan("node", language="javascript").image
    assert dict(plan.env)["NODE_OPTIONS"] == NODE_OPTIONS == f"--require {HOOKS}"
    assert "NODE_OPTIONS" not in dict(TestPlan("node", language="javascript").env)
    assert HOOKS == "/opt/autosp/node/ts-hooks.cjs"
    with pytest.raises(TestSetupError, match="NODE_OPTIONS"):  # still autosp's, not the repo's
        TestPlan("node", language=TS, test_env=(("NODE_OPTIONS", "--require x"),))


def test_the_tracer_loads_after_the_hook(tmp_path: Path) -> None:
    plan = TestPlan("node", language=TS)
    env, marker = plan.pack.install_tracer(tmp_path, "src/db.ts", frozenset({3}), plan.env)
    opts = [v for k, v in env if k == "NODE_OPTIONS"]
    assert len(opts) == 1 and opts[0] == f"{NODE_OPTIONS} --require /opt/autosp/node/trace.cjs"
    assert dict(env)["AUTOSP_TRACE_FILE"] == "/workspace/src/db.ts" and marker.startswith("AUTOSP")


@pytest.mark.parametrize(
    ("output", "words"),
    [
        (
            "TypeError [ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX]: TypeScript enum is not supported in "
            "strip-only mode",
            "TypeScript enum syntax, which Node can't strip",
        ),
        (
            "[ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX]: TypeScript parameter property is not supported",
            "parameter property",
        ),
        ('[ERR_UNKNOWN_FILE_EXTENSION]: Unknown file extension ".tsx" for /w/a.tsx', ".tsx"),
        (
            "Error [ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING]: Stripping types is currently "
            "unsupported for files under node_modules, for /workspace/node_modules/pkg/index.ts",
            "node_modules/pkg/index.ts",
        ),
        ("SyntaxError: Cannot use import statement outside a module", "ES module syntax"),
    ],
)
def test_load_problems_name_typescripts_reasons_first(output: str, words: str) -> None:
    assert words in (get_pack(TS).load_problem(output) or "")


def test_no_load_problem_in_a_plain_failure() -> None:
    assert get_pack(TS).load_problem("AssertionError: 1 !== 2") is None


def test_run_refuses_typescript_before_any_model_call_until_it_has_gates() -> None:
    from autosp.pipeline import _check_test_image

    class Cfg:
        repo = APP
        tests = TestPlan("node", language=TS)

    class Deps:
        runner = staticmethod(lambda spec: None)

    with pytest.raises(TestSetupError, match="can't verify fixes in this language yet"):
        _check_test_image(Cfg, Deps)  # type: ignore[arg-type]  # Gate 2 and 3 land in 202, 203


# ---------- check-repo ----------


def test_repo_warnings_for_typescript(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.ts").write_text("export enum Color { Red }\n")
    (src / "b.ts").write_text("export const enum Size { S }\n")
    (src / "c.ts").write_text(
        "@Injectable()\nexport class S {\n  constructor(\n    private readonly db: Db,\n  ) {}\n}\n"
    )
    (src / "d.ts").write_text("export namespace Util {\n  export const x = 1;\n}\n")
    (src / "e.ts").write_text(  # erasable: types only, declare forms, a comment
        "declare enum E { A }\ndeclare namespace N { const x: number }\n"
        "type T = { a: string };\n/**\n * @param x the input\n */\nexport function f(x: T) {}\n"
    )
    (src / "types.d.ts").write_text("export enum Ignored { A }\n")  # declarations only
    (src / "page.tsx").write_text("export const P = () => <p/>;\n")
    (tmp_path / "vite.config.ts").write_text("export default { resolve: { alias: { x: 'y' } } }\n")
    nm = tmp_path / "node_modules" / "dep"
    nm.mkdir(parents=True)
    (nm / "z.ts").write_text("export enum NotTheRepos { A }\n")
    found = repo_warnings(tmp_path)
    assert found[0] == "1 TSX file(s): autosp doesn't load .tsx (TypeScript with JSX)"
    assert "2 .ts file(s) use enums" in found[1]
    assert any("1 .ts file(s) use parameter properties" in w for w in found)
    assert any("1 .ts file(s) use decorators" in w for w in found)
    assert any("1 .ts file(s) use namespaces" in w for w in found)
    assert "aliases in a TypeScript jest or vite config" in found[-1] and len(found) == 6
    assert repo_warnings(APP) == []


def test_check_repo_adds_typescript_warnings_and_stays_ready(tmp_path: Path) -> None:
    repo = tmp_path / "app"
    shutil.copytree(APP, repo)
    (repo / "src" / "color.ts").write_text("export enum Color { Red }\n")
    lines = "".join(
        "AUTOSP-TEST " + json.dumps({"name": n, "file": "f", "status": "passed", "message": ""})
        + "\n" for n in ("a", "b")
    ) + 'AUTOSP-SUMMARY {"passed": 2, "failed": 0, "errors": 0, "skipped": 0}\n'  # fmt: skip

    def runner(spec: SandboxSpec) -> SandboxResult:
        assert dict(spec.env)["NODE_OPTIONS"] == NODE_OPTIONS
        return SandboxResult(0, lines, "", False, 1.0, "c")

    report = check_repo.check(repo, TestPlan("node", language=TS), "own repo", runner=runner)
    step = next(s for s in report.steps if s.name == "red loading")
    assert step.status == "WARN" and "use enums" in step.detail and "INCONCLUSIVE" in step.detail
    assert report.ready


# ---------- Docker: the real images ----------


@pytest.fixture(scope="session")
def ts_images(docker: None) -> dict[str, str]:
    return {major: images.build_node_image(major) for major in ("22", "24", "26")}


@pytest.mark.parametrize("major", ["22", "24", "26"])
def test_plain_app_suite_passes_with_the_hook(ts_images: dict[str, str], major: str) -> None:
    plan = TestPlan("node", language=TS, node=major)
    assert plan.image == ts_images[major]
    run = measure_baseline(APP, job_id="j", finding_id="f", usage=UsageLog(), plan=plan).run
    assert (run.ran, run.failures, run.errors) == (3, 0, 0) and run.all_passed, run.output


def test_without_the_hook_the_same_suite_cant_load(ts_images: dict[str, str]) -> None:
    plan = TestPlan("node", language="javascript")  # same image, no ts-hooks.cjs
    run = measure_baseline(APP, job_id="j", finding_id="f", usage=UsageLog(), plan=plan).run
    assert not run.all_passed and "cannot find module" in run.output.lower(), run.output


PROBE = r"""
const out = {};
const tryit = (k, f) => {
  try { out[k] = String(f()); } catch (e) { out[k] = "ERR " + (e.code || e.message); }
};
tryit("extensionless", () => require("./src/util").q());
tryit("js_twin", () => require("./src/util.js").q());
tryit("folder_index", () => require("./src/lib").name);
tryit("mts", () => require("./src/m").m);
tryit("cts", () => require("./src/c.cjs").c);
tryit("alias_paths", () => require("@lib/thing").name);
tryit("alias_exact", () => require("config").port);
tryit("base_url_bare", () => require("shared/helper").help());
tryit("esm_package", () => require("./esm/main").viaJs());
tryit("outside_root", () => require("@etc/hostname"));
tryit("declarations_only", () => require("./src/only"));
tryit("missing", () => require("./src/nope"));
tryit("real_package", () => require("dep").ok);
console.log("PROBE " + JSON.stringify(out));
"""


def _hook_repo(repo: Path, modules: Path) -> None:
    """The repo, and (modules) its installed packages, which a run mounts read-only at
    /workspace/node_modules: the copy of the repo never carries its own node_modules."""
    files = {
        "probe.cjs": PROBE,
        "tsconfig.json": (
            '{\n  "$schema": "https://json.schemastore.org/tsconfig", // a URL keeps its //\n'
            '  "extends": ["@acme/tsconfig/base.json", "./tsconfig.paths.json"],\n}\n'
        ),
        "tsconfig.paths.json": (
            '{ "compilerOptions": { "paths": { "@lib/*": ["lib/*"], "config": ["config.ts"],'
            ' "@etc/*": ["/etc/*"], }, }, }'
        ),
        "src/util.ts": "export function q(): string { return 'util'; }\n",
        "src/lib/index.ts": "export const name: string = 'lib';\n",
        "src/lib/thing.ts": "export const name: string = 'thing';\n",
        "src/m.mts": "export const m: string = 'mts';\n",
        "src/c.cts": "exports.c = 'cts' as string;\n",
        "src/config.ts": "export const port: number = 8080;\n",
        "src/shared/helper.ts": "export const help = (): string => 'h';\n",
        "src/only.d.ts": "export declare const x: number;\n",
        "esm/package.json": '{ "type": "module" }',
        "esm/main.ts": "import { q } from './dep.js';\nexport const viaJs = (): string => q();\n",
        "esm/dep.ts": "export const q = (): string => 'esm';\n",
    }
    packages = {
        "@acme/tsconfig/base.json": '{"compilerOptions": {"baseUrl": "../../../src"}}',
        "dep/package.json": '{ "name": "dep", "main": "index.js" }',
        "dep/index.js": "exports.ok = 'dep';\n",
    }
    for root, tree in ((repo, files), (modules, packages)):
        for name, text in tree.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text)


def test_the_hook_resolves_typescript_imports_and_nothing_else(
    ts_images: dict[str, str], tmp_path: Path
) -> None:
    with job_workspace(prefix="autosp-ts-") as ws:
        _hook_repo(ws, ws / "node_modules")  # mounted from inside the job workspace, as runs do
        plan = TestPlan("node", language=TS, deps_dir=str(ws / "node_modules"))
        result = sandbox_run(plan.sandbox_spec(ws, ("node", "probe.cjs"), 60))
    line = next(x for x in result.stdout.splitlines() if x.startswith("PROBE "))
    got = json.loads(line[len("PROBE ") :])
    assert got == {
        "extensionless": "util",
        "js_twin": "util",
        "folder_index": "lib",
        "mts": "mts",
        "cts": "cts",
        "alias_paths": "thing",
        "alias_exact": "8080",
        "base_url_bare": "h",  # baseUrl from an extends chain in node_modules
        "esm_package": "esm",
        "outside_root": "ERR MODULE_NOT_FOUND",  # an alias to /etc stays unresolved
        "declarations_only": "ERR MODULE_NOT_FOUND",  # a .d.ts is never loaded
        "missing": "ERR MODULE_NOT_FOUND",  # Node's own error stands
        "real_package": "dep",
    }, result.stdout + result.stderr


def test_reds_commonjs_test_loads_typescript_code(ts_images: dict[str, str]) -> None:
    plan = TestPlan("node", language=TS)
    with job_workspace(prefix="autosp-ts-") as ws:
        shutil.copytree(APP, ws, dirs_exist_ok=True)
        (ws / "autosp_red").mkdir()
        (ws / "autosp_red" / "red.test.cjs").write_text(
            "const test = require('node:test');\n"
            "const assert = require('node:assert/strict');\n"
            "const { countWords, longest } = require('../src/words');\n"
            "test('loads the .ts code', () => {\n"
            "  assert.equal(countWords('a b c'), 3);\n"
            "  assert.equal(longest('a bbb'), '\"bbb\"');\n"
            "});\n"
        )
        run = plan.parse(sandbox_run(plan.sandbox_spec(ws, plan.command("autosp_red"), 60)))
    assert (run.ran, run.failures, run.errors) == (1, 0, 0), run.output
