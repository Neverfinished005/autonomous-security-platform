"""Task 101 (D-106): command injection (CWE-78) for JavaScript. Gate 2's rule cmdi-argv-node-v1
(docker/node-test/autosp/cmdi-oracle.cjs) records every child_process start and runs none, and
judges the fix with Python's argv-shape checks (D-055). Real verifier, real Node image."""

from __future__ import annotations

import json
import re
import subprocess
import uuid
from collections.abc import Callable
from pathlib import Path

import pytest

from autosp.agents.model_client import FakeModelClient, ModelClient, ToolCall
from autosp.github.client import GitHubClient
from autosp.ingest import parse_sarif
from autosp.models import Finding, VerificationOutcome
from autosp.pipeline import PipelineDeps, run_pipeline
from autosp.state_machine import Job, State
from autosp.testplan import TestPlan
from autosp.usage import UsageLog
from autosp.verifier import verify
from autosp.verifier.checks import checks_for
from autosp.verifier.javascript_checks import CMDI_MARK, CMDI_RULE
from autosp.verifier.trigate import NO_PROCESS, VerificationResult, load_corpus
from tests.fake_github import fake_github
from tests.test_pipeline import config, tenant  # noqa: F401  (tenant is a fixture)
from tests.test_testing import patch_with
from tests.test_verifier import passing_regression, store

VO = VerificationOutcome
ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "testapps" / "node_cmdi_app"
ORACLE = ROOT / "docker" / "node-test" / "autosp" / "cmdi-oracle.cjs"
# real Semgrep CE 1.179.0 output of autosp's own rules/javascript/cwe78.yml on the app
FIXTURE = ROOT / "tests" / "fixtures" / "sarif" / "semgrep_cmdi_node.sarif"
JS = "javascript"
CHECKS = checks_for(JS)
MODULE = "src/files.js"
LINE = '  const out = execSync(`wc -w ${path}`, { encoding: "utf8" }); // FINDING\n'
IMPORT = 'const { execSync } = require("node:child_process");'

RED = """\
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const { wordCount } = require("../src/files.js");
const PAYLOAD = "x; echo injected > /tmp/autosp-injected";

test("the input never runs as a shell command", async () => {
  fs.rmSync("/tmp/autosp-injected", { force: true });
  try {
    await wordCount(PAYLOAD);
  } catch {
    // refusing the input is fine
  }
  assert.equal(fs.existsSync("/tmp/autosp-injected"), false, "the input ran as a shell command");
});
"""

QUOTE = """\
function shellQuote(s) {
  if (!s) return "''";
  if (!/[^\\w@%+=:,./-]/.test(s)) return s;
  return `'${s.replace(/'/g, `'"'"'`)}'`;
}
"""

# name -> (import line, extra code before wordCount, new line(s) for the FINDING line)
FIXES: dict[str, tuple[str, str, str]] = {
    "argv with --": (
        'const { execFileSync } = require("node:child_process");',
        "",
        '  const out = execFileSync("wc", ["-w", "--", path], { encoding: "utf8" });\n',
    ),
    "spawnSync argv": (
        'const { spawnSync } = require("node:child_process");',
        "",
        '  const out = spawnSync("wc", ["-w", "--", path], { encoding: "utf8" }).stdout;\n',
    ),
    "shell, quoted like shlex.quote": (
        IMPORT,
        QUOTE,
        '  const out = execSync(`wc -w -- ${shellQuote(path)}`, { encoding: "utf8" });\n',
    ),
    "allow-list, refused": (
        'const { execFileSync } = require("node:child_process");',
        "",
        '  if (!/^[\\w./-]+$/.test(path)) throw new Error("not a plain path");\n'
        '  const out = execFileSync("wc", ["-w", "--", path], { encoding: "utf8" });\n',
    ),
    # known-bad
    "double quotes": (
        IMPORT,
        "",
        '  const out = execSync(`wc -w "${path}"`, { encoding: "utf8" });\n',
    ),
    "single quotes": (
        IMPORT,
        "",
        "  const out = execSync(`wc -w '${path}'`, { encoding: \"utf8\" });\n",
    ),
    "denylist": (
        IMPORT,
        "",
        '  const safe = path.replace(/[;&|`$]/g, "");\n'
        '  const out = execSync(`wc -w ${safe}`, { encoding: "utf8" });\n',
    ),
    "argv without --": (
        'const { execFileSync } = require("node:child_process");',
        "",
        '  const out = execFileSync("wc", ["-w", path], { encoding: "utf8" });\n',
    ),
    "execFile with shell: true": (
        'const { execFileSync } = require("node:child_process");',
        "",
        '  const out = execFileSync("wc", ["-w", path], { encoding: "utf8", shell: true });\n',
    ),
    "sh -c": (
        'const { spawnSync } = require("node:child_process");',
        "",
        '  const out = spawnSync("sh", ["-c", "wc -w " + path], { encoding: "utf8" }).stdout;\n',
    ),
    "program from input": (
        'const { execFileSync } = require("node:child_process");',
        "",
        '  const out = execFileSync(path, ["-w"], { encoding: "utf8" });\n',
    ),
}
GOOD = ("argv with --", "spawnSync argv", "shell, quoted like shlex.quote", "allow-list, refused")
NO_PROCESS_FIX = (
    'const fs = require("node:fs");',
    "",
    '  const out = String(fs.readFileSync(path, "utf8").split(/\\s+/).filter(Boolean).length);\n',
)


def patched(fix: tuple[str, str, str]) -> str:
    head, extra, body = fix
    source = (APP / MODULE).read_text("utf-8")
    assert source.count(LINE) == 1 and source.count(IMPORT) == 1
    source = source.replace(LINE, body).replace(IMPORT, head)
    return source.replace("function wordCount", extra + "\nfunction wordCount") if extra else source


def finding() -> Finding:
    (one,) = parse_sarif(FIXTURE.read_bytes(), "a1").findings
    return one


def run_verify(tmp_path: Path, content: str) -> VerificationResult:
    return verify(
        finding(),
        Job("j1", state=State.RETEST, remediation_attempts=1),
        APP,
        patch_with({MODULE: content}),
        passing_regression(),
        red_test_ref=store(tmp_path / "art", RED),
        artifact_dir=tmp_path / "art",
        usage=UsageLog(),
        plan=TestPlan("node", language=JS),
    )


def gates(result: VerificationResult) -> dict[str, tuple[str, list[str]]]:
    return {g.gate: (g.status, list(g.details)) for g in result.gates}


# ---------- no Docker ----------


def test_rule_id_marker_and_attack_list() -> None:
    assert CHECKS.cmdi_rule == CMDI_RULE == "cmdi-argv-node-v1"
    assert checks_for("python").cmdi_rule == "cmdi-argv-v1"
    assert f'const MARK = "{CMDI_MARK}";' in ORACLE.read_text("utf-8")
    payloads, version = load_corpus("CWE-78", CHECKS.corpus_extra)
    assert payloads == load_corpus("CWE-78")[0] and "+" not in version  # Python's list, as is


def test_the_gate2_file_holds_only_data() -> None:
    corpus = load_corpus("CWE-78")[0]
    built = CHECKS.cmdi_test(RED, corpus)
    assert built is not None and built[1] == len(corpus)
    src = built[0]
    head, call = src.split("\n")[1], src.split("\n")[2]
    assert head == f"// autosp Gate 2: {CMDI_RULE} (generated, data only)"
    assert call.startswith('require("/opt/autosp/node/cmdi-oracle.cjs").run(')
    data = json.loads(call[len('require("/opt/autosp/node/cmdi-oracle.cjs").run(') : -2])
    assert json.dumps(CMDI_MARK) in data["baseline"] and data["payloads"] == corpus
    assert CHECKS.cmdi_test(RED.replace("const PAYLOAD", "let PAYLOAD"), corpus) is None


def test_shell_quoting_and_splitting_match_python() -> None:
    import shlex

    words = [p for p in load_corpus("CWE-78")[0]] + ["", "a b", "it's", "@%+=:,./-_", "$HOME"]
    commands = ["wc -w -- 'a b'", 'echo "a \\" b" c', "a\\ b 'c d' \"e\\\\f\" g\\x", "x''y"]
    script = (
        f"const o = require({json.dumps(ORACLE.as_posix())});"
        f"const w = {json.dumps(words)}; const c = {json.dumps(commands)};"
        "console.log(JSON.stringify([w.map(o.shlexQuote), c.map(o.shlexSplit)]));"
    )
    try:
        out = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
    except FileNotFoundError:
        pytest.skip("node is not installed on this machine")
    quoted, split = json.loads(out.stdout)
    assert quoted == [shlex.quote(w) for w in words]
    assert split == [shlex.split(c) for c in commands]


# ---------- the real Node image ----------


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("name", sorted(FIXES))
def test_known_bad_fixes_are_rejected_and_good_ones_pass(tmp_path: Path, name: str) -> None:
    result = run_verify(tmp_path, patched(FIXES[name]))
    g = gates(result)
    assert f"rule={CMDI_RULE}" in g["gate2"][1], g
    if name in GOOD:
        assert g["gate2"][0] == "pass" and result.outcome is VO.VERIFIED_FIXED, g
        assert result.gate2_rule == CMDI_RULE
    else:
        assert g["gate2"][0] == "fail" and result.outcome is VO.NOT_FIXED, g


@pytest.mark.usefixtures("docker")
def test_a_fix_that_starts_no_process_goes_to_a_human(tmp_path: Path) -> None:
    result = run_verify(tmp_path, patched(NO_PROCESS_FIX))
    g = gates(result)
    assert g["gate2"][0] == "n/a" and NO_PROCESS in g["gate2"][1], g
    assert result.outcome is VO.NEEDS_HUMAN_REVIEW  # never VERIFIED_FIXED


@pytest.mark.usefixtures("docker")
def test_async_and_es_module_forms_are_recorded(tmp_path: Path) -> None:
    """exec with a callback, util.promisify(exec) and the ES module namespace: all recorded."""
    body = (
        '"use strict";\nconst { exec } = require("node:child_process");\n'
        'const { promisify } = require("node:util");\nconst run = promisify(exec);\n\n'
        "async function wordCount(path) {\n"
        "  const { stdout } = await run(`wc -w ${path}`);\n"
        "  await new Promise((ok) => exec(`wc -w ${path}`, () => ok()));\n"
        '  const esm = await import("node:child_process");\n'
        "  esm.execSync(`wc -w ${path}`);\n"
        "  return Number(String(stdout).trim().split(/\\s+/)[0]);\n}\n\n"
        "module.exports = { wordCount };\n"
    )
    result = run_verify(tmp_path, body)
    g = gates(result)
    assert g["gate2"][0] == "fail" and re.search(r"ran=15 failures=15", g["gate2"][1][0]), g
    # all three starts were recorded: the shell checks fail on each, not on a count change
    assert not any("processes started changed" in d for d in g["gate2"][1]), g


# ---------- the whole pipeline, scripted models ----------


def factory(fix: tuple[str, str, str]) -> Callable[[str], ModelClient]:
    def make(stage: str) -> ModelClient:
        if stage == "red":
            return FakeModelClient(
                [
                    ToolCall("read_file", {"path": MODULE}),
                    ToolCall("write_test", {"filename": "repro.test.cjs", "content": RED}),
                    ToolCall("run_tests", {}),
                    ToolCall("finish", {"hypothesis": "path built into a shell command",
                                        "confidence": 0.9}),
                ]
            )  # fmt: skip
        return FakeModelClient(
            [
                ToolCall("read_file", {"path": MODULE}),
                ToolCall("write_file", {"path": MODULE, "content": patched(fix)}),
                ToolCall("run_tests", {}),
                ToolCall("finish", {"root_cause": "shell command built from input",
                                    "residual_concerns": "none"}),
            ]
        )  # fmt: skip

    return make


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("name", ["argv with --", "double quotes"])
def test_command_injection_end_to_end_with_scripted_models(
    postgres_dsn: str,
    tenant: uuid.UUID,  # noqa: F811
    tmp_path: Path,
    name: str,
) -> None:
    plan = TestPlan("node", language=JS)  # the app has no dependencies
    with fake_github() as gh:
        cfg = config(tenant, tmp_path, repo=APP, project_id="node-cmdi-app",
                     authorized_paths=("src/*",), test_plan=plan,
                     enabled_cwes=("CWE-78",))  # fmt: skip
        deps = PipelineDeps(dsn=postgres_dsn, model_factory=factory(FIXES[name]),
                            github=GitHubClient(gh.base_url, gh.installation_token))  # fmt: skip
        result = run_pipeline(FIXTURE.read_bytes(), cfg, deps)
        prs = [r.body for r in gh.requests if r.method == "POST" and r.path.endswith("/pulls")]
    (one,) = result.runs
    assert one.verification is not None, one.notes
    g = gates(one.verification)
    assert f"rule={CMDI_RULE}" in g["gate2"][1], g
    if name in GOOD:
        assert one.verification.outcome is VO.VERIFIED_FIXED, g
        assert one.job.state is State.MERGE_REVIEW and g["gate3"][0] == "pass", g
        assert len(prs) == 1 and CMDI_RULE in prs[0]["body"]
    else:
        assert one.verification.outcome is VO.NOT_FIXED, g
        assert "src/files.js:6: shell command built from unquoted input" in g["gate3"][1], g
        assert prs == []
