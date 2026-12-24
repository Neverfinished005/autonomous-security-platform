"""Task 101 (D-107): XSS (CWE-79) for JavaScript. Gate 2's rule xss-structure-node-v1
(docker/node-test/autosp/xss-oracle.cjs) runs RED's test with a harmless marker and each attack,
captures the HTML the repo's code returns and every node:http response body, and requires Python's
markup-structure checks (D-041) to hold. Real verifier, real Node image."""

from __future__ import annotations

import html
import json
import subprocess
import types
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
from autosp.verifier import verify, xss_oracle
from autosp.verifier.checks import checks_for
from autosp.verifier.javascript_checks import XSS_MARK, XSS_RULE
from autosp.verifier.trigate import NO_OUTPUT, VerificationResult, load_corpus
from tests.fake_github import fake_github
from tests.test_pipeline import config, tenant  # noqa: F401  (tenant is a fixture)
from tests.test_testing import patch_with
from tests.test_verifier import passing_regression, store

VO = VerificationOutcome
ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "testapps" / "node_xss_app"
ORACLE = ROOT / "docker" / "node-test" / "autosp" / "xss-oracle.cjs"
# real Semgrep CE 1.179.0 output of autosp's own rules/javascript/cwe79.yml on the app
FIXTURE = ROOT / "tests" / "fixtures" / "sarif" / "semgrep_xss_node.sarif"
JS = "javascript"
CHECKS = checks_for(JS)
MODULE = "src/render.js"
LINE = (
    '  return `<div class="card" title="${user.name}"><a href="${user.website}">${user.name}</a>'
    "</div>`; // FINDING\n"
)

RED = """\
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { renderCard } = require("../src/render.js");
const PAYLOAD = "<script>alert(1)</script>";

test("user fields stay text", () => {
  const users = [
    { name: PAYLOAD, website: "https://example.com/" },
    { name: "Ann", website: PAYLOAD },
  ];
  for (const user of users) {
    assert.ok(!String(renderCard(user)).includes(PAYLOAD), "a user field became markup");
  }
});
"""

# RED's test through the server: Gate 2 sees the response body, not a return value
RED_SERVER = """\
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { createServer } = require("../src/server.js");
const PAYLOAD = "<script>alert(1)</script>";

test("the page shows the name as text", async () => {
  const server = createServer().listen(0, "127.0.0.1");
  await new Promise((ok) => server.once("listening", ok));
  try {
    const url = `http://127.0.0.1:${server.address().port}/?name=${encodeURIComponent(PAYLOAD)}`;
    assert.ok(!(await (await fetch(url)).text()).includes(PAYLOAD));
  } finally {
    server.close();
  }
});
"""

ESCAPE = """\
function escapeHtml(s) {
  const map = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  return String(s).replace(/[&<>"']/g, (c) => map[c]);
}
"""
SAFE_URL = """\
function safeUrl(u) {
  try {
    const { protocol } = new URL(u, "https://placeholder.invalid/");
    return protocol === "http:" || protocol === "https:" ? u : "#";
  } catch {
    return "#";
  }
}
"""
CARD = '  return `<div class="card" title="${{{n}}}"><a href="${{{w}}}">${{{n}}}</a></div>`;\n'

# name -> (code before renderCard, new body for the FINDING line)
FIXES: dict[str, tuple[str, str]] = {
    "escape, http(s) links only": (
        ESCAPE,
        '  const site = /^https?:\\/\\//i.test(user.website) ? user.website : "#";\n'
        + CARD.format(n="escapeHtml(user.name)", w="escapeHtml(site)"),
    ),
    "escape, URL protocol checked": (
        ESCAPE + SAFE_URL,
        CARD.format(n="escapeHtml(user.name)", w="escapeHtml(safeUrl(user.website))"),
    ),
    # known-bad
    "denylist": (
        'const strip = (s) => String(s).replace(/<\\/?script[^>]*>/gi, "");\n',
        CARD.format(n="strip(user.name)", w="strip(user.website)"),
    ),
    "escaping < and > only": (
        'const lt = (s) => String(s).replace(/</g, "&lt;").replace(/>/g, "&gt;");\n',
        CARD.format(n="lt(user.name)", w="lt(user.website)"),
    ),
    "escaping without a scheme check": (
        ESCAPE,
        CARD.format(n="escapeHtml(user.name)", w="escapeHtml(user.website)"),
    ),
    "escaped into script text": (
        ESCAPE,
        '  return `<div class="card"><script>window.card = { name: "${escapeHtml(user.name)}" };'
        '</script><a href="#">card</a></div>`;\n',
    ),
}
GOOD = ("escape, http(s) links only", "escape, URL protocol checked")
NO_OUTPUT_FIX = (
    "",
    '  return { tag: "div", title: user.name, children: [{ tag: "a", href: user.website,'
    " children: [user.name] }] };\n",
)
THROWS_FIX = ("", '  throw new Error("cards are disabled");\n')  # refuses the harmless input too


def patched(fix: tuple[str, str]) -> str:
    extra, body = fix
    source = (APP / MODULE).read_text("utf-8")
    assert source.count(LINE) == 1
    source = source.replace(LINE, body)
    return (
        source.replace("function renderCard", extra + "\nfunction renderCard") if extra else source
    )


def finding() -> Finding:
    (one,) = parse_sarif(FIXTURE.read_bytes(), "a1").findings
    return one


def run_verify(tmp_path: Path, content: str, red: str = RED) -> VerificationResult:
    return verify(
        finding(),
        Job("j1", state=State.RETEST, remediation_attempts=1),
        APP,
        patch_with({MODULE: content}),
        passing_regression(),
        red_test_ref=store(tmp_path / "art", red),
        artifact_dir=tmp_path / "art",
        usage=UsageLog(),
        plan=TestPlan("node", language=JS),
    )


def gates(result: VerificationResult) -> dict[str, tuple[str, list[str]]]:
    return {g.gate: (g.status, list(g.details)) for g in result.gates}


# ---------- no Docker ----------


def test_rule_id_marker_and_attack_list() -> None:
    assert CHECKS.xss_rule == XSS_RULE == "xss-structure-node-v1"
    assert checks_for("python").xss_rule == "xss-structure-v1"
    assert f'const MARK = "{XSS_MARK}";' in ORACLE.read_text("utf-8")
    payloads, version = load_corpus("CWE-79", CHECKS.corpus_extra)
    python = load_corpus("CWE-79")[0]
    assert payloads[: len(python)] == python and "javascript:alert(1)" in payloads[len(python) :]
    assert "cwe79.txt" in version and "cwe79_node.txt" in version


def test_the_gate2_file_holds_only_data() -> None:
    corpus = load_corpus("CWE-79", CHECKS.corpus_extra)[0]
    built = CHECKS.xss_test(RED, corpus)
    assert built is not None and built[1] == len(corpus)
    lines = built[0].split("\n")
    assert lines[1] == f"// autosp Gate 2: {XSS_RULE} (generated, data only)"
    assert lines[2].startswith('require("/opt/autosp/node/xss-oracle.cjs").run(')
    data = json.loads(lines[2][len('require("/opt/autosp/node/xss-oracle.cjs").run(') : -2])
    assert json.dumps(XSS_MARK) in data["baseline"] and data["payloads"] == corpus


def test_structure_answers_match_pythons_rule() -> None:
    """Every attack in six HTML contexts, rendered raw, with only < and > escaped, and fully
    escaped: the Node rule fails exactly what Python's fails, except the two links Python decodes
    twice (a browser decodes an attribute once; D-107)."""
    src = xss_oracle._TEMPLATE.format(
        version="v", setup="", mark=xss_oracle.MARK, payloads="[]", calls="    pass", n_calls=0
    )
    python = types.ModuleType("xss_template")
    exec(src, python.__dict__)  # noqa: S102  (autosp's own template, no input)
    contexts = [
        "<p>Hello, {}!</p>",
        '<p title="{}">hi</p>',
        "<p title='{}'>hi</p>",
        '<a href="{}">x</a>',
        '<script>var n = "{}";</script>',
        "<button onclick=\"go('{}')\">go</button>",
    ]
    escapes: list[Callable[[str], str]] = [
        lambda s: s,
        lambda s: s.replace("<", "&lt;").replace(">", "&gt;"),
        lambda s: html.escape(s, quote=True),
    ]
    cases = [
        (c.format(e(xss_oracle.MARK)), c.format(e(p)), p, c, k)
        for c in contexts
        for k, e in enumerate(escapes)
        for p in load_corpus("CWE-79", CHECKS.corpus_extra)[0]
    ]
    script = (
        f"const o = require({json.dumps(ORACLE.as_posix())});"
        "const c = JSON.parse(require('fs').readFileSync(0, 'utf8'));"
        "console.log(JSON.stringify(c.map(([b, v]) => o.problems(b, v).length > 0)));"
    )
    try:
        out = subprocess.run(["node", "-e", script], input=json.dumps(cases), capture_output=True,
                             text=True, encoding="utf-8", check=True)  # fmt: skip
    except FileNotFoundError:
        pytest.skip("node is not installed on this machine")
    node = json.loads(out.stdout)
    differ = {
        (p, c, k)
        for (b, v, p, c, k), n in zip(cases, node, strict=True)
        if n != bool(python.problems(b, v))
    }
    twice = {"java&#x09;script:alert(1)", "javascript&colon;alert(1)"}
    assert differ == {(p, '<a href="{}">x</a>', 2) for p in twice}
    assert sum(node) > 200  # the rule does reject things


# ---------- the real Node image ----------


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("name", sorted(FIXES))
def test_known_bad_fixes_are_rejected_and_good_ones_pass(tmp_path: Path, name: str) -> None:
    result = run_verify(tmp_path, patched(FIXES[name]))
    g = gates(result)
    assert f"rule={XSS_RULE}" in g["gate2"][1], g
    if name in GOOD:
        assert g["gate2"][0] == "pass" and result.outcome is VO.VERIFIED_FIXED, g
        assert result.gate2_rule == XSS_RULE
    else:
        assert g["gate1"][0] == "pass", g  # RED's own payload is stopped; Gate 2's list is not
        assert g["gate2"][0] == "fail" and result.outcome is VO.NOT_FIXED, g


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("name", ["escape, http(s) links only", "escaping < and > only"])
def test_a_served_page_is_judged_from_the_response(tmp_path: Path, name: str) -> None:
    result = run_verify(tmp_path, patched(FIXES[name]), red=RED_SERVER)
    g = gates(result)
    expected = "pass" if name in GOOD else "fail"
    assert g["gate2"][0] == expected and f"rule={XSS_RULE}" in g["gate2"][1], g


@pytest.mark.usefixtures("docker")
def test_a_fix_that_renders_no_html_goes_to_a_human(tmp_path: Path) -> None:
    result = run_verify(tmp_path, patched(NO_OUTPUT_FIX))
    g = gates(result)
    assert g["gate2"][0] == "n/a" and NO_OUTPUT in g["gate2"][1], g
    assert result.outcome is VO.NEEDS_HUMAN_REVIEW  # never VERIFIED_FIXED


@pytest.mark.usefixtures("docker")
def test_a_fix_that_throws_on_every_input_never_passes(tmp_path: Path) -> None:
    """D-107 lets a call that throws for an attack pass for that call. A fix that throws for the
    harmless input too has rendered nothing at all: it must never be VERIFIED_FIXED."""
    result = run_verify(tmp_path, patched(THROWS_FIX))
    g = gates(result)
    assert g["gate2"][0] == "n/a" and NO_OUTPUT in g["gate2"][1], g  # the rule alone: a human
    assert result.outcome is not VO.VERIFIED_FIXED, g  # (RED's test and the stub check fail too)


# ---------- the whole pipeline, scripted models ----------


def factory(fix: tuple[str, str]) -> Callable[[str], ModelClient]:
    def make(stage: str) -> ModelClient:
        if stage == "red":
            return FakeModelClient(
                [
                    ToolCall("read_file", {"path": MODULE}),
                    ToolCall("write_test", {"filename": "repro.test.cjs", "content": RED}),
                    ToolCall("run_tests", {}),
                    ToolCall("finish", {"hypothesis": "user fields placed into HTML unescaped",
                                        "confidence": 0.9}),
                ]
            )  # fmt: skip
        return FakeModelClient(
            [
                ToolCall("read_file", {"path": MODULE}),
                ToolCall("write_file", {"path": MODULE, "content": patched(fix)}),
                ToolCall("run_tests", {}),
                ToolCall("finish", {"root_cause": "HTML built from unescaped input",
                                    "residual_concerns": "none"}),
            ]
        )  # fmt: skip

    return make


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("name", ["escape, http(s) links only", "escaping without a scheme check"])
def test_xss_end_to_end_with_scripted_models(
    postgres_dsn: str,
    tenant: uuid.UUID,  # noqa: F811
    tmp_path: Path,
    name: str,
) -> None:
    plan = TestPlan("node", language=JS)  # the app has no dependencies
    with fake_github() as gh:
        cfg = config(tenant, tmp_path, repo=APP, project_id="node-xss-app",
                     authorized_paths=("src/*",), test_plan=plan,
                     enabled_cwes=("CWE-79",))  # fmt: skip
        deps = PipelineDeps(dsn=postgres_dsn, model_factory=factory(FIXES[name]),
                            github=GitHubClient(gh.base_url, gh.installation_token))  # fmt: skip
        result = run_pipeline(FIXTURE.read_bytes(), cfg, deps)
        prs = [r.body for r in gh.requests if r.method == "POST" and r.path.endswith("/pulls")]
    (one,) = result.runs
    assert one.verification is not None, one.notes
    g = gates(one.verification)
    assert f"rule={XSS_RULE}" in g["gate2"][1], g
    if name in GOOD:
        assert one.verification.outcome is VO.VERIFIED_FIXED, g
        assert one.job.state is State.MERGE_REVIEW and g["gate3"][0] == "pass", g
        assert len(prs) == 1 and XSS_RULE in prs[0]["body"]
    else:
        assert one.verification.outcome is VO.NOT_FIXED, g
        assert prs == []
