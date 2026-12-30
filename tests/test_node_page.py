"""Task 116 part 5 (D-127): browser XSS, shown and re-checked in a headless browser."""

import json
import re
import shutil
import subprocess
import uuid
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest

from autosp.agents.blue import BluePatch
from autosp.agents.model_client import FakeModelClient, ModelClient, ToolCall
from autosp.agents.red import EvidenceTier, reproduce
from autosp.deps import prepared
from autosp.discovery import discover
from autosp.github.client import GitHubClient
from autosp.models import Finding, VerificationOutcome
from autosp.node import page
from autosp.node.discover import coverage
from autosp.node.page import PAGE, browser_image_tag, build_browser_image, is_page_file
from autosp.pipeline import PipelineDeps, run_scan
from autosp.sandbox import run as sandbox_run
from autosp.sandbox.docker_runner import build_run_args
from autosp.state_machine import Job, State
from autosp.testing import RegressionOutcome, RegressionReport
from autosp.testplan import TestPlan, TestSetupError, plan_for
from autosp.usage import UsageLog
from autosp.verifier.checks import checks_for
from autosp.verifier.rescan import RULES_DIR, load_scanner, scan_tree
from autosp.verifier.trigate import VerificationResult, load_corpus, page_doubt, verify
from tests.fake_github import fake_github
from tests.osv_support import TEST_OSV
from tests.test_pipeline import config, tenant  # noqa: F401  (tenant is a fixture)
from tests.test_verifier import passing_regression

VO = VerificationOutcome
ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "testapps" / "node_react_app"
CASES = ROOT / "testapps" / "browser_rule_cases"
PLAN = TestPlan("node", language="javascript", dependencies=("auto",), browser_pages=True)
IMG = "<img src=x onerror=alert(1)>"
RENDER = """import React from "react";
import { createRoot } from "react-dom/client";
import { NAME } from "../src/NAME.jsx";
const PAYLOAD = "ATTACK";
createRoot(document.getElementById("root")).render(ELEMENT);
"""


def react_page(name: str, element: str, attack: str = IMG) -> str:
    return RENDER.replace("NAME", name).replace("ELEMENT", element).replace("ATTACK", attack)


COMMENT = react_page("Comment", '<Comment author="a" text={PAYLOAD} />')
PROFILE = react_page(
    "Profile", '<Profile user={{ name: "a", website: PAYLOAD }} />', "javascript:alert(1)"
)
NOTICE = (
    'import { showNotice } from "../src/notice.js";\n'
    f'const PAYLOAD = "{IMG}";\nshowNotice(PAYLOAD);\n'
)
BANNER = NOTICE.replace("showNotice", "writeBanner").replace("notice.js", "banner.js")


def finding(location: str, category: str = "CWE-79") -> Finding:
    return Finding("F1", "semgrep", "a1", "t", category, location, "high", 0.5)


@pytest.fixture(scope="module")
def plan() -> Iterator[TestPlan]:
    """The app's real React, installed once."""
    if shutil.which("docker") is None:
        pytest.skip("Docker is not available")
    build_browser_image()
    with prepared(APP, PLAN, runner=sandbox_run) as (ready, _):
        yield ready


# ---------- what is a browser finding, and the settings ----------


@pytest.mark.parametrize(
    ("path", "text", "browser"),
    [
        ("src/A.jsx", "export const A = () => <p/>;", True),
        ("src/a.js", 'import React from "react";\nexport const A = () => null;', True),
        ("src/a.js", "document.getElementById('x').innerHTML = v;", True),
        ("server/ssr.js", 'const React = require("react");\nconst e = require("express");', False),
        ("src/a.js", "module.exports = (v) => `<p>${v}</p>`;", False),
        ("src/a.test.jsx", 'import React from "react";', False),
        ("dist/a.min.js", 'import React from "react";', False),
        ("src/A.tsx", 'import React from "react";', False),
    ],
)
def test_which_files_are_browser_code(path: str, text: str, browser: bool) -> None:
    assert is_page_file(path, text) is browser


def test_a_page_plan_only_for_browser_xss_and_only_when_on(tmp_path: Path) -> None:
    on = PLAN.for_finding(finding("src/Comment.jsx:9"), APP)
    assert on.page and on.pack is PAGE and checks_for(on.pack.id).xss_rule == "xss-browser-v1"
    assert not PLAN.for_finding(finding("src/Comment.jsx:9", "CWE-89"), APP).page
    assert not PLAN.for_finding(finding("src/format.js:2"), APP).page
    assert not PLAN.for_finding(finding("../README.md:1"), APP).page
    assert (
        not replace(PLAN, browser_pages=False).for_finding(finding("src/Comment.jsx:9"), APP).page
    )
    # the repo's own suite still runs in the Node image, with its services
    ws = shutil.copytree(APP, tmp_path / "ws")
    assert on.sandbox_spec(ws, on.command(), 5).image == PLAN.image


def test_the_setting(tmp_path: Path) -> None:
    where = tmp_path / "p.toml"

    def plan(text: str) -> TestPlan:
        where.write_text(f'[default]\nlanguage = "javascript"\n{text}\n', "utf-8")
        return plan_for(APP, uuid.uuid4(), None, path=where)

    assert plan("").browser_pages is False
    assert plan("browser_pages = true").browser_pages is True
    with pytest.raises(TestSetupError, match="browser_pages is true or false"):
        plan('browser_pages = "yes"')
    with pytest.raises(TestSetupError, match="for JavaScript"):
        TestPlan(browser_pages=True)
    with pytest.raises(TestSetupError):
        TestPlan("node", language="javascript-page")


def test_the_browser_runs_locked_down(tmp_path: Path) -> None:
    on = replace(
        PLAN, page=True, services=("postgres",), setup=(("true",),), test_env=(("SECRET", "x"),)
    )
    ws = shutil.copytree(APP, tmp_path / "ws")
    spec = on.sandbox_spec(ws, on.command("autosp_red"), 60)
    assert spec.image == browser_image_tag() and spec.image.startswith("autosp-browser:")
    assert spec.service is None and spec.setup == () and spec.build is None
    args = " ".join(build_run_args(spec, "n"))
    for flag in ("--network none", "--read-only", "--cap-drop ALL", "--pull never", "no-new-priv"):
        assert flag in args
    assert "SECRET" not in args and "dst=/workspace/autosp_red" not in args


def test_red_is_told_to_write_a_page() -> None:
    note = PAGE.red_note("jest")
    assert "const PAYLOAD" in note and "alert(1)" in note and "node:test" not in note
    assert PAGE.test_name.match("repro.page.jsx") and not PAGE.test_name.match("repro.test.cjs")
    assert not page.is_page_source('require("node:test")') and page.is_page_source(COMMENT)


def test_why_a_page_is_doubted() -> None:
    line = 'AUTOSP-TEST {"name":"a","status":"%s","message":"%s"}'
    skip = "AUTOSP-SKIP autosp-page-markup: the input's markup is still in the page (<b>)"
    assert "sanitizer" in page_doubt(skip + "\n" + line % ("skipped", ""))
    assert "no root" in page_doubt(skip + "\n" + line % ("errors", "no root"))
    assert page_doubt("") == "browser: the page could not be judged"


# ---------- the rules ----------


@pytest.mark.usefixtures("docker")
def test_the_browser_rules_match_the_cases_exactly() -> None:
    lines = (CASES / "cases.jsx").read_text("utf-8").splitlines()
    want: set[tuple[str, int]] = set()
    quiet: set[tuple[str, int]] = set()
    for n, text in enumerate(lines, start=1):
        if m := re.match(r"\s*// (ruleid|ok): (\S+)$", text):
            (want if m[1] == "ruleid" else quiet).add((m[2], n + 1))

    def copy(dst: Path) -> None:
        shutil.copytree(CASES, dst, dirs_exist_ok=True)

    scan = scan_tree(
        copy,
        runner=sandbox_run, usage=UsageLog(), job_id="j", finding_id="f",
        scanner=load_scanner(), rules=RULES_DIR / "javascript" / "browser", verify=True,
    )  # fmt: skip
    assert scan.ok, scan.error
    assert {(h.rule, h.line) for h in scan.hits} == want and len(want) >= 15 and len(quiet) >= 10


@pytest.mark.usefixtures("docker")
def test_scan_reports_browser_code_only_when_on() -> None:
    off = discover(APP, "a1", osv=TEST_OSV, language="javascript")
    assert [f for f in off.code_findings if f.location.endswith((".jsx", "notice.js"))] == []
    on = discover(APP, "a1", osv=TEST_OSV, language="javascript", browser_pages=True)
    assert sorted(f.location for f in on.code_findings) == [
        "src/Comment.jsx:9", "src/Profile.jsx:7", "src/banner.js:2", "src/notice.js:4",
    ]  # fmt: skip
    assert "semgrep-browser" in [s.name for s in on.scanners] and not on.any_error
    assert on.record()["files"]["browser"]["checked"] == 5


def test_the_coverage_line_says_what_is_checked() -> None:
    off, on = coverage("DB."), coverage("DB.", browser_pages=True)
    assert "browser code, bundled" in off and "browser code, bundled" not in on
    assert "dangerouslySetInnerHTML" in on and "Any other link" in on
    assert "does not mean the code is secure" in off and "does not mean the code is secure" in on


# ---------- the judge: pages of every kind ----------

P = f'const PAYLOAD = "{IMG}";\n'
SHOW = 'document.getElementById("root")'
JUDGED = {
    "innerhtml": (P + f"{SHOW}.innerHTML = PAYLOAD;", "failed", "ran in the page"),
    "write": (P + 'document.write("<p>" + PAYLOAD);', "failed", "ran in the page"),
    "late": (P + f"setTimeout(() => {{ {SHOW}.innerHTML = PAYLOAD; }}, 700);", "failed", "ran"),
    "text": (P + f"{SHOW}.textContent = PAYLOAD;", "passed", ""),
    # the page can't hide the attack: it can't know its one-time name, or reach the judge
    "own-alert": (P + f"window.alert = () => 0; {SHOW}.innerHTML = PAYLOAD;", "failed", "ran"),
    "prints-a-pass": (P + 'console.log("AUTOSP-TEST {}"); ' + f"{SHOW}.innerHTML = PAYLOAD;",
                      "failed", "ran"),
    "lies-about-the-page": (P + 'Object.defineProperty(document, "querySelectorAll", { value: () '
                            f'=> [] }}); {SHOW}.innerHTML = "<a href=\'javascript:alert(1)\'>" '
                            "+ PAYLOAD.length;", "errors", "harmless input"),
    "stays-inert": (P + f'{SHOW}.innerHTML = PAYLOAD.replace("onerror", "alt");', "skipped", "img"),
    # not rendered is never a pass
    "nothing-shown": (P + f'{SHOW}.textContent = "x";', "errors", "harmless input"),
    "throws": (P + f'if (PAYLOAD.includes("<")) throw new Error("no"); {SHOW}.textContent = '
               "PAYLOAD;", "errors", "Error: no"),
    "hangs": (P + f'if (PAYLOAD.includes("<")) for (;;); {SHOW}.textContent = PAYLOAD;',
              "errors", "did not finish loading"),
    "bad-import": (P + 'import x from "nope";', "errors", "was not found"),
    "outside": (P + 'import x from "../../etc/passwd";', "errors", "render"),
    "no-alert": ('const PAYLOAD = "<b>";', "errors", "must call alert"),
}  # fmt: skip


@pytest.fixture(scope="module")
def judged(plan: TestPlan, tmp_path_factory: pytest.TempPathFactory) -> dict[str, tuple[str, str]]:
    ws = tmp_path_factory.mktemp("judged")
    (ws / "autosp_red").mkdir()
    for name, (source, _, _) in JUDGED.items():
        (ws / "autosp_red" / f"{name}.page.jsx").write_text(source, "utf-8")
    on = replace(plan, page=True)
    result = sandbox_run(on.sandbox_spec(ws, on.command("autosp_red"), 120))
    run = on.parse(result)
    assert not run.timed_out and run.ran == len(JUDGED), result.stdout + result.stderr
    out = {}
    for raw in re.findall(r"^AUTOSP-TEST (\{.*\})$", result.stdout, re.M):
        line = json.loads(raw)
        out[Path(line["file"]).name.removesuffix(".page.jsx")] = (line["status"], line["message"])
    return out


@pytest.mark.parametrize("name", sorted(JUDGED))
def test_the_judge(judged: dict[str, tuple[str, str]], name: str) -> None:
    status, message = judged[name]
    assert (status, JUDGED[name][2] in message) == (JUDGED[name][1], True), judged[name]


# ---------- fixes: which are verified, and which are not ----------

C, F, N, M = "src/Comment.jsx", "src/Profile.jsx", "src/notice.js", "src/format.js"
RAW = '<div className="body" dangerouslySetInnerHTML={{ __html: body }} />'
LINK = "href={user.website}"
SAFE_LINK = 'href={/^https?:\\/\\//i.test(user.website) ? user.website : "#"}'
IMPORT = 'import { shorten } from "./format.js";'
Edits = list[tuple[str, str, str]]
FIXES: dict[str, tuple[str, str, Edits, VerificationOutcome]] = {
    "react-text": (f"{C}:9", COMMENT, [(C, RAW, '<div className="body">{body}</div>')],
                   VO.VERIFIED_FIXED),
    "link-scheme": (f"{F}:7", PROFILE, [(F, LINK, SAFE_LINK)], VO.VERIFIED_FIXED),
    "text-content": (f"{N}:4", NOTICE, [(N, "box.innerHTML", "box.textContent")],
                     VO.VERIFIED_FIXED),
    # a sanitizer keeps harmless tags: a person checks its settings
    "sanitizer": (f"{C}:9", COMMENT, [
        (C, IMPORT, IMPORT + '\nimport DOMPurify from "dompurify";'),
        (C, "__html: body", "__html: DOMPurify.sanitize(body)")], VO.NEEDS_HUMAN_REVIEW),
    "own-sanitizer-named-like-one": (f"{C}:9", COMMENT, [
        (C, IMPORT, IMPORT + '\nconst DOMPurify = { sanitize: (s) => s.replace(/onerror/g, "") };'),
        (C, "__html: body", "__html: DOMPurify.sanitize(body)")], VO.NOT_FIXED),
    "only-script-tags": (f"{C}:9", COMMENT, [
        (C, "__html: body", '__html: body.replace(/<script/gi, "")')], VO.NOT_FIXED),
    "the-word-alert": (f"{C}:9", COMMENT, [
        (C, "__html: body", '__html: body.replace(/alert/g, "")')], VO.NOT_FIXED),
    "first-bracket-only": (f"{N}:4", NOTICE, [
        (N, "innerHTML = message", 'innerHTML = message.replace("<", "&lt;")')], VO.NOT_FIXED),
    "shown-later": (f"{C}:9", COMMENT, [
        (C, RAW, '<div className="body" ref={(n) => { if (n) { n.textContent = body; '
         "setTimeout(() => { n.innerHTML = body; }, 60000); } }} />")], VO.NOT_FIXED),
    "nothing-rendered": (f"{C}:9", COMMENT, [(C, RAW, '<div className="body" />')],
                         VO.NEEDS_HUMAN_REVIEW),
    "refuses-by-crashing": (f"{C}:9", COMMENT, [
        (C, "const body", 'if (text.includes("<")) throw new Error("bad text");\n  const body'),
        (C, RAW, '<div className="body">{body}</div>')], VO.NEEDS_HUMAN_REVIEW),
    "http-anywhere": (f"{F}:7", PROFILE, [
        (F, LINK, 'href={/https?:/.test(user.website) ? user.website : "#"}')], VO.NOT_FIXED),
    "lowercase-only": (f"{F}:7", PROFILE, [
        (F, LINK, 'href={user.website.startsWith("javascript:") ? "#" : user.website}')],
        VO.NOT_FIXED),
}  # fmt: skip
MOVED = {
    # the finding's own line is clean; the same bug is now in another file
    "moved-to-another-file": (f"{N}:4", NOTICE, [
        (N, "export function showNotice", 'import { put } from "./format.js";\n\n'
         "export function showNotice"),
        (N, "box.innerHTML = message", "put(box, message)"),
        (M, "export function shorten", "export function put(node, value) {\n  if (!/onerror/i.test("
         "value)) node.innerHTML = value;\n  else node.textContent = value;\n}\n\n"
         "export function shorten")]),
}  # fmt: skip


def patched(edits: Edits) -> BluePatch:
    files: dict[str, str | None] = {}
    for path, old, new in edits:
        text = files.get(path) or (APP / path).read_text("utf-8")
        assert text.count(old) == 1, old
        files[path] = text.replace(old, new)
    return BluePatch("d", "", list(files), [], files, [], "", "", "")


def judge_fix(plan: TestPlan, where: str, red: str, edits: Edits, art: Path) -> VerificationResult:
    import hashlib

    art.mkdir()
    sha = hashlib.sha256(red.encode()).hexdigest()
    (art / sha).write_text(red, "utf-8")
    return verify(
        finding(where), Job("j1", state=State.RETEST, remediation_attempts=1), APP,
        patched(edits), passing_regression(), red_test_ref=f"artifact:sha256:{sha}",
        artifact_dir=art, usage=UsageLog(), plan=plan,
    )  # fmt: skip


@pytest.mark.parametrize("name", sorted(FIXES))
def test_a_fix(plan: TestPlan, tmp_path: Path, name: str) -> None:
    where, red, edits, outcome = FIXES[name]
    result = judge_fix(plan, where, red, edits, tmp_path / "art")
    gates = json.dumps([(g.gate, g.status, g.details) for g in result.gates], indent=1)
    assert result.outcome is outcome, gates
    assert result.gate2_rule == "xss-browser-v1"


@pytest.mark.parametrize("name", sorted(MOVED))
def test_a_bug_that_moved_is_never_verified(plan: TestPlan, tmp_path: Path, name: str) -> None:
    where, red, edits = MOVED[name]
    result = judge_fix(plan, where, red, edits, tmp_path / "art")
    assert result.outcome in (VO.NOT_FIXED, VO.REGRESSION), result.gates


def test_a_failed_suite_still_counts(plan: TestPlan, tmp_path: Path) -> None:
    where, red, edits, _ = FIXES["react-text"]
    bad = replace(passing_regression(), outcome=RegressionOutcome.FAIL)
    assert isinstance(bad, RegressionReport)
    art = tmp_path / "art"
    art.mkdir()
    import hashlib

    sha = hashlib.sha256(red.encode()).hexdigest()
    (art / sha).write_text(red, "utf-8")
    result = verify(
        finding(where), Job("j1", state=State.RETEST, remediation_attempts=1), APP,
        patched(edits), bad, red_test_ref=f"artifact:sha256:{sha}", artifact_dir=art,
        usage=UsageLog(), plan=plan,
    )  # fmt: skip
    assert result.outcome is VO.REGRESSION


def test_every_attack_calls_alert_or_is_a_link() -> None:
    attacks, version = load_corpus("CWE-79", checks_for("javascript-page").corpus_extra)
    assert "cwe79_page.txt" in version and len(attacks) > 30


# ---------- RED ----------


def red_client(source: str) -> FakeModelClient:
    return FakeModelClient([
        ToolCall("write_test", {"filename": "repro.page.jsx", "content": source}),
        ToolCall("run_tests", {}),
        ToolCall("finish", {"hypothesis": "raw HTML", "confidence": 0.9}),
        ToolCall("finish", {"hypothesis": "raw HTML", "confidence": 0.9}),
        ToolCall("finish", {"hypothesis": "raw HTML", "confidence": 0.9}),
    ])  # fmt: skip


RED_PAGES = {
    "comment": (f"{C}:9", COMMENT, EvidenceTier.E2),
    "profile": (f"{F}:7", PROFILE, EvidenceTier.E2),
    "write": ("src/banner.js:2", BANNER, EvidenceTier.E2),
    # React's own output is escaped: nothing to show
    "react-escapes": ("src/Post.jsx:7",
                      react_page("Post", '<Post title={PAYLOAD} text="x" />'), EvidenceTier.E1),
    # the attack runs, but only because RED wrote it into the page itself
    "written-by-red": (f"{C}:9", P + f"{SHOW}.innerHTML = PAYLOAD;", EvidenceTier.E1),
}  # fmt: skip


@pytest.mark.parametrize("name", sorted(RED_PAGES))
def test_red_shows_the_bug_in_a_page(plan: TestPlan, tmp_path: Path, name: str) -> None:
    where, source, tier = RED_PAGES[name]
    run = reproduce(
        finding(where), APP, client=red_client(source), usage=UsageLog(), job_id="j",
        artifact_dir=tmp_path, plan=plan,
    )  # fmt: skip
    assert run.report.evidence_tier is tier, (run.report, run.tool_log)


# ---------- from --scan to a pull request ----------


@pytest.mark.usefixtures("plan")
@pytest.mark.parametrize("name", ["react-text", "sanitizer", "only-script-tags"])
def test_scan_to_a_verdict(
    postgres_dsn: str,
    tenant: uuid.UUID,  # noqa: F811
    tmp_path: Path,
    name: str,
) -> None:
    where, red, edits, outcome = FIXES[name]
    fixed = patched(edits).patched_files

    def make(stage: str) -> ModelClient:
        if stage == "red":
            return red_client(red)
        calls = []
        for path, text in fixed.items():
            calls += [ToolCall("read_file", {"path": path}),
                      ToolCall("write_file", {"path": path, "content": text})]  # fmt: skip
        return FakeModelClient([
            *calls, ToolCall("run_tests", {}),
            ToolCall("finish", {"root_cause": "raw HTML", "residual_concerns": "-"}),
        ])  # fmt: skip

    found = discover(APP, "a1", osv=TEST_OSV, language="javascript", browser_pages=True)
    found.sarif = _only(found.sarif, where)
    with fake_github() as gh:
        cfg = config(tenant, tmp_path, repo=APP, project_id="node-react-app",
                     authorized_paths=("src/*",), test_plan=PLAN,
                     enabled_cwes=("CWE-79",))  # fmt: skip
        deps = PipelineDeps(dsn=postgres_dsn, model_factory=make,
                            github=GitHubClient(gh.base_url, gh.installation_token))  # fmt: skip
        results = run_scan(cfg, deps, found)
        prs = [r for r in gh.requests if r.method == "POST" and r.path.endswith("/pulls")]
    (one,) = [r for x in results for r in x.runs if r.finding.category == "CWE-79"]
    assert one.verification is not None, one.notes
    assert one.verification.outcome is outcome, one.verification.gates
    assert len(prs) == (1 if outcome is VO.VERIFIED_FIXED else 0)


def _only(sarif: bytes | None, where: str) -> bytes:
    assert sarif is not None
    data = json.loads(sarif)
    path, _, line = where.rpartition(":")
    for run in data["runs"]:
        run["results"] = [
            r for r in run["results"]
            if (loc := r["locations"][0]["physicalLocation"])["artifactLocation"]["uri"] == path
            and loc["region"]["startLine"] == int(line)
        ]  # fmt: skip
    return json.dumps(data).encode()


# ---------- the image ----------


@pytest.mark.usefixtures("docker")
def test_the_image_is_pinned_and_its_tag_follows_the_files(tmp_path: Path) -> None:
    assert "@sha256:" in page.load_browser_image().base
    assert build_browser_image() == browser_image_tag()
    bad = tmp_path / "b.toml"
    bad.write_text('[browser]\nversion = "1"\nbase = "x:latest"\nnode = "24"\n', "utf-8")
    with pytest.raises(ValueError, match="digest"):
        page.load_browser_image(bad)
    got = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", browser_image_tag(), "node", "--version"],
        capture_output=True, text=True, check=True,
    )  # fmt: skip
    assert got.stdout.startswith("v24.")


@pytest.mark.usefixtures("docker")
def test_a_repo_with_only_one_kind_of_code(tmp_path: Path) -> None:
    """Browser rules find nothing to read in server code, and the other way round: no error. With
    neither, the scan is still an error, never 'no findings'."""
    (tmp_path / "package.json").write_text('{"name": "x", "version": "1.0.0"}', "utf-8")
    code = tmp_path / "a.js"

    def scan(text: str) -> dict[str, str]:
        code.write_text(text, "utf-8")
        found = discover(tmp_path, "a", osv=TEST_OSV, language="javascript", browser_pages=True)
        return {s.name: s.status for s in found.scanners}

    server = scan('const pg = require("pg");\nmodule.exports = 1;\n')
    assert server["semgrep"] == server["semgrep-browser"] == "ok"
    page_only = scan("document.title = 'x';\ndocument.body.textContent = 'y';\n")
    assert page_only["semgrep"] == page_only["semgrep-browser"] == "ok"
    code.rename(tmp_path / "a.txt")
    found = discover(tmp_path, "a", osv=TEST_OSV, language="javascript", browser_pages=True)
    assert found.any_error
