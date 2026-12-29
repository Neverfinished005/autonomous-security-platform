"""Task 112 (D-119): `--scan` on a JavaScript repo. Which files it checks, what it says about the
rest, and that nothing Semgrep skips or fails on can read as "no findings"."""

import json
import time
import uuid
from pathlib import Path

import pytest

from autosp import cli, discovery
from autosp.db import create_tenant, tenant_session
from autosp.discovery import DEFAULT_SCAN_CWES, coverage_statement, discover
from autosp.evidence_pack import coverage_lines, generate
from autosp.github.client import GitHubClient
from autosp.ingest import parse_sarif
from autosp.models import VerificationOutcome
from autosp.node.discover import SPLIT
from autosp.node.images import build_node_image
from autosp.node.scan_files import (
    BROWSER,
    BUNDLED,
    EXAMPLES,
    LINK,
    OTHER,
    TEST,
    reason_to_skip,
    select,
)
from autosp.pipeline import PipelineDeps, run_scan
from autosp.report import NO_FINDINGS
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.testplan import DEFAULT_NODE, TestPlan
from autosp.verifier.rescan import FILES_DIFFER, RULES_DIR, copy_rules, rules_hash
from tests.fake_github import fake_github
from tests.osv_support import TEST_OSV
from tests.test_node_pipeline import APP, FIXED, MODULE, STUBBED, factory
from tests.test_pipeline import config

ROOT = Path(__file__).resolve().parents[1]
RULE = "autosp.cwe89.js-sql-built-from-strings"
SQLI = 'module.exports = (db, id) => db.query("SELECT * FROM t WHERE id = " + id);\n'
PG = 'const { Pool } = require("pg");\n'
SERVER = 'const express = require("express");\n'

# ---------- which files are checked ----------


@pytest.mark.parametrize(
    "path, text, reason",
    [
        ("src/db.js", SQLI, None),
        ("src/db.mjs", "export const f = (x) => x;", None),
        ("src/latest.js", SQLI, None),  # "test" inside a word is not a test
        ("src/contest/run.js", SQLI, None),
        ("test/db.test.js", SQLI, TEST),
        ("src/__tests__/db.js", SQLI, TEST),
        ("src/db.test.js", SQLI, TEST),
        ("src/db.spec.cjs", SQLI, TEST),
        ("js/jquery.min.js", SQLI, BUNDLED),
        ("lib/out.js", "var m = __webpack_require__(3);", BUNDLED),
        ("lib/out.js", SQLI + "//# sourceMappingURL=out.js.map\n", BUNDLED),
        ("lib/out.js", "a=1;" * 600, BUNDLED),
        ("lib/out.js", "a = 1;\n" * 150_000, BUNDLED),  # over 1 MB
        ("lib/logo.js", 'const logo = "' + "A" * 5000 + '";\nexports.logo = logo;\n', None),
        # Task 113: a folder's name is not enough; the text must show a test or a bundle
        ("routes/vendor/orders.js", PG + SQLI, None),
        ("routes/coverage/plans.js", PG + SQLI, None),
        ("routes/spec/sheets.js", PG + SQLI, None),
        ("routes/test/orders.js", PG + SQLI, None),
        ("routes/ab-test.js", PG + SQLI, None),
        ("routes/test.js", PG + SQLI, None),
        ("dist/server.js", SQLI, None),
        ("test/db.js", SQLI, None),
        ("fixtures/page.js", SQLI, None),
        ("vendor/orders.js", "/*! (c) Shop Ltd */\n" + PG + SQLI, None),
        (
            "vendor/orders.js",
            '/** @license Shop Ltd */\nconst db = require("../db");\n' + SQLI,
            None,
        ),
        ("routes/test/run.js", "const test = (a) => a;\n" + PG + SQLI, None),
        ("routes/test/run.js", 'const s = "\\ndescribe(1, 2)";\n// it("x", f)\n' + SQLI, None),
        ("test/db.js", 'const test = require("node:test");\n' + PG + SQLI, TEST),
        ("test/db.js", "import { expect } from 'chai';\n" + SQLI, TEST),
        ("spec/db.js", 'describe("orders", () => {\n  it("adds", async () => {});\n});', TEST),
        ("e2e/setup.js", PG + "beforeEach(async () => reset());", TEST),
        ("lib/db-test.js", 'test("adds", (t) => t.end());', TEST),
        ("test.js", 'const assert = require("assert");\nit("adds", () => {});', TEST),
        ("vendor/lib.js", "/*! lib v1 | MIT */\nmodule.exports = (a) => a;", BUNDLED),
        (
            "vendor/lib.js",
            'if (typeof define === "function" && define.amd) define([], f);',
            BUNDLED,
        ),
        ("dist/db.js", 'Object.defineProperty(exports, "__esModule", { value: true });', BUNDLED),
        ("dist/server.js", "a=1;" * 600, BUNDLED),
        ("coverage/lcov-report/sorter.js", "var a = 1;", BUNDLED),
        ("js/app.js", 'document.getElementById("x").innerHTML = name;', BROWSER),
        ("js/app.js", "$(document).ready(function () {});", BROWSER),
        ("js/app.js", "window.location = target;", BROWSER),
        ("ui/Card.jsx", "export const Card = (p) => <div>{p.name}</div>;", BROWSER),
        ("public/util.js", "function pad(n) { return '0' + n; }", BROWSER),
        ("public/lib.js", "if (window.x) { module.exports = window.x; }", BROWSER),
        # mixed evidence: checked
        ("views/Page.jsx", 'import express from "express";\nwindow.x = 1;', None),
        ("public/server.js", SERVER + "window.x = 1;", None),
        ("services/public/users.js", 'const db = require("../db");\n' + SQLI, None),
        ("src/ssr.js", 'const w = require("./w");\nwindow.x = w;', None),
        ("src/env.mjs", "const u = process.env.URL; window.u = u;", None),
        ("src/page.mjs", "export const p = (s) => `<script>window.S = ${s}</script>`;", None),
        ("src/dom.mjs", "export function f(document) { return document.body; }", None),
        ("src/dom.mjs", "export const f = (document) => { return document.body; }", None),
        ("src/note.mjs", "// sets window.x in the browser\nexport const a = 1;", None),
    ],
)
def test_which_files_are_checked(path: str, text: str, reason: str | None) -> None:
    assert reason_to_skip(path, text) == reason


@pytest.mark.parametrize(
    "piece",
    [
        "const ",
        "/* ",
        "`",
        '"\\',
        "\\`",
        "(document,",
        "const document, ",
        "(document ",
        "/*!",
        "describe(",
        'it("", ',
        "typeof define ===",
        "require('",
        "from ",
    ],
)
@pytest.mark.parametrize("newline", ["", "\n"])
def test_a_hostile_file_cannot_hang_the_picker(piece: str, newline: str) -> None:
    start = time.monotonic()
    reason_to_skip(
        "vendor/test/a.js", (piece + newline) * (900_000 // len(piece + newline)) + "\nwindow.x"
    )
    assert time.monotonic() - start < 20


def test_every_left_out_file_is_counted(tmp_path: Path) -> None:
    (tmp_path / "outside.js").write_text(SQLI)
    repo = tmp_path / "repo"
    files = {"src/a.js": SQLI, "src/b.ts": "", "views/c.ejs": "", "dist/d.js": "/*! lib */",
             "e.test.js": "", "js/f.js": "window.x = 1;", "README.md": "",
             "node_modules/g/index.js": SQLI,
             "bin/run": "#!/usr/bin/env node\n", "bin/other": "#!/bin/sh\n"}  # fmt: skip
    for name, text in files.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text)
    (repo / "src/link.js").symlink_to(tmp_path / "outside.js")
    (repo / "linked").symlink_to(tmp_path, target_is_directory=True)
    chosen = select(repo)
    assert chosen.checked == ["src/a.js"]
    assert chosen.skipped == {
        OTHER: ["bin/run", "src/b.ts", "views/c.ejs"],
        BUNDLED: ["dist/d.js"],
        TEST: ["e.test.js"],
        BROWSER: ["js/f.js"],
        LINK: ["linked", "src/link.js"],
    }
    assert chosen.note() == (
        "checked 1 JavaScript file(s); not checked: 1 test, 1 bundled or minified, 1 browser, "
        "3 not plain JavaScript, 2 symbolic link"
    )


def test_the_record_keeps_the_whole_count_and_some_paths(tmp_path: Path) -> None:
    for n in range(EXAMPLES + 5):
        (tmp_path / f"{n:03}.test.js").write_text("")
    kept = select(tmp_path).record()["skipped"][TEST]
    assert kept["count"] == EXAMPLES + 5 and len(kept["examples"]) == EXAMPLES


# ---------- the scan, with a fake sandbox ----------


def output(
    hits: tuple[str, ...] = (),
    read: tuple[str, ...] = ("app.js",),
    errors: object = (),
    ok: bool = True,
) -> str:
    rule = {"id": f"rules.{RULE}", "properties": {"tags": ["CWE-89: SQL Injection"]}}
    results = [
        {"ruleId": f"rules.{RULE}", "level": "error", "message": {"text": "SQL"},
         "properties": {"tags": ["CWE-89"]},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": f"src/{h}"},
                                             "region": {"startLine": 1}}}]}
        for h in hits
    ]  # fmt: skip
    run = {
        "tool": {"driver": {"name": "Semgrep OSS", "rules": [rule]}},
        "invocations": [{"executionSuccessful": ok}],
        "results": results,
    }
    report = {"paths": {"scanned": [f"src/{p}" for p in read]}, "errors": errors, "results": []}
    return json.dumps({"version": "2.1.0", "runs": [run]}) + SPLIT + json.dumps(report)


def scan(repo: Path, *results: SandboxResult):  # type: ignore[no-untyped-def]
    seen: list[tuple[SandboxSpec, dict[str, str]]] = []

    def runner(spec: SandboxSpec) -> SandboxResult:
        if spec.command[0] != "sh":
            return SandboxResult(128, "", "no packages", False, 0.1, "fake-osv")
        files = {
            p.relative_to(spec.workspace).as_posix(): p.read_text("utf-8")
            for p in spec.workspace.rglob("*")
            if p.is_file()
        }
        seen.append((spec, files))
        return results[min(len(seen), len(results)) - 1]

    return discover(repo, "a1", runner=runner, osv=TEST_OSV, language="javascript"), seen


def result(stdout: str, code: int | None = 0, stderr: str = "") -> SandboxResult:
    return SandboxResult(code, stdout, stderr, code is None, 0.1, "fake")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / "app.js").write_text(SQLI)
    (tmp_path / "repo" / "app.test.js").write_text(SQLI)
    (tmp_path / "repo" / ".semgrepignore").write_text("app.js\n")
    return tmp_path / "repo"


def test_only_the_two_javascript_rules_and_the_chosen_files_are_handed_over(repo: Path) -> None:
    found, ((spec, files),) = scan(repo, result(output(("app.js",))))
    assert sorted(f for f in files if f.startswith("rules/")) == [
        "rules/cwe79.yml",
        "rules/cwe89.yml",
    ]
    assert "autosp.cwe89.js-" in files["rules/cwe89.yml"]
    assert {f for f in files if f.startswith("src/")} == {"src/app.js", "src/.semgrepignore"}
    assert files["src/.semgrepignore"] == ""  # the repo's own list can't hide app.js
    assert spec.network == "none" and not spec.workspace_writable and "@sha256:" in spec.image
    assert "--max-target-bytes 0" in spec.command[-1] and "--disable-nosem" in spec.command[-1]
    (finding,) = found.code_findings
    assert finding.location == "app.js:1" and finding.category == "CWE-89"
    uploaded = output(("app.js",)).split(SPLIT)[0].replace("src/app.js", "app.js").encode()
    assert finding.finding_id == parse_sarif(uploaded, "a1").findings[0].finding_id
    assert not found.any_error


def test_no_findings_says_what_was_and_was_not_checked(repo: Path) -> None:
    found, _ = scan(repo, result(output()))
    text = "\n".join(found.lines())
    assert f"semgrep: {NO_FINDINGS} (checked 1 JavaScript file(s); not checked: 1 test," in text
    assert "No findings does not mean the code is secure" in text
    assert "command injection (CWE-78)" in text and "Python" not in text
    assert found.record()["language"] == "javascript"
    assert found.record()["files"]["skipped"][TEST] == {"count": 1, "examples": ["app.test.js"]}


@pytest.mark.parametrize(
    "bad",
    [
        result("", 2, "boom"),
        result("", None),
        result("not json" + SPLIT + "{}"),
        result(output().split(SPLIT)[0]),  # SARIF, but no list of the files it read
        result(output().split(SPLIT)[0] + SPLIT + "{}"),
        result(output(ok=False)),
        result("", FILES_DIFFER, "autosp: the scanned files differ from what autosp wrote"),
    ],
    ids=["crash", "timeout", "not-sarif", "no-file-list", "empty-list", "unsuccessful", "differ"],
)
def test_a_scanner_failure_is_never_no_findings(repo: Path, bad: SandboxResult) -> None:
    found, _ = scan(repo, bad)
    line = found.scanners[0].summary()
    assert found.any_error and found.sarif is None and line.startswith("semgrep: scanner error")
    assert NO_FINDINGS not in line


@pytest.mark.parametrize(
    "stdout, why",
    [
        (output(("b.js",), read=("b.js",)), "app.js (not read)"),
        (
            output(("b.js",), read=("app.js", "b.js"),
                   errors=[{"type": "Syntax error", "level": "warn", "path": "src/app.js"}]),
            "app.js (Syntax error)",
        ),
    ],
    ids=["left out", "syntax error"],
)  # fmt: skip
def test_a_file_semgrep_did_not_read_is_an_error_and_the_rest_is_kept(
    repo: Path, stdout: str, why: str
) -> None:
    (repo / "b.js").write_text(SQLI)
    found, _ = scan(repo, result(stdout))
    line = found.scanners[0].summary()
    assert f"scanner error: could not fully read 1 of 2 JavaScript file(s): {why}" in line
    assert "1 finding(s) in the rest" in line and found.any_error
    assert [f.location for f in found.code_findings] == ["b.js:1"]
    assert found.record()["files"]["unread"] == {"count": 1, "examples": ["app.js"]}


def test_a_stale_file_mount_is_retried_once(repo: Path) -> None:
    differ = result("", FILES_DIFFER, "autosp: the scanned files differ from what autosp wrote")
    found, seen = scan(repo, differ, result(output(("app.js",))))
    assert len(seen) == 2 and not found.any_error and len(found.code_findings) == 1


def test_nothing_left_to_check_is_an_error(tmp_path: Path) -> None:
    (tmp_path / "a.ts").write_text("")
    found, seen = scan(tmp_path, result(output()))
    assert seen == [] and found.any_error and found.code_findings == []
    assert "no server-side JavaScript file to check" in found.scanners[0].summary()


# ---------- other languages stay as they were ----------


@pytest.mark.parametrize("language", ["python", "java"])
def test_other_languages_are_scanned_as_before(repo: Path, tmp_path: Path, language: str) -> None:
    specs: list[SandboxSpec] = []

    def runner(spec: SandboxSpec) -> SandboxResult:
        specs.append(spec)
        if spec.command[0] == "semgrep":
            assert sorted(p.name for p in (spec.workspace / "rules").iterdir()) == [
                "cwe79.yml",
                "cwe89.yml",
            ]
            return result(output().split(SPLIT)[0])
        return SandboxResult(128, "", "no packages", False, 0.1, "fake-osv")

    found = discover(repo, "a1", runner=runner, osv=TEST_OSV, language=language)
    top_level = tmp_path / "top-level"
    copy_rules(RULES_DIR, top_level, "cwe78.yml")
    assert found.scanners[0].ruleset == rules_hash(top_level)
    assert specs[0].command == (
        "semgrep", "scan", "--config", "rules", "--sarif", "--metrics=off",
        "--disable-version-check", "--no-git-ignore", "--quiet", "src",
    )  # fmt: skip
    assert set(found.record()) == {"scanners", "coverage"}
    assert "2 autosp rules for Python only" in found.coverage


def test_pythons_coverage_text_is_unchanged() -> None:
    assert coverage_statement("2026-10-22T00:00:00") == (
        "Built-in coverage is narrow. Semgrep runs 2 autosp rules for Python only: SQL built from "
        "strings reaching execute() (CWE-89) and HTML built from unescaped input (CWE-79). No "
        "built-in rule detects IDOR or any other class. osv-scanner checks dependencies in "
        "manifest and lock files it recognises, against an offline database dated 2026-10-22. "
        "These rules have been validated only on autosp's test apps. No findings does not mean "
        "the code is secure."
    )


def test_the_evidence_pack_states_each_languages_coverage() -> None:
    js = {"language": "javascript", "coverage": "js"}
    assert coverage_lines([{"coverage": "old"}, {"coverage": "py"}]) == ["- py"]  # as before
    assert coverage_lines([js, {"coverage": "py"}]) == ["- js", "- py"]


# ---------- the command line ----------


def scan_args(*extra: str) -> list[str]:
    return ["scan", "--repo", ".", "--tenant", str(uuid.uuid4()), "--authorization", "x", *extra]


@pytest.mark.parametrize(
    "flags, setting, expected",
    [
        ((), {}, "python"),
        ((), {"language": "javascript"}, "javascript"),
        (("--language", "javascript"), {}, "javascript"),
        (("--language", "python"), {"language": "javascript"}, "python"),
    ],
)
def test_the_language_comes_from_the_flag_or_the_policy(
    monkeypatch: pytest.MonkeyPatch, flags: tuple[str, ...], setting: dict[str, str], expected: str
) -> None:
    class Asked(Exception):
        pass

    def fake(*_: object, language: str, **__: object) -> None:
        raise Asked(language)

    monkeypatch.setenv("AUTOSP_DATABASE_URL", "postgresql://unused")
    monkeypatch.setattr(cli, "load_settings", lambda *_: setting)
    monkeypatch.setattr(discovery, "discover", fake)
    with pytest.raises(Asked, match=f"^{expected}$"):
        cli.main(scan_args(*flags))


def test_codeql_is_refused_for_javascript(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], repo: Path
) -> None:
    monkeypatch.setenv("AUTOSP_DATABASE_URL", "postgresql://unused")
    assert cli.main(scan_args("--language", "javascript", "--codeql", "o/r")) == 3
    assert discovery.CODEQL_PYTHON_ONLY in capsys.readouterr().err
    with pytest.raises(ValueError, match="Python queries only"):
        discover(repo, "a1", osv=TEST_OSV, codeql_repo="o/r", language="javascript")


# ---------- real Semgrep (Docker) ----------


@pytest.mark.usefixtures("docker")
def test_real_scan_of_the_test_apps() -> None:
    where = {}
    for app in ("node_sqli_app", "node_xss_app", "node_cmdi_app"):
        found = discover(ROOT / "testapps" / app, "a1", osv=TEST_OSV, language="javascript")
        assert found.scanners[0].status == "ok", found.lines()
        where[app] = {(f.category, f.location.rpartition(":")[0]) for f in found.code_findings}
    assert ("CWE-89", MODULE) in where["node_sqli_app"]
    # one flow, two hits, as in Python: server.js sends what render.js built
    assert where["node_xss_app"] == {("CWE-79", "src/render.js"), ("CWE-79", "src/server.js")}
    assert where["node_cmdi_app"] == set()  # command injection: named as not covered
    assert "Not checked: command injection (CWE-78)" in found.coverage


@pytest.mark.usefixtures("docker")
def test_real_semgrep_cannot_leave_a_file_out_silently(tmp_path: Path) -> None:
    body = SQLI.strip()
    files = {
        ".semgrepignore": "hidden/\n",
        "hidden/a.js": body,
        "muted.js": body + " // nosemgrep",
        "big.js": f"// {'x' * 990_000}\n{body}\n",
        "plain.js": body,
        "broken.js": "function f( { return }}} ;\n" + body,
    }
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_text(text)
    found = discover(tmp_path, "a1", osv=TEST_OSV, language="javascript")
    hits = {f.location.rpartition(":")[0] for f in found.code_findings}
    assert hits == {"hidden/a.js", "muted.js", "big.js", "plain.js"}
    assert "could not fully read 1 of 5 JavaScript file(s): broken.js" in found.lines()[0]


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("fix", [FIXED, STUBBED], ids=["correct fix", "stub"])
def test_from_scan_to_verdict_with_scripted_models(
    postgres_dsn: str, tmp_path: Path, fix: str
) -> None:
    build_node_image(DEFAULT_NODE)  # a fresh machine has none, whichever test runs first
    tenant = uuid.uuid4()
    with tenant_session(postgres_dsn, tenant) as conn:
        create_tenant(conn, tenant, "scan-js")
    plan = TestPlan("node", language="javascript", dependencies=("auto",))
    with fake_github() as gh:
        cfg = config(tenant, tmp_path, repo=APP, project_id="node-sqli-app", test_plan=plan,
                     authorized_paths=(MODULE,), enabled_cwes=DEFAULT_SCAN_CWES)  # fmt: skip
        found = discover(APP, cfg.assessment_id, osv=TEST_OSV, language=cfg.tests.language)
        deps = PipelineDeps(dsn=postgres_dsn, model_factory=factory(fix),
                            github=GitHubClient(gh.base_url, gh.installation_token))  # fmt: skip
        runs = run_scan(cfg, deps, found)[0].runs
        prs = [r for r in gh.requests if r.method == "POST" and r.path.endswith("/pulls")]
    (run,) = [r for r in runs if r.verification is not None]
    assert run.verification is not None
    verified = run.verification.outcome is VerificationOutcome.VERIFIED_FIXED
    assert verified is (fix == FIXED) and len(prs) == (1 if verified else 0)
    pack = generate(postgres_dsn, tenant, tmp_path / "pack").md_path.read_text("utf-8")
    assert "2 autosp rules on this repository's server-side JavaScript only" in pack
    assert "for Python only" not in pack
