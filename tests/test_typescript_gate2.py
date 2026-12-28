"""Task 202 (D-202): Gate 2 for TypeScript. JavaScript's three rules judge TypeScript code that the
repo's own typescript compiled, on testapps/ts_sqli_app's src/web: known-bad fixes are rejected and
good ones pass. Gate 3 for TypeScript is Task 203, so a good fix goes to a human until then."""

from collections.abc import Iterator
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path

import pytest

from autosp.deps import prepared
from autosp.models import VerificationOutcome
from autosp.pipeline import _check_test_image
from autosp.state_machine import Job, State
from autosp.testplan import TestPlan
from autosp.usage import UsageLog
from autosp.verifier import verify
from autosp.verifier.checks import checks_for
from autosp.verifier.trigate import VerificationResult
from autosp.verifier.typescript_checks import AUDIT_PENDING
from tests.test_red import sqli_finding
from tests.test_testing import patch_with
from tests.test_verifier import passing_regression, store

VO = VerificationOutcome
ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "testapps" / "ts_sqli_app"
TS7 = ROOT / "tests" / "fixtures" / "ts_compilers" / "7.1.2"
TS = "typescript"

RED = {
    "accounts": """\
const test = require("node:test");
const assert = require("node:assert/strict");
const { AccountStore } = require("../src/web/accounts");
const PAYLOAD = "x' OR '1'='1";

test("injection payload returns no rows", () => {
  assert.deepEqual(new AccountStore().findByName(PAYLOAD), [], "injection payload returned rows");
});
""",
    "files": """\
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const { wordCount } = require("../src/web/files");
const PAYLOAD = "/etc/hostname; touch /tmp/autosp_pwned";

test("the path never runs as a command", () => {
  try {
    wordCount(PAYLOAD);
  } catch {
    // a refused path is fine
  }
  assert.ok(!fs.existsSync("/tmp/autosp_pwned"), "the input ran as a command");
});
""",
    "cards": """\
const test = require("node:test");
const assert = require("node:assert/strict");
const { renderCard } = require("../src/web/cards");
const PAYLOAD = '"><script>alert(1)</script>';

test("the name stays text", () => {
  const html = renderCard({ name: PAYLOAD, website: "https://example.org" });
  assert.ok(!html.includes("<script>"), "markup from the input");
});
""",
}
CWE = {"accounts": "CWE-89", "files": "CWE-78", "cards": "CWE-79"}
SQL = "`SELECT id, name FROM accounts WHERE name = '${name}'`).all()"
SHELL = 'execSync(`wc -w ${path}`, { encoding: "utf8" })'
NAME, BODY = 'title="${user.name}"', "${user.name}</a>"
ESC = (
    "export const renderCard",
    "const esc = (s: string): string =>\n"
    "  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')QUOTES;\n\n"
    "export const renderCard",
)
QUOTES = ".replace(/\"/g, '&quot;').replace(/'/g, '&#39;')"


def _cards(quotes: str) -> list[tuple[str, str]]:
    return [
        (ESC[0], ESC[1].replace("QUOTES", quotes)),
        (NAME, 'title="${esc(user.name)}"'),
        (BODY, "${esc(user.name)}</a>"),
    ]


# (module, fix) -> (does Gate 2 pass, the replacements that make the fix)
FIXES: dict[tuple[str, str], tuple[bool, list[tuple[str, str]]]] = {
    ("accounts", "parameterized"): (
        True,
        [(SQL, '"SELECT id, name FROM accounts WHERE name = ?").all(name)')],
    ),
    ("accounts", "quote-doubling"): (
        False,
        [(SQL, SQL.replace("${name}", "${name.replace(/'/g, \"''\")}"))],
    ),
    ("accounts", "denylist"): (
        False,
        [("    return this.db", '    if (name.toLowerCase().includes(" or ")) return [];\n'
          "    return this.db")],
    ),
    ("files", "argv"): (
        True,
        [
            ("import { execSync }", "import { execFileSync }"),
            (SHELL, 'execFileSync("wc", ["-w", "--", path], { encoding: "utf8" })'),
        ],
    ),
    ("files", "double-quotes"): (False, [(SHELL, SHELL.replace("${path}", '"${path}"'))]),
    ("cards", "escape"): (True, _cards(QUOTES)),
    ("cards", "no-quotes-escaped"): (False, _cards("")),
}  # fmt: skip


def _patched(module: str, edits: list[tuple[str, str]]) -> str:
    text = (APP / "src" / "web" / f"{module}.ts").read_text("utf-8")
    for old, new in edits:
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    return text


def _verify(tmp_path: Path, plan: TestPlan, module: str, fix: str) -> VerificationResult:
    rel = f"src/web/{module}.ts"
    lines = (APP / rel).read_text("utf-8").splitlines()
    line = next(i for i, text in enumerate(lines, 1) if text.endswith("// FINDING"))
    return verify(
        replace(sqli_finding(), location=f"{rel}:{line}", category=CWE[module]),
        Job("j1", state=State.RETEST, remediation_attempts=1),
        APP,
        patch_with({rel: _patched(module, FIXES[(module, fix)][1])}),
        passing_regression(),
        red_test_ref=store(tmp_path / "art", RED[module]),
        artifact_dir=tmp_path / "art",
        usage=UsageLog(),
        plan=plan,
    )


# ---------- no Docker ----------


def test_typescript_is_judged_by_javascripts_rules() -> None:
    ts, js = checks_for(TS), checks_for("javascript")
    for name in ("sql_rule", "xss_rule", "cmdi_rule", "corpus_extra"):
        assert getattr(ts, name) == getattr(js, name)
    assert ts.sql_test("B", [("p", "V")]) == js.sql_test("B", [("p", "V")])


def test_run_accepts_typescript_now_that_it_has_gates() -> None:
    class Cfg:
        repo = APP
        tests = TestPlan("node", language=TS)

    class Deps:
        runner = staticmethod(lambda spec: None)

    _check_test_image(Cfg, Deps)  # type: ignore[arg-type]


# ---------- Docker ----------


@pytest.fixture(scope="module")
def plans(docker: None) -> Iterator[dict[str, TestPlan]]:
    base = TestPlan("node", language=TS, dependencies=("auto",))
    with ExitStack() as stack:
        yield {
            name: stack.enter_context(prepared(repo, base))[0]
            for name, repo in (("5.9.3", APP), ("7.1.2", TS7))
        }


def _check(result: VerificationResult, module: str, good: bool) -> None:
    gates = {g.gate: (g.status, list(g.details)) for g in result.gates}
    checks = checks_for(TS)
    rule = {"accounts": checks.sql_rule, "files": checks.cmdi_rule, "cards": checks.xss_rule}
    assert f"rule={rule[module]}" in gates["gate2"][1], gates
    if good:
        assert gates["gate1"][0] == "pass" and gates["gate2"][0] == "pass", gates
        assert result.outcome is VO.NEEDS_HUMAN_REVIEW, gates  # until Task 203
        assert AUDIT_PENDING in gates["gate3"][1], gates
    else:
        assert gates["gate2"][0] == "fail" and result.outcome is VO.NOT_FIXED, gates


@pytest.mark.parametrize(("module", "fix"), list(FIXES), ids=["-".join(k) for k in FIXES])
def test_known_bad_fixes_are_rejected_and_good_ones_pass(
    tmp_path: Path, plans: dict[str, TestPlan], module: str, fix: str
) -> None:
    _check(_verify(tmp_path, plans["5.9.3"], module, fix), module, FIXES[(module, fix)][0])


@pytest.mark.parametrize(("module", "fix"), [k for k in FIXES if k[0] == "files"])
def test_the_native_compilers_process_is_not_the_repos(
    tmp_path: Path, plans: dict[str, TestPlan], module: str, fix: str
) -> None:
    """typescript 7 starts a child process; the command rule must neither block nor count it."""
    _check(_verify(tmp_path, plans["7.1.2"], module, fix), module, FIXES[(module, fix)][0])
