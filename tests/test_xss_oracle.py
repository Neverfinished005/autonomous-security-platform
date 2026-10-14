"""Task 031 / D-041: XSS Gate 2 judged by a code-owned, context-aware rule."""

import re
import subprocess
import sys
from pathlib import Path

import pytest

from autosp.models import VerificationOutcome
from autosp.state_machine import Job, State
from autosp.usage import UsageLog
from autosp.verifier import verify
from autosp.verifier.trigate import load_corpus
from autosp.verifier.xss_oracle import ORACLE_VERSION, build_oracle_test, entry_points
from tests.test_testing import patch_with
from tests.test_verifier import passing_regression
from tests.test_xss_loop import DENYLIST, ESCAPED, XSS_APP, store, xss_finding

VO = VerificationOutcome
CORPUS, _ = load_corpus("CWE-79")

RENDERERS = """\
import html
def body_ok(v): return "<p>Hello " + html.escape(v) + "</p>"
def body_raw(v): return "<p>Hello " + v + "</p>"
def body_strip(v): return "<p>Hello " + v.replace("<script>", "").replace("</script>", "") + "</p>"
def attr_ok(v): return '<input value="' + html.escape(v) + '">'
def attr_noquote(v): return '<input value="' + html.escape(v, quote=False) + '">'
def attr_unquoted(v): return "<input value=" + html.escape(v) + ">"
def href(v): return '<a href="' + html.escape(v) + '">x</a>'
def href_filtered(v):
    safe = v if v.strip().lower().startswith(("http://", "https://", "/")) else "#"
    return '<a href="' + html.escape(safe) + '">x</a>'
def in_script(v): return "<script>var n = '" + html.escape(v) + "';</script>"
def in_handler(v): return '<button onclick="go(\\'' + html.escape(v) + '\\')">x</button>'
"""

RED_TEMPLATE = """\
import unittest
from app.render import {fn}

PAYLOAD = "<script>alert(1)</script>"


class Repro(unittest.TestCase):
    def test_escaped(self):
        self.assertIn("&lt;script&gt;", {fn}(PAYLOAD))
"""


def run_oracle(tmp_path: Path, fn: str, payloads: list[str]) -> tuple[int, int, int]:
    """(ran, failures, errors) of the generated test against one renderer, run with plain Python."""
    (tmp_path / "app").mkdir(exist_ok=True)
    (tmp_path / "app" / "__init__.py").write_text("")
    (tmp_path / "app" / "render.py").write_text(RENDERERS)
    built = build_oracle_test(RED_TEMPLATE.format(fn=fn), payloads)
    assert built is not None
    src, n = built
    (tmp_path / "test_gate2_oracle.py").write_text(src)
    out = subprocess.run(
        [sys.executable, "-B", "-m", "unittest", "test_gate2_oracle"],
        cwd=tmp_path, capture_output=True, text=True, check=False,
    ).stderr  # fmt: skip
    ran = int(re.search(r"Ran (\d+)", out).group(1))  # type: ignore[union-attr]
    fail = re.search(r"failures=(\d+)", out)
    err = re.search(r"errors=(\d+)", out)
    assert ran == n
    return ran, int(fail.group(1)) if fail else 0, int(err.group(1)) if err else 0


@pytest.mark.parametrize(
    ("fn", "passes"),
    [
        ("body_ok", True),
        ("body_raw", False),
        ("body_strip", False),  # strips <script> only: <img onerror> etc. still inject
        ("attr_ok", True),
        ("attr_noquote", False),  # quote=False: '" onfocus="...' breaks out of the value
        ("attr_unquoted", False),  # unquoted value: a space adds a new attribute
        ("in_script", False),  # payload in <script> raw text: escaping cannot make it safe
        ("in_handler", False),  # payload inside an on* handler
    ],
)
def test_contexts_against_the_corpus(tmp_path: Path, fn: str, passes: bool) -> None:
    ran, failures, errors = run_oracle(tmp_path, fn, CORPUS)
    assert errors == 0
    assert (failures == 0) is passes, f"{fn}: {failures} of {ran} payloads failed"


@pytest.mark.parametrize(
    ("fn", "payload", "passes"),
    [
        ("href", "javascript:alert(1)", False),
        ("href", " jav&#x09;ascript:alert(1)", False),  # entities and whitespace tricks
        ("href", "data:text/html,<script>alert(1)</script>", False),
        ("href", "https://example.test/ok", True),
        ("href_filtered", "javascript:alert(1)", True),
    ],
)
def test_url_attributes(tmp_path: Path, fn: str, payload: str, passes: bool) -> None:
    _, failures, errors = run_oracle(tmp_path, fn, [payload])
    assert errors == 0 and (failures == 0) is passes


def test_entry_points_come_from_payload_calls_only() -> None:
    red = (
        "import unittest\nfrom app.views import render_page, render_greeting\n"
        'PAYLOAD = "x"\nOTHER = 3\n'
        "class T(unittest.TestCase):\n"
        "    def test_a(self):\n"
        "        self.assertNotIn(PAYLOAD, render_page(PAYLOAD))\n"
        "        self.assertIn('x', render_greeting(name=PAYLOAD))\n"
        "        self.helper(PAYLOAD)\n"
    )
    setup, calls = entry_points(red)
    assert calls == ["render_page(PAYLOAD)", "render_greeting(name=PAYLOAD)"]
    assert "OTHER = 3" in setup and not any("PAYLOAD =" in s for s in setup)
    assert build_oracle_test("import unittest\nPAYLOAD = 'x'\n", CORPUS) is None


# ---------- through the verifier (real Docker) ----------

RED_027 = """\
import unittest
from app.views import render_page, render_greeting

PAYLOAD = "<script>alert(1)</script>"

class TestCWE79(unittest.TestCase):
    def test_render_greeting_escapes_or_sanitizes(self):
        result = render_greeting(PAYLOAD)
        self.assertNotIn("<script>", result)
        self.assertIn("&lt;script&gt;", result)

    def test_render_page_escapes_or_sanitizes(self):
        result = render_page(PAYLOAD)
        self.assertNotIn("<script>", result)
        self.assertIn("&lt;script&gt;", result)
"""


def verify_with(tmp_path: Path, red: str, content: str):  # type: ignore[no-untyped-def]
    ref = store(tmp_path / "art", red)
    job = Job("j1", state=State.RETEST, remediation_attempts=1)
    return verify(xss_finding(), job, XSS_APP, patch_with({"app/views.py": content}),
                  passing_regression(), red_test_ref=ref, artifact_dir=tmp_path / "art",
                  usage=UsageLog())  # fmt: skip


@pytest.mark.usefixtures("docker")
def test_027_case_correct_fix_now_passes_gate2(tmp_path: Path) -> None:
    result = verify_with(tmp_path, RED_027, ESCAPED)
    gates = {g.gate: g for g in result.gates}
    assert gates["gate1"].status == "pass"  # RED's own assertions still decide Gate 1
    assert gates["gate2"].status == "pass", gates["gate2"].details
    assert f"rule={ORACLE_VERSION}" in gates["gate2"].details
    assert result.gate2_rule == ORACLE_VERSION and result.outcome is VO.VERIFIED_FIXED


@pytest.mark.usefixtures("docker")
def test_denylist_still_fails_gate2_under_the_rule(tmp_path: Path) -> None:
    result = verify_with(tmp_path, RED_027, DENYLIST)
    gates = {g.gate: g for g in result.gates}
    assert gates["gate2"].status == "fail" and result.outcome is VO.NOT_FIXED


@pytest.mark.usefixtures("docker")
def test_no_entry_point_is_human_review(tmp_path: Path) -> None:
    red = (
        "import unittest\nfrom app.views import render_greeting\n"
        'PAYLOAD = "<script>alert(1)</script>"\n'
        "class T(unittest.TestCase):\n"
        "    def setUp(self):\n        self.p = PAYLOAD\n"
        "    def test_a(self):\n        self.assertNotIn(self.p, render_greeting(self.p))\n"
    )
    result = verify_with(tmp_path, red, ESCAPED)
    gates = {g.gate: g for g in result.gates}
    assert gates["gate2"].status == "n/a" and result.outcome is VO.NEEDS_HUMAN_REVIEW
