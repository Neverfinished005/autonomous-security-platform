"""Browser pages for browser XSS (Task 116 part 5, D-127; off unless the operator sets
browser_pages).

A finding in browser code (React, the DOM) can't be shown by a Node test. RED writes a page instead:
one JSX module that renders the code under test with PAYLOAD. autosp opens it in a pinned headless
Chromium (docker/browser-test/) and decides from outside the page whether the attack ran; no
assertion of RED's counts. The container has no network and the repo's code runs only in the page.
"""

from __future__ import annotations

import functools
import hashlib
import json
import re
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path

from autosp.lang import Env
from autosp.lang.javascript import JavaScriptPack
from autosp.models import Finding
from autosp.node.images import build_node_image, load_node_images, node_image_tag
from autosp.node.scan_files import BROWSER, JS_SUFFIXES, loads_server_code, reason_to_skip
from autosp.sandbox.docker_runner import BROWSER_IMAGE_PREFIX
from autosp.testplan import ROOT, image_present

CONFIG = ROOT / "config" / "browser_image.toml"
BUILD_DIR = ROOT / "docker" / "browser-test"
RUN = ("node", "/opt/autosp/browser/page.cjs")
MEMORY_MB = 2048  # Chromium, and the page's own memory
MARKUP = "autosp-page-markup:"  # page.cjs's skip reason: markup from the input, which did not run
_LOADS_REACT = re.compile(
    r"(?:\brequire\s*\(|\bfrom|\bimport)\s*[\"'](?:react|react-dom|preact)(?:/[\w./-]+)?[\"']"
)


@dataclass(frozen=True)
class BrowserImage:
    version: str
    base: str
    node: str


@functools.cache
def load_browser_image(path: Path = CONFIG) -> BrowserImage:
    b = tomllib.loads(path.read_text("utf-8"))["browser"]
    if "@sha256:" not in b["base"] or b["node"] not in load_node_images():
        raise ValueError("browser_image.toml: base must pin a digest, node a listed version")
    return BrowserImage(str(b["version"]), str(b["base"]), str(b["node"]))


def browser_image_tag() -> str:
    """Changes with the browser, autosp's page files, and the Node image they come from."""
    img = load_browser_image()
    h = hashlib.sha256((img.base + node_image_tag(load_node_images()[img.node])).encode())
    for path in sorted(p for p in BUILD_DIR.rglob("*") if p.is_file()):
        h.update(path.relative_to(BUILD_DIR).as_posix().encode())
        h.update(path.read_bytes().replace(b"\r\n", b"\n"))
    return f"{BROWSER_IMAGE_PREFIX}{h.hexdigest()[:12]}"


def build_browser_image() -> str:
    """Build (or reuse) the image and check the browser's version. Needs network."""
    img, tag = load_browser_image(), browser_image_tag()
    if not image_present(tag):
        subprocess.run(
            ["docker", "build", "-q", "-t", tag, "--build-arg", f"BASE={img.base}",
             "--build-arg", f"NODE={build_node_image(img.node)}", str(BUILD_DIR)],
            check=True, capture_output=True,
        )  # fmt: skip
    got = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", tag,
         "/headless-shell/headless-shell", "--version"],
        capture_output=True, text=True, check=True,
    ).stdout.split()  # fmt: skip
    if got[-1:] != [img.version]:
        raise RuntimeError(f"{tag}: expected Chromium {img.version}, image reports {got}")
    return tag


def is_page_file(path: str, text: str) -> bool:
    """Code that runs in a browser page: what `--scan` calls browser code, or a React file that
    loads nothing of a server's."""
    if not path.lower().endswith(JS_SUFFIXES):
        return False
    reason = reason_to_skip(path, text)
    if reason is None:
        return bool(_LOADS_REACT.search(text)) and not loads_server_code(text)
    return reason == BROWSER


def is_page_finding(finding: Finding, repo: Path) -> bool:
    if finding.category != "CWE-79":
        return False
    head, sep, tail = finding.location.rpartition(":")
    rel = (head if sep and tail.isdigit() else finding.location).replace("\\", "/")
    path = repo / rel
    if repo.resolve() not in path.resolve().parents or not path.is_file():
        return False
    return is_page_file(rel, path.read_text("utf-8", "replace"))


def is_page_source(source: str) -> bool:
    """RED's saved proof is a page, not a node:test file (the retention loop has only its text)."""
    return "node:test" not in source


class PagePack(JavaScriptPack):
    """RED's half: a page module in place of a node:test file. PAYLOAD keeps its one-line form."""

    id = "javascript-page"
    test_name = re.compile(r"^[a-z0-9_]{1,40}\.page\.jsx$")
    test_name_hint = "*.page.jsx"
    red_test_kind = "browser page (a JavaScript module, JSX allowed)"

    def red_note(self, runner: str) -> str:
        return (
            " This finding is in browser code, so your file is not a test with assertions: it is a "
            "page. autosp opens it in headless Chromium, in a document with "
            '<div id="root"></div>, '
            "no network and no other markup, once with harmless text as PAYLOAD and once with "
            "yours. The page FAILS (the bug is real) when the script inside PAYLOAD runs, and "
            "autosp decides that from outside the page. Import the repo's own component or "
            "function by relative path and render it with PAYLOAD as the untrusted value, e.g. "
            "`import { createRoot } from 'react-dom/client';` then "
            "`createRoot(document.getElementById('root')).render(<Bio text={PAYLOAD} />);`. Put "
            "the attack on one top-level line, exactly "
            '`const PAYLOAD = "...";` (a JSON string); it must call alert(1), e.g. '
            "<img src=x onerror=alert(1)>, or javascript:alert(1) for a "
            "link (autosp follows every javascript: link itself). Never write PAYLOAD into the "
            "page yourself. If the component loads data, replace window.fetch in your file before "
            "you render. PAYLOAD must show on the page without a click; if it needs one, call "
            ".click() in your file."
        )

    def test_file(self, stem: str) -> str:
        return f"{stem}.pages.json" if stem.startswith("gate2") else f"{stem}.page.jsx"

    def install_tracer(
        self, ws: Path, target: str, lines: frozenset[int], env: Env
    ) -> tuple[Env, str]:
        """page.cjs marks the finding's lines while it bundles, and prints the marker itself."""
        env, marker = super().install_tracer(ws, target, lines, env)
        traced = dict(env) | {"AUTOSP_TRACE_FILE": target}
        del traced["NODE_OPTIONS"]
        return tuple(traced.items()), marker

    def load_problem(self, output: str) -> str | None:
        for raw in re.findall(r"^AUTOSP-TEST (\{.*\})\s*$", output, re.M):
            try:
                line = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if line.get("status") == "errors":
                return str(line.get("message", ""))[:300]
        return None


PAGE = PagePack()
