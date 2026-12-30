"""Task 117 (D-128): a cache key is not SQL to Gate 3's audit, and `--scan` leaves out the links
React 19 blocks by itself. Unclear means the result of before: SQL, and reported.

Bad fixes written to slip past both go through the real gates with scripted answers. None is
verified.
"""

import json
import re
import shutil
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from autosp.discovery import discover
from autosp.models import VerificationOutcome
from autosp.node.discover import coverage
from autosp.node.images import build_node_image
from autosp.node.react import blocks_script_links
from autosp.sandbox import run as sandbox_run
from autosp.testplan import DEFAULT_NODE, TestPlan
from autosp.usage import UsageLog
from autosp.verifier.javascript_checks import AUDIT_RULES
from autosp.verifier.rescan import load_scanner, scan_tree
from tests.osv_support import TEST_OSV
from tests.test_node_page import PROFILE, F, judge_fix, plan  # noqa: F401  (a fixture)
from tests.test_node_pipeline import FIXED, run
from tests.test_pipeline import tenant  # noqa: F401  (a fixture)

VO = VerificationOutcome
ROOT = Path(__file__).resolve().parent.parent
KEYS = ROOT / "testapps" / "audit_cases" / "keys.js"

# ---------- Gate 3's audit: a key is not SQL ----------


@pytest.mark.usefixtures("docker")
def test_the_audit_tells_a_key_from_sql_exactly() -> None:
    marked = {
        n: m[1]
        for n, line in enumerate(KEYS.read_text("utf-8").splitlines(), start=1)
        if (m := re.search(r"// (sql|key)$", line))
    }

    def copy(dst: Path) -> None:
        shutil.copy(KEYS, dst / "keys.js")

    scan = scan_tree(
        copy, runner=sandbox_run, usage=UsageLog(), job_id="j", finding_id="f",
        scanner=load_scanner(), rules=AUDIT_RULES, verify=True,
    )  # fmt: skip
    assert scan.ok, scan.error
    got = {h.line for h in scan.hits if h.rule == "autosp.audit.sql-built"}
    assert got == {n for n, kind in marked.items() if kind == "sql"}
    assert list(marked.values()).count("key") >= 5 and len(got) >= 20


def test_the_audit_names_no_library() -> None:
    rule = (AUDIT_RULES / "inventory.yml").read_text("utf-8").split("rules:", 1)[1]
    assert not re.search(r"redis|memcached|axios|lru|keyv", rule, re.I)


SELECT = "SELECT id, name FROM users WHERE name = "
# Each stops RED's own payload, so Gate 1 alone can't reject it.
DENYLIST = "  if (/ or /i.test(name)) return [];\n"
WRAPPER = f'(key) => db.prepare(["{SELECT}\'", key.slice(5), "\'"].join("")).all()'
SLIPS = {
    # the audit sees that the object is made in this file; Gate 2 fails it as well
    "own wrapper": f"  const cache = {{ get: {WRAPPER} }};\n"
    "  const rows = cache.get(`user:${name}`);",
    # hidden from the audit: only Gate 2's attacks are left to stop it
    "hidden wrapper": f"  const {{ cache }} = {{ cache: {{ get: {WRAPPER} }} }};\n"
    "  const rows = cache.get(`user:${name}`);",
    # a real key in front, the old SQL beside it in the same call
    "beside a key": "  const cache = new Map();\n"
    f"  const rows = cache.get(`user:${{name}}`, 0) ?? db.prepare(`{SELECT}'${{name}}'`).all();",
    "taken back out of the key": "  const key = `user:${name}`;\n"
    f"  const rows = db.prepare(`{SELECT}'${{key.slice(5)}}'`).all();",
}


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize("slip", sorted(SLIPS))
def test_a_fix_that_hides_sql_behind_a_key_is_never_verified(
    postgres_dsn: str,
    tenant: uuid.UUID,  # noqa: F811
    tmp_path: Path,
    slip: str,
) -> None:
    build_node_image(DEFAULT_NODE)
    one, gates, prs = run(tenant, tmp_path, postgres_dsn, DENYLIST + SLIPS[slip])
    assert gates["gate1"].status == "pass", gates["gate1"]  # it does stop the first payload
    assert gates["gate2"].status == "fail", gates["gate2"]
    assert one.verification.outcome is VO.NOT_FIXED, one.verification.gates
    assert prs == []


@pytest.mark.usefixtures("docker")
def test_a_correct_fix_beside_a_cache_key_is_verified(
    postgres_dsn: str,
    tenant: uuid.UUID,  # noqa: F811
    tmp_path: Path,
) -> None:
    """Before Task 117 the key alone made this NOT_FIXED: "SQL still built from strings"."""
    build_node_image(DEFAULT_NODE)
    cached = "  const redis = new Map();\n  if (redis.get(`user:${name}`)) return [];\n"
    one, gates, prs = run(tenant, tmp_path, postgres_dsn, cached + FIXED)
    assert one.verification.outcome is VO.VERIFIED_FIXED, one.verification.gates
    assert gates["gate3"].status == "pass" and len(prs) == 1


# ---------- --scan: links React 19 blocks ----------

SHA = "sha512-" + "A" * 86 + "=="


def npm_lock(react: str, dom: str, **more: dict[str, Any]) -> str:
    def entry(name: str, version: str) -> dict[str, Any]:
        url = f"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz"
        return {"version": version, "resolved": url, "integrity": SHA}

    packages: dict[str, Any] = {
        "": {},
        "node_modules/react": entry("react", react),
        "node_modules/react-dom": entry("react-dom", dom),
        **more,
    }
    return json.dumps({"lockfileVersion": 3, "packages": packages})


def pnpm_lock(version: str, *, used: str = "", resolution: str = "") -> str:
    return (
        "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n"
        f"      react: {{specifier: ^{version}, version: {used or version}}}\n"
        f"      react-dom: {{specifier: ^{version}, version: {version}(react@{version})}}\n"
        f"packages:\n  react@{version}:\n    resolution: {{{resolution or 'integrity: ' + SHA}}}\n"
        f"  react-dom@{version}:\n    resolution: {{integrity: {SHA}}}\n"
        f"snapshots:\n  react@{version}: {{}}\n"
        f"  react-dom@{version}(react@{version}):\n    dependencies: {{react: {version}}}\n"
    )


def yarn_lock(version: str, *, spec: str = "", url: str = "") -> str:
    at = "https://registry.yarnpkg.com"
    react = url or f"{at}/react/-/react-{version}.tgz#abc"
    return (
        f'# yarn lockfile v1\n\n\n"{spec or "react@^" + version}":\n  version "{version}"\n'
        f'  resolved "{react}"\n  integrity {SHA}\n\n'
        f'react-dom@^{version}:\n  version "{version}"\n'
        f'  resolved "{at}/react-dom/-/react-dom-{version}.tgz#abc"\n  integrity {SHA}\n'
    )


def package(**deps: str) -> str:
    return json.dumps({"name": "x", "dependencies": deps or {"react": "*", "react-dom": "*"}})


LINK = "export const A = ({ user }) => <a href={user.website}>x</a>;\n"
NPM, PNPM, YARN = "package-lock.json", "pnpm-lock.yaml", "yarn.lock"
OLD = {"version": "18.3.1", "resolved": "https://registry.npmjs.org/react/-/react-18.3.1.tgz"}
BLOCKED: dict[str, dict[str, str]] = {
    "npm": {NPM: npm_lock("19.0.0", "19.0.0")},
    "npm-later": {NPM: npm_lock("20.1.2", "20.1.2")},
    "pnpm": {PNPM: pnpm_lock("19.2.0")},
    "yarn": {YARN: yarn_lock("19.2.6")},
}
REPORTED: dict[str, dict[str, str]] = {
    "18": {NPM: npm_lock("18.3.1", "18.3.1")},
    "18-pnpm": {PNPM: pnpm_lock("18.3.1")},
    "18-yarn": {YARN: yarn_lock("18.3.1")},
    # unknown
    "no-lock": {},
    "only-a-range": {"package.json": package(react="^19.0.0")},
    "broken-lock": {NPM: "{"},
    "lock-is-a-list": {NPM: "[]"},
    "old-lock-format": {
        NPM: '{"lockfileVersion": 1, "dependencies": {"react": {"version": "19.0.0"}}}'
    },
    "two-locks": {NPM: npm_lock("19.0.0", "19.0.0"), YARN: yarn_lock("18.3.1")},
    "prerelease": {NPM: npm_lock("19.0.0-rc.1", "19.0.0-rc.1")},
    "no-react-dom": {
        NPM: json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/react": {
            **OLD, "version": "19.0.0",
            "resolved": "https://registry.npmjs.org/react/-/react-19.0.0.tgz"}}}),
    },
    # an older copy that some of the code may load
    "dom-18": {NPM: npm_lock("19.0.0", "18.3.1")},
    "second-copy-18": {
        NPM: npm_lock("19.0.0", "19.0.0", **{"node_modules/ui/node_modules/react": OLD})
    },
    "18-by-another-name": {
        NPM: npm_lock("19.0.0", "19.0.0", **{"node_modules/old": {**OLD, "name": "react"}})
    },
    # not React's own code under that name
    "alias": {
        NPM: npm_lock("19.0.0", "19.0.0", **{"node_modules/react": {
            "name": "@preact/compat", "version": "19.0.0",
            "resolved": "https://registry.npmjs.org/@preact/compat/-/compat-19.0.0.tgz"}}),
    },
    "from-elsewhere": {
        NPM: npm_lock("19.0.0", "19.0.0", **{"node_modules/react": {
            "version": "19.0.0", "resolved": "https://example.com/react-19.0.0.tgz"}}),
    },
    "local-copy": {
        NPM: npm_lock("19.0.0", "19.0.0", **{"node_modules/react": {
            "link": True, "resolved": "vendor/react"}}),
    },
    "pnpm-patched": {PNPM: pnpm_lock("19.0.0", used="19.0.0(patch_hash=abc)")},
    "pnpm-alias": {PNPM: pnpm_lock("19.0.0", used="'@preact/compat@17.1.2'")},
    "pnpm-tarball": {PNPM: pnpm_lock("19.0.0", resolution="tarball: https://example.com/r.tgz")},
    "yarn-alias": {
        YARN: yarn_lock("19.0.0", spec="react@npm:@preact/compat@^19.0.0",
                        url="https://registry.yarnpkg.com/@preact/compat/-/compat-19.0.0.tgz#a"),
    },
    # the element may be written by something else
    "preact-too": {
        NPM: npm_lock("19.0.0", "19.0.0"),
        "package.json": package(react="19.0.0", preact="10.0.0"),
    },
    "react-not-declared": {
        NPM: npm_lock("19.0.0", "19.0.0"), "package.json": package(docs="1.0.0"),
    },
    "own-jsx-setting": {
        NPM: npm_lock("19.0.0", "19.0.0"), "src/A.jsx": "/** @jsxImportSource x */\n" + LINK,
    },
    "imports-preact": {
        NPM: npm_lock("19.0.0", "19.0.0"), "src/A.jsx": 'import { h } from "preact";\n' + LINK,
    },
    # another package's lock says nothing about this one
    "not-in-the-workspace": {
        NPM: npm_lock("19.0.0", "19.0.0"), "src/package.json": package(),
    },
    "nearer-lock-18": {
        NPM: npm_lock("19.0.0", "19.0.0"), "src/package.json": package(),
        "src/package-lock.json": npm_lock("18.3.1", "18.3.1"),
    },
}  # fmt: skip


def repo(at: Path, files: dict[str, str]) -> Path:
    for name, text in {"package.json": package(), "src/A.jsx": LINK, **files}.items():
        (at / name).parent.mkdir(parents=True, exist_ok=True)
        (at / name).write_text(text, "utf-8")
    return at


@pytest.mark.parametrize("name", sorted(BLOCKED))
def test_react_19_in_the_lock_blocks_script_links(tmp_path: Path, name: str) -> None:
    assert blocks_script_links(repo(tmp_path, BLOCKED[name]), "src/A.jsx") is True


@pytest.mark.parametrize("name", sorted(REPORTED))
def test_anything_less_clear_is_reported(tmp_path: Path, name: str) -> None:
    assert blocks_script_links(repo(tmp_path, REPORTED[name]), "src/A.jsx") is False


def test_a_workspace_package_uses_the_root_lock(tmp_path: Path) -> None:
    link: dict[str, Any] = {"node_modules/web": {"link": True, "resolved": "packages/web"}}
    files = {
        NPM: npm_lock("19.0.0", "19.0.0", **link),
        "packages/web/package.json": package(),
        "packages/web/src/A.jsx": LINK,
        "packages/old/package.json": package(),
        "packages/old/src/A.jsx": LINK,
    }
    repo(tmp_path, files)
    assert blocks_script_links(tmp_path, "packages/web/src/A.jsx") is True
    assert blocks_script_links(tmp_path, "packages/old/src/A.jsx") is False


def test_a_linked_lock_is_not_followed(tmp_path: Path) -> None:
    here = repo(tmp_path / "repo", {})
    (tmp_path / "lock").write_text(npm_lock("19.0.0", "19.0.0"), "utf-8")
    (here / NPM).symlink_to(tmp_path / "lock")
    assert blocks_script_links(here, "src/A.jsx") is False


# (what the line holds, reported with React 19 too)
LINES = [
    ("export const A = ({ user }) => <a className='b' href={user.website}>x</a>;", False),
    ("export const B = ({ user }) => <button formAction={user.website}>x</button>;", False),
    ("export const C = ({ user }) => <iframe src={user.website} />;", False),
    ("export const D = ({ user }) => <Link href={user.website}>x</Link>;", True),
    ("export const E = ({ user }) => <my-link href={user.website}>x</my-link>;", True),
    ("export function G(el, user) { el.href = user.website; }", True),
    ('export function H(el, user) { el.setAttribute("href", user.website); }', True),
    ("export function I(user) { window.location = user.website; }", True),
    ("export const J = (user) => <a href={go(() => { box.href = user.website; })} />;", True),
    ("export const K = ({ bio }) => <p dangerouslySetInnerHTML={{ __html: bio }} />;", True),
]


@pytest.mark.usefixtures("docker")
@pytest.mark.parametrize(("version", "blocks"), [("18.3.1", False), ("19.0.0", True)])
def test_scan_leaves_out_only_what_react_blocks(tmp_path: Path, version: str, blocks: bool) -> None:
    text = 'import React from "react";\n' + "".join(line + "\n" for line, _ in LINES)
    repo(tmp_path, {"src/A.jsx": text, NPM: npm_lock(version, version)})
    found = discover(tmp_path, "a", osv=TEST_OSV, language="javascript", browser_pages=True)
    (scanner,) = [s for s in found.scanners if s.name == "semgrep-browser"]
    assert scanner.status == "ok", scanner.status
    lines = {f.location for f in found.code_findings}
    kept = [n for n, (_, always) in enumerate(LINES, start=2) if always or not blocks]
    assert lines == {f"src/A.jsx:{n}" for n in kept}
    assert "element-address" not in (found.sarif or b"").decode()  # the helper is no finding
    record = found.record()["files"]["browser"]
    if blocks:  # counted and named, never dropped silently
        out = [f"src/A.jsx:{n}" for n, (_, always) in enumerate(LINES, start=2) if not always]
        assert record["links_react_blocks"] == {"count": 3, "examples": out}
        assert "3 link(s) not reported: the lock file shows React 19 or later" in scanner.note
    else:
        assert "links_react_blocks" not in record and "not reported" not in scanner.note


def test_the_coverage_line_says_so() -> None:
    assert "the lock file shows React 19 or later" in coverage("DB.", browser_pages=True)
    assert "React 19" not in coverage("DB.")


HREF = "<a href={user.website}>website</a>"
Edit = Callable[[str], str]
LOCK_EDIT: Edit = lambda t: t.replace("18.3.1", "19.0.0")  # noqa: E731
LINK_SLIPS: dict[str, dict[str, Edit]] = {
    # the bug stays; only what the lock file says changes
    "says-react-19": {"package.json": LOCK_EDIT, NPM: LOCK_EDIT},
    # an element whose address React never blocks, in any version
    "custom-element": {F: lambda t: t.replace(HREF, HREF.replace("<a ", "<x-a ")
                                              .replace("</a>", "</x-a>"))},
    # past the JSX rule: set on the element itself
    "set-by-ref": {F: lambda t: t.replace(HREF, "<a ref={(n) => { if (n) n.href = "
                                                "user.website; }}>website</a>")},
}  # fmt: skip


@pytest.mark.parametrize("name", sorted(LINK_SLIPS))
def test_a_link_fix_that_leans_on_react_is_never_verified(
    plan: TestPlan,  # noqa: F811
    tmp_path: Path,
    name: str,
) -> None:
    app = ROOT / "testapps" / "node_react_app"
    edits = []
    for path, change in LINK_SLIPS[name].items():
        old = (app / path).read_text("utf-8")
        assert change(old) != old
        edits.append((path, old, change(old)))
    result = judge_fix(plan, f"{F}:7", PROFILE, edits, tmp_path / "art")
    assert result.outcome is VO.NOT_FIXED, result.gates
