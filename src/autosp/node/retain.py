"""Task 103 (D-109): RED's verified JavaScript test offered back as a regression test.

The file is `autosp-tests/<finding>.cjs`, RED's CommonJS `node:test` file with a `//` header,
run with `node --test` whatever the repo's own runner. Not `<finding>.test.cjs`: jest 30's and
vitest 5's default patterns match any `*.test.cjs` and fail a file with no suite of theirs
(checked 2026-12-24), which would break the customer's suite. A test that reaches Postgres or
MySQL is offered only when the operator set that service for the repo: the re-run starts it then,
as every test run does (D-051, D-105)."""

import json
import re
from pathlib import Path

from autosp.lang.javascript import JavaScriptPack

TEST_DIR = "autosp-tests"
GLOB = f"{TEST_DIR}/*.cjs"  # no runner's default pattern; Node 21+ expands the glob itself
RUN_COMMAND = f'node --test "{GLOB}"'
# The drivers whose tests need a database service, by the service that serves them
SERVICE_OF = {"pg": "postgres", "mysql2": "mysql", "mysql": "mysql"}
_SPEC = re.compile(
    r"""(?:\brequire\s*\(|\bimport\s*\(|\bfrom\s+|\bimport\s+)\s*(['"])([^'"\n]+)\1"""
)
_SUFFIXES = ("", ".js", ".cjs", ".mjs", "/index.js", "/index.cjs", "/index.mjs")
MAX_FILES = 400
MAX_BYTES = 2 * 1024 * 1024


def regression_path(finding_id: str) -> str:
    return f"{TEST_DIR}/{re.sub(r'[^a-z0-9_-]', '_', finding_id.lower())}.cjs"


def _line(text: str) -> str:
    """One comment line: nothing in a value may end the `//` comment."""
    return re.sub(r"[\r\n\u2028\u2029]", " ", text)


def build_test_file(red_src: str, finding_id: str, job_id: str, patch: str, fix_pr: str) -> str:
    payload = JavaScriptPack().payload_value(red_src)
    shown = f" (PAYLOAD = {json.dumps(payload)[:120]})" if payload is not None else ""
    header = [
        f"// Regression test for autosp finding {finding_id} (job {job_id}).",
        "// Written by autosp's reproduction agent (RED) and verified by autosp's independent",
        "// verifier: it failed on the vulnerable code and passed on the fix",
        f"// (patch sha256 {patch}; fix PR {fix_pr}).",
        f"// It checks RED's original payload only{shown}. The verifier's payload",
        f"// variants (Gate 2) are not part of this test. Report: artifacts/reports/{job_id}.md",
        f"// Run it with: {RUN_COMMAND} (Node 22 or later, from the repo root).",
        "",
    ]
    return "\n".join(_line(h) for h in header) + red_src


def services_needed(tree: Path, test_rel: str, source: str) -> set[str]:
    """The database services RED's test reaches: the drivers that the test, or a repo file it loads
    through relative require()/import, loads by name.
    shortcut: a driver loaded only inside another package (knex, sequelize) is not seen; such a
    test fails its re-run without the service and no PR is opened, so it fails closed."""
    root = tree.resolve()
    seen: set[Path] = set()
    todo = [(root / test_rel, source)]
    found: set[str] = set()
    while todo and len(seen) < MAX_FILES:
        path, text = todo.pop()
        for _, spec in _SPEC.findall(text):
            if spec.startswith("."):
                nxt = _local(root, path.parent, spec)
                if nxt is not None and nxt not in seen:
                    seen.add(nxt)
                    todo.append((nxt, nxt.read_text("utf-8", errors="replace")))
                continue
            name = "/".join(spec.split("/")[:2]) if spec.startswith("@") else spec.split("/")[0]
            if name in SERVICE_OF:
                found.add(SERVICE_OF[name])
    return found


def _local(root: Path, base: Path, spec: str) -> Path | None:
    for suffix in _SUFFIXES:
        path = (base / (spec + suffix)).resolve()
        if (
            path.is_file()
            and path.is_relative_to(root)
            and "node_modules" not in path.relative_to(root).parts
            and path.suffix in (".js", ".cjs", ".mjs")
            and path.stat().st_size <= MAX_BYTES
        ):
            return path
    return None
