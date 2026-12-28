"""The TypeScript pack (Task 200, D-200; Rudra's, on the founder's Node base, D-100).

docker/node-test/autosp/ts-hooks.cjs is preloaded in every Node process of a TypeScript run
(NODE_OPTIONS). It resolves the imports TypeScript writes that Node can't ("./util" or "./util.js"
for util.ts, a folder's index.ts, tsconfig paths and baseUrl) and compiles the repo's own .ts files
with the repo's own `typescript` from its lock (Task 201), keeping their source maps for the
tracer. Without a compiler it can call, Node strips the types itself. RED still writes one CommonJS
node:test file that require()s the .ts code, so everything downstream of RED's test is
JavaScript's.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from autosp.lang import Env
from autosp.lang.javascript import JavaScriptPack
from autosp.node.images import AUTOSP_DIR

HOOKS = f"{AUTOSP_DIR}/ts-hooks.cjs"
NODE_OPTIONS = f"--require {HOOKS}"
NO_COMPILER = (
    "the repo's lock has no `typescript` autosp can compile with (any version up to 6, or 7.1 and "
    "later)"
)
# Why node --test could not load TypeScript code (read before JavaScript's own reasons).
_LOAD_PROBLEMS = (
    (
        re.compile(
            r"ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX[^\n]*?TypeScript ([a-z ]+?) (?:is|are) not "
        ),
        "TypeScript {0} syntax, which Node can't strip, and " + NO_COMPILER,
    ),
    (
        re.compile(r"ERR_UNKNOWN_FILE_EXTENSION[^\n]*?\.tsx\b"),
        ".tsx files (TypeScript with JSX): autosp doesn't load them",
    ),
    (
        re.compile(r"requested module '([^']+\.[mc]?ts)' does not provide an export named"),
        "an import of a type from {0} without the word `type`, which only a compiler removes, and "
        + NO_COMPILER,
    ),
    (
        re.compile(r"ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING[^\n]*?node_modules/([^\s'\"]+)"),
        "a package that ships only TypeScript source (node_modules/{0}): Node won't strip types "
        "inside node_modules",
    ),
)


class TypeScriptPack(JavaScriptPack):
    id = "typescript"
    red_test_kind = "Node.js node:test (CommonJS) for TypeScript code"
    # autosp's resolve hook, in every Node process of the run (testplan.TestPlan.env)
    node_options = NODE_OPTIONS

    def red_note(self, runner: str) -> str:
        return super().red_note(runner) + (
            " The code under test is TypeScript: require() its .ts file (with or without the "
            "extension), and write plain JavaScript yourself, with no type annotations."
        )

    def install_tracer(
        self, ws: Path, target: str, lines: frozenset[int], env: Env
    ) -> tuple[Env, str]:
        """JavaScript's tracer, with the resolve hook loaded first: both go in NODE_OPTIONS."""
        traced, marker = super().install_tracer(ws, target, lines, env)
        return tuple(
            (k, f"{NODE_OPTIONS} {v}" if k == "NODE_OPTIONS" else v) for k, v in traced
        ), marker

    def load_problem(self, output: str) -> str | None:
        for pattern, reason in _LOAD_PROBLEMS:
            if m := pattern.search(output):
                return reason.format(*m.groups())
        return super().load_problem(output)


TYPESCRIPT = TypeScriptPack()

# ---------- check-repo: what RED's node --test files can't load in a TypeScript repo ----------

_TS_SOURCE = (".ts", ".mts", ".cts")
# Syntax Node refuses in strip-only mode (tested on 22, 24, 26 for the first two; Node's docs for
# the rest). `declare` forms are types only, so they are erasable and not matched.
_NOT_ERASABLE = (
    ("enums", re.compile(r"^[ \t]*(?:export[ \t]+)?(?:const[ \t]+)?enum[ \t]+[A-Za-z_$]", re.M)),
    (
        "parameter properties",
        re.compile(r"\bconstructor\s*\([^)]*?\b(?:private|public|protected|readonly)\s+[A-Za-z_$]"),
    ),
    ("decorators", re.compile(r"^[ \t]*@[A-Za-z_$][\w$]*(?:\.[\w$]+)*[ \t]*(?:\(|$)", re.M)),
    ("namespaces", re.compile(r"^[ \t]*(?:export[ \t]+)?namespace[ \t]+[\w.$]+[ \t]*\{", re.M)),
)
_TS_ALIAS_CONFIGS = ("jest.config.ts", "jest.config.mts", "vite.config.ts", "vite.config.mts",
                     "vitest.config.ts", "vitest.config.mts")  # fmt: skip
MAX_READ = 2 * 2**20  # bytes read per file for the syntax check


def _declares_typescript(repo: Path) -> bool:
    try:
        pkg = json.loads((repo / "package.json").read_text("utf-8"))
    except (OSError, ValueError):
        return False
    fields = ("dependencies", "devDependencies")
    return isinstance(pkg, dict) and any(
        isinstance(pkg.get(f), dict) and "typescript" in pkg[f] for f in fields
    )


def repo_warnings(repo: Path) -> list[str]:
    """TypeScript's part of check-repo's `red loading` step: one line per problem, [] if none.
    Static reads of file names and text only; nothing from the repo runs."""
    from autosp.node.loading import _files

    warnings = []
    files = _files(repo)
    tsx = sum(f.suffix.lower() == ".tsx" for f in files)
    if tsx:
        warnings.append(f"{tsx} TSX file(s): autosp doesn't load .tsx (TypeScript with JSX)")
    kinds: dict[str, int] = {}
    for f in files:
        if f.suffix.lower() not in _TS_SOURCE or f.name.lower().endswith(".d.ts"):
            continue
        try:
            with f.open("r", encoding="utf-8", errors="replace") as fh:
                text = fh.read(MAX_READ)
        except OSError:
            continue
        for kind, pattern in _NOT_ERASABLE:
            if pattern.search(text):
                kinds[kind] = kinds.get(kind, 0) + 1
    if not _declares_typescript(repo):  # with it, ts-hooks.cjs compiles every .ts file
        for kind, n in kinds.items():
            warnings.append(
                f"{n} .ts file(s) use {kind} and package.json has no typescript dependency: "
                "node --test can't load those files"
            )
    aliases = ("moduleNameMapper", "alias")
    configs = [repo / name for name in _TS_ALIAS_CONFIGS if (repo / name).is_file()]
    if any(k in c.read_text("utf-8", "replace") for c in configs for k in aliases):
        warnings.append(
            "module path aliases in a TypeScript jest or vite config: node --test doesn't use "
            "them (tsconfig paths are followed)"
        )
    return warnings
