"""Which files of a JavaScript repo `--scan` checks, and why not the rest (Task 112, D-119).

The rules find server-side SQL injection and XSS. Code autosp could never prove a fix for is left
out, counted and named: test files, bundled or minified files, browser code, and files that are not
plain JavaScript. A folder named `test` or `vendor` is a reason to look, not to skip: the file is
left out only if its text shows it is a test or a bundle (Task 113, D-120). When the evidence is
mixed the file is checked. Reads files, runs nothing.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from autosp.workspace import EXCLUDED

JS_SUFFIXES = (".js", ".cjs", ".mjs", ".jsx")
OTHER_SUFFIXES = (
    ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte",
    ".ejs", ".hbs", ".handlebars", ".mustache", ".njk", ".pug",
)  # fmt: skip
TEST, BUNDLED, BROWSER, LINK = "test", "bundled or minified", "browser", "symbolic link"
OTHER = "not plain JavaScript"  # TypeScript, Vue, Svelte, templates, scripts with no .js ending
REASONS = (TEST, BUNDLED, BROWSER, OTHER, LINK)
MAX_BYTES = 1_000_000  # nobody writes a bigger source file by hand: counted as bundled
EXAMPLES = 20  # paths kept per reason in the record; the count is always the whole number

# Names only a tool uses: enough on their own.
_TEST_DIRS = frozenset("__tests__ __mocks__ __fixtures__ cypress".split())
_TEST_NAME = re.compile(r"\.(?:test|tests|spec|specs|e2e|cy)\.[cm]?jsx?$", re.I)
_BUNDLE_DIRS = frozenset("bower_components .next .nuxt lcov-report".split())
_BUNDLE_NAME = re.compile(r"[._-](?:min|bundle|chunk)\.[cm]?js$", re.I)
_BUNDLE_TEXT = re.compile(
    r"__webpack_(?:require|modules)__|webpackBootstrap|\bparcelRequire\b"
    r"|^//[#@] sourceMappingURL=",
    re.M,
)
# Names people also give to server code (routes/vendor/, routes/test/): the text must agree.
_MAYBE_TEST_DIRS = frozenset("test tests fixtures spec specs e2e".split())
_MAYBE_TEST_NAME = re.compile(r"(?:^|[_-])(?:test|tests|spec|specs|e2e|cy)\.[cm]?jsx?$", re.I)
_MAYBE_BUNDLE_DIRS = frozenset("dist vendor vendors coverage".split())
_TEST_PACKAGES = (
    "node:test|mocha|chai|jest|@jest/globals|vitest|jasmine|ava|tap|tape|supertest|sinon|nock"
    "|@playwright/test|cypress|@testing-library/[a-z-]+"
)
_LOADS_TEST = re.compile(
    rf"(?:\brequire\s*\(|\bfrom|\bimport\s*\(|\bimport)\s*[\"'](?:{_TEST_PACKAGES})(?:/[\w./-]+)?[\"']"
)
# In code whose strings are blanked: describe("", ...), it("", ...), beforeEach(...), at line start.
_CALLS_TEST = re.compile(
    r"^[ \t]*(?:(?:describe|it|test|suite|context)(?:\.\w+)?\s*\(\s*\"\"\s*,"
    r"|(?:beforeEach|afterEach|beforeAll|afterAll)\s*\()",
    re.M,
)
_COMPILED = re.compile(  # written by a compiler or a library's build, never by hand
    r"Object\.defineProperty\s*\(\s*exports\s*,\s*[\"']__esModule[\"']"
    r"|\b(?:__importDefault|__importStar|_interopRequireDefault)\b"
    r"|\btypeof\s+define\s*={2,3}\s*[\"']function[\"']\s*&&\s*define\.amd\b"
)
_OWN_FILES = re.compile(r"(?:\brequire\s*\(|\bfrom|\bimport\s*\(|\bimport)\s*[\"']\.\.?/")
_LICENCE = re.compile(r"\A\s*/\*!|@(?:license|licence|preserve)\b", re.I)
_BROWSER_DIRS = frozenset("public static assets wwwroot".split())
# Comments, strings and template literals: a server file may print a page that names `window`.
_TEXT = re.compile(
    r"//[^\n]*|/\*.*?(?:\*/|\Z)|\"(?:[^\"\\\n]|\\.)*\"?|'(?:[^'\\\n]|\\.)*'?|`(?:[^`\\]|\\.)*(?:`|\Z)",
    re.S,
)
_BUILTINS = (
    "assert|buffer|child_process|cluster|crypto|dns|events|fs|http|http2|https|net|os|path|process"
    "|querystring|readline|stream|timers|tls|url|util|v8|vm|worker_threads|zlib"
)
_SERVER_PACKAGES = (
    "express|koa|fastify|hono|restify|@hapi/[a-z-]+|@nestjs/[a-z-]+|pg|pg-promise|mysql2?|sqlite3"
    "|better-sqlite3|sequelize|knex|mongoose|mongodb|typeorm|@prisma/client|mssql|oracledb"
)
_SERVER = re.compile(
    r"(?:\brequire\s*\(|\bfrom|\bimport\s*\(|\bimport)\s*[\"']"
    rf"(?:node:[a-z0-9_/]+|(?:{_BUILTINS})(?:/promises)?|(?:{_SERVER_PACKAGES})(?:/[\w./-]+)?)[\"']"
    r"|\bprocess\.(?:env|argv|cwd|exit)\b"
)
_NODE_MODULE = re.compile(r"\brequire\s*\(|\bmodule\.exports\b|\bexports\.\w")
_BROWSER_USE = {
    "document": r"\bdocument\s*\.\s*(?:getElement\w+|querySelector\w*|createElement\w*|cookie|body"
    r"|head|title|addEventListener|write|ready\w*|documentElement|location|forms)\b"
    r"|(?:\$|\bjQuery)\s*\(\s*document\s*\)",
    "window": r"\bwindow\s*[.\[]|(?:\$|\bjQuery)\s*\(\s*window\s*\)",
    "localStorage": r"\blocalStorage\s*[.\[]",
    "sessionStorage": r"\bsessionStorage\s*[.\[]",
    "navigator": r"\bnavigator\s*\.",
    "XMLHttpRequest": r"\bnew\s+XMLHttpRequest\b",
}


@dataclass
class Selection:
    checked: list[str] = field(default_factory=list)  # repo-relative posix paths
    skipped: dict[str, list[str]] = field(default_factory=dict)  # reason -> paths

    def skip(self, reason: str, path: str) -> None:
        self.skipped.setdefault(reason, []).append(path)

    def note(self) -> str:
        """Every reason, zero included: a reader sees what was looked for."""
        counts = ", ".join(f"{len(self.skipped.get(r, []))} {r}" for r in REASONS)
        return f"checked {len(self.checked)} JavaScript file(s); not checked: {counts}"

    def record(self) -> dict[str, Any]:
        return {
            "checked": len(self.checked),
            "skipped": {
                r: {"count": len(p), "examples": p[:EXAMPLES]}
                for r, p in sorted(self.skipped.items())
            },
        }


def _declared(name: str, code: str) -> bool:
    """The file has its own variable of this name (jsdom, a parameter): not the browser's."""
    return bool(
        re.search(
            rf"\b(?:const|let|var)\s+[^=;]{{0,500}}\b{name}\b|\b{name}\s*=>"
            rf"|\((?:[^()]{{0,500}},)?\s*{name}\s*(?:,[^()]{{0,500}})?\)\s*(?:=>|\{{)",
            code,
        )
    )


def loads_server_code(text: str) -> bool:
    return bool(_SERVER.search(text))


def _is_browser(path: str, text: str, code: str) -> bool:
    if _SERVER.search(text):
        return False
    uses = any(re.search(use, code) and not _declared(n, code) for n, use in _BROWSER_USE.items())
    if _NODE_MODULE.search(code):  # UMD libraries have these too, so the folder decides
        return uses and _in(path, _BROWSER_DIRS)
    return uses or _in(path, _BROWSER_DIRS) or path.lower().endswith(".jsx")


def _in(path: str, folders: frozenset[str]) -> bool:
    return any(part.lower() in folders for part in path.split("/")[:-1])


def _is_built(text: str) -> bool:
    """A file in dist/ or vendor/ that a compiler wrote, or somebody else's library."""
    if _COMPILED.search(text):
        return True
    # A company's own files can carry a licence too: not if it loads server code or its neighbours.
    ours = _SERVER.search(text) or _OWN_FILES.search(text)
    return bool(_LICENCE.search(text)) and not ours


def _is_minified(code: str) -> bool:
    """Most of the code (strings and comments aside) sits on lines no person writes."""
    long = sum(len(line) for line in code.splitlines() if len(line) > 1000)
    return long > len(code) / 2


def reason_to_skip(path: str, text: str) -> str | None:
    """None: check this JavaScript file."""
    name = path.rsplit("/", 1)[-1]
    if _in(path, _TEST_DIRS) or _TEST_NAME.search(name):
        return TEST
    maybe_test = _in(path, _MAYBE_TEST_DIRS) or bool(_MAYBE_TEST_NAME.search(name))
    if maybe_test and _LOADS_TEST.search(text):
        return TEST
    if _in(path, _BUNDLE_DIRS) or _BUNDLE_NAME.search(name):
        return BUNDLED
    if len(text) > MAX_BYTES or _BUNDLE_TEXT.search(text):
        return BUNDLED
    code = _TEXT.sub(lambda m: '""' if m[0][0] in "\"'`" else " ", text)
    if maybe_test and _CALLS_TEST.search(code):
        return TEST
    if _is_minified(code) or (_in(path, _MAYBE_BUNDLE_DIRS) and _is_built(text)):
        return BUNDLED
    return BROWSER if _is_browser(path, text, code) else None


def _files(repo: Path) -> Iterator[tuple[str, Path]]:
    for folder, dirs, names in os.walk(repo, followlinks=False):
        here = Path(folder)
        links = [d for d in dirs if d not in EXCLUDED and (here / d).is_symlink()]
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDED and d not in links)
        for name in sorted([*names, *links]):
            yield (here / name).relative_to(repo).as_posix(), here / name


def _node_script(path: Path) -> bool:
    with path.open("rb") as f:
        first = f.readline(200)
    return first.startswith(b"#!") and b"node" in first


def js_files(repo: Path) -> Iterator[tuple[str, Path]]:
    """The repo's own plain JavaScript files; a link is never followed."""
    for rel, path in _files(repo):
        if path.suffix.lower() in JS_SUFFIXES and path.is_file() and not path.is_symlink():
            yield rel, path


def select(repo: Path) -> Selection:
    out = Selection()
    for rel, path in _files(repo):
        suffix = path.suffix.lower()
        if path.is_symlink():
            if suffix in (*JS_SUFFIXES, "") or path.is_dir():
                out.skip(LINK, rel)  # never followed: it can point outside the repository
        elif not path.is_file():
            continue
        elif suffix in JS_SUFFIXES:
            reason = reason_to_skip(rel, path.read_text("utf-8", "replace"))
            if reason:
                out.skip(reason, rel)
            else:
                out.checked.append(rel)
        elif suffix in OTHER_SUFFIXES or (not suffix and _node_script(path)):
            out.skip(OTHER, rel)
    return out
