"""`autosp check-repo` (Task 055, P3): does the repo's own suite run in our sandbox? No model calls.

The same steps a run takes before RED, on the unpatched repo: test plan, test image, dependencies,
then the baseline twice. Ready, or the likeliest cause and its fix. Test output is untrusted data:
it is matched against fixed patterns and quoted only in short, labeled, cleaned excerpts.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Callable
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any

from autosp.deps import DepsError, prepared
from autosp.node.build import BUILD_FAILED
from autosp.php.runners import name_filter
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.sandbox import run as sandbox_run
from autosp.sandbox.docker_runner import EXTRA_SERVICES, SETUP_FAILED, WORKSPACE_MIB, run_fetch
from autosp.testing import measure_baseline
from autosp.testplan import (
    JAVA_LANGUAGES,
    MAX_TEST_MEMORY_MB,
    NO_TESTS,
    NODE_LANGUAGES,
    PHP_LANGUAGES,
    TEST_MEMORY_MB,
    TestPlan,
    TestSetupError,
    check_workspace_size,
    detect_runner,
    require_image,
)
from autosp.unittest_output import OUTPUT_LIMIT, UnitTestRun
from autosp.usage import UsageLog

Runner = Callable[[SandboxSpec], SandboxResult]

READY, NOT_READY, REFUSED = 0, 1, 3

_UNITTEST_LINE = re.compile(
    r"^(test\w*) \(([\w.]+)\)(?:\n.*?)?\s\.\.\.\s(ok|FAIL|ERROR|skipped|expected failure|"
    r"unexpected success)",
    re.M,
)
_PYTEST_LINE = re.compile(r"^(\S+::\S+) (PASSED|FAILED|ERROR|SKIPPED|XFAIL|XPASS)\b", re.M)
_MISSING = re.compile(r"ModuleNotFoundError: No module named '([\w.]+)'")
_SERVICE = re.compile(
    r"Connection refused|could not connect to server|Name or service not known|"
    r"Temporary failure in name resolution|getaddrinfo failed|Network is unreachable|"
    r"OperationalError|KeyError: '\w*(?:DATABASE|POSTGRES|DB_|PG)\w*'"
)
_SYNTAX = re.compile(r"^\s*SyntaxError: ", re.M)
_IMPORT = re.compile(
    r"while loading conftest|errors? during collection|^ERROR collecting |"
    r"Failed to import test module",
    re.M,
)
_EXCEPTION = re.compile(r"^(?:E\s+)?([A-Za-z_][\w.]*(?:Error|Exception)\b:?.*)$", re.M)
_TOP_LEVEL_TEST = re.compile(r"^def test_\w*\(", re.M)
_BAD = {"FAIL", "ERROR", "FAILED", "unexpected success", "XPASS"}
# Task 100 (D-102): Node suites, read from autosp's reporter lines (messages are JSON-escaped)
_NODE_TEST_LINE = re.compile(r"^AUTOSP-TEST (\{.*\})\s*$", re.M)
_NODE_STATUS = {"passed": "ok", "failed": "FAIL", "errors": "ERROR", "skipped": "skipped"}
_NODE_MISSING = re.compile(r"Cannot find (?:module|package) '([^'\\]+)'")
_NODE_SERVICE = re.compile(r"ECONNREFUSED|ENOTFOUND|EAI_AGAIN|getaddrinfo")
# Task 109: a suite that looks for its database on its own machine
_LOCAL_DB = re.compile(
    r"ECONNREFUSED (?:127\.0\.0\.1|::1|localhost):\d+|"
    r"connection to server at \"(?:localhost|127\.0\.0\.1|::1)\"|"
    r"Can't connect to (?:local )?MySQL server on '?(?:localhost|127\.0\.0\.1)"
)
# Task 116 (D-123): the default ports of the services a JavaScript suite may have
_NODE_EXTRA = (
    (re.compile(r"ECONNREFUSED [^\s]*:6379\b"), "redis"),
    (re.compile(r"ECONNREFUSED [^\s]*:27017\b"), "mongodb"),
)
NOSQL_NOTE = "MongoDB is only for running tests: NoSQL injection isn't covered"
# Out of memory, in Node's, Jest's and Python's words (exit code 137: killed at the limit)
_MEMORY = re.compile(
    r"JavaScript heap out of memory|ERR_WORKER_OUT_OF_MEMORY|^MemoryError\b|"
    r"[Jj]est worker process \(pid=\d+\) was terminated by another process: "
    r"signal=SIG(?:TERM|KILL)",
    re.M,
)
_NODE_SYNTAX = re.compile(r"SyntaxError: ")
# jest, vitest; mocha ("No test files found"); node --test. Each runner's own words for "none"
_NODE_NO_TESTS = re.compile(r"No tests? (?:files? )?found|^Could not find '", re.M)
# The first error's headline, e.g. "Error: Jest: Got error running globalSetup - ..., reason: ..."
_NODE_ERROR = re.compile(r"^\W*(?:ERROR: )?((?:[A-Z][A-Za-z]*)?Error(?: \[\w+\])?: .+)$", re.M)
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
# What a package says when it needed its install script (a native build or a downloaded binary)
_NODE_NATIVE = re.compile(
    r"Could not locate the bindings file|No native build was found|was compiled against a "
    r"different Node|\.node: (?:cannot open|invalid ELF)|Cannot find module '[^']*\.node'|"
    r"could not be found, and is needed by"
)


@dataclass
class Step:
    name: str
    status: str  # PASS, FAIL, SKIP, or WARN (Task 100: noted, readiness unchanged)
    detail: str


@dataclass
class Report:
    authorization: str
    steps: list[Step] = field(default_factory=list)
    exit_code: int = READY
    cause: str = ""
    fix: str = ""
    certain: bool = True  # False when the cause was read from test output, not counts
    excerpt: str = ""
    workspace_mib: float | None = None  # Task 057: the repo copy each test run gets
    left_out: list[str] = field(default_factory=list)  # Task 105: the operator narrowed the run

    @property
    def ready(self) -> bool:
        return self.exit_code == READY

    @property
    def verdict(self) -> str:
        """A narrowed run is never plain READY (Task 105)."""
        if self.ready and self.left_out:
            return "READY (narrowed)"
        return {READY: "READY", NOT_READY: "NOT READY", REFUSED: "REFUSED"}[self.exit_code]

    def as_dict(self) -> dict[str, Any]:
        return {**asdict(self), "ready": self.ready, "verdict": self.verdict}

    def render(self) -> str:
        lines = [f"check-repo (authorization: {self.authorization})"]
        lines += [f"  {s.status:<4} {s.name}: {s.detail}" for s in self.steps]
        lines.append(self.verdict)
        if self.left_out:
            lines.append(f"  left out (operator's test_args): {'; '.join(self.left_out)}")
        if self.cause:
            lines.append(f"  cause{'' if self.certain else ' (likely)'}: {self.cause}")
        if self.fix:
            lines.append(f"  fix: {self.fix}")
        if self.excerpt:
            lines.append("  test output, last lines (repo output, untrusted):")
            lines += [f"    | {line}" for line in self.excerpt.splitlines()]
        return "\n".join(lines)


def outcomes(output: str) -> dict[str, str]:
    """Per-test results from verbose unittest (-v) or pytest (-vv) output."""
    found = {f"{m[2]}": m[3] for m in _UNITTEST_LINE.finditer(output)}
    found.update({m[1]: m[2] for m in _PYTEST_LINE.finditer(output)})
    for m in _NODE_TEST_LINE.finditer(output):
        try:
            t = json.loads(m[1])
            name = f"{t['file']} > {t['name']}" if "file" in t else t["name"]
            found[name] = _NODE_STATUS.get(t["status"], "ERROR")
        except (ValueError, KeyError, TypeError):
            continue
    return found


def _left_out_tests(report: Report, raw: SandboxResult, names: tuple[str, ...]) -> None:
    """Task 119 (D-131): each test left out by name must exist; what it does here is said. Read
    from the whole result: the text kept of a run is cut, which would hide some of the names."""
    from autosp.php.runners import results

    found: dict[str, set[str]] = {}
    for one in results(raw.stdout) or []:
        test, result = one["name"], one["status"]
        name = next(
            (n for n in names if re.fullmatch(re.escape(n) + r"(?:[# ].*)?", test, re.S)), ""
        )
        found.setdefault(name, set()).add(result)
    missing = [n for n in names if n not in found]
    passing = [n for n in names if n not in missing and not found[n] & {"failed", "errors"}]
    detail = f"{len(names)} tests left out by name"
    if passing:
        detail += f"; {len(passing)} of them pass here: {', '.join(passing[:5])}"
    report.steps.append(Step("left out", "FAIL" if missing else "PASS", detail))
    if missing:
        report.exit_code = NOT_READY
        report.cause = (
            f"test_exclude names tests this suite does not have: {', '.join(missing[:5])}"
        )
        report.fix = "correct or remove those names in test_exclude"


def installed(record: dict[str, Any]) -> str:
    """One line on what the dependencies step installed (Python wheels, npm packages or jars)."""
    if "jars" in record:  # Task 303
        return f"{len(record['jars'])} jars from autosp-java.lock ({record['hashes']})"
    if "composer" in record:  # Task 118 (D-129)
        line = f"{len(record['composer'])} Composer packages, each checked against its commit"
        plugins = record["plugins_not_run"]
        line += f"; plugins not run: {', '.join(plugins)}" if plugins else ""
        if mine := record.get("built_files"):  # Task 119 (D-131)
            line += f"; {mine['files']} built front-end files (sha256 {mine['sha256'][:12]})"
        return line
    if "packages" not in record:
        return f"{len(record['wheels'])} wheels installed"
    line = f"{len(record['packages'])} npm packages installed"
    if record["install_scripts_skipped"]:
        line += ", install scripts not run for " + ", ".join(record["install_scripts_skipped"])
    if record.get("native_binaries"):  # Task 106 (D-112)
        line += ", autosp's listed binaries for " + ", ".join(
            b["spec"] for b in record["native_binaries"]
        )
    return line


def _node_diagnose(run: UnitTestRun, plan: TestPlan, skipped: list[str]) -> tuple[str, str, bool]:
    """Task 100: the Node causes diagnose() knows; ("", "", False) when none applies."""
    out = run.output
    names = [s.rsplit("@", 1)[0] for s in skipped]
    hit = [n for n in names if f"/node_modules/{n}/" in out or f"'{n}'" in out]
    if skipped and _NODE_NATIVE.search(out):
        which = ", ".join(hit or names)
        return (
            f"a package installed with its install script skipped failed to load because it "
            f"needed that script: {which}",
            "autosp never runs install scripts: remove it from npm_skip_install_scripts and "
            "test without the code that needs it, or this repo can't be checked yet",
            bool(hit),
        )
    if (m := _NODE_MISSING.search(out)) and not m[1].startswith((".", "/")):
        pkg = m[1]
        fix = (
            f"{pkg} is not in the repo's lock: add it to the repo's dependencies"
            if plan.dependencies
            else 'set dependencies = "auto" for this repo (needs package-lock.json, '
            "pnpm-lock.yaml or yarn.lock)"
        )
        return f"missing package {pkg}", fix, False
    if _NODE_SERVICE.search(out):
        return (
            "the suite needs a service or the network (for example a database)",
            'tests have no network: for a database set services = ["postgres"] or ["mysql"] '
            "(its URL is in $DATABASE_URL or $MYSQL_URL; postgres_url_env / mysql_url_env)"
            if not plan.services
            else "the suite still could not reach what it needs: tests have no internet",
            False,
        )
    if _NODE_SYNTAX.search(out):
        return (
            f"the code does not parse on Node {plan.node}",
            "set node for this repo (or fix .nvmrc / engines)",
            False,
        )
    return "", "", False


def _node_nothing_ran(run: UnitTestRun, plan: TestPlan) -> tuple[str, str, bool]:
    """ran=0 on Node: no tests, or an error before the first one (a config, a global setup, a
    loader). Only the runner's own words, or a run that ended cleanly, count as "no tests"."""
    out = _ANSI.sub("", run.output)
    none = f"no tests found by {plan.runner}", "set test_args to where the tests are", True
    if _NODE_NO_TESTS.search(out):
        return none
    fix = (
        "the suite fails before any test runs: if it needs an environment variable, set test_env "
        "for this repo; if it needs another Node version, set node. autosp runs no build step and "
        "starts no containers for the suite"
    )
    if m := _NODE_ERROR.search(out):
        what = _clean(m[1][:200], 200)
        return f"the test run stopped with an error before any test ran: {what}", fix, False
    if not out.strip() or run.exit_code == 0 or "AUTOSP-SUMMARY " in out:  # it ended normally
        return none  # (vitest exits 1, with a summary of zeros, when it finds no file)
    return "the test run stopped before any test ran: see the output below", fix, False


def _clean(text: str, limit: int = 600) -> str:
    """The tail of untrusted output, printable characters only."""
    tail = text[-limit:]
    return "".join(c if c.isprintable() or c == "\n" else "?" for c in tail).strip()


def _counts(run: UnitTestRun) -> str:
    return f"ran={run.ran} failures={run.failures} errors={run.errors} skipped={run.skipped}"


def _looks_like_pytest(repo: Path) -> bool:
    if detect_runner(repo) == "pytest":
        return True
    for f in list(repo.glob("test*/**/test_*.py"))[:200]:
        if _TOP_LEVEL_TEST.search(f.read_text("utf-8", "replace")):
            return True
    return False


def _missing_service(out: str, plan: TestPlan) -> tuple[str, str, bool]:
    """Task 116 (D-123): Redis or MongoDB, by the default port the suite could not reach."""
    for pattern, service in _NODE_EXTRA:
        if pattern.search(out) and service not in plan.services:
            more = json.dumps([*plan.services, service])
            also = plan.database and plan.service_login is None
            return (
                f"the suite needs {service} at localhost",
                f"set services = {more} for this repo"
                + (' and service_address = "localhost"' if also else ""),
                False,
            )
    return "", "", False


def _limits(run: UnitTestRun, plan: TestPlan) -> tuple[str, str, bool]:
    """Task 109: causes the operator's own settings answer, in any language."""
    if run.ran == 0 and run.output.startswith(BUILD_FAILED):
        return (
            run.output.partition("\n")[0].removeprefix("autosp: "),
            "correct test_build, build_output or build_in_place for this repo: each command is a "
            "list of strings, run without a shell in the repo's root, with no internet "
            "(node_modules/.bin isn't there: name the tool's own file)",
            True,
        )
    if run.ran == 0 and run.output.startswith(SETUP_FAILED):
        return (
            run.output.partition("\n")[0].removeprefix("autosp: "),
            "correct test_setup for this repo: each command is a list of strings, run without a "
            "shell in the repo's root, with no internet (node_modules/.bin isn't there: name the "
            "tool's own file)",
            True,
        )
    if run.exit_code == 137 or _MEMORY.search(run.output):
        more = plan.memory_mb < MAX_TEST_MEMORY_MB
        return (
            f"the suite ran out of its {plan.memory_mb} MB of memory",
            f"set test_memory_mb for this repo (at most {MAX_TEST_MEMORY_MB})"
            if more
            else "it already has the most autosp allows: run fewer workers or narrow test_args",
            False,
        )
    if plan.on_node and (missing := _missing_service(run.output, plan))[0]:
        return missing
    if plan.database and plan.service_login is None and _LOCAL_DB.search(run.output):
        return (
            "the suite looks for its database at localhost, not at the address autosp gives it",
            'set service_address = "localhost" for this repo, with the service_port, service_user, '
            "service_password and service_database its tests expect",
            False,
        )
    return "", "", False


def diagnose(
    run: UnitTestRun, plan: TestPlan, repo: Path, skipped: list[str] | None = None
) -> tuple[str, str, bool]:
    """(cause, fix, certain) for a baseline that isn't usable. skipped: npm packages unpacked
    with their install scripts not run (D-102)."""
    out = run.output
    if run.timed_out:
        return "the suite did not finish within the time limit", "shorten or split the suite", True
    if (limit := _limits(run, plan))[0]:
        return limit
    if plan.on_node and (node_cause := _node_diagnose(run, plan, skipped or []))[0]:
        return node_cause
    if plan.on_node and run.ran == 0:
        return _node_nothing_ran(run, plan)
    if plan.on_java or plan.on_php:  # Task 303, 118: own causes, then the failures line below
        if plan.on_php:
            from autosp.php.repo_check import diagnose as own_diagnose
        else:
            from autosp.java.repo_check import diagnose as own_diagnose

        if (own_cause := own_diagnose(run, plan))[0]:
            return own_cause
        bad = sorted(t for t, o in outcomes(out).items() if o in _BAD)
        names = f": {', '.join(bad[:5])}{' ...' if len(bad) > 5 else ''}" if bad else ""
        return (
            f"{run.failures} failures, {run.errors} errors on the unpatched repo{names}",
            "the suite must pass before autosp changes anything",
            True,
        )
    if m := _MISSING.search(out):
        pkg = m[1].split(".")[0]
        if plan.dependencies:
            fix = f"{pkg} is not installed from the lock: add it, with hashes"
        else:
            fix = "turn dependencies on for this repo (needs a hash-pinned lock or uv.lock)"
        return f"missing package {pkg}", fix, False
    if _SERVICE.search(out):
        return (
            "the suite needs a service or the network (for example a database)",
            (
                'for Postgres: set services = ["postgres"] (and postgres_url_env if the suite '
                "reads another variable than DATABASE_URL) on the repo entry, or --service postgres"
                if not plan.services
                else "the suite still could not reach what it needs: tests have no internet, and "
                f"its database is at ${plan.postgres_url_env}"
            ),
            False,
        )
    if _SYNTAX.search(out):
        return (
            f"the code does not parse on Python {plan.python}",
            "set python for this repo (or fix .python-version / requires-python)",
            False,
        )
    if _IMPORT.search(out):
        found = [m[1] for m in _EXCEPTION.finditer(out) if not m[1].startswith("ImportError while")]
        last = _clean(found[-1], 200) if found else "see the output below"
        return (
            f"import error while loading the tests: {last}",
            "the suite fails before any test runs: if it needs an environment variable, set "
            "test_env for this repo; if a package is missing, see dependencies",
            False,
        )
    if run.ran == 0:
        if plan.runner == "unittest" and _looks_like_pytest(repo):
            return "no tests ran; this looks like a pytest suite", 'set test_runner = "auto"', False
        return f"no tests found by {plan.runner}", "set test_args to where the tests are", True
    bad = sorted(t for t, o in outcomes(out).items() if o in _BAD)
    names = f": {', '.join(bad[:5])}{' ...' if len(bad) > 5 else ''}" if bad else ""
    return (
        f"{run.failures} failures, {run.errors} errors on the unpatched repo{names}",
        "the suite must pass before autosp changes anything",
        True,
    )


def sources(repo: Path, settings: dict[str, Any], flags: dict[str, Any]) -> str:
    """Where the runner and Python (or Node, or Java) version came from: flag, setting or repo."""

    def origin(flag: str, key: str) -> str | None:
        if flags.get(flag):
            return "flag"
        return "operator setting" if key in settings else None

    runner = origin("test_runner", "test_runner") or "default"
    if (flags.get("language") or settings.get("language")) in JAVA_LANGUAGES:
        java = origin("java", "java")
        if java is None:
            java = ".java-version" if (repo / ".java-version").is_file() else "pom.xml or default"
        return f"runner from {runner}; Java from {java}"
    if (flags.get("language") or settings.get("language")) in PHP_LANGUAGES:
        php = origin("php", "php") or "composer.json or default"
        return f"runner from {runner}; PHP from {php}"
    if (flags.get("language") or settings.get("language")) in NODE_LANGUAGES:
        node = origin("node", "node")
        if node is None:
            node = ".nvmrc" if (repo / ".nvmrc").is_file() else "engines or default"
        return f"runner from {runner}; Node from {node}"
    if (flags.get("test_runner") or settings.get("test_runner")) == "auto":
        runner += ", auto-detected"
    python = origin("python", "python")
    if python is None:
        if (repo / ".python-version").is_file():
            python = ".python-version"
        elif "requires-python" in _pyproject_project(repo):
            python = "requires-python"
        else:
            python = "default"
    return f"runner from {runner}; Python from {python}"


def _pyproject_project(repo: Path) -> dict[str, Any]:
    f = repo / "pyproject.toml"
    try:
        data = tomllib.loads(f.read_text("utf-8")) if f.is_file() else {}
    except tomllib.TOMLDecodeError:
        return {}
    project = data.get("project", {})
    return project if isinstance(project, dict) else {}


def _usable(run: UnitTestRun) -> bool:
    return run.ran >= 1 and run.failures == 0 and run.errors == 0 and not run.timed_out


def _no_suite_given(report: Report, repo: Path, plan: TestPlan) -> None:
    """Task 116 (D-125): the packages that use another one and have no workspace_tests entry."""
    from autosp.node.workspaces import members

    all_ = members(repo)
    needs, todo = set[str](), [plan.workspace]
    while todo:  # the picked package and what it uses: where a fix can be
        at = todo.pop()
        if at in all_ and at not in needs:
            needs.add(at)
            todo += all_[at].uses
    known = {plan.workspace, *(p for p, _, _ in plan.workspace_tests)}
    users: set[str] = set()
    grown = set(needs)
    while grown:
        grown = {p for p, m in all_.items() if m.uses & (needs | users)} - users - needs
        users |= grown
    missing = sorted((users | needs) - known)
    if missing:
        names = ", ".join(missing[:8]) + (f" and {len(missing) - 8} more" * (len(missing) > 8))
        report.steps.append(
            Step("workspace users", "WARN", f"no workspace_tests entry for {names}: a fix to a "
                 "package they use goes to a human")
        )  # fmt: skip


def check(
    repo: Path,
    plan: TestPlan,
    authorization: str,
    *,
    origin: str = "",
    runner: Runner = sandbox_run,
    fetcher: Runner = run_fetch,
) -> Report:
    """The readiness report: refused (exit 3) is setup, not ready (exit 1) is the suite."""
    if not authorization.strip():
        raise TestSetupError("no authorization basis recorded for this check")
    report = Report(authorization, left_out=list(plan.left_out))
    deps = ", ".join(plan.dependencies) or "off"
    args = " ".join(plan.args) or "(default)"
    picks = [f"extra {e}" for e in plan.extras] + [f"group {g}" for g in plan.groups]
    deps += f" ({', '.join(picks)})" if picks else ""
    env = ", ".join(k for k, _ in plan.test_env) or "none"  # names only: values stay in config
    detail = f"{plan.label}, args {args}, dependencies {deps}, test_env {env}"
    if plan.database:
        url_env = plan.mysql_url_env if "mysql" in plan.services else plan.postgres_url_env
        detail += f", services {plan.database} at ${url_env}"
        if plan.service_login is not None:  # never the password
            own = plan.service_login
            detail += f" and localhost:{own.port} (user {own.user}, database {own.database})"
    for service, url_env in plan.extra_services:  # Task 116 (D-123)
        detail += f", service {service} at ${url_env} and localhost:{EXTRA_SERVICES[service]}"
    if plan.build:  # Task 116 (D-124)
        steps = "; ".join(" ".join(c) for c in plan.build.commands)
        detail += f", built before every run ({steps}) into {', '.join(plan.build.folders)}"
    if plan.workspace:  # Task 116 (D-125)
        detail += f", workspace package {plan.workspace}"
    if plan.setup:
        detail += f", setup {'; '.join(' '.join(c) for c in plan.setup)}"
    if plan.memory_mb != TEST_MEMORY_MB:
        detail += f", memory {plan.memory_mb} MB"
    report.steps.append(Step("test plan", "PASS", detail + (f" ({origin})" if origin else "")))
    if "mongodb" in plan.services:
        report.steps.append(Step("coverage", "WARN", NOSQL_NOTE))
    stage = "test image"
    try:
        if runner is sandbox_run:
            require_image(plan)
        report.steps.append(Step("test image", "PASS", plan.image))
        if plan.browser_pages:  # Task 116 (D-127): require_image checked it
            from autosp.node.page import browser_image_tag

            report.steps.append(Step("browser image", "PASS", browser_image_tag()))
        stage = "workspace"
        size = check_workspace_size(repo)
        report.workspace_mib = round(size / 2**20, 1)
        used = f"{report.workspace_mib} MiB of {WORKSPACE_MIB} MiB"
        report.steps.append(Step(stage, "PASS", used))
        if plan.on_node:  # Task 100: code RED's node --test files can't load, said before any run
            from autosp.node.loading import repo_warnings
            from autosp.node.locks import package_json
            from autosp.node.runners import runner_hint

            try:
                pkg = package_json(repo / (plan.workspace or "."))  # Task 116: the package's
            except DepsError:  # refused at the dependencies step, with its own message
                pkg = {}
            if hint := runner_hint(pkg, plan.runner):  # Task 105
                report.steps.append(Step("runner", "WARN", hint))
            found = [] if plan.build else repo_warnings(repo)  # a build makes them loadable
            detail = "; ".join(found) + "; findings there close INCONCLUSIVE" if found else "ok"
            report.steps.append(Step("red loading", "WARN" if found else "PASS", detail))
        if plan.on_java:  # Task 303: what autosp can't compile itself, said before any run
            from autosp.java.repo_check import refuse_layout

            stage = "java layout"
            refuse_layout(repo)
            report.steps.append(Step(stage, "PASS", "single module, src/main/java, no generators"))
        stage = "dependencies"
        with prepared(repo, plan, runner=runner, fetcher=fetcher) as (ready, record):
            detail = "off" if record is None else installed(record)
            skipped = [] if record is None else record.get("install_scripts_skipped", [])
            report.steps.append(Step("dependencies", "PASS", detail))
            runs = [
                measure_baseline(
                    repo, job_id="check-repo", finding_id="-", usage=UsageLog(),
                    runner=runner, plan=ready,
                ).run
                for _ in range(2)
            ]  # fmt: skip
            left = ready.exclude if _usable(runs[0]) else ()
            alone: list[SandboxResult] = []
            if left:  # Task 119 (D-131): the tests left out by name, and only those

                def kept(spec: SandboxSpec) -> SandboxResult:
                    alone.append(runner(spec))
                    return alone[-1]

                only = replace(ready, exclude=(), args=(*name_filter(left, True), *ready.args))
                measure_baseline(
                    repo, job_id="check-repo", finding_id="-", usage=UsageLog(), runner=kept,
                    plan=only,
                )  # fmt: skip
            others = [  # Task 116 (D-125): once, only if the picked package's own suite passes
                (p, measure_baseline(
                    repo, job_id="check-repo", finding_id="-", usage=UsageLog(),
                    runner=runner, plan=other,
                ).run)
                for p, name, _ in (ready.workspace_tests if _usable(runs[0]) else ())
                if name != NO_TESTS and (other := ready.for_package(p)) is not None
            ]  # fmt: skip
    except TestSetupError as exc:
        report.steps.append(Step(stage, "FAIL", str(exc)))
        report.exit_code = REFUSED
        report.cause = str(exc)
        report.fix = exc.fix
        return report

    first, second = runs
    if not _usable(first):
        report.steps.append(Step("baseline", "FAIL", _counts(first)))
        report.steps.append(Step("stable", "SKIP", "baseline not usable"))
        report.exit_code = NOT_READY
        report.cause, report.fix, report.certain = diagnose(first, plan, repo, skipped)
        report.excerpt = _clean(first.output)
        return report
    report.steps.append(Step("baseline", "PASS", _counts(first)))
    a, b = outcomes(first.output), outcomes(second.output)
    tests = a.keys() | b.keys()
    if any(len(r.output) >= OUTPUT_LIMIT for r in runs):
        # Task 109: only the end of a long output is kept, and parallel test files finish in any
        # order, so a test missing from one end didn't change. The counts must still match.
        tests = a.keys() & b.keys()
    changed = sorted(t for t in tests if a.get(t) != b.get(t))
    if _counts(first) != _counts(second) or changed:
        report.steps.append(Step("stable", "FAIL", f"second run: {_counts(second)}"))
        report.exit_code = NOT_READY
        report.cause = "flaky" + (f": {', '.join(changed[:10])} changed" if changed else "")
        report.fix = "the suite must give the same result twice in a row"
        return report
    report.steps.append(Step("stable", "PASS", "same result on the second run"))
    if plan.exclude:
        _left_out_tests(report, alone[-1], plan.exclude)
    for path, run in others:
        usable = _usable(run)
        report.steps.append(Step(f"workspace {path}", "PASS" if usable else "FAIL", _counts(run)))
        if not usable and report.exit_code == READY:
            report.exit_code = NOT_READY
            report.cause = f"{path}: its suite does not pass, so a fix to a package it uses"
            report.cause += " could never be checked there"
            report.fix = f"correct {path}'s entry in workspace_tests, or remove it"
            report.excerpt = _clean(run.output)
    if plan.workspace not in ("", "."):
        _no_suite_given(report, repo, plan)
    return report
