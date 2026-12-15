"""`autosp check-repo` (Task 055, P3): does the repo's own suite run in our sandbox? No model calls.

The same steps a run takes before RED, on the unpatched repo: test plan, test image, dependencies,
then the baseline twice. Ready, or the likeliest cause and its fix. Test output is untrusted data:
it is matched against fixed patterns and quoted only in short, labeled, cleaned excerpts.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from autosp.deps import prepared
from autosp.sandbox import SandboxResult, SandboxSpec
from autosp.sandbox import run as sandbox_run
from autosp.sandbox.docker_runner import WORKSPACE_MIB, run_fetch
from autosp.testing import measure_baseline
from autosp.testplan import (
    TestPlan,
    TestSetupError,
    check_workspace_size,
    detect_runner,
    require_image,
)
from autosp.unittest_output import UnitTestRun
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


@dataclass
class Step:
    name: str
    status: str  # PASS, FAIL or SKIP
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

    @property
    def ready(self) -> bool:
        return self.exit_code == READY

    def as_dict(self) -> dict[str, Any]:
        return {**asdict(self), "ready": self.ready}

    def render(self) -> str:
        lines = [f"check-repo (authorization: {self.authorization})"]
        lines += [f"  {s.status:<4} {s.name}: {s.detail}" for s in self.steps]
        verdict = {READY: "READY", NOT_READY: "NOT READY", REFUSED: "REFUSED"}[self.exit_code]
        lines.append(f"{verdict}")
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
    return found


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


def diagnose(run: UnitTestRun, plan: TestPlan, repo: Path) -> tuple[str, str, bool]:
    """(cause, fix, certain) for a baseline that isn't usable."""
    out = run.output
    if run.timed_out:
        return "the suite did not finish within the time limit", "shorten or split the suite", True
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
    """Where the runner and Python version came from: flag, operator setting or the repo."""

    def origin(flag: str, key: str) -> str | None:
        if flags.get(flag):
            return "flag"
        return "operator setting" if key in settings else None

    runner = origin("test_runner", "test_runner") or "default"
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
    report = Report(authorization)
    deps = ", ".join(plan.dependencies) or "off"
    args = " ".join(plan.args) or "(default)"
    picks = [f"extra {e}" for e in plan.extras] + [f"group {g}" for g in plan.groups]
    deps += f" ({', '.join(picks)})" if picks else ""
    env = ", ".join(k for k, _ in plan.test_env) or "none"  # names only: values stay in config
    detail = f"{plan.label}, args {args}, dependencies {deps}, test_env {env}"
    if plan.services:
        detail += f", services {', '.join(plan.services)} at ${plan.postgres_url_env}"
    report.steps.append(Step("test plan", "PASS", detail + (f" ({origin})" if origin else "")))
    stage = "test image"
    try:
        if runner is sandbox_run:
            require_image(plan)
        report.steps.append(Step("test image", "PASS", plan.image))
        stage = "workspace"
        size = check_workspace_size(repo)
        report.workspace_mib = round(size / 2**20, 1)
        used = f"{report.workspace_mib} MiB of {WORKSPACE_MIB} MiB"
        report.steps.append(Step(stage, "PASS", used))
        stage = "dependencies"
        with prepared(repo, plan, runner=runner, fetcher=fetcher) as (ready, record):
            detail = "off" if record is None else f"{len(record['wheels'])} wheels installed"
            report.steps.append(Step("dependencies", "PASS", detail))
            runs = [
                measure_baseline(
                    repo, job_id="check-repo", finding_id="-", usage=UsageLog(),
                    runner=runner, plan=ready,
                ).run
                for _ in range(2)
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
        report.cause, report.fix, report.certain = diagnose(first, plan, repo)
        report.excerpt = _clean(first.output)
        return report
    report.steps.append(Step("baseline", "PASS", _counts(first)))
    a, b = outcomes(first.output), outcomes(second.output)
    changed = sorted(t for t in a.keys() | b.keys() if a.get(t) != b.get(t))
    if _counts(first) != _counts(second) or changed:
        report.steps.append(Step("stable", "FAIL", f"second run: {_counts(second)}"))
        report.exit_code = NOT_READY
        report.cause = "flaky" + (f": {', '.join(changed[:10])} changed" if changed else "")
        report.fix = "the suite must give the same result twice in a row"
        return report
    report.steps.append(Step("stable", "PASS", "same result on the second run"))
    return report
