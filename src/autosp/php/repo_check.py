"""check-repo for PHP (Task 118): the causes read from a suite's output, each with its fix.

Test output is untrusted: it is matched against fixed patterns, never followed. The first cause
that fits is reported, so the ones that explain the most come first.
"""

from __future__ import annotations

import re

from autosp.testplan import MAX_TEST_MEMORY_MB, TestPlan
from autosp.unittest_output import UnitTestRun

_KILLED = re.compile(r"\(killed by signal (\d+)\)")
_STOPPED = re.compile(r"autosp: (the run stopped before (?:its end|any test) \([^)]*\))")
_SETTINGS = re.compile(r"autosp: (the runner failed the run \(exit code \d+\)[^\"\n]*)")
_NO_FOLDER = re.compile(r"autosp: (no folder .{1,200} in the repo)")
_ASSETS = re.compile(r"ViteManifestNotFound|Vite manifest not found|Mix manifest|"
                     r"Asset manifest file .{1,200} does not exist|mix-manifest\.json")  # fmt: skip
_SYMFONY_ASSETS = re.compile(r"importmap:install|asset is missing\. Try running")
_PROGRAM = re.compile(r"(?:sh|bash): (?:line )?(?:\d+: )?([\w./-]{1,60}): not found")
_EXTENSION = re.compile(
    r"could not find driver|Call to undefined function \\?([a-z]\w*)\(\)|"
    r"[Tt]he (\w+) extension|ext-(\w+)"
)
_CLASS = re.compile(r'(?:Class|Interface|Trait) \\?"?([\w\\]{1,200})"? not found')
_KEY = re.compile(r"No application encryption key has been specified")
_LOCAL = re.compile(
    r"SQLSTATE\[HY000\] \[2002\]|connection to server at \\?\"(?:localhost|127\.0\.0\.1|::1)|"
    r"Connection refused"
)
_REDIS = re.compile(r"RedisException|:6379\b|Predis\\")
_INTERNET = re.compile(
    r"cURL error (?:6|7|28)\b|Could not resolve host|getaddrinfo .{0,80}failed|"
    r"Temporary failure in name resolution|Resolving timed out"
)
_NOT_RUN = "autosp: not run: the runner ended the run before this test"
_FIRST = re.compile(
    r"^autosp: why tests failed: \d+ of \d+: (?!autosp: ).*\(first: (.{1,200})\)$", re.M
)
_WRITES = re.compile(r"[Rr]ead-only file system")


def diagnose(run: UnitTestRun, plan: TestPlan) -> tuple[str, str, bool]:
    """(cause, fix, certain); ("", "", False) when none applies."""
    out = run.output
    if m := _NO_FOLDER.search(out):
        return m[1], "set test_folder to the folder the suite is started from", True
    if (m := _KILLED.search(out)) and m[1] == "9":
        more = plan.memory_mb < MAX_TEST_MEMORY_MB
        return (
            f"the test process was killed, most likely out of its {plan.memory_mb} MB of memory",
            f"set test_memory_mb for this repo (at most {MAX_TEST_MEMORY_MB})"
            if more
            else "it already has the most autosp allows: narrow test_args",
            False,
        )
    if m := _PROGRAM.search(out):
        return (
            f"the suite runs the program {m[1].rsplit('/', 1)[-1]}, which autosp's PHP image "
            "doesn't have",
            "not supported yet (for mysql and psql: a Laravel schema dump, database/schema/*.sql, "
            "is loaded with the database's own program)",
            False,
        )
    if _ASSETS.search(out):
        return (
            "the suite needs the repo's front-end build (its manifest is missing)",
            "not supported yet: autosp runs no Node build for a PHP repo",
            False,
        )
    if _SYMFONY_ASSETS.search(out):
        return (
            "the suite needs front-end files that importmap:install downloads",
            "not supported yet: tests have no internet and autosp doesn't download assets",
            False,
        )
    if _KEY.search(out):
        return (
            "Laravel has no application key",
            'set test_setup = [["cp", ".env.example", ".env"], ["php", "artisan", "key:generate"]] '
            "for this repo, or APP_KEY in test_env",
            False,
        )
    if _REDIS.search(out) and "redis" not in plan.services:
        return (
            "the suite needs Redis at localhost",
            'add "redis" to services for this repo'
            + (' and set service_address = "localhost"' if plan.database else ""),
            False,
        )
    if _LOCAL.search(out):
        if not plan.database:
            return (
                "the suite needs a database",
                'set services = ["mysql"] or ["postgres"] for this repo, with service_address = '
                '"localhost" and the port, user, password and database name its tests expect',
                False,
            )
        if plan.service_login is None:
            return (
                "the suite looks for its database at localhost, not at the address autosp gives it",
                'set service_address = "localhost" for this repo, with the service_port, '
                "service_user, service_password and service_database its tests expect",
                False,
            )
    if _INTERNET.search(out):
        return (
            "some tests need the internet",
            "tests have no internet: leave those tests out with test_args (--exclude-filter) and "
            "name them in test_left_out",
            False,
        )
    if m := _EXTENSION.search(out):
        what = next((g for g in m.groups() if g), "a database driver")
        return (
            f"PHP is missing something the suite needs: {what}",
            "not supported yet: autosp's PHP image has a fixed list of extensions",
            False,
        )
    if m := _CLASS.search(out):
        return (
            f"class {m[1]} is not in the installed packages",
            "it may be made by a Composer script or plugin, which autosp never runs; or a "
            "generated file is missing: see test_setup",
            False,
        )
    if _WRITES.search(out):
        return (
            "the suite writes to a folder that is read-only in autosp's sandbox",
            "tests can write in the repo's folder and /tmp, but not in vendor",
            False,
        )
    if _NOT_RUN in out:
        first = _FIRST.findall(out)
        return (
            "the suite stops at its first failure (stopOnFailure or the like), so the tests after "
            f"it did not run; it failed at {', '.join(first[:3]) or 'a test above'}",
            "that test must pass, or leave it out with test_args (--exclude-filter) and name it in "
            "test_left_out",
            True,
        )
    if m := _SETTINGS.search(out):
        return (
            m[1],
            "the suite must pass as its own configuration defines passing (failOnWarning, "
            "failOnDeprecation and the like)",
            True,
        )
    if m := _STOPPED.search(out):
        return m[1], "see the output below for what ended it", True
    if run.ran == 0:
        return (
            f"no tests found by {plan.runner}",
            "set test_folder to the folder the suite is started from, or test_args to its "
            "configuration file (-c path/phpunit.xml)",
            False,
        )
    if run.passed == 0 and run.failures == 0 and run.skipped:
        return (
            f"every test was skipped ({run.skipped})",
            "a run with no passing test proves nothing: see why the suite skips them",
            True,
        )
    return "", "", False
