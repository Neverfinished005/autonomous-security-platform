"""How a repo's tests run (Task 053, D-047): runner, Python version and the autosp test image.

Every stage that runs tests (RED, BLUE, the regression gate, the verifier, retention) takes a
TestPlan instead of a fixed command and image. The runner and version come from the operator's
settings or, failing that, from files in the repo; anything autosp can't map to a supported runner
or Python version is refused with the reason, never run on a guess.
"""

from __future__ import annotations

import functools
import hashlib
import os
import re
import secrets
import subprocess
import tomllib
import uuid
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from autosp.lang import PAGE_PACK, LanguagePack, get_pack
from autosp.models import Finding
from autosp.node.build import Build, as_settings, check_build
from autosp.sandbox import SandboxPolicyError, SandboxResult, SandboxSpec, readable_by_sandbox
from autosp.sandbox.docker_runner import (
    BUILT_TARGET,
    DEPS_TARGET,
    EXTRA_SERVICES,
    NODE_MODULES_TARGET,
    SERVICE_PORTS,
    SERVICES,
    VENDOR_TARGET,
    WORKSPACE_MIB,
    Mount,
    ServiceLogin,
    check_login,
    check_setup,
)
from autosp.tenant_policy import DEFAULT_PATH as POLICY_PATH
from autosp.tenant_policy import TEST_KEYS
from autosp.unittest_output import OUTPUT_LIMIT, UnitTestRun, parse_pytest, parse_unittest
from autosp.workspace import EXCLUDED

ROOT = Path(__file__).resolve().parents[2]
IMAGES_PATH = ROOT / "config" / "python_images.toml"
BUILD_DIR = ROOT / "docker" / "python-test"
IMAGE_REPO = "autosp-python"  # local only: the sandbox runs autosp-* images with --pull never
# autosp's tool images (docker/<name>/, tagged autosp-<name>), each with the command that checks it.
TOOLS = {
    "uv": ("uv", "--version"),  # Task 054
    "poetry": ("python", "/opt/autosp/autosp_poetry.py", "--version"),  # Task 061, D-052
    "pip-tools": ("pip-compile", "--version"),  # Task 061, D-052
}
RUNNERS = frozenset({"unittest", "pytest"})
SETTING_RUNNERS = RUNNERS | {"auto"}
DEFAULT_RUNNER = "unittest"
DEFAULT_PYTHON = "3.11"
MAX_ARGS = 20
NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")  # a uv extra or group
ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
ENV_RESERVED = re.compile(r"PATH|HOME|PYTHON.*|LD_.*|AUTOSP_.*", re.I)  # autosp's or the loader's
# Task 100, D-101: languages whose tests run on the shared Node base (TypeScript adds itself here).
NODE_LANGUAGES = frozenset({"javascript"})
DEFAULT_NODE = "24"
NO_TESTS = "none"  # Task 116: workspace_tests, the operator says a package has none
# Task 100 (D-102): an operator's npm_skip_install_scripts entry, exact name@version
NPM_SPEC = re.compile(
    r"(?:@[A-Za-z0-9][\w.~-]*/)?[A-Za-z0-9][\w.~-]*@\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?"
)
# What Node or npm would read as settings; NODE_ENV stays allowed (suites often need "test").
NODE_ENV_RESERVED = re.compile(
    r"NODE_OPTIONS|NODE_PATH|NODE_V8_COVERAGE|NODE_TLS_.*|NODE_EXTRA_CA_CERTS|NPM_CONFIG_.*", re.I
)
# Task 302, D-300: languages whose tests run on autosp's Java images.
JAVA_LANGUAGES = frozenset({"java"})
DEFAULT_JAVA = "21"
# What the JVM, javac or a build tool would read as settings (D-301: autosp sets the JVM's own).
JAVA_ENV_RESERVED = re.compile(
    r"JAVA_TOOL_OPTIONS|JDK_JAVA_OPTIONS|_JAVA_OPTIONS|CLASSPATH|JAVA_HOME|MAVEN_.*|GRADLE_.*", re.I
)
# Task 118, D-129: languages whose tests run on autosp's PHP images. autosp fixes no PHP.
PHP_LANGUAGES = frozenset({"php"})
DEFAULT_PHP = "8.4"
# What PHP or Composer would read as settings.
PHP_ENV_RESERVED = re.compile(r"PHPRC|PHP_INI_SCAN_DIR|COMPOSER(?:_.*)?|PHPUNIT_.*", re.I)
MAX_ENV, MAX_ENV_VALUE = 32, 4096
TEST_MEMORY_MB = 512 + WORKSPACE_MIB  # the writable copy is tmpfs, counted in container memory
MAX_TEST_MEMORY_MB = 4096  # Task 109: the most an operator's test_memory_mb may ask for
# -vv: the summary keeps each failure's exception type, which the parser needs; -rs: skip reasons,
# which the SQLi Gate 2 rule reads. No cache: nothing a run writes is kept.
_PYTEST = (
    "python", "-m", "pytest", "-p", "no:cacheprovider", "--rootdir=.", "-vv", "-rfEs", "--tb=short",
)  # fmt: skip
_OPS = {
    "==": lambda a, b: a == b,
    "!=": lambda a, b: a != b,
    "<=": lambda a, b: a <= b,
    ">=": lambda a, b: a >= b,
    "<": lambda a, b: a < b,
    ">": lambda a, b: a > b,
}


class TestSetupError(ValueError):
    """A test setup autosp refuses to guess: unknown runner, unsupported Python, bad settings."""

    __test__ = False  # not a pytest test class

    def __init__(self, message: str, fix: str = "") -> None:
        super().__init__(message)
        self.fix = fix  # check-repo's fix line (Task 057)


def copy_size(root: Path) -> int:
    """Bytes in a test run's copy of root: what copytree copies (EXCLUDED skipped, links unread)."""
    total = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED]
        total += sum((Path(dirpath) / f).lstat().st_size for f in filenames if f not in EXCLUDED)
    return total


def check_workspace_size(root: Path) -> int:
    """Refuse, in words, a repo too big for the fixed writable copy (Task 057). Returns bytes."""
    size = copy_size(root)
    if size > WORKSPACE_MIB << 20:
        raise TestSetupError(
            f"workspace over {WORKSPACE_MIB} MiB: the repo copy is {size / 2**20:.0f} MiB",
            f"not supported: each test run copies the repo into a fixed {WORKSPACE_MIB} MiB "
            "writable area; large files the tests don't need (data, media, builds) can't be "
            "left out by autosp yet",
        )
    return size


@dataclass(frozen=True)
class PythonImage:
    minor: str
    version: str  # full X.Y.Z of the pinned base, compared against requires-python
    base: str


@functools.cache
def load_images(path: Path = IMAGES_PATH) -> dict[str, PythonImage]:
    data = tomllib.loads(path.read_text("utf-8")).get("images", {})
    images = {m: PythonImage(m, str(v["version"]), str(v["base"])) for m, v in data.items()}
    for img in images.values():
        if "@sha256:" not in img.base or not img.version.startswith(img.minor + "."):
            raise ValueError(f"python_images.toml: {img.minor} must pin a digest and its version")
    return images


def image_tag(img: PythonImage, build_dir: Path = BUILD_DIR, repo: str = IMAGE_REPO) -> str:
    """Local tag of a built image; it changes whenever the base or the pinned packages change."""
    h = hashlib.sha256(img.base.encode())
    for path in sorted(p for p in build_dir.iterdir() if p.is_file()):  # Dockerfile first
        h.update(path.read_bytes().replace(b"\r\n", b"\n"))
    return f"{repo}:{img.minor}-{h.hexdigest()[:12]}"


def tool_image(name: str, python: str = DEFAULT_PYTHON) -> str:
    """One of autosp's tool images (TOOLS); never runs tests. Exports need no interpreter and use
    the default; a re-lock (Task 061) needs one inside the project's Python range, so it uses the
    image for the Python the test plan chose."""
    if python not in load_images():
        raise TestSetupError(f"no {name} image for Python {python}: not in {IMAGES_PATH.name}")
    return image_tag(load_images()[python], ROOT / "docker" / name, f"autosp-{name}")


def uv_image(python: str = DEFAULT_PYTHON) -> str:
    return tool_image("uv", python)


@dataclass(frozen=True)
class TestPlan:
    __test__ = False  # not a pytest test class
    runner: str = DEFAULT_RUNNER
    python: str = DEFAULT_PYTHON
    args: tuple[str, ...] = ()
    dependencies: tuple[str, ...] = ()  # Task 054: () off, ("auto",), or hashed requirements files
    deps_dir: str | None = None  # set by autosp.deps.prepared: unpacked wheels, mounted read-only
    # Task 057, operator settings only, never read from the repo:
    extras: tuple[str, ...] = ()  # uv.lock extras to export
    groups: tuple[str, ...] = ()  # uv.lock dependency groups to export
    test_env: tuple[tuple[str, str], ...] = ()  # test-only values for the suite's environment
    services: tuple[str, ...] = ()  # D-051: ("postgres",) gives every test run its own database
    postgres_url_env: str = "DATABASE_URL"  # the variable that gets that database's URL
    mysql_url_env: str = "MYSQL_URL"  # D-105: likewise for ("mysql",); one service per run
    language: str = "python"  # Task 064: which language pack and verifier checks apply
    node: str = DEFAULT_NODE  # Task 100: Node major for NODE_LANGUAGES (config/node_images.toml)
    npm_skip_scripts: tuple[str, ...] = ()  # D-102: name@version unpacked with scripts not run
    java: str = DEFAULT_JAVA  # Task 302: JDK major for JAVA_LANGUAGES (config/java_images.toml)
    php: str = DEFAULT_PHP  # Task 118: PHP version for PHP_LANGUAGES (config/php_images.toml)
    test_folder: str = ""  # Task 118: the folder a PHP suite is started from; "" = the repo's top
    # Task 119 (D-131), PHP: tests the operator leaves out, by name; a folder of built front-end
    # files and its pinned hash; and, once staged, where they are and which paths they fill
    exclude: tuple[str, ...] = ()
    built_files: str = ""
    built_sha256: str = ""
    built_dir: str | None = None
    built_paths: tuple[str, ...] = ()
    left_out: tuple[str, ...] = ()  # Task 105: what the operator's test_args leave out
    # Task 109 (D-116), operator settings only: None = the service is at `db` with a random login
    service_login: ServiceLogin | None = None
    setup: tuple[tuple[str, ...], ...] = ()  # argv lists run in the sandbox before every test run
    memory_mb: int = TEST_MEMORY_MB
    # Task 116 (D-123): the variables that get the URLs of "redis" and "mongodb" in services
    redis_url_env: str = "REDIS_URL"
    mongodb_url_env: str = "MONGODB_URL"
    build: Build | None = None  # Task 116 (D-124): a build before every test run
    # Task 116 (D-125): the monorepo package whose suite runs ("." for the root's), and the other
    # packages' suites, (folder, runner, args), for a fix that changes a package they use
    workspace: str = ""
    workspace_tests: tuple[tuple[str, str, tuple[str, ...]], ...] = ()
    follow_calls: bool = False  # Task 116 (D-126): --scan and Gate 3 follow request values
    browser_pages: bool = False  # Task 116 (D-127): browser XSS, shown in a headless browser
    page: bool = False  # set by for_finding only: this finding's proofs are browser pages

    def for_finding(self, finding: Finding, repo: Path) -> TestPlan:
        """The plan for one finding: pages for XSS in browser code, if the operator allows it."""
        if not self.browser_pages or self.page:
            return self
        from autosp.node.page import is_page_finding

        return replace(self, page=True) if is_page_finding(finding, repo) else self

    def tested_packages(self, repo: Path) -> tuple[str, ...]:
        """The workspace packages to install for; () for a repo with no workspace setting."""
        if not self.workspace:
            return ()
        if self.workspace == ".":
            from autosp.node.workspaces import paths

            return tuple(paths(repo))
        return (self.workspace, *(p for p, r, _ in self.workspace_tests if r != NO_TESTS))

    def runners_needed(self) -> tuple[tuple[str, str], ...]:
        others = ((p, r) for p, r, _ in self.workspace_tests if r != NO_TESTS)
        return ((self.workspace, self.runner), *others)

    def for_package(self, path: str) -> TestPlan | None:
        """This plan for another workspace package's suite; None if the operator gave none."""
        for found, runner, args in self.workspace_tests:
            if found == path:
                return replace(self, workspace=path, runner=runner, args=args, left_out=())
        return None

    @property
    def database(self) -> str | None:
        """The run's SQL database, if services names one."""
        return next((s for s in self.services if s in SERVICES), None)

    @property
    def extra_services(self) -> tuple[tuple[str, str], ...]:
        """Task 116: (service, URL variable) for Redis and MongoDB, in the operator's order."""
        env = {"redis": self.redis_url_env, "mongodb": self.mongodb_url_env}
        return tuple((s, env[s]) for s in self.services if s in EXTRA_SERVICES)

    @property
    def pack(self) -> LanguagePack:
        return get_pack(PAGE_PACK if self.page else self.language)

    @property
    def on_node(self) -> bool:
        return self.language in NODE_LANGUAGES

    @property
    def on_java(self) -> bool:
        return self.language in JAVA_LANGUAGES

    @property
    def on_php(self) -> bool:
        return self.language in PHP_LANGUAGES

    @property
    def env(self) -> tuple[tuple[str, str], ...]:
        if (
            self.on_node or self.on_java or self.on_php
        ):  # a writable home (vitest keeps a token file there)
            return (("HOME", "/tmp"), *self.test_env)
        base = (("PYTHONDONTWRITEBYTECODE", "1"),)
        return base + ((("PYTHONPATH", DEPS_TARGET),) if self.deps_dir else ()) + self.test_env

    def sandbox_spec(self, ws: Path, command: tuple[str, ...], timeout_s: float) -> SandboxSpec:
        """Every run of tests (Task 057): a fresh writable copy of ws, network none; with a
        service (D-051), its own internal network and a fresh database, set up by the sandbox."""
        check_workspace_size(ws)
        readable_by_sandbox(ws)
        if (
            self.page and command[:2] == self._page_run()
        ):  # no service, setup or build: only the page
            from autosp.node.page import MEMORY_MB, browser_image_tag

            return SandboxSpec(
                image=browser_image_tag(), command=command, workspace=ws, workspace_copy=True,
                env=(("HOME", "/tmp"),), extra_mounts=self.mounts, timeout_s=timeout_s,
                memory=f"{max(self.memory_mb, MEMORY_MB)}m", tmpfs_size="256m", pids_limit=256,
                cpus="2",
            )  # fmt: skip
        return SandboxSpec(
            image=self.image,
            command=command,
            workspace=ws,
            workspace_copy=True,
            env=self.env,
            extra_mounts=self.mounts,
            memory=f"{self.memory_mb}m",
            timeout_s=timeout_s,
            service=self.database,
            service_env=self.mysql_url_env if "mysql" in self.services else self.postgres_url_env,
            service_url="jdbc" if self.language == "java" else "uri",
            service_login=self.service_login,
            extra_services=self.extra_services,
            build=self.build,
            setup=self.setup,
            setup_env=self.env if self.setup or self.build else (),
        )

    @property
    def mounts(self) -> tuple[Mount, ...]:
        target = NODE_MODULES_TARGET if self.on_node else DEPS_TARGET
        if self.on_php:
            target = VENDOR_TARGET
        mounts = (Mount(Path(self.deps_dir), target),) if self.deps_dir else ()
        if self.built_dir:
            mounts = (*mounts, Mount(Path(self.built_dir), BUILT_TARGET))
        return mounts

    @staticmethod
    def _page_run() -> tuple[str, ...]:
        from autosp.node.page import RUN

        return RUN

    def _check_workspace(self) -> None:
        from autosp.node.runners import RUNNERS
        from autosp.node.workspaces import plain

        if self.language != "javascript":
            raise TestSetupError("workspace_package is for JavaScript")
        if not self.workspace or not self.dependencies:
            raise TestSetupError(
                'workspace_tests needs workspace_package, and both need dependencies = "auto"'
            )
        folders = [p for p, _, _ in self.workspace_tests]
        if self.workspace != ".":
            folders.append(self.workspace)
        elif folders:
            raise TestSetupError(
                'workspace_package = ".": the root suite covers every package, so workspace_tests '
                "must be empty"
            )
        for path in folders:
            if not plain(path):
                raise TestSetupError(f"workspace folder {path[:80]!r}: a plain path in the repo")
        for path, runner, args in self.workspace_tests:
            if runner not in RUNNERS | {NO_TESTS} or (runner == NO_TESTS and args):
                raise TestSetupError(
                    f"workspace_tests {path!r}: a runner ({', '.join(sorted(RUNNERS))}) and its "
                    'arguments, or ["none"] for a package with no tests'
                )

    def __post_init__(self) -> None:
        _ = self.pack  # an unknown language is refused here, never run as Python
        deps = self.dependencies
        mixed = len(deps) > 1 and ("auto" in deps or "off" in deps)
        if any(not d or "\0" in d for d in deps) or mixed or deps == ("off",):
            raise TestSetupError('dependencies: "off", "auto" or a list of requirements files')
        if self.on_node:
            self._check_node()
        elif self.on_java:
            self._check_java()
        elif self.on_php:
            self._check_php()
        elif self.runner not in RUNNERS:
            raise TestSetupError(f"test runner must be one of {sorted(RUNNERS)}: {self.runner!r}")
        elif self.python not in load_images():
            raise TestSetupError(
                f"Python {self.python} is not supported; autosp runs {', '.join(load_images())}"
            )
        if len(self.args) > MAX_ARGS or any(not a or "\0" in a for a in self.args):
            raise TestSetupError(f"test args: at most {MAX_ARGS} non-empty strings without NUL")
        bad = [n for n in (*self.extras, *self.groups) if not NAME.fullmatch(n)]
        if bad:
            raise TestSetupError(f"dependency_extras / dependency_groups: invalid names {bad[:5]}")
        if len(self.test_env) > MAX_ENV:
            raise TestSetupError(f"test_env: at most {MAX_ENV} variables")
        for k, v in self.test_env:
            if not ENV_NAME.fullmatch(k) or ENV_RESERVED.fullmatch(k):
                raise TestSetupError(f"test_env: {k[:40]!r} is not allowed (PATH, HOME, PYTHON*, "
                                     "LD_* and AUTOSP_* are autosp's)")  # fmt: skip
            if "\0" in v or len(v) > MAX_ENV_VALUE:
                raise TestSetupError(f"test_env {k}: at most {MAX_ENV_VALUE} characters, no NUL")
        allowed = (
            set(EXTRA_SERVICES) if self.on_node else {"redis"} if self.on_php else set[str]()
        )  # PHP: autosp's image has no MongoDB extension
        extra = [s for s, _ in self.extra_services if s in allowed]
        sql = [s for s in self.services if s not in extra]
        if set(sql) - SERVICES or len(sql) > 1 or len(set(extra)) != len(extra):
            more = f", and for JavaScript also {sorted(EXTRA_SERVICES)}" if self.on_node else ""
            more = ", and for PHP also ['redis']" if self.on_php else more
            raise TestSetupError(
                f"services: one of {sorted(SERVICES)} per repo{more} (got {self.services!r})"
            )
        if sql and extra and self.service_login is None:
            raise TestSetupError(
                f"services: {sql[0]} together with {', '.join(extra)} needs service_address = "
                '"localhost"'
            )
        if self.service_login is not None and self.service_login.port in [
            EXTRA_SERVICES[s] for s in extra
        ]:
            raise TestSetupError(f"service_port {self.service_login.port} is another service's")
        if self.language == PAGE_PACK or (self.browser_pages and self.language != "javascript"):
            raise TestSetupError("browser_pages is for JavaScript")
        if self.follow_calls and self.language != "javascript":
            raise TestSetupError("follow_calls is for JavaScript")
        if self.build is not None and self.language != "javascript":
            raise TestSetupError("test_build is for JavaScript")
        if (self.exclude or self.built_files or self.built_sha256) and not self.on_php:
            raise TestSetupError("test_exclude and built_files are for PHP only")
        if unsaid := tuple(n for n in self.exclude if n not in self.left_out):
            # Task 119 (D-131): no run may leave a test out without saying so
            object.__setattr__(self, "left_out", (*self.left_out, *unsaid))
        if self.test_folder and not self.on_php:
            raise TestSetupError("test_folder is for PHP")
        if self.workspace or self.workspace_tests:
            self._check_workspace()
        try:
            if self.build is not None:
                check_build(self.build)
            if self.service_login is not None:
                check_login(self.database, self.service_login)
            check_setup(self.setup)
        except SandboxPolicyError as exc:
            raise TestSetupError(f"tenant_policies.toml: {exc}") from exc
        if not TEST_MEMORY_MB <= self.memory_mb <= MAX_TEST_MEMORY_MB:
            raise TestSetupError(
                f"test_memory_mb: {TEST_MEMORY_MB} to {MAX_TEST_MEMORY_MB} (got {self.memory_mb})"
            )
        urls = [("postgres_url_env", self.postgres_url_env), ("mysql_url_env", self.mysql_url_env)]
        used = [(f"{s}_url_env", env) for s, env in self.extra_services]
        if len({env for _, env in (*urls, *used)}) != len(urls) + len(used) and used:
            raise TestSetupError("services: each service needs a URL variable of its own")
        for key, url in (*urls, *used):
            reserved = not ENV_NAME.fullmatch(url) or ENV_RESERVED.fullmatch(url)
            if reserved or url in dict(self.test_env):
                raise TestSetupError(f"{key}: {url[:40]!r} is reserved or in test_env")

    def _check_node(self) -> None:
        """Task 100, D-101: the runner, Node version and settings a Node-based language allows."""
        from autosp.node.images import load_node_images
        from autosp.node.runners import RUNNERS as NODE_RUNNERS

        if self.runner not in NODE_RUNNERS:
            raise TestSetupError(
                f"test runner must be one of {sorted(NODE_RUNNERS)}: {self.runner!r}"
            )
        if self.node not in load_node_images():
            raise TestSetupError(
                f"Node {self.node} is not supported; autosp runs {', '.join(load_node_images())}"
            )
        if self.dependencies not in ((), ("auto",)):
            raise TestSetupError(
                'dependencies for JavaScript: "off" or "auto" (from package-lock.json, '
                "pnpm-lock.yaml or yarn.lock)"
            )
        bad_specs = [s for s in self.npm_skip_scripts if not NPM_SPEC.fullmatch(s)]
        if bad_specs or len(self.npm_skip_scripts) > MAX_ARGS:
            raise TestSetupError(
                f"npm_skip_install_scripts: exact name@version entries (got {bad_specs[:3]})"
            )
        if self.runner != "node" and not self.dependencies:
            raise TestSetupError(
                f"test runner {self.runner} comes from the repo's lock: set dependencies = "
                '"auto" (only "node", Node\'s own runner, works without dependencies)'
            )
        if self.extras or self.groups:
            raise TestSetupError("dependency_extras / dependency_groups are for Python's uv.lock")
        bad = [k for k, _ in self.test_env if NODE_ENV_RESERVED.fullmatch(k)]
        if bad:
            raise TestSetupError(
                f"test_env: {bad[0][:40]!r} is not allowed for JavaScript (NODE_OPTIONS, "
                "NODE_PATH, NODE_V8_COVERAGE, NODE_TLS_*, NODE_EXTRA_CA_CERTS and npm_config_* "
                "are autosp's)"
            )

    def _check_java(self) -> None:
        """Task 302, D-300 and D-301: the runner, JDK and settings Java allows."""
        from autosp.java.images import load_java_images
        from autosp.java.runners import RUNNERS as JAVA_RUNNERS

        if self.runner not in JAVA_RUNNERS:
            raise TestSetupError(
                f"test runner must be one of {sorted(JAVA_RUNNERS)}: {self.runner!r}"
            )
        if self.java not in load_java_images():
            raise TestSetupError(
                f"Java {self.java} is not supported; autosp runs {', '.join(load_java_images())}"
            )
        if self.dependencies not in ((), ("auto",)):
            raise TestSetupError(
                'dependencies for Java: "off" or "auto" (from autosp-java.lock, which '
                "python -m autosp java-lock makes)"
            )
        if self.args:
            raise TestSetupError("test_args are not offered for Java: autosp runs the whole suite")
        if self.extras or self.groups:
            raise TestSetupError("dependency_extras / dependency_groups are for Python's uv.lock")
        if self.npm_skip_scripts:
            raise TestSetupError("npm_skip_install_scripts is for JavaScript")
        bad = [k for k, _ in self.test_env if JAVA_ENV_RESERVED.fullmatch(k)]
        if bad:
            raise TestSetupError(
                f"test_env: {bad[0][:40]!r} is not allowed for Java (JAVA_TOOL_OPTIONS, "
                "JDK_JAVA_OPTIONS, _JAVA_OPTIONS, CLASSPATH, JAVA_HOME, MAVEN_* and GRADLE_* "
                "are autosp's or a build tool's)"
            )

    def _check_php(self) -> None:
        """Task 118, D-129: the runner, PHP version and settings PHP allows."""
        from autosp.node.workspaces import plain
        from autosp.php.images import load_php_images
        from autosp.php.runners import REFUSED_ARGS, TEST_NAME
        from autosp.php.runners import RUNNERS as PHP_RUNNERS

        if self.runner not in PHP_RUNNERS:
            raise TestSetupError(
                f"test runner must be one of {sorted(PHP_RUNNERS)}: {self.runner!r}"
            )
        if self.php not in load_php_images():
            raise TestSetupError(
                f"PHP {self.php} is not supported; autosp runs {', '.join(load_php_images())}"
            )
        if self.dependencies != ("auto",):
            raise TestSetupError(
                'dependencies for PHP: "auto" (from composer.lock); PHPUnit and Pest come from it'
            )
        if bad_args := [a for a in self.args if REFUSED_ARGS.fullmatch(a)]:
            raise TestSetupError(
                f"test_args {bad_args[0][:40]!r} is not offered for PHP: autosp needs one process "
                "that runs the tests and reports each one"
            )
        if self.test_folder and not plain(self.test_folder):
            raise TestSetupError(f"test_folder {self.test_folder[:80]!r}: a plain path in the repo")
        if bad_names := [n for n in self.exclude if not TEST_NAME.fullmatch(n)]:
            raise TestSetupError(
                f"test_exclude {bad_names[0][:80]!r}: a test's full name, Class::method, as "
                "autosp prints it"
            )
        if self.exclude and any(a.startswith(("--filter", "--exclude-filter")) for a in self.args):
            raise TestSetupError("test_exclude can't be used with a --filter in test_args")
        if bool(self.built_files) != bool(re.fullmatch(r"[0-9a-f]{64}", self.built_sha256)):
            raise TestSetupError("built_files and built_files_sha256 (64 hex digits) go together")
        if self.extras or self.groups:
            raise TestSetupError("dependency_extras / dependency_groups are for Python's uv.lock")
        if self.npm_skip_scripts:
            raise TestSetupError("npm_skip_install_scripts is for JavaScript")
        bad = [k for k, _ in self.test_env if PHP_ENV_RESERVED.fullmatch(k)]
        if bad:
            raise TestSetupError(
                f"test_env: {bad[0][:40]!r} is not allowed for PHP (PHPRC, PHP_INI_SCAN_DIR, "
                "COMPOSER*, and PHPUNIT_* are autosp's)"
            )

    @property
    def version(self) -> str:
        """The language's version as the operator writes it: "3.11", Node "24" or Java "21"."""
        if self.on_php:
            return self.php
        if self.on_java:
            return self.java
        return self.node if self.on_node else self.python

    @property
    def image(self) -> str:
        if self.on_php:
            from autosp.php.images import load_php_images, php_image_tag

            return php_image_tag(load_php_images()[self.php])
        if self.on_java:
            from autosp.java.images import java_image_tag, load_java_images

            return java_image_tag(load_java_images()[self.java])
        if self.on_node:
            from autosp.node.images import load_node_images, node_image_tag

            return node_image_tag(load_node_images()[self.node])
        return image_tag(load_images()[self.python])

    @property
    def label(self) -> str:
        if self.on_php:
            return f"{self.runner} on PHP {self.php}"
        if self.on_java:
            return f"{self.runner} on Java {self.java}"
        if self.on_node:
            return f"{self.runner} on Node {self.node}"
        return f"{self.runner} on Python {self.python}"

    def command(self, target: str | None = None) -> tuple[str, ...]:
        """The repo's suite, or (target) only autosp's own test directory, e.g. RED's scratch."""
        if self.on_php:
            from autosp.php import runners as php_runners

            if target is not None:
                return php_runners.own_command(self.args, self.test_folder, target)
            return php_runners.command(self.runner, self.args, self.test_folder, self.exclude)
        if self.on_java:
            from autosp.java import runners as java_runners

            return java_runners.command(self.java, target)
        if self.on_node:
            from autosp.node import runners

            if target is not None and self.page:
                return (*self._page_run(), target)
            if target is not None:
                return runners.command(self.runner, self.args, target)
            if self.runner == "node":
                return runners.in_folder(
                    self.workspace, runners.command(self.runner, self.args, None)
                )
            if self.deps_dir is None:
                raise TestSetupError(f"test runner {self.runner} needs the repo's dependencies")
            modules = Path(self.deps_dir)
            at = runners.modules_with(modules, self.runner, self.workspace)
            return runners.in_folder(
                self.workspace,
                runners.command(
                    self.runner,
                    self.args,
                    bin=runners.runner_bin(modules, self.runner, at),
                    extra=runners.runner_extra(modules / at, self.runner),  # Task 105
                ),
            )
        if self.runner == "unittest":
            if target is None and self.args:
                return ("python", "-m", "unittest", *self.args)
            start = target or "tests"
            return ("python", "-m", "unittest", "discover", "-s", start, "-t", ".", "-v")
        if target is not None:  # our files are test_*.py whatever the repo's python_files says
            return (*_PYTEST, "-o", "python_files=test_*.py", target)
        return (*_PYTEST, *self.args)

    def parse(self, result: SandboxResult) -> UnitTestRun:
        if result.setup_error is not None:  # Task 109: no test ran, whatever setup printed
            return UnitTestRun(0, 0, 1, 0, result.exit_code, result.timed_out,
                               result.setup_error[-OUTPUT_LIMIT:])  # fmt: skip
        if self.on_php:
            from autosp.php import runners as php_runners

            return php_runners.parse(result)
        if self.on_java:
            from autosp.java import runners as java_runners

            return java_runners.parse(result)
        if self.on_node:
            from autosp.node import runners

            return runners.parse(result)
        return parse_unittest(result) if self.runner == "unittest" else parse_pytest(result)


def _workspace(
    s: dict[str, Any],
) -> tuple[str, tuple[tuple[str, str, tuple[str, ...]], ...]]:
    """Task 116 (D-125): tenant_policies.toml's workspace_package and workspace_tests, e.g.
    { "packages/web" = ["jest", "--runInBand"], "packages/docs" = ["none"] }."""
    package, others = s.get("workspace_package", ""), s.get("workspace_tests", {})
    if not isinstance(package, str) or not isinstance(others, dict) or not all(
        isinstance(v, list) and v and all(isinstance(a, str) for a in v) for v in others.values()
    ):  # fmt: skip
        raise TestSetupError(
            "tenant_policies.toml: workspace_package is a folder (packages/api); workspace_tests "
            'names other packages\' runner and arguments ({ "packages/web" = ["jest"] })'
        )
    return package, tuple((str(p), v[0], tuple(v[1:])) for p, v in others.items())


def detect_runner(repo: Path) -> str:
    """`auto`: pytest when the repo configures pytest, otherwise unittest."""
    if (repo / "pytest.ini").is_file() or (repo / "conftest.py").is_file():
        return "pytest"
    pyproject = _pyproject(repo)
    return "pytest" if "pytest" in pyproject.get("tool", {}) else "unittest"


def repo_python(repo: Path) -> str:
    """Minor version for the repo: .python-version, then requires-python, then the default."""
    images = load_images()
    supported = ", ".join(images)
    pin = repo / ".python-version"
    if pin.is_file():
        lines = [s.strip() for s in pin.read_text("utf-8", "replace").splitlines()]
        line = next((s for s in lines if s and not s.startswith("#")), "")
        m = re.fullmatch(r"(\d+)\.(\d+)(?:\.\d+)?", line)
        if m is None or f"{m[1]}.{m[2]}" not in images:
            raise TestSetupError(f".python-version says {line[:40]!r}; autosp runs {supported}")
        return f"{m[1]}.{m[2]}"
    spec = _pyproject(repo).get("project", {}).get("requires-python")
    if spec is None:
        return DEFAULT_PYTHON
    if not isinstance(spec, str):
        raise TestSetupError("pyproject.toml: requires-python must be a string")
    ok = [m for m, img in images.items() if satisfies(img.version, spec)]
    if not ok:
        raise TestSetupError(f"requires-python {spec!r} matches none of {supported}")
    return max(ok, key=lambda m: tuple(int(p) for p in m.split(".")))


def resolve(
    repo: Path,
    *,
    runner: str = DEFAULT_RUNNER,
    python: str | None = None,
    args: tuple[str, ...] = (),
    language: str = "python",
    node: str | None = None,
    dependencies: tuple[str, ...] = (),
    java: str | None = None,
    php: str | None = None,
) -> TestPlan:
    if language in PHP_LANGUAGES:  # Task 118, D-129: never detected from repo files
        from autosp.php.images import repo_php

        if runner == "auto":
            raise TestSetupError("test runner auto is not offered for PHP; name the runner")
        return TestPlan(
            runner,
            args=tuple(args),
            language=language,
            php=php or repo_php(repo),
            dependencies=dependencies or ("auto",),
        )
    if language in JAVA_LANGUAGES:  # Task 302, D-300: never detected from repo files
        from autosp.java.images import repo_java

        if runner == "auto":
            raise TestSetupError("test runner auto is not offered for Java; name the runner")
        return TestPlan(
            runner,
            args=tuple(args),
            language=language,
            java=java or repo_java(repo),
            dependencies=dependencies,
        )
    if language in NODE_LANGUAGES:  # Task 100, D-101: the runner is never chosen from repo files
        from autosp.node.images import repo_node

        if runner == "auto":
            raise TestSetupError("test runner auto is not offered for JavaScript; name the runner")
        node = node or repo_node(repo)
        return TestPlan(
            runner, args=tuple(args), language=language, node=node, dependencies=dependencies
        )
    if runner not in SETTING_RUNNERS:
        raise TestSetupError(f"test runner must be one of {sorted(SETTING_RUNNERS)}")
    chosen = detect_runner(repo) if runner == "auto" else runner
    return TestPlan(chosen, python or repo_python(repo), tuple(args))


def load_settings(
    tenant_id: uuid.UUID | None, github_repo: str | None, path: Path = POLICY_PATH
) -> dict[str, Any]:
    """Operator test settings: [default], then [tenant."<id>"], then its repo."owner/name" table."""
    data = tomllib.loads(path.read_text("utf-8")) if path.is_file() else {}
    tenant = data.get("tenant", {}).get(str(tenant_id), {}) if tenant_id else {}
    layers = [data.get("default", {}), tenant]
    if github_repo:
        layers.append(tenant.get("repo", {}).get(github_repo, {}))
        unknown = set(layers[-1]) - TEST_KEYS
        if unknown:
            raise TestSetupError(f"tenant_policies.toml: unknown repo settings {sorted(unknown)}")
    out: dict[str, Any] = {}
    for layer in layers:
        out.update({k: v for k, v in layer.items() if k in TEST_KEYS})
    return out


LOGIN_KEYS = ("service_port", "service_user", "service_password", "service_database")


def _own_database(
    s: dict[str, Any], services: list[str]
) -> tuple[ServiceLogin | None, tuple[tuple[str, ...], ...], int]:
    """Task 109 (D-116): service_address and its login, test_setup and test_memory_mb."""
    address = s.get("service_address", "db")
    setup, memory = s.get("test_setup", []), s.get("test_memory_mb", TEST_MEMORY_MB)
    port, *names = (s.get(k) for k in LOGIN_KEYS)
    if (
        address not in ("db", "localhost")
        or not (port is None or type(port) is int)
        or not all(n is None or isinstance(n, str) for n in names)
        or not isinstance(setup, list)
        or not all(isinstance(c, list) and all(isinstance(a, str) for a in c) for c in setup)
        or type(memory) is not int
    ):
        raise TestSetupError(
            'tenant_policies.toml: service_address is "db" or "localhost"; service_port and '
            "test_memory_mb are whole numbers; service_user, service_password and "
            "service_database strings; test_setup a list of commands, each a list of strings "
            '(test_setup = [["node", "scripts/migrate.js"]])'
        )
    commands = tuple(tuple(c) for c in setup)
    if address == "db":
        if used := [k for k in LOGIN_KEYS if k in s]:
            raise TestSetupError(f'{", ".join(used)}: only with service_address = "localhost"')
        return None, commands, memory
    if not services:
        raise TestSetupError('service_address = "localhost" needs services = ["postgres"] or '
                             '["mysql"]')  # fmt: skip
    user, password, database = names
    mysql = services[0] == "mysql"
    return (
        ServiceLogin(
            port if port is not None else SERVICE_PORTS.get(services[0], 0),
            user or ("autosp" if mysql else "postgres"),
            password if password is not None else secrets.token_hex(16),
            database or ("autosp" if mysql else "postgres"),
        ),
        commands,
        memory,
    )


def plan_for(
    repo: Path,
    tenant_id: uuid.UUID | None,
    github_repo: str | None,
    *,
    runner: str | None = None,
    python: str | None = None,
    args: tuple[str, ...] | None = None,
    dependencies: tuple[str, ...] | None = None,
    services: tuple[str, ...] | None = None,
    postgres_url_env: str | None = None,
    language: str | None = None,
    node: str | None = None,
    java: str | None = None,
    php: str | None = None,
    left_out: tuple[str, ...] | None = None,
    path: Path = POLICY_PATH,
) -> TestPlan:
    """The plan for one run: CLI flags, then the operator's settings, then the repo's files."""
    s = load_settings(tenant_id, github_repo, path)
    lang = language or s.get("language", "python")  # Task 100: never detected from repo files
    node_version = node or s.get("node")
    java_version = java or s.get("java")  # Task 302
    php_version, folder = php or s.get("php"), s.get("test_folder", "")  # Task 118
    if not isinstance(folder, str) or not (php_version is None or isinstance(php_version, str)):
        raise TestSetupError('tenant_policies.toml: php and test_folder are strings (php = "8.4")')
    if not isinstance(lang, str) or not all(
        v is None or isinstance(v, str) for v in (node_version, java_version)
    ):
        raise TestSetupError(
            'tenant_policies.toml: language, node and java are strings (node = "24", java = "21")'
        )
    default_runner = (
        "node" if lang in NODE_LANGUAGES else "junit" if lang in JAVA_LANGUAGES else DEFAULT_RUNNER
    )
    if lang in PHP_LANGUAGES:
        default_runner = "phpunit"
    chosen = runner or s.get("test_runner", default_runner)
    version = python or s.get("python")
    argv = args if args is not None else s.get("test_args", [])
    deps = (
        dependencies
        if dependencies is not None
        else s.get("dependencies", "auto" if lang in PHP_LANGUAGES else "off")
    )
    skip = s.get("npm_skip_install_scripts", [])  # D-102: tenant policy only, never repo files
    out = list(left_out) if left_out is not None else s.get("test_left_out", [])
    if isinstance(deps, str):
        deps = (deps,)
    if isinstance(deps, list | tuple) and list(deps) == ["off"]:
        deps = ()
    if (
        not isinstance(chosen, str)
        or not (version is None or isinstance(version, str))
        or not isinstance(skip, list)
        or not all(isinstance(x, str) for x in skip)
        or not isinstance(out, list)
        or not all(isinstance(x, str) and x.strip() for x in out)
        or not isinstance(argv, list | tuple)
        or not all(isinstance(a, str) for a in argv)
        or not isinstance(deps, list | tuple)
        or not all(isinstance(d, str) for d in deps)
    ):
        raise TestSetupError(
            'tenant_policies.toml: test_runner and python are strings (python = "3.12"), '
            'test_args a list of strings, dependencies "off", "auto" or a list of files, '
            'npm_skip_install_scripts a list of "name@version", test_left_out a list of strings'
        )
    if out and not argv:  # Task 105: "left out" only means something for a narrowed run
        raise TestSetupError("test_left_out names what test_args leave out: set test_args too")
    extras, groups = s.get("dependency_extras", []), s.get("dependency_groups", [])
    env = s.get("test_env", {})
    svc = list(services) if services is not None else s.get("services", [])
    url_env = postgres_url_env or s.get("postgres_url_env", "DATABASE_URL")
    mysql_env = s.get("mysql_url_env", "MYSQL_URL")
    names = (extras, groups, svc)
    if (
        not all(isinstance(x, list) and all(isinstance(n, str) for n in x) for x in names)
        or not isinstance(env, dict)
        or not all(isinstance(v, str) for v in env.values())
        or not isinstance(url_env, str)
        or not isinstance(mysql_env, str)
    ):
        raise TestSetupError(
            "tenant_policies.toml: dependency_extras, dependency_groups and services are lists of "
            'names, test_env a table of strings (test_env = { NAME = "value" }), '
            "postgres_url_env and mysql_url_env strings"
        )
    login, setup, memory = _own_database(s, [x for x in svc if x not in EXTRA_SERVICES])
    redis_env, mongo_env = (
        s.get("redis_url_env", "REDIS_URL"), s.get("mongodb_url_env", "MONGODB_URL")
    )  # fmt: skip
    if not isinstance(redis_env, str) or not isinstance(mongo_env, str):
        raise TestSetupError("tenant_policies.toml: redis_url_env and mongodb_url_env are strings")
    workspace, workspace_tests = _workspace(s)
    try:  # Task 116 (D-124): operator settings only, never the repo's own scripts
        build = as_settings(*(s.get(k) for k in ("test_build", "build_output", "build_in_place")))
    except SandboxPolicyError as exc:
        raise TestSetupError(f"tenant_policies.toml: {exc}") from exc
    exclude, built, built_sha = _php_only(s, lang)
    plan = resolve(
        repo,
        runner=chosen,
        python=version,
        args=tuple(argv),
        language=lang,
        node=node_version,
        dependencies=tuple(deps),  # a Node runner other than node --test needs them (D-102)
        java=java_version,
        php=php_version,
    )
    return replace(
        plan,
        test_folder=folder,
        dependencies=tuple(deps),
        extras=tuple(extras),
        groups=tuple(groups),
        test_env=tuple(sorted(env.items())),
        services=tuple(svc),
        postgres_url_env=url_env,
        mysql_url_env=mysql_env,
        npm_skip_scripts=tuple(skip),
        left_out=tuple(out),
        exclude=exclude,
        built_files=built,
        built_sha256=built_sha,
        service_login=login,
        setup=setup,
        memory_mb=memory,
        redis_url_env=redis_env,
        mongodb_url_env=mongo_env,
        build=build,
        follow_calls=follow_calls(s, lang),
        browser_pages=switch(s, lang, "browser_pages"),
        workspace=workspace,
        workspace_tests=workspace_tests,
    )


def _php_only(s: dict[str, Any], lang: str) -> tuple[tuple[str, ...], str, str]:
    """test_exclude, built_files and built_files_sha256 (Task 119, D-131)."""
    names, built = s.get("test_exclude", []), s.get("built_files", "")
    sha = s.get("built_files_sha256", "")
    if (
        not isinstance(names, list)
        or not all(isinstance(n, str) for n in names)
        or not isinstance(built, str)
        or not isinstance(sha, str)
    ):
        raise TestSetupError(
            "tenant_policies.toml: test_exclude is a list of test names; built_files and "
            "built_files_sha256 are strings"
        )
    if (names or built or sha) and lang not in PHP_LANGUAGES:
        raise TestSetupError("test_exclude and built_files are for PHP")
    return tuple(dict.fromkeys(names)), built, sha


def follow_calls(settings: dict[str, Any], language: str | None) -> bool:
    """tenant_policies.toml's follow_calls (Task 116, D-126)."""
    return switch(settings, language, "follow_calls")


def switch(settings: dict[str, Any], language: str | None, key: str) -> bool:
    """An on/off setting of Task 116: off unless set, JavaScript only."""
    value = settings.get(key, False)
    if not isinstance(value, bool):
        raise TestSetupError(f"tenant_policies.toml: {key} is true or false")
    if value and language != "javascript":
        raise TestSetupError(f"{key} is for JavaScript")
    return value


def _pyproject(repo: Path) -> dict:  # type: ignore[type-arg]
    path = repo / "pyproject.toml"
    if not path.is_file():
        return {}
    try:
        return tomllib.loads(path.read_text("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise TestSetupError(f"pyproject.toml can't be read: {exc}") from exc


_CLAUSE = re.compile(r"(~=|==|!=|<=|>=|<|>)\s*(\d+(?:\.\d+)*)(\.\*)?")


def _release(text: str) -> tuple[int, ...]:
    return tuple(int(p) for p in text.split("."))


def satisfies(version: str, spec: str) -> bool:
    """PEP 440 check of a final X.Y.Z release against a requires-python specifier set.

    Release versions only: `===`, pre/post/dev releases and local versions are refused.
    """
    v = _release(version)
    for raw in spec.split(","):
        clause = raw.strip()
        if not clause:
            continue
        m = _CLAUSE.fullmatch(clause)
        if m is None or (m[3] and m[1] not in ("==", "!=")):
            raise TestSetupError(f"requires-python clause {clause!r} is not supported")
        op, t = m[1], _release(m[2])
        if m[3]:  # == / != with .*: prefix match
            if (v[: len(t)] == t) != (op == "=="):
                return False
            continue
        n = max(len(v), len(t))
        a, b = v + (0,) * (n - len(v)), t + (0,) * (n - len(t))
        if op == "~=":
            if len(t) < 2:
                raise TestSetupError(f"requires-python clause {clause!r} is not valid")
            ok = a >= b and v[: len(t) - 1] == t[:-1]
        else:
            ok = _OPS[op](a, b)
        if not ok:
            return False
    return True


def image_present(tag: str) -> bool:
    out = subprocess.run(["docker", "image", "inspect", tag], capture_output=True, check=False)
    return out.returncode == 0


def build_image(minor: str) -> str:
    """Build (or reuse) the test image for `minor` and check its Python version. Needs network."""
    img = load_images()[minor]
    tag = image_tag(img)
    if not image_present(tag):
        subprocess.run(
            ["docker", "build", "-q", "-t", tag, "--build-arg", f"BASE={img.base}",
             "--label", f"autosp.python={img.version}", str(BUILD_DIR)],
            check=True, capture_output=True,
        )  # fmt: skip
    got = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", tag, "python", "-c",
         "import platform, pytest; print(platform.python_version(), pytest.__version__)"],
        capture_output=True, text=True, check=True,
    ).stdout.split()  # fmt: skip
    if not got or got[0] != img.version:
        raise RuntimeError(f"{tag}: expected Python {img.version}, image reports {got}")
    return tag


def build_tool_image(name: str, python: str = DEFAULT_PYTHON) -> str:
    """Build (or reuse) a tool image (TOOLS) for `python` and check it runs (Task 054, 061).
    Needs network; no customer code."""
    tag = tool_image(name, python)
    img = load_images()[python]
    if not image_present(tag):
        subprocess.run(
            ["docker", "build", "-q", "-t", tag, "--build-arg", f"BASE={img.base}",
             str(ROOT / "docker" / name)],
            check=True, capture_output=True,
        )  # fmt: skip
    subprocess.run(
        ["docker", "run", "--rm", "--network", "none", tag, *TOOLS[name]],
        capture_output=True, check=True,
    )  # fmt: skip
    return tag


def build_uv_image(python: str = DEFAULT_PYTHON) -> str:
    return build_tool_image("uv", python)


def require_image(plan: TestPlan) -> None:
    """Refuse a run whose test image isn't built, before any model call is spent."""
    if not image_present(plan.image):
        raise TestSetupError(
            f"test image {plan.image} is not built; run: bash scripts/setup-test-images.sh "
            + (
                f"php {plan.php}"
                if plan.on_php
                else f"java {plan.java}"
                if plan.on_java
                else f"node {plan.node}"
                if plan.on_node
                else plan.python
            )
        )
    if plan.on_php:
        from autosp.php.images import composer_image

        if not image_present(composer_image()):
            raise TestSetupError(
                f"image {composer_image()} is missing; run: bash scripts/setup-test-images.sh php"
            )
    if plan.browser_pages:
        from autosp.node.page import browser_image_tag

        if not image_present(tag := browser_image_tag()):
            raise TestSetupError(
                f"browser image {tag} is not built; run: bash scripts/setup-test-images.sh browser"
            )
