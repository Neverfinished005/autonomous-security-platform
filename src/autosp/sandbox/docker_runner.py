"""Docker sandbox runner with the blueprint C.10.2 non-negotiables enforced in code (Task 004).

Every container gets: non-root user, all capabilities dropped, no-new-privileges, read-only
root fs, size-limited tmpfs, memory/CPU/PID limits, a wall-clock timeout, no Docker socket, no host
credential mounts, and either no network at all or a per-job `--internal` network (no route to the
internet or to 169.254.169.254). Egress allowlists are rejected until a proxy-based allowlist exists
(Window 2). A test run has network none, except a run with a service (D-051): `_run_with_service`
alone puts it on its own `--internal` network holding only its own throwaway Postgres or MySQL, or
(Task 109) on that database's loopback with no network at all.

The docker CLI is invoked with argument lists only (never a shell).
"""

from __future__ import annotations

import contextlib
import os
import re
import secrets
import shlex
import shutil
import subprocess
import tempfile
import time
import tomllib
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from functools import cache
from pathlib import Path
from urllib.parse import quote

SANDBOX_USER = "65532:65532"
NETWORK_NONE = "none"
INTERNAL_PREFIX = "autosp-int-"
LOCAL_IMAGE_PREFIX = "autosp-"  # Task 053: test images built by scripts/setup-test-images.sh
DEPS_PREFIX = "autosp-deps-"  # Task 054: per-run directories of unpacked wheels
DEPS_TARGET = "/deps"
NODE_MODULES_TARGET = "/workspace/node_modules"  # Task 100 (D-102): the unpacked npm tree
VENDOR_TARGET = "/workspace/vendor"  # Task 118 (D-129): the installed Composer packages
BUILT_TARGET = "/autosp-built"  # Task 119 (D-131): front-end files the operator built, for PHP
DEPS_TARGETS = (DEPS_TARGET, NODE_MODULES_TARGET, VENDOR_TARGET, BUILT_TARGET)
FETCH_NETWORK = "bridge"  # D-048, D-052: only run_fetch / run_relock use it; never a SandboxSpec
# D-051: services a test run may have, each on its own --internal network. Image pinned by digest.
SERVICE_IMAGES = Path(__file__).resolve().parents[3] / "config" / "service_images.toml"
SERVICES = frozenset({"postgres", "mysql"})  # mysql: Task 100, D-105 (amends D-051)
# Task 116 (D-123): JavaScript suites; always at localhost, without a password (nothing else can
# reach them). Not in SERVICES: a spec's one `service` stays a SQL database.
EXTRA_SERVICES = {"redis": 6379, "mongodb": 27017}
SERVICE_READY_S = 30.0
MYSQL_READY_S = 120.0  # MySQL initialises its data directory first: about 30 s on a busy host
POSTGRES_UID = "999:999"  # the official image's postgres user: no root, so no capability needed
MYSQL_UID = "999:999"  # the official image's mysql user, likewise
# Task 109 (D-116): a suite that expects its database at a fixed address and login; setup commands.
SERVICE_PORTS = {"postgres": 5432, "mysql": 3306}
_LOGIN_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,31}")  # 32: MySQL's longest user name
_LOGIN_PASSWORD = re.compile(r"[!-~]{1,128}")  # printable ASCII, no spaces
SETUP_FAILED = "autosp: the setup before the tests did not succeed:"
SETUP_TIMEOUT_S = 120  # all of a run's setup commands together
MAX_SETUP, MAX_SETUP_ARGS = 10, 64
_ENV_NAME = re.compile(r"[A-Z_][A-Z0-9_]{0,63}")
_ENV_RESERVED = re.compile(r"PATH|HOME|PYTHON.*|LD_.*|AUTOSP_.*")
# Task 057: a test run's writable copy. The host copy mounts read-only at /src and is copied into a
# tmpfs at /workspace that dies with the container; autosp's own test dirs stay read-only on top.
WORKSPACE_MIB = 256
SRC_TARGET = "/src"
PROTECTED_DIRS = ("autosp_red", "autosp_verify")  # RED's tests, the verifier's tests and oracle
COPY_WRAPPER = (
    "python", "-c",
    "import os,shutil,sys;"
    f"skip={set(PROTECTED_DIRS)!r};"
    f"shutil.copytree({SRC_TARGET!r},'/workspace',symlinks=True,dirs_exist_ok=True,"
    f"ignore=lambda d,n:[x for x in n if d=={SRC_TARGET!r} and x in skip]);"
    "os.execvp(sys.argv[1],sys.argv[1:])",
)  # fmt: skip
# Task 100: the same copy for images without Python (autosp-node): links stay links, modes and
# times kept, autosp's own dirs and node_modules skipped (mounted read-only on top), then the
# command.
NODE_IMAGE_PREFIX = "autosp-node:"
BROWSER_IMAGE_PREFIX = "autosp-browser:"  # Task 116 (D-127)
JAVA_IMAGE_PREFIX = "autosp-java:"  # Task 302: no Python in it either (tasks/300, trap 6)
COPY_WRAPPER_SH = (
    "sh", "-c",
    f"cd {SRC_TARGET} || exit 125\n"
    'for f in * .[!.]* ..?*; do\n'
    '  [ -e "$f" ] || [ -L "$f" ] || continue\n'
    f'  case "$f" in {"|".join(PROTECTED_DIRS)}|node_modules) continue ;; esac\n'
    '  cp -R -P --preserve=mode,timestamps "$f" /workspace/ || exit 125\n'
    "done\n"
    # Task 116 (D-125): workspace packages' own node_modules, inside the one read-only tree
    "own=/workspace/node_modules/.autosp\n"
    'if [ -f "$own/own" ]; then while IFS= read -r d; do\n'
    '  [ -d "/workspace/$d" ] || continue\n'
    '  rm -rf "/workspace/$d/node_modules"\n'
    '  ln -s "$own/ws/$d/node_modules" "/workspace/$d/node_modules" || exit 125\n'
    'done < "$own/own"; fi\n'
    'cd /workspace && exec "$@"',
    "autosp-copy",
)  # fmt: skip
# Task 118 (D-129): the same for PHP, whose packages are mounted at vendor instead (a repo may
# commit its own; the mounted one replaces it). Only for PHP: elsewhere vendor is the repo's code.
PHP_IMAGE_PREFIX = "autosp-php:"
COPY_WRAPPER_PHP = tuple(
    p.replace("|node_modules)", "|node_modules|vendor)").replace(
        "cd /workspace &&",  # Task 119 (D-131): beside the source, never over it
        f"if [ -d {BUILT_TARGET} ]; then cp -R -n {BUILT_TARGET}/. /workspace/ || exit 125; fi\n"
        "cd /workspace &&",
    )
    for p in COPY_WRAPPER_SH
)

# Sources that must never be mounted into a job, matched on path components.
_FORBIDDEN_NAMES = (
    "docker.sock",
    ".aws",
    ".ssh",
    ".docker",
    ".git-credentials",
    ".kube",
    ".azure",
    ".gnupg",
    ".netrc",
)
_FORBIDDEN_SUFFIXES = ((".config", "gh"), (".config", "gcloud"))


class SandboxPolicyError(ValueError):
    """A requested sandbox configuration violates policy. Docker is never invoked."""


@dataclass(frozen=True)
class Mount:
    source: Path
    target: str
    read_only: bool = True


@dataclass(frozen=True)
class ServiceLogin:
    """Task 109: what the suite expects at localhost. Test-only values for a throwaway database."""

    port: int
    user: str
    password: str
    database: str


@dataclass(frozen=True)
class SandboxSpec:
    image: str
    command: tuple[str, ...]
    workspace: Path  # host dir for this job only; mounted at /workspace
    workspace_writable: bool = False
    workspace_copy: bool = False  # Task 057: test runs; see COPY_WRAPPER
    extra_mounts: tuple[Mount, ...] = ()
    network: str = NETWORK_NONE
    network_alias: str | None = None
    egress_allowlist: tuple[str, ...] = ()
    memory: str = "512m"
    cpus: str = "1"
    pids_limit: int = 128
    tmpfs_size: str = "64m"
    timeout_s: float = 120.0
    env: tuple[tuple[str, str], ...] = field(default=())
    service: str | None = None  # D-051: test runs only; "postgres"
    service_env: str = ""  # the variable that gets the service's URL
    service_url: str = "uri"  # its form: "uri" (Python, Node) or "jdbc" (Java, Task 305)
    service_login: ServiceLogin | None = None  # Task 109: set = the service is at localhost
    # Task 116: (service, the variable that gets its URL), beside `service` or without it
    extra_services: tuple[tuple[str, str], ...] = ()
    build: object = None  # Task 116: autosp.node.build.Build, run before every test run
    setup: tuple[tuple[str, ...], ...] = ()  # Task 109: argv lists run before the tests
    setup_env: tuple[tuple[str, str], ...] = ()  # what setup sees: the plan's env, never a tracer's


@dataclass(frozen=True)
class SandboxResult:
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    wall_seconds: float
    container_name: str
    setup_error: str | None = None  # Task 109: setup failed, so no test ran; never parsed as tests


def _check_mount_source(src: Path, workspace: Path) -> None:
    resolved = src.expanduser().resolve()
    parts = [p.lower() for p in resolved.parts]
    for name in _FORBIDDEN_NAMES:
        if name in parts:
            raise SandboxPolicyError(f"mount source {src} is forbidden ({name})")
    for a, b in _FORBIDDEN_SUFFIXES:
        if any(parts[i : i + 2] == [a, b] for i in range(len(parts) - 1)):
            raise SandboxPolicyError(f"mount source {src} is forbidden ({a}/{b})")
    ws = workspace.expanduser().resolve()
    if resolved != ws and ws not in resolved.parents:
        raise SandboxPolicyError(f"mount source {src} is outside the job workspace {ws}")


def _in_deps_dir(src: Path) -> bool:
    """True for a path inside a directory autosp created with job_workspace(prefix=DEPS_PREFIX)."""
    try:
        rel = src.expanduser().resolve().relative_to(Path(tempfile.gettempdir()).resolve())
    except ValueError:
        return False
    return len(rel.parts) > 0 and rel.parts[0].startswith(DEPS_PREFIX)


def check_login(service: str | None, login: ServiceLogin) -> None:
    if service not in SERVICES:
        raise SandboxPolicyError("a service login needs a service")
    if not 1024 <= login.port <= 65535:
        raise SandboxPolicyError(f"service port {login.port}: 1024 to 65535")
    if not _LOGIN_NAME.fullmatch(login.user) or not _LOGIN_NAME.fullmatch(login.database):
        raise SandboxPolicyError(
            "service user and database: a letter or _, then letters, digits, _ or - (at most 32)"
        )
    if not _LOGIN_PASSWORD.fullmatch(login.password):
        raise SandboxPolicyError("service password: 1 to 128 printable characters, no spaces")


def check_setup(setup: tuple[tuple[str, ...], ...]) -> None:
    if len(setup) > MAX_SETUP:
        raise SandboxPolicyError(f"at most {MAX_SETUP} setup commands")
    for cmd in setup:
        if not cmd or not cmd[0] or len(cmd) > MAX_SETUP_ARGS or any("\0" in a for a in cmd):
            raise SandboxPolicyError(
                f"a setup command is a list of 1 to {MAX_SETUP_ARGS} strings without NUL"
            )


def _check_service_env(name: str) -> None:
    if not _ENV_NAME.fullmatch(name) or _ENV_RESERVED.fullmatch(name):
        raise SandboxPolicyError(f"service variable {name[:40]!r} is not allowed")


def _check_extra(spec: SandboxSpec) -> None:
    names = [s for s, _ in spec.extra_services]
    if set(names) - set(EXTRA_SERVICES) or len(set(names)) != len(names) or not spec.workspace_copy:
        raise SandboxPolicyError(
            f"extra services {names!r}: {sorted(EXTRA_SERVICES)}, once each, for test runs"
        )
    for _, env in spec.extra_services:
        _check_service_env(env)
    if spec.service is not None and spec.service_login is None:
        raise SandboxPolicyError("more than one service: the database must be at localhost too")
    if spec.service_login is not None and spec.service_login.port in EXTRA_SERVICES.values():
        raise SandboxPolicyError(f"service port {spec.service_login.port} is another service's")


def validate(spec: SandboxSpec) -> None:
    if not spec.command:
        raise SandboxPolicyError("command is empty")
    _check_mount_source(spec.workspace, spec.workspace)
    for m in spec.extra_mounts:
        if _in_deps_dir(m.source):  # Task 054: the unpacked wheels, never anything else, read-only
            _check_mount_source(m.source, m.source)
            if not m.read_only or m.target not in DEPS_TARGETS:
                raise SandboxPolicyError(
                    f"dependencies must mount read-only at {' or '.join(DEPS_TARGETS)}"
                )
            continue
        _check_mount_source(m.source, spec.workspace)
        if m.target in ("/var/run/docker.sock", "/run/docker.sock"):
            raise SandboxPolicyError("docker socket target is forbidden")
    if spec.egress_allowlist:
        raise SandboxPolicyError("egress allowlists are not supported yet; egress is denied")
    if spec.workspace_copy and (spec.workspace_writable or spec.network != NETWORK_NONE):
        raise SandboxPolicyError("a test run's copy keeps /src read-only and has no network")
    if spec.service is not None:  # its network is set by _run_with_service only, never by a spec
        if spec.service not in SERVICES or not spec.workspace_copy:
            raise SandboxPolicyError(f"service {spec.service!r}: {sorted(SERVICES)} for test runs")
        _check_service_env(spec.service_env)
        if spec.service_url not in ("uri", "jdbc"):
            raise SandboxPolicyError(f"service URL form {spec.service_url[:20]!r}: uri or jdbc")
    if spec.service_login is not None:
        check_login(spec.service, spec.service_login)
    if spec.extra_services:
        _check_extra(spec)
    check_setup(spec.setup)
    if spec.setup and not spec.workspace_copy:
        raise SandboxPolicyError("setup commands are for test runs only")
    if spec.network != NETWORK_NONE and not spec.network.startswith(INTERNAL_PREFIX):
        raise SandboxPolicyError(f"network {spec.network!r} is not an autosp internal network")
    if spec.network == NETWORK_NONE and spec.network_alias:
        raise SandboxPolicyError("network alias requires an internal network")
    if spec.pids_limit <= 0 or spec.timeout_s <= 0:
        raise SandboxPolicyError("pids_limit and timeout_s must be positive")


def build_run_args(spec: SandboxSpec, name: str, *, detach: bool = False) -> list[str]:
    """Return the full `docker run` argv for `spec`. Raises SandboxPolicyError on violations."""
    validate(spec)
    ws = spec.workspace.resolve()
    command = spec.command
    if spec.workspace_copy:
        uid, gid = SANDBOX_USER.split(":")
        ws_args = [
            "--mount", f"type=bind,src={ws},dst={SRC_TARGET},readonly",
            "--tmpfs",
            f"/workspace:rw,exec,nosuid,nodev,size={WORKSPACE_MIB}m,uid={uid},gid={gid},mode=0755",
        ]  # fmt: skip
        for d in PROTECTED_DIRS:  # not `name`: that is the container's name
            if (ws / d).is_dir():
                ws_args += ["--mount", f"type=bind,src={ws / d},dst=/workspace/{d},readonly"]
        no_python = spec.image.startswith(
            (NODE_IMAGE_PREFIX, JAVA_IMAGE_PREFIX, BROWSER_IMAGE_PREFIX)
        )
        copy: tuple[str, ...] = COPY_WRAPPER_SH if no_python else COPY_WRAPPER
        if spec.image.startswith(PHP_IMAGE_PREFIX):
            copy = COPY_WRAPPER_PHP
        command = (*copy, *command)
    else:
        ws_mode = "" if spec.workspace_writable else ",readonly"
        ws_args = ["--mount", f"type=bind,src={ws},dst=/workspace{ws_mode}"]
    args = [
        "docker",
        "run",
        "--rm",
        "--name",
        name,
        "--init",
        "--user",
        SANDBOX_USER,
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--read-only",
        "--tmpfs",
        f"/tmp:rw,noexec,nosuid,size={spec.tmpfs_size}",
        "--memory",
        spec.memory,
        "--memory-swap",
        spec.memory,
        "--cpus",
        spec.cpus,
        "--pids-limit",
        str(spec.pids_limit),
        "--network",
        spec.network,
        *ws_args,
        "--workdir",
        "/workspace",
    ]
    if spec.network_alias:
        args += ["--network-alias", spec.network_alias]
    for m in spec.extra_mounts:
        ro = ",readonly" if m.read_only else ""
        args += ["--mount", f"type=bind,src={m.source.resolve()},dst={m.target}{ro}"]
    for key, value in spec.env:
        args += ["--env", f"{key}={value}"]
    if detach:
        args.append("--detach")
    if spec.image.startswith(LOCAL_IMAGE_PREFIX):  # built locally: never fetch a same-named one
        args += ["--pull", "never"]
    args.append(spec.image)
    args.extend(command)
    return args


def _assert_internal(network: str) -> None:
    if network == NETWORK_NONE:
        return
    out = subprocess.run(
        ["docker", "network", "inspect", "--format", "{{.Internal}}", network],
        capture_output=True,
        text=True,
        check=False,
    )
    if out.returncode != 0 or out.stdout.strip() != "true":
        raise SandboxPolicyError(f"network {network!r} is missing or not --internal")


def stop_container(name: str) -> None:
    subprocess.run(["docker", "rm", "--force", name], capture_output=True, check=False)


def run(spec: SandboxSpec) -> SandboxResult:
    if spec.build is not None:
        from autosp.node.build import run_with_build  # it runs its two containers through here

        if not spec.workspace_copy:
            raise SandboxPolicyError("a build step is for test runs only")
        return run_with_build(spec, run)
    if spec.setup:
        return _run_with_setup(spec)
    if spec.extra_services:
        return _run_at_localhost(spec)
    if spec.service is not None:
        return _run_with_service(spec)
    name = f"autosp-job-{uuid.uuid4().hex[:12]}"
    args = build_run_args(spec, name)
    _assert_internal(spec.network)
    return _execute(args, spec, name)


def shell_steps(commands: tuple[tuple[str, ...], ...], limit_s: int, name: str, marker: str) -> str:
    """Shell text that runs argv lists one after the other within one time limit. Output goes to a
    file; on failure the marker, the exit codes and the file's end go to stderr and it exits 125."""
    inner = "\n".join(
        f"{shlex.join(cmd)} || {{ echo $? {i} > /tmp/{name}.failed; exit 1; }}"
        for i, cmd in enumerate(commands, 1)
    )
    return (
        f"timeout -k 5 {limit_s} sh -c {shlex.quote(inner)} > /tmp/{name}.log 2>&1 < /dev/null "
        "|| {\n"
        f'  echo "{marker} $? $(cat /tmp/{name}.failed 2> /dev/null)" >&2\n'
        f"  tail -c 3000 /tmp/{name}.log >&2\n"
        "  exit 125\n"
        "}\n"
    )


def _setup_command(spec: SandboxSpec, marker: str) -> tuple[str, ...]:
    """The test command behind the setup commands, in the same container: setup has exactly the
    tests' limits and network. autosp quotes each argument; nothing in one is interpreted. Setup
    sees the plan's own variables, not what a stage added (a tracer would count a line that only
    setup ran as reached by the test). Its output goes to a file, never into the tests' output."""
    inner = "\n".join(
        f"{shlex.join(cmd)} || {{ echo $? {i} > /tmp/autosp-setup.failed; exit 1; }}"
        for i, cmd in enumerate(spec.setup, 1)
    )
    own = dict(spec.setup_env)
    env = ["env"]
    for key, value in dict(spec.env).items():
        if key not in own:
            env += ["-u", key]
        elif own[key] != value:
            env.append(f"{key}={own[key]}")
    script = (
        f"{shlex.join(env)} timeout -k 5 {SETUP_TIMEOUT_S} sh -c {shlex.quote(inner)} "
        "> /tmp/autosp-setup.log 2>&1 < /dev/null || {\n"
        f'  echo "{marker} $? $(cat /tmp/autosp-setup.failed 2> /dev/null)" >&2\n'
        "  tail -c 3000 /tmp/autosp-setup.log >&2\n"
        "  exit 125\n"
        "}\n"
        'rm -f /tmp/autosp-setup.log\nexec "$@"'
    )
    return ("sh", "-c", script, "autosp-setup", *spec.command)


def _run_with_setup(spec: SandboxSpec) -> SandboxResult:
    """Task 109 (D-116): the operator's setup commands, then the tests. A setup that fails or runs
    out of time is `setup_error` with no output at all to read as test results: never a pass and
    never a reproduction."""
    validate(spec)
    marker = f"autosp-setup-{secrets.token_hex(8)}"
    result = run(
        replace(
            spec, command=_setup_command(spec, marker), setup=(), setup_env=(),
            timeout_s=spec.timeout_s + SETUP_TIMEOUT_S,
        )
    )  # fmt: skip
    _, found, rest = result.stderr.partition(marker)
    if result.exit_code != 125 or not found:
        return result
    line, _, tail = rest.partition("\n")
    codes = line.split()  # timeout's exit code, then the command's own and its number if it ended
    if len(codes) == 3:
        number = int(codes[2]) if codes[2].isdigit() else 0
        name = " ".join(spec.setup[number - 1])[:200] if 0 < number <= len(spec.setup) else "?"
        why = f"command {number} ({name}) failed with exit code {codes[1]}"
    else:
        why = f"not finished within {SETUP_TIMEOUT_S} s"
    text = f"{SETUP_FAILED} {why}\n{tail}"
    return replace(result, stdout="", stderr=text, setup_error=text)


def run_fetch(spec: SandboxSpec) -> SandboxResult:
    """D-048: the one sandbox run with internet access, for downloading wheels (autosp.deps).

    Every other control stays; only the network changes, and only here. Callers pass a spec with
    network `none`; the command and its pip flags are fixed by autosp.deps.fetch_command."""
    return _run_networked(spec, "fetch")


def run_relock(spec: SandboxSpec) -> SandboxResult:
    """D-052: the lock tool's resolver run (autosp.relock), the second and last run with internet.

    Same rule as run_fetch: every other control stays. The workspace holds only the lock inputs
    autosp copied (pyproject.toml and the lock, or requirements.in and .txt), and the tool runs
    with source builds off, so no package code runs here. D-302 (Task 303) widens it to the
    operator's `java-lock`: autosp's LockGen, given only a copy of pom.xml, with no Maven plugin
    or build extension loaded."""
    return _run_networked(spec, "relock")


def _run_networked(spec: SandboxSpec, kind: str) -> SandboxResult:
    if spec.network != NETWORK_NONE:
        raise SandboxPolicyError(f"a {kind} spec must not name a network")
    name = f"autosp-{kind}-{uuid.uuid4().hex[:12]}"
    args = build_run_args(spec, name)
    args[args.index("--network") + 1] = FETCH_NETWORK
    return _execute(args, spec, name)


@cache
def service_image(service: str, path: Path = SERVICE_IMAGES) -> str:
    image = str(tomllib.loads(path.read_text("utf-8"))["images"][service])
    if "@sha256:" not in image:
        raise SandboxPolicyError(f"{path.name}: {service} must be pinned by digest")
    return image


def _service_network(network: str) -> list[str]:
    alias = [] if network == NETWORK_NONE else ["--network-alias", "db"]
    return ["--network", network, *alias]


def _postgres_args(name: str, network: str, login: ServiceLogin) -> list[str]:
    """The service container: the sandbox's controls, as its own user, data on a tmpfs."""
    uid, gid = POSTGRES_UID.split(":")
    return [
        "docker", "run", "--detach", "--rm", "--name", name,
        "--user", POSTGRES_UID, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--read-only",
        "--tmpfs",
        f"/var/lib/postgresql/data:rw,nosuid,nodev,mode=0700,uid={uid},gid={gid},size=256m",
        "--tmpfs", f"/var/run/postgresql:rw,nosuid,nodev,uid={uid},gid={gid},size=1m",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
        "--memory", "512m", "--memory-swap", "512m", "--cpus", "1", "--pids-limit", "128",
        *_service_network(network),
        "--env", f"POSTGRES_USER={login.user}", "--env", f"POSTGRES_PASSWORD={login.password}",
        "--env", f"POSTGRES_DB={login.database}", "--env", f"PGPORT={login.port}",
        "--pull", "never", service_image("postgres"),
    ]  # fmt: skip


def _mysql_args(name: str, network: str, login: ServiceLogin) -> list[str]:
    """D-105: MySQL with Postgres's controls. The root password is random and never used, unless
    the suite expects to log in as root (Task 109)."""
    uid, gid = MYSQL_UID.split(":")
    if login.user == "root":
        account = ["--env", f"MYSQL_ROOT_PASSWORD={login.password}"]
    else:
        account = [
            "--env", "MYSQL_RANDOM_ROOT_PASSWORD=yes",
            "--env", f"MYSQL_USER={login.user}", "--env", f"MYSQL_PASSWORD={login.password}",
        ]  # fmt: skip
    return [
        "docker", "run", "--detach", "--rm", "--name", name,
        "--user", MYSQL_UID, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--read-only",
        "--tmpfs", f"/var/lib/mysql:rw,nosuid,nodev,mode=0700,uid={uid},gid={gid},size=512m",
        "--tmpfs", f"/var/run/mysqld:rw,nosuid,nodev,uid={uid},gid={gid},size=1m",
        "--tmpfs", f"/var/lib/mysql-files:rw,nosuid,nodev,uid={uid},gid={gid},size=1m",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
        "--memory", "1g", "--memory-swap", "1g", "--cpus", "1", "--pids-limit", "256",
        *_service_network(network),
        *account, "--env", f"MYSQL_DATABASE={login.database}",
        "--pull", "never", service_image("mysql"), f"--port={login.port}",
    ]  # fmt: skip


def _service_ready(name: str, service: str, login: ServiceLogin) -> bool:
    limit = MYSQL_READY_S if service == "mysql" else SERVICE_READY_S
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline:
        probe = ["docker", "exec", name, "pg_isready", "-q", "-h", "127.0.0.1",
                 "-p", str(login.port), "-U", login.user]  # fmt: skip
        if service == "mysql":  # TCP: the entrypoint's first, socket-only server doesn't count
            probe = ["docker", "exec", name, "mysql", "-h127.0.0.1", f"-P{login.port}",
                     f"-u{login.user}", f"-p{login.password}", "-e", "SELECT 1",
                     login.database]  # fmt: skip
        if subprocess.run(probe, capture_output=True, check=False).returncode == 0:
            return True
        time.sleep(0.5)
    return False


def service_url(service: str, form: str, login: ServiceLogin, host: str) -> str:
    """The URL a test run gets for its service. "uri" (Python, Node): user and password in the
    authority. "jdbc" (Java, Task 305): user and password as URL options, as JDBC drivers read
    them. MySQL 8.4 logs in with caching_sha2_password, which over a connection without TLS needs
    the server's RSA key, so Connector/J may fetch it (allowPublicKeyRetrieval) and TLS is off
    (sslMode=DISABLED, which replaced useSSL=false). The database is this run's alone."""
    scheme = "mysql" if service == "mysql" else "postgresql"
    password = quote(login.password, safe="")
    where = f"{host}:{login.port}/{login.database}"
    if form == "jdbc":
        url = f"jdbc:{scheme}://{where}?user={quote(login.user, safe='')}&password={password}"
        return url + (
            "&sslMode=DISABLED&allowPublicKeyRetrieval=true" if service == "mysql" else ""
        )
    return f"{scheme}://{login.user}:{password}@{where}"


def _run_with_service(spec: SandboxSpec) -> SandboxResult:
    """D-051: the one place a test run joins a network. By default a fresh `--internal` network for
    this run alone, with only this run's Postgres or MySQL on it (alias `db`, random password, data
    on a tmpfs). With `service_login` (Task 109, D-116) there is no network at all: the database has
    network none and the test container shares its loopback, so `localhost` is that database and
    nothing else is reachable. Everything is removed afterwards, also on failure or timeout. Not
    ready in time: an error result, never a pass."""
    validate(spec)
    tag = uuid.uuid4().hex[:12]
    service = spec.service or "postgres"
    if spec.service_login is not None:
        return _with_database(spec, service, spec.service_login, tag, None)
    user, database = ("autosp", "autosp") if service == "mysql" else ("postgres", "postgres")
    login = ServiceLogin(SERVICE_PORTS[service], user, secrets.token_hex(16), database)
    with internal_network(f"svc-{tag}") as net:
        _assert_internal(net)
        return _with_database(spec, service, login, tag, net)


def _with_database(
    spec: SandboxSpec, service: str, login: ServiceLogin, tag: str, net: str | None
) -> SandboxResult:
    """net None: at localhost, sharing the database container's loopback."""
    name, db = f"autosp-job-{tag}", f"autosp-svc-{tag}"
    make = _mysql_args if service == "mysql" else _postgres_args
    try:
        started = subprocess.run(
            make(db, net or NETWORK_NONE, login), capture_output=True, text=True, check=False
        )
        if started.returncode != 0 or not _service_ready(db, service, login):
            why = started.stderr.strip()[-500:] or "not ready in time"
            return SandboxResult(125, "", f"autosp: the {service} service failed: {why}",
                                 False, 0.0, name)  # fmt: skip
        url = service_url(service, spec.service_url, login, "db" if net else "localhost")
        test = replace(spec, env=(*spec.env, (spec.service_env, url)))
        args = build_run_args(test, name)
        args[args.index("--network") + 1] = net or f"container:{db}"
        return _execute(args, test, name)
    finally:
        stop_container(name)
        stop_container(db)


def _redis_args(name: str, network: str) -> list[str]:
    """Task 116 (D-123): Valkey, in memory only, listening on the shared loopback alone."""
    return [
        "docker", "run", "--detach", "--rm", "--name", name,
        "--user", "999:1000", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--read-only", "--tmpfs", "/data:rw,noexec,nosuid,nodev,uid=999,gid=1000,size=16m",
        "--memory", "256m", "--memory-swap", "256m", "--cpus", "1", "--pids-limit", "64",
        "--network", network, "--pull", "never", "--entrypoint", "valkey-server",
        service_image("redis"), "--port", str(EXTRA_SERVICES["redis"]), "--bind", "127.0.0.1",
        "--save", "", "--appendonly", "no", "--maxmemory", "128mb",
    ]  # fmt: skip


def _mongodb_args(name: str, network: str) -> list[str]:
    """Task 116 (D-123): MongoDB on a tmpfs, listening on the shared loopback alone."""
    own = "rw,noexec,nosuid,nodev,uid=999,gid=999"
    return [
        "docker", "run", "--detach", "--rm", "--name", name,
        "--user", "999:999", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--read-only", "--tmpfs", f"/data/db:{own},size=512m",
        "--tmpfs", f"/data/configdb:{own},size=1m", "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
        "--memory", "1g", "--memory-swap", "1g", "--cpus", "1", "--pids-limit", "256",
        "--network", network, "--pull", "never", "--entrypoint", "mongod",
        service_image("mongodb"), "--dbpath", "/data/db", "--bind_ip", "127.0.0.1",
        "--port", str(EXTRA_SERVICES["mongodb"]), "--nojournal", "--nounixsocket",
        "--wiredTigerCacheSizeGB", "0.25",
    ]  # fmt: skip


_EXTRA_ARGS = {"redis": _redis_args, "mongodb": _mongodb_args}
_EXTRA_PROBE = {  # argv in the service's container, and what its output must be
    "redis": (("valkey-cli", "-h", "127.0.0.1", "ping"), "PONG"),
    "mongodb": (
        ("mongo", "--quiet", "--host", "127.0.0.1", "--eval", "db.runCommand({ping: 1}).ok"),
        "1",
    ),
}
EXTRA_URLS = {"redis": "redis://localhost:6379", "mongodb": "mongodb://localhost:27017/test"}


def _extra_ready(name: str, service: str) -> bool:
    probe, want = _EXTRA_PROBE[service]
    deadline = time.monotonic() + SERVICE_READY_S
    while time.monotonic() < deadline:
        out = subprocess.run(
            ["docker", "exec", name, *probe], capture_output=True, text=True, check=False
        )
        if out.returncode == 0 and out.stdout.strip() == want:
            return True
        time.sleep(0.3)
    return False


def _run_at_localhost(spec: SandboxSpec) -> SandboxResult:
    """Task 116 (D-123): Redis and/or MongoDB, with or without this run's database. As in D-116
    there is no network at all: the first service has network none, the others and the test
    container share its loopback. Fresh for each run and removed afterwards, also on failure or
    timeout. One that isn't ready in time is an error result, never a pass."""
    validate(spec)
    tag = uuid.uuid4().hex[:12]
    job = f"autosp-job-{tag}"
    started: list[tuple[str, str]] = []  # (service, its container); the first holds the loopback
    env = list(spec.env)
    if spec.service is not None and spec.service_login is not None:
        url = service_url(spec.service, spec.service_url, spec.service_login, "localhost")
        env.append((spec.service_env, url))
    env += [(name, EXTRA_URLS[service]) for service, name in spec.extra_services]
    try:
        for service in (*filter(None, (spec.service,)), *(s for s, _ in spec.extra_services)):
            # not "autosp-svc-": those are looked up by their network address, and these have none
            name = f"autosp-local-{tag}-{service}"
            network = f"container:{started[0][1]}" if started else NETWORK_NONE
            started.append((service, name))
            if service in EXTRA_SERVICES:
                args = _EXTRA_ARGS[service](name, network)
            else:
                assert spec.service_login is not None  # checked in _check_extra
                make = _mysql_args if service == "mysql" else _postgres_args
                args = make(name, network, spec.service_login)
            out = subprocess.run(args, capture_output=True, text=True, check=False)
            if out.returncode != 0:
                return _no_service(service, out.stderr.strip()[-500:], job)
        for service, name in started:
            if service in EXTRA_SERVICES:
                ready = _extra_ready(name, service)
            else:
                assert spec.service_login is not None
                ready = _service_ready(name, service, spec.service_login)
            if not ready:
                return _no_service(service, "", job)
        test = replace(spec, env=tuple(env))
        args = build_run_args(test, job)
        args[args.index("--network") + 1] = f"container:{started[0][1]}"
        return _execute(args, test, job)
    finally:
        for name in (job, *(n for _, n in reversed(started))):
            stop_container(name)


def _no_service(service: str, why: str, job: str) -> SandboxResult:
    text = f"autosp: the {service} service failed: {why or 'not ready in time'}"
    return SandboxResult(125, "", text, False, 0.0, job)


def _execute(args: list[str], spec: SandboxSpec, name: str) -> SandboxResult:
    start = time.monotonic()
    try:
        # Explicit UTF-8: text=True alone decodes with the host code page (cp1252 on Windows),
        # which fails on ordinary UTF-8 output and lost a scanner's results (Task 057, P5).
        proc = subprocess.run(
            args,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=spec.timeout_s,
        )
    except subprocess.TimeoutExpired as exc:
        stop_container(name)
        return SandboxResult(
            exit_code=None,
            stdout=_text(exc.stdout),
            stderr=_text(exc.stderr),
            timed_out=True,
            wall_seconds=time.monotonic() - start,
            container_name=name,
        )
    return SandboxResult(
        exit_code=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
        timed_out=False,
        wall_seconds=time.monotonic() - start,
        container_name=name,
    )


def start_target(spec: SandboxSpec) -> str:
    """Start a long-running target container (e.g. a test app) on an internal network."""
    if spec.network == NETWORK_NONE:
        raise SandboxPolicyError("a target must run on an internal network")
    name = f"autosp-target-{uuid.uuid4().hex[:12]}"
    args = build_run_args(spec, name, detach=True)
    _assert_internal(spec.network)
    subprocess.run(args, capture_output=True, text=True, check=True)
    return name


def _text(data: str | bytes | None) -> str:
    if data is None:
        return ""
    return data.decode(errors="replace") if isinstance(data, bytes) else data


@contextlib.contextmanager
def internal_network(job_id: str) -> Iterator[str]:
    """Create a per-job `--internal` network (no external route) and remove it afterwards."""
    name = f"{INTERNAL_PREFIX}{job_id}-{uuid.uuid4().hex[:8]}"
    subprocess.run(
        ["docker", "network", "create", "--internal", name], capture_output=True, check=True
    )
    try:
        yield name
    finally:
        subprocess.run(["docker", "network", "rm", name], capture_output=True, check=False)


@contextlib.contextmanager
def job_workspace(prefix: str = "autosp-ws-") -> Iterator[Path]:
    """A fresh host directory for one job, deleted afterwards even on failure."""
    path = Path(tempfile.mkdtemp(prefix=prefix))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def readable_by_sandbox(root: Path) -> None:
    """Scanners and test runs use the sandbox's non-root user, and Linux enforces ownership on bind
    mounts (Docker Desktop does not): mkdtemp's 0700, or a 0700 repo that copytree copies onto the
    workspace, would hide /workspace from it. The mount stays
    read-only; this only grants read and traverse."""
    root.chmod(0o755)
    for dirpath, dirnames, filenames in os.walk(root):
        for d in dirnames:
            (Path(dirpath) / d).chmod(0o755)
        for f in filenames:
            (Path(dirpath) / f).chmod(0o644)
