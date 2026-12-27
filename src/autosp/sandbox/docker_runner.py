"""Docker sandbox runner with the blueprint C.10.2 non-negotiables enforced in code (Task 004).

Every container gets: non-root user, all capabilities dropped, no-new-privileges, read-only
root fs, size-limited tmpfs, memory/CPU/PID limits, a wall-clock timeout, no Docker socket, no host
credential mounts, and either no network at all or a per-job `--internal` network (no route to the
internet or to 169.254.169.254). Egress allowlists are rejected until a proxy-based allowlist exists
(Window 2). A test run has network none, except a run with a service (D-051): `_run_with_service`
alone puts it on its own `--internal` network holding only its own throwaway Postgres.

The docker CLI is invoked with argument lists only (never a shell).
"""

from __future__ import annotations

import contextlib
import os
import re
import secrets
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

SANDBOX_USER = "65532:65532"
NETWORK_NONE = "none"
INTERNAL_PREFIX = "autosp-int-"
LOCAL_IMAGE_PREFIX = "autosp-"  # Task 053: test images built by scripts/setup-test-images.sh
DEPS_PREFIX = "autosp-deps-"  # Task 054: per-run directories of unpacked wheels
DEPS_TARGET = "/deps"
NODE_MODULES_TARGET = "/workspace/node_modules"  # Task 100 (D-102): the unpacked npm tree
FETCH_NETWORK = "bridge"  # D-048, D-052: only run_fetch / run_relock use it; never a SandboxSpec
# D-051: services a test run may have, each on its own --internal network. Image pinned by digest.
SERVICE_IMAGES = Path(__file__).resolve().parents[3] / "config" / "service_images.toml"
SERVICES = frozenset({"postgres", "mysql"})  # mysql: Task 100, D-105 (amends D-051)
SERVICE_READY_S = 30.0
MYSQL_READY_S = 120.0  # MySQL initialises its data directory first: about 30 s on a busy host
POSTGRES_UID = "999:999"  # the official image's postgres user: no root, so no capability needed
MYSQL_UID = "999:999"  # the official image's mysql user, likewise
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
JAVA_IMAGE_PREFIX = "autosp-java:"  # Task 302: no Python in it either (tasks/300, trap 6)
COPY_WRAPPER_SH = (
    "sh", "-c",
    f"cd {SRC_TARGET} || exit 125\n"
    'for f in * .[!.]* ..?*; do\n'
    '  [ -e "$f" ] || [ -L "$f" ] || continue\n'
    f'  case "$f" in {"|".join(PROTECTED_DIRS)}|node_modules) continue ;; esac\n'
    '  cp -R -P --preserve=mode,timestamps "$f" /workspace/ || exit 125\n'
    "done\n"
    'cd /workspace && exec "$@"',
    "autosp-copy",
)  # fmt: skip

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


@dataclass(frozen=True)
class SandboxResult:
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    wall_seconds: float
    container_name: str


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


def validate(spec: SandboxSpec) -> None:
    if not spec.command:
        raise SandboxPolicyError("command is empty")
    _check_mount_source(spec.workspace, spec.workspace)
    for m in spec.extra_mounts:
        if _in_deps_dir(m.source):  # Task 054: the unpacked wheels, never anything else, read-only
            _check_mount_source(m.source, m.source)
            if not m.read_only or m.target not in (DEPS_TARGET, NODE_MODULES_TARGET):
                raise SandboxPolicyError(
                    f"dependencies must mount read-only at {DEPS_TARGET} or {NODE_MODULES_TARGET}"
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
        if not _ENV_NAME.fullmatch(spec.service_env) or _ENV_RESERVED.fullmatch(spec.service_env):
            raise SandboxPolicyError(f"service variable {spec.service_env[:40]!r} is not allowed")
        if spec.service_url not in ("uri", "jdbc"):
            raise SandboxPolicyError(f"service URL form {spec.service_url[:20]!r}: uri or jdbc")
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
        no_python = spec.image.startswith((NODE_IMAGE_PREFIX, JAVA_IMAGE_PREFIX))
        command = (*(COPY_WRAPPER_SH if no_python else COPY_WRAPPER), *command)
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
    if spec.service is not None:
        return _run_with_service(spec)
    name = f"autosp-job-{uuid.uuid4().hex[:12]}"
    args = build_run_args(spec, name)
    _assert_internal(spec.network)
    return _execute(args, spec, name)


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


def _postgres_args(name: str, network: str, password: str) -> list[str]:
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
        "--network", network, "--network-alias", "db",
        "--env", f"POSTGRES_PASSWORD={password}",
        "--pull", "never", service_image("postgres"),
    ]  # fmt: skip


def _mysql_args(name: str, network: str, password: str) -> list[str]:
    """D-105: MySQL with Postgres's controls. The root password is random and never used."""
    uid, gid = MYSQL_UID.split(":")
    return [
        "docker", "run", "--detach", "--rm", "--name", name,
        "--user", MYSQL_UID, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--read-only",
        "--tmpfs", f"/var/lib/mysql:rw,nosuid,nodev,mode=0700,uid={uid},gid={gid},size=512m",
        "--tmpfs", f"/var/run/mysqld:rw,nosuid,nodev,uid={uid},gid={gid},size=1m",
        "--tmpfs", f"/var/lib/mysql-files:rw,nosuid,nodev,uid={uid},gid={gid},size=1m",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
        "--memory", "1g", "--memory-swap", "1g", "--cpus", "1", "--pids-limit", "256",
        "--network", network, "--network-alias", "db",
        "--env", "MYSQL_RANDOM_ROOT_PASSWORD=yes", "--env", "MYSQL_DATABASE=autosp",
        "--env", "MYSQL_USER=autosp", "--env", f"MYSQL_PASSWORD={password}",
        "--pull", "never", service_image("mysql"),
    ]  # fmt: skip


def _service_ready(name: str, service: str = "postgres", password: str = "") -> bool:
    limit = MYSQL_READY_S if service == "mysql" else SERVICE_READY_S
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline:
        probe = ["docker", "exec", name, "pg_isready", "-q", "-h", "127.0.0.1", "-U", "postgres"]
        if service == "mysql":  # TCP: the entrypoint's first, socket-only server doesn't count
            probe = ["docker", "exec", name, "mysql", "-h127.0.0.1", "-uautosp",
                     f"-p{password}", "-e", "SELECT 1", "autosp"]  # fmt: skip
        if subprocess.run(probe, capture_output=True, check=False).returncode == 0:
            return True
        time.sleep(0.5)
    return False


def service_url(service: str, form: str, password: str) -> str:
    """The URL a test run gets for its service. "jdbc" (Task 305): user and password as URL
    options, as JDBC drivers read them; MySQL 8.4 logs in with caching_sha2_password, which over a
    connection without TLS needs the server's RSA key, so Connector/J may fetch it
    (allowPublicKeyRetrieval) and TLS is off (sslMode=DISABLED, which replaced useSSL=false). The
    database runs on this run's internal network only, with a password made for this run."""
    if form == "jdbc":
        if service == "mysql":
            return (
                f"jdbc:mysql://db:3306/autosp?user=autosp&password={password}"
                "&sslMode=DISABLED&allowPublicKeyRetrieval=true"
            )
        return f"jdbc:postgresql://db:5432/postgres?user=postgres&password={password}"
    if service == "mysql":
        return f"mysql://autosp:{password}@db:3306/autosp"
    return f"postgresql://postgres:{password}@db:5432/postgres"


def _run_with_service(spec: SandboxSpec) -> SandboxResult:
    """D-051: the one place a test run joins a network. A fresh `--internal` network for this run
    alone, with only this run's Postgres or MySQL on it (alias `db`, random password, data on a
    tmpfs); both are removed afterwards, also on failure or timeout. Not ready in time: an error
    result, never a pass."""
    validate(spec)
    tag = uuid.uuid4().hex[:12]
    name, db = f"autosp-job-{tag}", f"autosp-svc-{tag}"
    password = secrets.token_hex(16)
    with internal_network(f"svc-{tag}") as net:
        _assert_internal(net)
        try:
            service = spec.service or "postgres"
            make = _mysql_args if service == "mysql" else _postgres_args
            started = subprocess.run(
                make(db, net, password), capture_output=True, text=True, check=False
            )
            if started.returncode != 0 or not _service_ready(db, service, password):
                why = started.stderr.strip()[-500:] or "not ready in time"
                return SandboxResult(125, "", f"autosp: the {service} service failed: {why}",
                                     False, 0.0, name)  # fmt: skip
            url = service_url(service, spec.service_url, password)
            test = replace(spec, env=(*spec.env, (spec.service_env, url)))
            args = build_run_args(test, name)
            args[args.index("--network") + 1] = net
            return _execute(args, test, name)
        finally:
            stop_container(db)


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
