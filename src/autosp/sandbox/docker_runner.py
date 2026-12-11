"""Docker sandbox runner with the blueprint C.10.2 non-negotiables enforced in code (Task 004).

Every container gets: non-root user, all capabilities dropped, no-new-privileges, read-only
root fs, size-limited tmpfs, memory/CPU/PID limits, a wall-clock timeout, no Docker socket, no host
credential mounts, and either no network at all or a per-job `--internal` network (no route to the
internet or to 169.254.169.254). Egress allowlists are rejected until a proxy-based allowlist exists
(Window 2).

The docker CLI is invoked with argument lists only (never a shell).
"""

from __future__ import annotations

import contextlib
import os
import shutil
import subprocess
import tempfile
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

SANDBOX_USER = "65532:65532"
NETWORK_NONE = "none"
INTERNAL_PREFIX = "autosp-int-"
LOCAL_IMAGE_PREFIX = "autosp-"  # Task 053: test images built by scripts/setup-test-images.sh
DEPS_PREFIX = "autosp-deps-"  # Task 054: per-run directories of unpacked wheels
DEPS_TARGET = "/deps"
FETCH_NETWORK = "bridge"  # D-048: only run_fetch uses it; a SandboxSpec can never ask for it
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
            if not m.read_only or m.target != DEPS_TARGET:
                raise SandboxPolicyError(f"dependencies must mount read-only at {DEPS_TARGET}")
            continue
        _check_mount_source(m.source, spec.workspace)
        if m.target in ("/var/run/docker.sock", "/run/docker.sock"):
            raise SandboxPolicyError("docker socket target is forbidden")
    if spec.egress_allowlist:
        raise SandboxPolicyError("egress allowlists are not supported yet; egress is denied")
    if spec.workspace_copy and (spec.workspace_writable or spec.network != NETWORK_NONE):
        raise SandboxPolicyError("a test run's copy keeps /src read-only and has no network")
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
        command = (*COPY_WRAPPER, *command)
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
    name = f"autosp-job-{uuid.uuid4().hex[:12]}"
    args = build_run_args(spec, name)
    _assert_internal(spec.network)
    return _execute(args, spec, name)


def run_fetch(spec: SandboxSpec) -> SandboxResult:
    """D-048: the one sandbox run with internet access, for downloading wheels (autosp.deps).

    Every other control stays; only the network changes, and only here. Callers pass a spec with
    network `none`; the command and its pip flags are fixed by autosp.deps.fetch_command."""
    if spec.network != NETWORK_NONE:
        raise SandboxPolicyError("a fetch spec must not name a network")
    name = f"autosp-fetch-{uuid.uuid4().hex[:12]}"
    args = build_run_args(spec, name)
    args[args.index("--network") + 1] = FETCH_NETWORK
    return _execute(args, spec, name)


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
