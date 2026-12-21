"""Unit tests for the generated docker argv. No Docker daemon needed."""

from pathlib import Path

import pytest

from autosp.sandbox import docker_runner
from autosp.sandbox.docker_runner import (
    DEPS_PREFIX,
    Mount,
    SandboxPolicyError,
    SandboxSpec,
    build_run_args,
    job_workspace,
)


def spec(ws: Path, **kw: object) -> SandboxSpec:
    base: dict[str, object] = dict(image="busybox:1.36.1", command=("true",), workspace=ws)
    base.update(kw)
    return SandboxSpec(**base)  # type: ignore[arg-type]


def flag_value(args: list[str], flag: str) -> str:
    return args[args.index(flag) + 1]


def test_hardening_flags_always_present(tmp_path: Path) -> None:
    args = build_run_args(spec(tmp_path), "n")
    assert flag_value(args, "--user") == "65532:65532"
    assert flag_value(args, "--cap-drop") == "ALL"
    assert flag_value(args, "--security-opt") == "no-new-privileges"
    assert "--read-only" in args
    assert "--rm" in args
    assert flag_value(args, "--tmpfs").startswith("/tmp:")
    assert "size=64m" in flag_value(args, "--tmpfs")
    assert "--privileged" not in args


def test_resource_limits(tmp_path: Path) -> None:
    args = build_run_args(spec(tmp_path, memory="256m", cpus="0.5", pids_limit=64), "n")
    assert flag_value(args, "--memory") == "256m"
    assert flag_value(args, "--memory-swap") == "256m"
    assert flag_value(args, "--cpus") == "0.5"
    assert flag_value(args, "--pids-limit") == "64"


def test_network_none_by_default(tmp_path: Path) -> None:
    args = build_run_args(spec(tmp_path), "n")
    assert flag_value(args, "--network") == "none"


def test_workspace_readonly_unless_writable(tmp_path: Path) -> None:
    ro = build_run_args(spec(tmp_path), "n")
    rw = build_run_args(spec(tmp_path, workspace_writable=True), "n")
    assert any(a.endswith("dst=/workspace,readonly") for a in ro)
    assert any(a.endswith("dst=/workspace") for a in rw)


def test_only_one_workspace_mount_and_no_socket(tmp_path: Path) -> None:
    args = build_run_args(spec(tmp_path), "n")
    mounts = [args[i + 1] for i, a in enumerate(args) if a in ("--mount", "-v", "--volume")]
    assert len(mounts) == 1
    assert all("docker.sock" not in a for a in args)


@pytest.mark.parametrize(
    "parts",
    [
        ("var", "run", "docker.sock"),
        (".aws",),
        (".ssh", "id_ed25519"),
        (".docker", "config.json"),
        (".config", "gh"),
        (".git-credentials",),
        (".kube", "config"),
    ],
)
def test_credential_and_socket_mounts_rejected(tmp_path: Path, parts: tuple[str, ...]) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    bad = ws.joinpath(*parts)  # inside the workspace, still forbidden by name
    with pytest.raises(SandboxPolicyError, match="forbidden"):
        build_run_args(spec(ws, extra_mounts=(Mount(bad, "/x"),)), "n")


def test_workspace_itself_cannot_be_a_credential_dir(tmp_path: Path) -> None:
    with pytest.raises(SandboxPolicyError):
        build_run_args(spec(tmp_path / ".aws"), "n")


def test_mount_outside_workspace_rejected(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    other = tmp_path / "other"
    ws.mkdir()
    other.mkdir()
    with pytest.raises(SandboxPolicyError, match="outside"):
        build_run_args(spec(ws, extra_mounts=(Mount(other, "/data"),)), "n")


def test_socket_target_rejected(tmp_path: Path) -> None:
    (tmp_path / "f").mkdir()
    mount = Mount(tmp_path / "f", "/var/run/docker.sock")
    with pytest.raises(SandboxPolicyError):
        build_run_args(spec(tmp_path, extra_mounts=(mount,)), "n")


def test_egress_allowlist_rejected_for_now(tmp_path: Path) -> None:
    with pytest.raises(SandboxPolicyError, match="egress"):
        build_run_args(spec(tmp_path, egress_allowlist=("pypi.org",)), "n")


@pytest.mark.parametrize("network", ["bridge", "host", "default", "container:abc"])
def test_only_none_or_autosp_internal_networks(tmp_path: Path, network: str) -> None:
    with pytest.raises(SandboxPolicyError, match="network"):
        build_run_args(spec(tmp_path, network=network), "n")


def test_internal_network_allowed(tmp_path: Path) -> None:
    args = build_run_args(spec(tmp_path, network="autosp-int-j1-abc", network_alias="target"), "n")
    assert flag_value(args, "--network") == "autosp-int-j1-abc"
    assert flag_value(args, "--network-alias") == "target"


def test_empty_command_rejected(tmp_path: Path) -> None:
    with pytest.raises(SandboxPolicyError):
        build_run_args(spec(tmp_path, command=()), "n")


def test_workspace_deleted_after_job() -> None:
    with job_workspace() as path:
        (path / "file").write_text("x")
    assert not path.exists()


def test_local_test_images_are_never_pulled(tmp_path: Path) -> None:
    """Task 053: autosp-python:* is built locally; a same-named registry image must never run."""
    local = build_run_args(spec(tmp_path, image="autosp-python:3.11-abc"), "n")
    assert flag_value(local, "--pull") == "never"
    assert local.index("--pull") < local.index("autosp-python:3.11-abc")
    assert "--pull" not in build_run_args(spec(tmp_path), "n")


# ---------- Task 054: the dependency directory and the fetch run ----------


def test_deps_dir_mounts_read_only_at_deps(tmp_path: Path) -> None:
    with job_workspace(prefix=DEPS_PREFIX) as deps:
        args = build_run_args(spec(tmp_path, extra_mounts=(Mount(deps / "site", "/deps"),)), "n")
        assert f"type=bind,src={(deps / 'site').resolve()},dst=/deps,readonly" in args
        for bad in (Mount(deps / "site", "/deps", read_only=False), Mount(deps, "/workspace/x")):
            with pytest.raises(SandboxPolicyError, match="read-only at /deps"):
                build_run_args(spec(tmp_path, extra_mounts=(bad,)), "n")


def test_deps_prefix_outside_the_temp_root_is_not_a_deps_dir(tmp_path: Path) -> None:
    fake = tmp_path / f"{DEPS_PREFIX}x"  # under pytest's own folder, not made by job_workspace
    fake.mkdir()
    with job_workspace() as ws, pytest.raises(SandboxPolicyError, match="outside"):
        build_run_args(spec(ws, extra_mounts=(Mount(fake, "/deps"),)), "n")


@pytest.mark.parametrize("networked", ["run_fetch", "run_relock"])  # D-048, D-052
def test_only_run_fetch_and_run_relock_get_a_network_and_keep_every_other_control(
    networked: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = getattr(docker_runner, networked)
    seen: list[list[str]] = []
    monkeypatch.setattr(docker_runner, "_execute", lambda args, s, n: seen.append(args))
    run(spec(tmp_path))
    (args,) = seen
    assert flag_value(args, "--network") == "bridge"
    assert args[args.index("--cap-drop") + 1] == "ALL" and "--read-only" in args
    assert flag_value(args, "--user") == "65532:65532"
    with pytest.raises(SandboxPolicyError, match="network"):
        run(spec(tmp_path, network="autosp-int-x"))
    with pytest.raises(SandboxPolicyError, match="network"):  # a test spec can never ask for it
        build_run_args(spec(tmp_path, network="bridge"), "n")
    source = Path(docker_runner.__file__).read_text("utf-8")
    assert source.count("_run_networked(") == 3  # its definition and these two callers only
    assert source.count("= FETCH_NETWORK") == 1  # and only it puts that network on a container


# ---------- Task 057: a test run's writable copy ----------


def test_test_run_copy_keeps_src_and_autosp_dirs_read_only(tmp_path: Path) -> None:
    (tmp_path / "autosp_red").mkdir()
    args = build_run_args(spec(tmp_path, workspace_copy=True), "n")
    mounts = [args[i + 1] for i, a in enumerate(args) if a == "--mount"]
    assert mounts == [
        f"type=bind,src={tmp_path.resolve()},dst=/src,readonly",
        f"type=bind,src={(tmp_path / 'autosp_red').resolve()},dst=/workspace/autosp_red,readonly",
    ]  # autosp_verify isn't there, so it isn't mounted
    tmpfs = [args[i + 1] for i, a in enumerate(args) if a == "--tmpfs"]
    assert tmpfs[1].startswith("/workspace:rw,exec,nosuid,nodev,size=256m,uid=65532")
    assert args[-4:] == [*docker_runner.COPY_WRAPPER, "true"]  # copy, then the run's own command
    assert flag_value(args, "--name") == "n"  # a protected dir's name once replaced it
    assert flag_value(args, "--network") == "none"


@pytest.mark.parametrize("kw", [{"workspace_writable": True}, {"network": "autosp-int-x"}])
def test_test_run_copy_never_writable_src_or_network(tmp_path: Path, kw: dict) -> None:  # type: ignore[type-arg]
    with pytest.raises(SandboxPolicyError, match="read-only and has no network"):
        build_run_args(spec(tmp_path, workspace_copy=True, **kw), "n")
