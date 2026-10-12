# Task 004: Docker sandbox runner with non-negotiable controls

Status: NOT STARTED, awaiting user approval.
Window: Days 1-30. Depends on: 001.

## Goal
One function that runs a command in a disposable container with the blueprint C.10.2 controls enforced
in code, so RED, BLUE and test runs never execute on the host.

## Files to touch
- src/autosp/sandbox/__init__.py, src/autosp/sandbox/docker_runner.py (new; drives the `docker` CLI via
  subprocess with an argument list, no shell, no new Python dependency)
- tests/test_sandbox_policy.py (unit: the generated `docker run` arguments)
- tests/test_sandbox_docker.py (integration with real containers; skipped with a visible reason only if
  `docker info` fails; CI ubuntu-latest has Docker, so it must run there)
- docs/architecture.md (sandbox section: what is enforced where)

## Acceptance criteria
The generated container config always has the following, and a test asserts each one:
- Non-root user (`--user 65532:65532`), `--cap-drop ALL`, `--security-opt no-new-privileges`, and a
  `--read-only` root filesystem with a size-limited tmpfs workdir.
- Resource limits: `--memory`, `--cpus`, `--pids-limit`, plus a wall-clock timeout that kills the
  container.
- No Docker socket and no host credential mounts: any mount whose source is `/var/run/docker.sock`,
  `~/.aws`, `~/.ssh`, `~/.docker`, `~/.config/gh`, `~/.git-credentials`, or anything outside the job
  workspace, is rejected with `SandboxPolicyError` before docker is invoked.
- Network: `--network none` by default. When a target is needed, a per-job `--internal` network holding
  only the target container, with no route to the internet or to 169.254.169.254.
- Egress allowlist: empty by default. Non-empty allowlists are rejected for now (a proxy-based allowlist
  is a Window 2 follow-up), so the allowlist is "nothing" until then.
- The container is removed after the run (`--rm`) and the workspace deleted.

Integration tests prove: `id -u` is not 0; `/var/run/docker.sock` is absent; connections to
169.254.169.254 and to a public host both fail; a fork bomb and a memory hog are contained; the timeout
kills a sleeping process.

## Proof
`bash scripts/verify.sh` exits 0 locally and in CI, and the CI log lists the integration tests as passed,
not skipped.
