"""CodeQL discovery for public open-source repositories (Task 062, D-052; amends D-031 here).

Operator-run outreach only. The CodeQL CLI terms (github/codeql-cli-binaries LICENSE.md) allow
analysis only of an Open Source Codebase (released under an OSI-approved licence), allow automated
analysis only when that codebase is hosted and maintained on GitHub.com, and forbid making CodeQL
available as a hosted solution for others or distributing it. So, before CodeQL runs:

  - the operator names the GitHub.com repository (`scan`/`run --codeql OWNER/NAME`); nothing else
    can start it (not the webhook service, tenant policy or repo files);
  - the checkout is clean (no modified or untracked files);
  - GitHub's API reports the repository public, not archived, under a licence on the OSI list in
    config/codeql.toml, and the checkout's HEAD commit exists in that repository, so the code
    analysed is the code hosted there.

Any failed check refuses the run (CodeqlRefused): the discovery record shows an error with the
reason, never zero findings. CodeQL runs in the sandbox from a locally built image (never pushed).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import tomllib
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from autosp.sandbox import SandboxSpec, readable_by_sandbox
from autosp.testplan import DEFAULT_PYTHON, image_present, load_images

ROOT = Path(__file__).resolve().parents[2]
CONFIG_PATH = ROOT / "config" / "codeql.toml"
BUILD_DIR = ROOT / "docker" / "codeql"
IMAGE_REPO = "autosp-codeql"  # local only: the sandbox runs autosp-* images with --pull never
BUNDLE_NAME = "codeql-bundle-linux64.tar.gz"  # the name docker/codeql/Dockerfile mounts
GITHUB_API = "https://api.github.com"
WORK_DIR = "work"  # inside the job workspace: the only place the sandbox user writes
SARIF_PATH = f"{WORK_DIR}/codeql.sarif"
_SLUG = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class CodeqlRefused(Exception):
    """CodeQL may not run on this repository. The message says which check failed."""


@dataclass(frozen=True)
class CodeqlConfig:
    version: str
    bundle_url: str
    bundle_sha256: str
    cache_dir: Path
    suite: str
    timeout_s: float
    memory: str
    ram_mb: int
    cpus: str
    osi_licences: frozenset[str]


def load_codeql(path: Path = CONFIG_PATH) -> CodeqlConfig:
    c = tomllib.loads(path.read_text("utf-8"))["codeql"]
    if not _SHA256.match(c["bundle_sha256"]):
        raise ValueError("codeql.toml: bundle_sha256 must be 64 lower-case hex characters")
    if not c["bundle_url"].startswith("https://github.com/github/codeql-action/releases/"):
        raise ValueError("codeql.toml: bundle_url must be a github/codeql-action release asset")
    cache = os.environ.get("AUTOSP_CODEQL_CACHE_DIR") or c["cache_dir"]
    return CodeqlConfig(
        version=c["version"],
        bundle_url=c["bundle_url"],
        bundle_sha256=c["bundle_sha256"],
        cache_dir=Path(cache).expanduser(),
        suite=c["suite"],
        timeout_s=float(c["timeout_s"]),
        memory=c["memory"],
        ram_mb=int(c["ram_mb"]),
        cpus=str(c["cpus"]),
        osi_licences=frozenset(c["osi_licences"]),
    )


# ---------- licence and provenance: may CodeQL run on this repository? ----------


@dataclass(frozen=True)
class RepoEvidence:
    """What GitHub and the checkout said when CodeQL was allowed to run (goes into the record)."""

    repository: str  # OWNER/NAME on GitHub.com
    visibility: str
    licence: str  # SPDX id, from GitHub's licence detection
    commit: str  # the checkout's HEAD, confirmed to exist in that repository
    checked_at: str

    def as_dict(self) -> dict[str, str]:
        return asdict(self)


GitHubGet = Callable[[str], tuple[int, Any]]
GitRun = Callable[[Path, tuple[str, ...]], str]


def github_get(path: str) -> tuple[int, Any]:
    """Unauthenticated GET on GitHub's public REST API: (status, parsed body or None)."""
    req = urllib.request.Request(
        GITHUB_API + path,
        headers={
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "autosp",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:  # noqa: S310 (fixed https host)
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, None
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise CodeqlRefused(f"could not ask GitHub about the repository: {exc}") from exc


def _git(checkout: Path, args: tuple[str, ...]) -> str:
    out = subprocess.run(
        ["git", "-C", str(checkout), *args], capture_output=True, text=True, check=False
    )
    if out.returncode != 0:
        raise CodeqlRefused(
            f"{checkout} is not a readable git checkout: {out.stderr.strip()[:200]}"
        )
    return out.stdout


def check_repository(
    slug: str,
    checkout: Path,
    cfg: CodeqlConfig,
    *,
    get: GitHubGet = github_get,
    git: GitRun | None = None,
) -> RepoEvidence:
    """Allow CodeQL only on a clean checkout of a public, OSI-licensed GitHub.com repository."""
    git = git or _git
    if not _SLUG.match(slug):
        raise CodeqlRefused(f"{slug!r} is not a GitHub repository name (OWNER/NAME)")
    dirty = git(checkout, ("status", "--porcelain", "--untracked-files=all")).strip()
    if dirty:
        raise CodeqlRefused(
            "the checkout has modified or untracked files, so it is not the code hosted on "
            f"GitHub ({len(dirty.splitlines())} paths)"
        )
    commit = git(checkout, ("rev-parse", "HEAD")).strip()
    status, repo = get(f"/repos/{slug}")
    if status == 404:
        raise CodeqlRefused(f"{slug} is not a public repository on GitHub.com (not found)")
    if status != 200 or not isinstance(repo, dict):
        raise CodeqlRefused(f"GitHub answered {status} for {slug}; cannot confirm it is public")
    if repo.get("private") is not False or repo.get("visibility") != "public":
        raise CodeqlRefused(f"{slug} is not public")
    if repo.get("archived"):
        raise CodeqlRefused(f"{slug} is archived, so it is not maintained on GitHub.com")
    spdx = str((repo.get("license") or {}).get("spdx_id") or "none")
    if spdx not in cfg.osi_licences:
        raise CodeqlRefused(
            f"{slug}'s licence ({spdx}) is not on the OSI-approved list in config/codeql.toml"
        )
    status, _ = get(f"/repos/{slug}/commits/{commit}")
    if status != 200:
        raise CodeqlRefused(f"the checkout's commit {commit[:12]} is not in {slug} on GitHub.com")
    return RepoEvidence(
        repository=slug,
        visibility="public",
        licence=spdx,
        commit=commit,
        checked_at=datetime.now(UTC).isoformat(),
    )


# ---------- the image ----------


def bundle_path(cfg: CodeqlConfig) -> Path:
    return cfg.cache_dir / f"codeql-bundle-v{cfg.version}-linux64.tar.gz"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch_bundle(cfg: CodeqlConfig) -> Path:
    """The bundle from the cache, else downloaded; either way its sha256 must match the config."""
    path = bundle_path(cfg)
    if path.is_file():
        if _sha256_file(path) == cfg.bundle_sha256:
            return path
        path.unlink()  # corrupted or replaced: never used
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name, suffix=".part", dir=path.parent)
    h = hashlib.sha256()
    try:
        with os.fdopen(fd, "wb") as out, urllib.request.urlopen(cfg.bundle_url, timeout=60) as resp:  # noqa: S310
            for chunk in iter(lambda: resp.read(1 << 20), b""):
                h.update(chunk)
                out.write(chunk)
        if h.hexdigest() != cfg.bundle_sha256:
            raise RuntimeError(
                f"CodeQL bundle sha256 {h.hexdigest()} does not match codeql.toml "
                f"({cfg.bundle_sha256}); not used"
            )
        os.replace(tmp_name, path)  # atomic: a half-written bundle is never at `path`
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
    return path


def image_tag(cfg: CodeqlConfig, build_dir: Path = BUILD_DIR) -> str:
    """autosp-codeql:<version>-<hash of Dockerfile, base image and bundle sha256>."""
    base = load_images()[DEFAULT_PYTHON].base
    h = hashlib.sha256()
    for part in (
        # LF only: a Windows checkout (CRLF) and a Linux one name the same image the same way
        (build_dir / "Dockerfile").read_bytes().replace(b"\r\n", b"\n"),
        base.encode(),
        cfg.bundle_sha256.encode(),
    ):
        h.update(part + b"\0")
    return f"{IMAGE_REPO}:{cfg.version}-{h.hexdigest()[:12]}"


def build_image(cfg: CodeqlConfig | None = None) -> str:
    """Build (or reuse) the CodeQL image and check its version. Downloading needs network; the
    build itself runs with --network none, its context only the Dockerfile and the bundle."""
    cfg = cfg or load_codeql()
    tag = image_tag(cfg)
    if not image_present(tag):
        bundle = fetch_bundle(cfg)
        base = load_images()[DEFAULT_PYTHON].base
        with tempfile.TemporaryDirectory(prefix="autosp-codeql-build-") as ctx_name:
            ctx = Path(ctx_name)
            shutil.copy2(BUILD_DIR / "Dockerfile", ctx / "Dockerfile")
            try:
                os.link(bundle, ctx / BUNDLE_NAME)
            except OSError:  # another filesystem: copy instead
                shutil.copy2(bundle, ctx / BUNDLE_NAME)
            subprocess.run(
                ["docker", "build", "-q", "--network", "none", "-t", tag,
                 "--build-arg", f"BASE={base}", "--label", f"autosp.codeql={cfg.version}",
                 "--label", f"autosp.codeql.bundle_sha256={cfg.bundle_sha256}", str(ctx)],
                check=True, capture_output=True,
            )  # fmt: skip
    got = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--pull", "never", tag,
         "codeql", "version", "--format=terse"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()  # fmt: skip
    if got != cfg.version:
        raise RuntimeError(f"{tag}: expected CodeQL {cfg.version}, image reports {got!r}")
    return tag


# ---------- the analysis run ----------


def prepare_workspace(workspace: Path) -> None:
    """After the source copy is in workspace/src: the sandbox user may read everything and write
    only workspace/work (Linux enforces ownership on bind mounts)."""
    readable_by_sandbox(workspace)
    work = workspace / WORK_DIR
    work.mkdir()
    work.chmod(0o777)


def analysis_spec(workspace: Path, image: str, cfg: CodeqlConfig) -> SandboxSpec:
    """One sandbox run: create the database from /workspace/src, then analyze it to SARIF.

    Python needs no build (`--build-mode=none`), so no repository code runs. The database and the
    SARIF go to /workspace/work under umask 000, so the host can read and delete them."""
    threads = shlex.quote(cfg.cpus)
    ram = str(cfg.ram_mb)
    db = f"/workspace/{WORK_DIR}/db"
    script = (
        "set -e; umask 000; "
        f"codeql database create {db} --language=python --source-root=/workspace/src "
        f"--build-mode=none --threads={threads} --ram={ram}; "
        f"codeql database analyze {db} {shlex.quote(cfg.suite)} --format=sarif-latest "
        f"--output=/workspace/{SARIF_PATH} --threads={threads} --ram={ram}"
    )
    return SandboxSpec(
        image=image,
        command=("sh", "-c", script),
        workspace=workspace,
        workspace_writable=True,
        memory=cfg.memory,
        cpus=cfg.cpus,
        pids_limit=512,  # the JVM's threads count as processes
        tmpfs_size="256m",
        timeout_s=cfg.timeout_s,
        env=(("HOME", "/tmp"),),
    )
