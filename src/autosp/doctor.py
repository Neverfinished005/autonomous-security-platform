"""`autosp doctor`: pre-flight checks with a clear PASS / FAIL / SKIP per item.

Never prints a value: env vars are reported as set or missing, keys only as "parses", GitHub
responses only by app slug and installation ids (not secrets).
"""

from __future__ import annotations

import os
import subprocess
import tomllib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

import psycopg
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from autosp.agents.providers import KEY_VARS, MODEL_VARS
from autosp.agents.transports import TRANSPORTS
from autosp.github.app_auth import make_app_jwt
from autosp.github.client import GitHubClient, GitHubError
from autosp.java.images import java_image_tag, load_java_images
from autosp.node.images import load_node_images, node_image_tag
from autosp.php.images import load_php_images, php_image_tag
from autosp.tenant_policy import DEFAULT_PATH as TENANT_POLICIES
from autosp.testplan import TOOLS, image_tag, load_images, tool_image
from autosp.verifier.osv_rescan import OsvConfig, db_status, load_osv
from autosp.verifier.rescan import load_scanner

GITHUB_API = "https://api.github.com"
GITHUB_VARS = (
    "AUTOSP_GITHUB_APP_ID",
    "AUTOSP_GITHUB_PRIVATE_KEY_PATH",
    "AUTOSP_GITHUB_WEBHOOK_SECRET",
    "AUTOSP_GITHUB_BOT_LOGIN",
)


@dataclass(frozen=True)
class Check:
    name: str
    status: str  # PASS | FAIL | SKIP
    detail: str


def required_vars() -> list[str]:
    names = ["AUTOSP_DATABASE_URL", "MODEL_PROVIDER", *GITHUB_VARS]
    provider = os.environ.get("MODEL_PROVIDER", "").strip().lower()
    if provider in KEY_VARS:
        names += [KEY_VARS[provider]]
    return names


def check_env() -> list[Check]:
    out = []
    for name in required_vars():
        ok = bool(os.environ.get(name, "").strip())
        out.append(Check(f"env {name}", "PASS" if ok else "FAIL", "set" if ok else "missing"))
    provider = os.environ.get("MODEL_PROVIDER", "").strip().lower()
    if provider in MODEL_VARS:
        var = MODEL_VARS[provider]
        ok = bool(os.environ.get(var, "").strip() or os.environ.get("MODEL_NAME", "").strip())
        out.append(
            Check(f"env {var}/MODEL_NAME", "PASS" if ok else "FAIL", "set" if ok else "missing")
        )
    elif provider:
        out.append(Check("env MODEL_PROVIDER value", "FAIL", f"must be one of {sorted(KEY_VARS)}"))
    return out


def check_database() -> Check:
    dsn = os.environ.get("AUTOSP_DATABASE_URL", "")
    if not dsn:
        return Check("database", "SKIP", "AUTOSP_DATABASE_URL missing")
    try:
        with psycopg.connect(dsn, connect_timeout=5) as conn:
            versions = {r[0] for r in conn.execute("SELECT version FROM schema_migrations")}
    except psycopg.errors.UndefinedTable:
        return Check("database", "FAIL", "reachable, but migrations have not been applied")
    except psycopg.Error as exc:
        return Check("database", "FAIL", f"not reachable ({type(exc).__name__})")
    expected = {p.stem for p in (Path(__file__).resolve().parents[2] / "migrations").glob("*.sql")}
    missing = sorted(expected - versions)
    if missing:
        return Check("database", "FAIL", f"reachable; pending migrations: {', '.join(missing)}")
    return Check("database", "PASS", f"reachable; {len(versions)} migrations applied")


def check_private_key() -> tuple[Check, str | None]:
    path = os.environ.get("AUTOSP_GITHUB_PRIVATE_KEY_PATH", "")
    if not path:
        return Check("github private key", "SKIP", "AUTOSP_GITHUB_PRIVATE_KEY_PATH missing"), None
    p = Path(path)
    if not p.is_file():
        return Check("github private key", "FAIL", "file not found at the configured path"), None
    pem = p.read_bytes()
    try:
        load_pem_private_key(pem, password=None)
    except (ValueError, TypeError):
        return Check("github private key", "FAIL", "file exists but is not a valid PEM key"), None
    return Check("github private key", "PASS", "exists and parses"), pem.decode()


def check_github_app(pem: str | None, api: str = GITHUB_API) -> list[Check]:
    app_id = os.environ.get("AUTOSP_GITHUB_APP_ID", "")
    if pem is None or not app_id:
        return [Check("github app auth", "SKIP", "needs a valid private key and app id")]
    client = GitHubClient(api, make_app_jwt(app_id, pem))
    try:
        app = client.request("GET", "/app")
        installs = client.request("GET", "/app/installations")
    except GitHubError as exc:
        return [
            Check("github app auth", "FAIL", f"GitHub rejected the App JWT (HTTP {exc.status})")
        ]
    except OSError as exc:
        return [Check("github app auth", "FAIL", f"GitHub not reachable ({type(exc).__name__})")]
    ids = sorted(int(i["id"]) for i in installs or [])
    checks = [Check("github app auth", "PASS", f"authenticated as app '{app.get('slug', '?')}'")]
    if not ids:
        checks.append(Check("github installation", "FAIL", "App is not installed anywhere"))
    else:
        checks.append(Check("github installation", "PASS", f"installation ids: {ids}"))
    return checks


def check_model() -> Check:
    provider = os.environ.get("MODEL_PROVIDER", "").strip().lower()
    cls = TRANSPORTS.get(provider)
    if cls is None:
        return Check("model provider", "SKIP", "MODEL_PROVIDER not set to a known provider")
    if not getattr(cls, "IMPLEMENTED", False):
        return Check("model provider", "SKIP", "skipped: transport not implemented")
    return Check("model provider", "SKIP", "transport present; live call not made by doctor")


Docker = Callable[[list[str]], subprocess.CompletedProcess[str]]


def _docker(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, timeout=30, check=False
    )


def check_local_tools(docker: Docker = _docker, osv: OsvConfig | None = None) -> list[Check]:
    """Runbook B0 prerequisites (dry run, 2026-10-29): Docker, the OSV database's age, Semgrep."""
    try:
        up = docker(["info", "--format", "{{.ServerVersion}}"]).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        up = False
    checks = [
        Check(
            "docker",
            "PASS" if up else "FAIL",
            "daemon running" if up else "not running (start Docker Desktop)",
        )
    ]
    cfg = osv or load_osv()
    downloaded, problem = db_status(cfg)
    checks.append(
        Check(
            "osv database",
            "FAIL" if problem else "PASS",
            problem or f"downloaded {str(downloaded)[:10]}, within {cfg.max_db_age_days:g} days",
        )
    )
    if not up:
        checks.append(Check("semgrep image", "SKIP", "needs Docker"))
        checks.append(Check("test images", "SKIP", "needs Docker"))
        return checks
    image = load_scanner().image
    present = docker(["image", "inspect", "--format", "{{.Id}}", image]).returncode == 0
    checks.append(
        Check(
            "semgrep image",
            "PASS" if present else "FAIL",
            "pinned image present" if present else "missing (run scripts/setup-scanners.sh)",
        )
    )
    images = load_images()  # Task 053: one per supported Python version
    missing = [
        m for m, img in images.items() if docker(["image", "inspect", image_tag(img)]).returncode
    ]
    # Task 054 uv.lock conversion; Task 061 lock upgrades (uv, poetry)
    missing += [name for name in TOOLS if docker(["image", "inspect", tool_image(name)]).returncode]
    checks.append(
        Check(
            "test images",
            "FAIL" if missing else "PASS",
            f"missing {', '.join(missing)} (run scripts/setup-test-images.sh)"
            if missing
            else f"Python {', '.join(images)} built",
        )
    )
    nodes = load_node_images()  # Task 100: needed only for JavaScript repos, so never a FAIL here
    absent = [
        m
        for m, img in nodes.items()
        if docker(["image", "inspect", node_image_tag(img)]).returncode
    ]
    checks.append(
        Check(
            "node test images",
            "SKIP" if absent else "PASS",
            f"missing Node {', '.join(absent)}; needed only for JavaScript repos "
            "(run scripts/setup-test-images.sh node)"
            if absent
            else f"Node {', '.join(nodes)} built",
        )
    )
    javas = load_java_images()  # Task 302: needed only for Java repos, so never a FAIL here
    absent = [
        m
        for m, img in javas.items()
        if docker(["image", "inspect", java_image_tag(img)]).returncode
    ]
    checks.append(
        Check(
            "java test images",
            "SKIP" if absent else "PASS",
            f"missing Java {', '.join(absent)}; needed only for Java repos "
            "(run scripts/setup-test-images.sh java)"
            if absent
            else f"Java {', '.join(javas)} built",
        )
    )
    return checks


def check_php_images(docker: Docker = _docker) -> Check:
    """Task 118: needed only for PHP repos, so never a FAIL."""
    phps, name = load_php_images(), "php test images"
    try:
        absent = [
            m
            for m, img in phps.items()
            if docker(["image", "inspect", php_image_tag(img)]).returncode
        ]
    except (OSError, subprocess.TimeoutExpired):
        absent = list(phps)
    if absent:
        return Check(name, "SKIP", f"missing PHP {', '.join(absent)}; needed only for PHP repos "
                     "(run scripts/setup-test-images.sh php)")  # fmt: skip
    return Check(name, "PASS", f"PHP {', '.join(phps)} built")


def check_tools() -> list[Check]:
    return [*check_local_tools(), check_php_images()]


def check_notifications(
    path: Path = TENANT_POLICIES, environ: Mapping[str, str] = os.environ
) -> list[Check]:
    """Task 047: for each opted-in tenant, is its webhook variable set? Never the value."""
    data = tomllib.loads(path.read_text("utf-8")) if path.is_file() else {}
    default = data.get("default", {})
    checks = []
    for tenant, overrides in data.get("tenant", {}).items():
        merged = {**default, **overrides}
        if merged.get("notifications", "off") == "off":
            continue
        name = str(merged.get("slack_webhook_env", ""))
        ok = bool(name and environ.get(name))
        detail = f"{name or 'slack_webhook_env'} {'set' if ok else 'missing'}"
        checks.append(Check(f"notifications {tenant[:8]}", "PASS" if ok else "FAIL", detail))
    return checks or [Check("notifications", "SKIP", "no tenant has opted in")]


def run_checks(
    api: str = GITHUB_API,
    local: Callable[[], list[Check]] = check_tools,
    notifications: Callable[[], list[Check]] = check_notifications,
) -> list[Check]:
    key_check, pem = check_private_key()
    return [
        *check_env(),
        check_database(),
        key_check,
        *check_github_app(pem, api),
        *local(),
        *notifications(),
        check_model(),
    ]


def report(checks: list[Check], emit: Callable[[str], None] = print) -> int:
    width = max(len(c.name) for c in checks)
    for c in checks:
        emit(f"{c.status:<4}  {c.name:<{width}}  {c.detail}")
    failed = sum(c.status == "FAIL" for c in checks)
    emit(
        f"\n{failed} failed, {sum(c.status == 'PASS' for c in checks)} passed, "
        f"{sum(c.status == 'SKIP' for c in checks)} skipped"
    )
    return 1 if failed else 0
